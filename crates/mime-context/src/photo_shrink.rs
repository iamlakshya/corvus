//! EXIF-stripping outbound JPEG photo shrinker.
//!
//! Resizes JPEG images whose longest edge exceeds `1600px` down to `<= 1600px`
//! and re-encodes fresh RGB8 pixels so GPS/camera EXIF/IPTC/XMP metadata segments
//! are never leaked in outbound attachments.

use std::io::Cursor;

use image::codecs::jpeg::JpegEncoder;
use image::imageops::FilterType;
use image::{ImageFormat, ImageReader, Limits};
use serde::{Deserialize, Serialize};

use crate::MimeContextError;

/// Default maximum dimension on the longest edge (pixels).
pub const DEFAULT_MAX_PHOTO_EDGE: u32 = 1600;

/// Default JPEG encoding quality (`1..=100`).
pub const DEFAULT_JPEG_QUALITY: u8 = 85;

/// Hard cap on raw encoded photo bytes accepted for decoding (16 MiB).
pub const MAX_PHOTO_INPUT_BYTES: usize = 16 * 1024 * 1024;

/// Hard cap on decoded photo width or height (pixels) to defeat decompression bombs.
pub const MAX_PHOTO_DIMENSION: u32 = 16_384;

/// Hard cap on total decoder heap allocation (128 MiB) to defeat decompression bombs.
pub const MAX_PHOTO_DECODE_ALLOC_BYTES: u64 = 128 * 1024 * 1024;

fn photo_decode_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_PHOTO_DIMENSION);
    limits.max_image_height = Some(MAX_PHOTO_DIMENSION);
    limits.max_alloc = Some(MAX_PHOTO_DECODE_ALLOC_BYTES);
    limits
}

/// Output of `shrink_jpeg_photo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShrunkPhoto {
    pub bytes: Vec<u8>,
    pub original_width: u32,
    pub original_height: u32,
    pub width: u32,
    pub height: u32,
    pub resized: bool,
    pub exif_stripped: bool,
}

/// Resize a JPEG image if its longest edge exceeds `max_edge` (default `1600px`),
/// re-encoding fresh RGB pixels so all EXIF/GPS/camera metadata markers are stripped.
pub fn shrink_jpeg_photo(
    input_bytes: &[u8],
    max_edge: u32,
    quality: u8,
) -> Result<ShrunkPhoto, MimeContextError> {
    if max_edge == 0 {
        return Err(MimeContextError::Image(
            "max_edge must be greater than zero".into(),
        ));
    }
    if input_bytes.len() > MAX_PHOTO_INPUT_BYTES {
        return Err(MimeContextError::SizeLimitExceeded {
            limit: MAX_PHOTO_INPUT_BYTES,
            actual: input_bytes.len(),
        });
    }

    let had_metadata = jpeg_contains_app_metadata(input_bytes);
    let mut reader = ImageReader::with_format(Cursor::new(input_bytes), ImageFormat::Jpeg);
    reader.limits(photo_decode_limits());
    let img = reader
        .decode()
        .map_err(|e| MimeContextError::Image(format!("JPEG decode failed: {e}")))?;

    reencode_rgb_jpeg(img, max_edge, quality, had_metadata)
}

/// Resize any supported contact photo (JPEG or PNG) to `<= 1600px` on its longest edge
/// and re-encode fresh RGB8 pixels as an EXIF-stripped JPEG.
///
/// Enforces strict raw-byte (`16 MiB`), pixel-dimension (`16384px`), and decoder
/// memory (`128 MiB`) caps against image decompression bombs.
pub fn shrink_contact_photo(input_bytes: &[u8]) -> Result<ShrunkPhoto, MimeContextError> {
    if input_bytes.len() > MAX_PHOTO_INPUT_BYTES {
        return Err(MimeContextError::SizeLimitExceeded {
            limit: MAX_PHOTO_INPUT_BYTES,
            actual: input_bytes.len(),
        });
    }

    let had_metadata = jpeg_contains_app_metadata(input_bytes);
    let mut reader = ImageReader::new(Cursor::new(input_bytes))
        .with_guessed_format()
        .map_err(|e| MimeContextError::Image(format!("photo format probe failed: {e}")))?;
    match reader.format() {
        Some(ImageFormat::Jpeg | ImageFormat::Png) => {}
        other => {
            return Err(MimeContextError::Image(format!(
                "unsupported contact photo format: {other:?}"
            )));
        }
    }
    reader.limits(photo_decode_limits());
    let img = reader
        .decode()
        .map_err(|e| MimeContextError::Image(format!("contact photo decode failed: {e}")))?;

    reencode_rgb_jpeg(
        img,
        DEFAULT_MAX_PHOTO_EDGE,
        DEFAULT_JPEG_QUALITY,
        had_metadata,
    )
}

fn reencode_rgb_jpeg(
    img: image::DynamicImage,
    max_edge: u32,
    quality: u8,
    had_metadata: bool,
) -> Result<ShrunkPhoto, MimeContextError> {
    let original_width = img.width();
    let original_height = img.height();
    let longest = original_width.max(original_height);

    let (processed, resized) = if longest > max_edge {
        let resized_img = img.resize(max_edge, max_edge, FilterType::Lanczos3);
        (resized_img, true)
    } else {
        (img, false)
    };

    let width = processed.width();
    let height = processed.height();
    let rgb = processed.to_rgb8();

    let mut out = Vec::new();
    let clamped_quality = quality.clamp(1, 100);
    let mut encoder = JpegEncoder::new_with_quality(&mut out, clamped_quality);
    encoder
        .encode_image(&rgb)
        .map_err(|e| MimeContextError::Image(format!("JPEG encode failed: {e}")))?;

    Ok(ShrunkPhoto {
        bytes: out,
        original_width,
        original_height,
        width,
        height,
        resized,
        exif_stripped: had_metadata || resized,
    })
}

/// Check whether a raw JPEG stream contains APP1 (EXIF/XMP) or APP13 (IPTC) metadata segments.
#[must_use]
pub fn jpeg_contains_app_metadata(bytes: &[u8]) -> bool {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return false;
    }

    let mut i = 2usize;
    while i + 3 < bytes.len() {
        if bytes[i] != 0xFF {
            break;
        }
        while i < bytes.len() && bytes[i] == 0xFF {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let marker = bytes[i];
        i += 1;

        // Start of Scan (`0xDA`) or End of Image (`0xD9`): no more metadata headers follow.
        if marker == 0xDA || marker == 0xD9 {
            break;
        }
        // Standalone markers without length (`RST0..RST7`, `TEM`).
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            continue;
        }
        if i + 1 >= bytes.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > bytes.len() {
            break;
        }
        // APP1 (`0xE1` = EXIF/XMP) and APP13 (`0xED` = IPTC)
        if marker == 0xE1 || marker == 0xED {
            return true;
        }
        i += seg_len;
    }

    false
}
