//! Clean-room vCard 2.1 / 3.0 / 4.0 parser and serializer with lossless line-span
//! tracking for surgical patching.
//!
//! Supports:
//! - **vCard 2.1:** `ENCODING=QUOTED-PRINTABLE` (and bare `;QUOTED-PRINTABLE`),
//!   `CHARSET=...` decoding via `encoding_rs`, QP soft line breaks (`=\r\n`), and bare
//!   type/encoding tokens (`TEL;WORK;VOICE:...`, `PHOTO;ENCODING=BASE64;JPEG:...`).
//! - **vCard 3.0 (RFC 2426):** CRLF/LF folding, `\n`/`\,`/`\;`/`\\` escaping,
//!   multi-value `TYPE=WORK,VOICE`, and Apple/Google property grouping
//!   (`ITEM1.EMAIL` paired with `ITEM1.X-ABLabel`).
//! - **vCard 4.0 (RFC 6350):** `PREF=1..100`, `KIND=group` + `MEMBER`,
//!   `PHOTO;MEDIATYPE=...` + `data:` URIs, `ANNIVERSARY`, and `IMPP`.

use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AddressBookId, ContactId, ContactValueKind, ContactValueLine, SavedContact,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ContactsError;
use crate::vcard_decode::{
    collect_group_labels, decode_photo_line, decode_qp_only, parse_card_lines, resolve_value_label,
    split_physical_lines, split_unescaped,
};
pub(crate) use crate::vcard_decode::{
    escape_vcard_value, fold_vcard_line, format_photo_line, format_value_line,
};

/// Default DoS guard limits for parsing untrusted `.vcf` streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VcardParseLimits {
    pub max_total_bytes: usize,
    pub max_cards: usize,
    pub max_lines_per_card: usize,
    pub max_property_bytes: usize,
}

impl Default for VcardParseLimits {
    fn default() -> Self {
        Self {
            max_total_bytes: 32 * 1024 * 1024,
            max_cards: 50_000,
            max_lines_per_card: 10_000,
            max_property_bytes: 8 * 1024 * 1024,
        }
    }
}

/// Supported vCard specification versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum VcardVersion {
    V2_1,
    #[default]
    V3_0,
    V4_0,
}

impl VcardVersion {
    /// Returns the wire `VERSION:` string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V2_1 => "2.1",
            Self::V3_0 => "3.0",
            Self::V4_0 => "4.0",
        }
    }

    pub(crate) fn parse(raw: &str) -> Self {
        match raw.trim() {
            "2.1" => Self::V2_1,
            "4.0" => Self::V4_0,
            _ => Self::V3_0,
        }
    }
}

/// Single parsed vCard parameter (`NAME=VAL1,VAL2` or vCard 2.1 bare token).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcardParam {
    pub name: String,
    pub values: Vec<String>,
}

/// Line-indexed logical vCard property retaining exact raw text for byte-for-byte
/// preservation during surgical patching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawVcardLine {
    /// 0-based logical line index inside the card (including `BEGIN:VCARD` and `END:VCARD`).
    pub line_index: usize,
    /// Exact original physical text of this logical line (including any original folds
    /// and line terminators except the final terminator of the logical line).
    pub raw_text: String,
    /// Optional Apple/Google item group prefix (e.g. `"ITEM1"`).
    pub group: Option<String>,
    /// Uppercase canonical property name (e.g. `"FN"`, `"EMAIL"`, `"X-ABLABEL"`).
    pub name: String,
    /// Parsed property parameters.
    pub params: Vec<VcardParam>,
    /// Unfolded raw value string (before QP/text unescaping).
    pub raw_value: String,
    /// Decoded UTF-8 property value (after QP+charset decoding; text unescaping applied
    /// for unstructured properties).
    pub decoded_value: String,
}

impl RawVcardLine {
    /// Returns the first value of parameter `param_name` (ASCII case-insensitive).
    #[must_use]
    pub fn param(&self, param_name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(param_name))
            .and_then(|p| p.values.first())
            .map(String::as_str)
    }

    /// Collects all `TYPE` parameter values across repeated/comma-separated params.
    #[must_use]
    pub fn type_values(&self) -> Vec<String> {
        let mut out = Vec::new();
        for p in &self.params {
            if p.name.eq_ignore_ascii_case("TYPE") {
                for v in &p.values {
                    if !v.is_empty() {
                        out.push(v.to_ascii_lowercase());
                    }
                }
            }
        }
        out
    }

    /// Returns whether this line is marked primary (`PREF=1` in vCard 4.0 or `TYPE=PREF` in 2.1/3.0).
    #[must_use]
    pub fn is_pref(&self) -> bool {
        if let Some(pref) = self.param("PREF") {
            return pref.trim() == "1";
        }
        self.type_values().iter().any(|t| t == "pref")
    }

    /// Numeric `PREF` priority (`1` = highest) when present.
    #[must_use]
    pub fn pref_rank(&self) -> Option<u8> {
        if let Some(pref) = self.param("PREF")
            && let Ok(n) = pref.trim().parse::<u8>()
        {
            return Some(n);
        }
        if self.type_values().iter().any(|t| t == "pref") {
            return Some(1);
        }
        None
    }
}

/// Lossless parsed representation of a single vCard entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VcardDocument {
    pub version: VcardVersion,
    pub line_ending: String,
    pub lines: Vec<RawVcardLine>,
}

/// Decoded [`SavedContact`] plus supplemental vCard-4.0 / binary fields preserved across codecs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedContact {
    pub contact: SavedContact,
    pub version: VcardVersion,
    pub raw_photo: Option<Vec<u8>>,
    pub photo_media_type: Option<String>,
    pub kind: Option<String>,
    pub members: Vec<String>,
    pub anniversary: Option<String>,
}

impl VcardDocument {
    /// Parses a single vCard string with default DoS bounds.
    pub fn parse_single(input: &str) -> Result<Self, ContactsError> {
        let mut cards = Self::parse_many(input, &VcardParseLimits::default())?;
        if cards.is_empty() {
            return Err(ContactsError::InvalidVcard {
                detail: "no BEGIN:VCARD ... END:VCARD block found".to_owned(),
            });
        }
        Ok(cards.remove(0))
    }

    /// Parses one or more vCards from a `.vcf` stream enforcing `limits`.
    pub fn parse_many(input: &str, limits: &VcardParseLimits) -> Result<Vec<Self>, ContactsError> {
        if input.len() > limits.max_total_bytes {
            return Err(ContactsError::LimitExceeded {
                kind: "vcf_bytes",
                limit: limits.max_total_bytes,
                actual: input.len(),
            });
        }

        let trimmed = input.strip_prefix('\u{feff}').unwrap_or(input);
        let line_ending = if trimmed.contains("\r\n") {
            "\r\n".to_owned()
        } else {
            "\n".to_owned()
        };

        let physical_lines = split_physical_lines(trimmed);
        let mut cards = Vec::new();
        let mut in_card = false;
        let mut current_physical: Vec<(String, String)> = Vec::new();

        for (body, term) in physical_lines {
            let upper_trim = body.trim().to_ascii_uppercase();
            if !in_card {
                if upper_trim == "BEGIN:VCARD" {
                    in_card = true;
                    current_physical.clear();
                    current_physical.push((body, term));
                }
                continue;
            }

            current_physical.push((body, term));
            if upper_trim == "END:VCARD" {
                if cards.len() >= limits.max_cards {
                    return Err(ContactsError::LimitExceeded {
                        kind: "vcf_cards",
                        limit: limits.max_cards,
                        actual: cards.len() + 1,
                    });
                }
                let doc = parse_card_lines(&current_physical, &line_ending, limits)?;
                cards.push(doc);
                in_card = false;
                current_physical.clear();
            }
        }

        if in_card {
            return Err(ContactsError::InvalidVcard {
                detail: "unterminated BEGIN:VCARD block (missing END:VCARD)".to_owned(),
            });
        }

        Ok(cards)
    }

    /// Re-serializes this document using exact `raw_text` spans so untouched lines
    /// are preserved byte-for-byte.
    #[must_use]
    pub fn to_vcard_string(&self) -> String {
        let mut out = String::new();
        for line in &self.lines {
            out.push_str(&line.raw_text);
            out.push_str(&self.line_ending);
        }
        out
    }

    /// Projects this vCard document into a canonical [`ParsedContact`].
    pub fn to_saved_contact(
        &self,
        account_id: AccountId,
        address_book_id: AddressBookId,
        now: DateTime<Utc>,
    ) -> Result<ParsedContact, ContactsError> {
        let group_labels = collect_group_labels(&self.lines);

        let mut uid: Option<String> = None;
        let mut full_name: Option<String> = None;
        let mut given_name: Option<String> = None;
        let mut family_name: Option<String> = None;
        let mut nickname: Option<String> = None;
        let mut organization: Option<String> = None;
        let mut title: Option<String> = None;
        let mut notes: Option<String> = None;
        let mut groups: Vec<String> = Vec::new();
        let mut values: Vec<ContactValueLine> = Vec::new();
        let mut raw_photo: Option<Vec<u8>> = None;
        let mut photo_media_type: Option<String> = None;
        let mut kind: Option<String> = None;
        let mut members: Vec<String> = Vec::new();
        let mut anniversary: Option<String> = None;

        for line in &self.lines {
            match line.name.as_str() {
                "BEGIN" | "END" | "VERSION" | "X-ABLABEL" => {}
                "UID" => {
                    let v = line.decoded_value.trim();
                    if !v.is_empty() {
                        uid = Some(v.to_owned());
                    }
                }
                "FN" => {
                    let v = line.decoded_value.trim();
                    if !v.is_empty() {
                        full_name = Some(v.to_owned());
                    }
                }
                "N" => {
                    let parts = split_unescaped(&decode_qp_only(line), ';');
                    if let Some(fam) = parts.first().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                        family_name = Some(fam.to_owned());
                    }
                    if let Some(giv) = parts.get(1).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                        given_name = Some(giv.to_owned());
                    }
                }
                "NICKNAME" => {
                    let v = line.decoded_value.trim();
                    if !v.is_empty() {
                        nickname = Some(v.to_owned());
                    }
                }
                "ORG" => {
                    let parts = split_unescaped(&decode_qp_only(line), ';');
                    let non_empty: Vec<&str> = parts
                        .iter()
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !non_empty.is_empty() {
                        organization = Some(non_empty.join(" - "));
                    }
                }
                "TITLE" => {
                    let v = line.decoded_value.trim();
                    if !v.is_empty() {
                        title = Some(v.to_owned());
                    }
                }
                "NOTE" => {
                    if !line.decoded_value.is_empty() {
                        notes = Some(line.decoded_value.clone());
                    }
                }
                "CATEGORIES" => {
                    for cat in split_unescaped(&decode_qp_only(line), ',') {
                        let c = cat.trim();
                        if !c.is_empty() && !groups.iter().any(|g| g.eq_ignore_ascii_case(c)) {
                            groups.push(c.to_owned());
                        }
                    }
                }
                "EMAIL" => {
                    let val = line.decoded_value.trim();
                    if !val.is_empty() {
                        values.push(ContactValueLine {
                            kind: ContactValueKind::Email,
                            label: resolve_value_label(line, &group_labels),
                            value: val.to_owned(),
                            is_primary: line.is_pref(),
                        });
                    }
                }
                "TEL" => {
                    let raw = line.decoded_value.trim();
                    let val = raw.strip_prefix("tel:").unwrap_or(raw).trim();
                    if !val.is_empty() {
                        values.push(ContactValueLine {
                            kind: ContactValueKind::Phone,
                            label: resolve_value_label(line, &group_labels),
                            value: val.to_owned(),
                            is_primary: line.is_pref(),
                        });
                    }
                }
                "ADR" => {
                    let parts = split_unescaped(&decode_qp_only(line), ';');
                    let formatted: Vec<&str> = parts
                        .iter()
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !formatted.is_empty() {
                        values.push(ContactValueLine {
                            kind: ContactValueKind::Address,
                            label: resolve_value_label(line, &group_labels),
                            value: formatted.join(", "),
                            is_primary: line.is_pref(),
                        });
                    }
                }
                "URL" => {
                    let val = line.decoded_value.trim();
                    if !val.is_empty() {
                        values.push(ContactValueLine {
                            kind: ContactValueKind::Url,
                            label: resolve_value_label(line, &group_labels),
                            value: val.to_owned(),
                            is_primary: line.is_pref(),
                        });
                    }
                }
                "IMPP" => {
                    let val = line.decoded_value.trim();
                    if !val.is_empty() {
                        values.push(ContactValueLine {
                            kind: ContactValueKind::Im,
                            label: resolve_value_label(line, &group_labels),
                            value: val.to_owned(),
                            is_primary: line.is_pref(),
                        });
                    }
                }
                "X-SOCIALPROFILE" => {
                    let val = line.decoded_value.trim();
                    if !val.is_empty() {
                        values.push(ContactValueLine {
                            kind: ContactValueKind::Social,
                            label: resolve_value_label(line, &group_labels),
                            value: val.to_owned(),
                            is_primary: line.is_pref(),
                        });
                    }
                }
                "PHOTO" => {
                    if raw_photo.is_none()
                        && let Some((bytes, media)) = decode_photo_line(line)
                    {
                        raw_photo = Some(bytes);
                        photo_media_type = media;
                    }
                }
                "KIND" => {
                    let v = line.decoded_value.trim();
                    if !v.is_empty() {
                        kind = Some(v.to_ascii_lowercase());
                    }
                }
                "MEMBER" => {
                    let v = line.decoded_value.trim();
                    if !v.is_empty() {
                        members.push(v.to_owned());
                    }
                }
                "ANNIVERSARY" => {
                    let v = line.decoded_value.trim();
                    if !v.is_empty() {
                        anniversary = Some(v.to_owned());
                    }
                }
                _ => {}
            }
        }

        let resolved_full_name = full_name
            .or_else(|| match (&given_name, &family_name) {
                (Some(g), Some(f)) => Some(format!("{g} {f}")),
                (Some(g), None) => Some(g.clone()),
                (None, Some(f)) => Some(f.clone()),
                (None, None) => None,
            })
            .or_else(|| organization.clone())
            .or_else(|| {
                values
                    .iter()
                    .find(|v| v.kind == ContactValueKind::Email)
                    .map(|v| v.value.clone())
            })
            .unwrap_or_default();

        let contact = SavedContact {
            id: ContactId::new_v7(),
            address_book_id,
            account_id,
            uid: uid.unwrap_or_else(|| Uuid::now_v7().to_string()),
            full_name: resolved_full_name,
            given_name,
            family_name,
            nickname,
            organization,
            title,
            notes,
            values,
            groups,
            photo_blob_sha256: None,
            etag: None,
            has_conflict: false,
            created_at: now,
            updated_at: now,
        };

        Ok(ParsedContact {
            contact,
            version: self.version,
            raw_photo,
            photo_media_type,
            kind,
            members,
            anniversary,
        })
    }

    /// Serializes a fresh [`SavedContact`] (and optional raw JPEG photo bytes) into
    /// a standards-compliant vCard string of the requested `version`.
    #[must_use]
    pub fn from_saved_contact(
        contact: &SavedContact,
        photo_jpeg: Option<&[u8]>,
        version: VcardVersion,
    ) -> String {
        let mut lines: Vec<String> = Vec::new();
        lines.push("BEGIN:VCARD".to_owned());
        lines.push(format!("VERSION:{}", version.as_str()));
        lines.push(format!("UID:{}", escape_vcard_value(&contact.uid, version)));
        lines.push(format!(
            "FN:{}",
            escape_vcard_value(&contact.full_name, version)
        ));

        if contact.family_name.is_some() || contact.given_name.is_some() {
            let fam = contact.family_name.as_deref().unwrap_or("");
            let giv = contact.given_name.as_deref().unwrap_or("");
            lines.push(format!(
                "N:{};{};;;",
                escape_vcard_value(fam, version),
                escape_vcard_value(giv, version)
            ));
        }

        if let Some(nick) = &contact.nickname {
            lines.push(format!("NICKNAME:{}", escape_vcard_value(nick, version)));
        }
        if let Some(org) = &contact.organization {
            lines.push(format!("ORG:{}", escape_vcard_value(org, version)));
        }
        if let Some(title) = &contact.title {
            lines.push(format!("TITLE:{}", escape_vcard_value(title, version)));
        }
        if let Some(notes) = &contact.notes {
            lines.push(format!("NOTE:{}", escape_vcard_value(notes, version)));
        }
        if !contact.groups.is_empty() {
            let joined = contact
                .groups
                .iter()
                .map(|g| escape_vcard_value(g, version))
                .collect::<Vec<_>>()
                .join(",");
            lines.push(format!("CATEGORIES:{joined}"));
        }

        for v in &contact.values {
            lines.push(format_value_line(v, version));
        }

        if let Some(photo) = photo_jpeg {
            lines.push(format_photo_line(photo, version));
        }

        lines.push("END:VCARD".to_owned());

        let mut out = String::new();
        for l in lines {
            out.push_str(&fold_vcard_line(&l, "\r\n"));
            out.push_str("\r\n");
        }
        out
    }
}
