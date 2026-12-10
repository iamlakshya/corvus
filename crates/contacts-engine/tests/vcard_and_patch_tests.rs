#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::Utc;
use contacts_engine::{ContactsError, VcardDocument, VcardParseLimits, VcardVersion, patch_vcard};
use core_model::{AccountId, AddressBookId, ContactValueKind, ContactValueLine};
use mime_context::photo_shrink::jpeg_contains_app_metadata;

#[test]
fn vcard_2_1_quoted_printable_charset_and_soft_line_breaks() {
    let jpeg = common::make_test_jpeg(64, 64, false);
    let b64_photo = BASE64_STANDARD.encode(&jpeg);
    let vcf = format!(
        "BEGIN:VCARD\r\n\
         VERSION:2.1\r\n\
         UID:uid-v21-001\r\n\
         N;CHARSET=ISO-8859-1;ENCODING=QUOTED-PRINTABLE:M=FCller;J=FCrgen;;;\r\n\
         FN;CHARSET=ISO-8859-1;QUOTED-PRINTABLE:J=FCrgen M=FCller\r\n\
         NOTE;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:Line one of a very long =\r\n\
         note with =C3=A9 accent\r\n\
         TEL;WORK;VOICE;PREF:+49 30 1234567\r\n\
         EMAIL;INTERNET;WORK:juergen@example.de\r\n\
         PHOTO;ENCODING=BASE64;JPEG:{b64_photo}\r\n\
         END:VCARD\r\n"
    );

    let doc = VcardDocument::parse_single(&vcf).unwrap();
    assert_eq!(doc.version, VcardVersion::V2_1);

    let parsed = doc
        .to_saved_contact(AccountId::new_v7(), AddressBookId::new_v7(), Utc::now())
        .unwrap();
    assert_eq!(parsed.contact.uid, "uid-v21-001");
    assert_eq!(parsed.contact.full_name, "Jürgen Müller");
    assert_eq!(parsed.contact.given_name.as_deref(), Some("Jürgen"));
    assert_eq!(parsed.contact.family_name.as_deref(), Some("Müller"));
    assert_eq!(
        parsed.contact.notes.as_deref(),
        Some("Line one of a very long note with é accent")
    );
    assert_eq!(parsed.raw_photo.as_deref(), Some(jpeg.as_slice()));

    let phone = parsed
        .contact
        .values
        .iter()
        .find(|v| v.kind == ContactValueKind::Phone)
        .unwrap();
    assert_eq!(phone.value, "+49 30 1234567");
    assert!(phone.is_primary);
    assert_eq!(phone.label.as_deref(), Some("work"));
}

#[test]
fn vcard_3_0_apple_item_grouping_and_folding_roundtrip() {
    let vcf = concat!(
        "BEGIN:VCARD\r\n",
        "VERSION:3.0\r\n",
        "UID:apple-card-42\r\n",
        "FN:Ada Lovelace\r\n",
        "N:Lovelace;Ada;;;\r\n",
        "ORG:Analytical Engine Labs;Research\r\n",
        "TITLE:Chief Mathematician\r\n",
        "NOTE:First line\\nSecond line with \\, comma and \\; semicolon\r\n",
        " wrapped folded continuation\r\n",
        "ITEM1.EMAIL;TYPE=INTERNET,PREF:ada@engine.org\r\n",
        "ITEM1.X-ABLabel:_$!<Work>!$_\r\n",
        "ITEM2.EMAIL;TYPE=INTERNET:assistant@engine.org\r\n",
        "ITEM2.X-ABLabel:Executive Assistant\r\n",
        "TEL;TYPE=WORK,VOICE:+44 20 7946 0958\r\n",
        "CATEGORIES:VIP,Founders\r\n",
        "X-ABUID:1234-APPLE-ABCD:ABPerson\r\n",
        "X-NEXTCLOUD-CUSTOM;X-META=preserve:keep-me-verbatim\r\n",
        "END:VCARD\r\n",
    );

    let doc = VcardDocument::parse_single(vcf).unwrap();
    assert_eq!(doc.version, VcardVersion::V3_0);
    // Untouched lossless roundtrip must match byte-for-byte.
    assert_eq!(doc.to_vcard_string(), vcf);

    let parsed = doc
        .to_saved_contact(AccountId::new_v7(), AddressBookId::new_v7(), Utc::now())
        .unwrap();
    assert_eq!(parsed.contact.full_name, "Ada Lovelace");
    assert_eq!(
        parsed.contact.organization.as_deref(),
        Some("Analytical Engine Labs - Research")
    );
    assert_eq!(
        parsed.contact.notes.as_deref(),
        Some("First line\nSecond line with , comma and ; semicolonwrapped folded continuation")
    );
    assert_eq!(parsed.contact.groups, vec!["VIP", "Founders"]);

    let emails: Vec<&ContactValueLine> = parsed
        .contact
        .values
        .iter()
        .filter(|v| v.kind == ContactValueKind::Email)
        .collect();
    assert_eq!(emails.len(), 2);
    assert_eq!(emails[0].value, "ada@engine.org");
    assert_eq!(emails[0].label.as_deref(), Some("Work"));
    assert!(emails[0].is_primary);
    assert_eq!(emails[1].value, "assistant@engine.org");
    assert_eq!(emails[1].label.as_deref(), Some("Executive Assistant"));
    assert!(!emails[1].is_primary);
}

#[test]
fn vcard_4_0_pref_kind_group_photo_mediatype_anniversary_and_impp() {
    let png = common::make_test_png(40, 40);
    let b64 = BASE64_STANDARD.encode(&png);
    let vcf = format!(
        "BEGIN:VCARD\r\n\
         VERSION:4.0\r\n\
         UID:urn:uuid:550e8400-e29b-41d4-a716-446655440000\r\n\
         KIND:group\r\n\
         FN:Core Engineering\r\n\
         MEMBER:urn:uuid:11111111-1111-1111-1111-111111111111\r\n\
         MEMBER:urn:uuid:22222222-2222-2222-2222-222222222222\r\n\
         EMAIL;TYPE=work;PREF=1:eng@corvus.dev\r\n\
         EMAIL;TYPE=home;PREF=2:eng-backup@corvus.dev\r\n\
         IMPP;TYPE=work;PREF=1:xmpp:eng@chat.corvus.dev\r\n\
         ANNIVERSARY:20210415\r\n\
         PHOTO;MEDIATYPE=image/png:data:image/png;base64,{b64}\r\n\
         END:VCARD\r\n"
    );

    let doc = VcardDocument::parse_single(&vcf).unwrap();
    assert_eq!(doc.version, VcardVersion::V4_0);

    let parsed = doc
        .to_saved_contact(AccountId::new_v7(), AddressBookId::new_v7(), Utc::now())
        .unwrap();
    assert_eq!(parsed.kind.as_deref(), Some("group"));
    assert_eq!(parsed.members.len(), 2);
    assert_eq!(parsed.anniversary.as_deref(), Some("20210415"));
    assert_eq!(parsed.raw_photo.as_deref(), Some(png.as_slice()));
    assert_eq!(parsed.photo_media_type.as_deref(), Some("image/png"));

    let primary_email = parsed
        .contact
        .values
        .iter()
        .find(|v| v.kind == ContactValueKind::Email && v.is_primary)
        .unwrap();
    assert_eq!(primary_email.value, "eng@corvus.dev");

    let impp = parsed
        .contact
        .values
        .iter()
        .find(|v| v.kind == ContactValueKind::Im)
        .unwrap();
    assert_eq!(impp.value, "xmpp:eng@chat.corvus.dev");
    assert!(impp.is_primary);
}

#[test]
fn surgical_line_indexed_patch_preserves_unknown_x_and_apple_lines_byte_for_byte() {
    let original_vcf = "BEGIN:VCARD\r\n\
VERSION:3.0\r\n\
UID:surgical-001\r\n\
FN:Grace Hopper\r\n\
N:Hopper;Grace;;;\r\n\
TITLE:Rear Admiral\r\n\
ITEM1.EMAIL;type=INTERNET;type=pref:grace@navy.mil\r\n\
ITEM1.X-ABLabel:_$!<Work>!$_\r\n\
ITEM2.URL;type=pref:https://compiler.example.org\r\n\
ITEM2.X-ABLabel:COBOL Spec\r\n\
X-ABUID:9999-PRESERVE-ME:ABPerson\r\n\
X-NEXTCLOUD-FAVORITE;X-CUSTOM=42:TRUE\r\n\
X-APPLE-SUBADMINISTRATIVEAREA:Arlington\r\n\
END:VCARD\r\n";

    let doc = VcardDocument::parse_single(original_vcf).unwrap();
    let mut contact = doc
        .to_saved_contact(AccountId::new_v7(), AddressBookId::new_v7(), Utc::now())
        .unwrap()
        .contact;

    // Modify ONLY `title` and add a `note`; leave FN, ITEM1.EMAIL, ITEM2.URL, and all X-* untouched!
    contact.title = Some("Pioneer of Compilers".to_owned());
    contact.notes = Some("Found the first computer bug.".to_owned());

    let result = patch_vcard(&doc, &contact, None).unwrap();
    assert_eq!(result.changed_properties, vec!["TITLE", "NOTE"]);

    // Verify changed properties are present.
    assert!(result.vcard.contains("TITLE:Pioneer of Compilers\r\n"));
    assert!(
        result
            .vcard
            .contains("NOTE:Found the first computer bug.\r\n")
    );

    // Verify ALL untouched lines survived BYTE-FOR-BYTE including original lowercase `type=` params!
    assert!(result.vcard.contains("FN:Grace Hopper\r\n"));
    assert!(
        result
            .vcard
            .contains("ITEM1.EMAIL;type=INTERNET;type=pref:grace@navy.mil\r\n")
    );
    assert!(result.vcard.contains("ITEM1.X-ABLabel:_$!<Work>!$_\r\n"));
    assert!(
        result
            .vcard
            .contains("ITEM2.URL;type=pref:https://compiler.example.org\r\n")
    );
    assert!(result.vcard.contains("ITEM2.X-ABLabel:COBOL Spec\r\n"));
    assert!(
        result
            .vcard
            .contains("X-ABUID:9999-PRESERVE-ME:ABPerson\r\n")
    );
    assert!(
        result
            .vcard
            .contains("X-NEXTCLOUD-FAVORITE;X-CUSTOM=42:TRUE\r\n")
    );
    assert!(
        result
            .vcard
            .contains("X-APPLE-SUBADMINISTRATIVEAREA:Arlington\r\n")
    );
}

#[test]
fn surgical_photo_patch_shrinks_oversized_exif_jpeg_to_1600px_exif_stripped() {
    let original_vcf = "BEGIN:VCARD\r\n\
VERSION:4.0\r\n\
UID:photo-card-1\r\n\
FN:Linus Torvalds\r\n\
X-KERNEL-TAG:preserve-verbatim\r\n\
END:VCARD\r\n";

    let doc = VcardDocument::parse_single(original_vcf).unwrap();
    let contact = doc
        .to_saved_contact(AccountId::new_v7(), AddressBookId::new_v7(), Utc::now())
        .unwrap()
        .contact;

    let huge_exif_jpeg = common::make_test_jpeg(1800, 48, true);
    assert!(jpeg_contains_app_metadata(&huge_exif_jpeg));

    let patched = patch_vcard(&doc, &contact, Some(&huge_exif_jpeg)).unwrap();
    assert_eq!(patched.changed_properties, vec!["PHOTO"]);
    let shrunk = patched.photo_shrunk.expect("photo_shrunk metadata present");
    assert!(shrunk.resized);
    assert!(shrunk.exif_stripped);
    assert!(shrunk.width <= 1600 && shrunk.height <= 1600);
    assert_eq!(shrunk.width, 1600);
    assert!(!jpeg_contains_app_metadata(&shrunk.bytes));

    // Verify unknown extension preserved byte-for-byte and new PHOTO roundtrips.
    assert!(patched.vcard.contains("X-KERNEL-TAG:preserve-verbatim\r\n"));
    let reparsed = VcardDocument::parse_single(&patched.vcard).unwrap();
    let parsed_again = reparsed
        .to_saved_contact(AccountId::new_v7(), AddressBookId::new_v7(), Utc::now())
        .unwrap();
    assert_eq!(
        parsed_again.raw_photo.as_deref(),
        Some(shrunk.bytes.as_slice())
    );
}

#[test]
fn vcard_parser_enforces_dos_limits() {
    let card = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:One\r\nEND:VCARD\r\n";
    let two_cards = format!("{card}{card}");

    let err = VcardDocument::parse_many(
        &two_cards,
        &VcardParseLimits {
            max_cards: 1,
            ..VcardParseLimits::default()
        },
    )
    .unwrap_err();
    assert!(matches!(
        err,
        ContactsError::LimitExceeded {
            kind: "vcf_cards",
            ..
        }
    ));

    let err_bytes = VcardDocument::parse_many(
        &two_cards,
        &VcardParseLimits {
            max_total_bytes: 16,
            ..VcardParseLimits::default()
        },
    )
    .unwrap_err();
    assert!(matches!(
        err_bytes,
        ContactsError::LimitExceeded {
            kind: "vcf_bytes",
            ..
        }
    ));
}

#[test]
fn surgical_patch_cleans_orphaned_item_label_while_keeping_surviving_item_groups() {
    let original_vcf = concat!(
        "BEGIN:VCARD\r\n",
        "VERSION:3.0\r\n",
        "UID:group-clean-1\r\n",
        "FN:Alan Turing\r\n",
        "ITEM1.EMAIL;type=INTERNET:keep@bletchley.uk\r\n",
        "ITEM1.X-ABLabel:Keep Label\r\n",
        "ITEM2.EMAIL;type=INTERNET:drop@bletchley.uk\r\n",
        "ITEM2.X-ABLabel:Drop Label\r\n",
        "X-KEEP-ALWAYS:verbatim\r\n",
        "END:VCARD\r\n",
    );

    let doc = VcardDocument::parse_single(original_vcf).unwrap();
    let mut contact = doc
        .to_saved_contact(AccountId::new_v7(), AddressBookId::new_v7(), Utc::now())
        .unwrap()
        .contact;

    contact.values.retain(|v| v.value != "drop@bletchley.uk");

    let patched = patch_vcard(&doc, &contact, None).unwrap();
    assert_eq!(patched.changed_properties, vec!["EMAIL"]);
    assert!(
        patched
            .vcard
            .contains("ITEM1.EMAIL;type=INTERNET:keep@bletchley.uk\r\n")
    );
    assert!(patched.vcard.contains("ITEM1.X-ABLabel:Keep Label\r\n"));
    assert!(!patched.vcard.contains("drop@bletchley.uk"));
    assert!(!patched.vcard.contains("ITEM2.X-ABLabel:Drop Label"));
    assert!(patched.vcard.contains("X-KEEP-ALWAYS:verbatim\r\n"));
}

#[test]
fn shrink_contact_photo_converts_png_to_jpeg_within_1600px() {
    let png = common::make_test_png(1700, 40);
    let shrunk = mime_context::shrink_contact_photo(&png).unwrap();
    assert!(shrunk.resized);
    assert_eq!(shrunk.width, 1600);
    assert!(shrunk.bytes.starts_with(&[0xFF, 0xD8]));
    assert!(!jpeg_contains_app_metadata(&shrunk.bytes));
}

#[test]
fn vcard_blocks_property_and_parameter_line_injection_across_all_versions() {
    let now = Utc::now();
    let injected = core_model::SavedContact {
        id: core_model::ContactId::new_v7(),
        address_book_id: AddressBookId::new_v7(),
        account_id: AccountId::new_v7(),
        uid: "uid-inject\r\nEMAIL:smuggled-uid@evil.example".to_owned(),
        full_name: "Alice\r\nEMAIL:smuggled-fn@evil.example\r\nEND:VCARD\r\nBEGIN:VCARD\r\nFN:Fake"
            .to_owned(),
        given_name: Some("Alice\rFake".to_owned()),
        family_name: Some("Smith\nFake".to_owned()),
        nickname: None,
        organization: Some("Acme\r\nPHOTO:evil".to_owned()),
        title: Some("CEO\rSmuggled".to_owned()),
        notes: Some("Line1\r\nEMAIL:smuggled-note@evil.example\rBareCR".to_owned()),
        values: vec![ContactValueLine {
            kind: ContactValueKind::Email,
            label: Some("WORK\r\nEMAIL:smuggled-label@evil.example\r\nX-EVIL:1".to_owned()),
            value: "alice@example.com\r\nEMAIL:smuggled-val@evil.example".to_owned(),
            is_primary: true,
        }],
        groups: vec!["VIP\r\nEMAIL:smuggled-cat@evil.example".to_owned()],
        photo_blob_sha256: None,
        etag: None,
        has_conflict: false,
        created_at: now,
        updated_at: now,
    };

    for version in [VcardVersion::V2_1, VcardVersion::V3_0, VcardVersion::V4_0] {
        let rendered = VcardDocument::from_saved_contact(&injected, None, version);
        let cards = VcardDocument::parse_many(&rendered, &VcardParseLimits::default()).unwrap();
        assert_eq!(
            cards.len(),
            1,
            "injection must never smuggle a second BEGIN:VCARD for {version:?}"
        );
        let email_lines: Vec<_> = cards[0]
            .lines
            .iter()
            .filter(|l| l.name == "EMAIL")
            .collect();
        assert_eq!(
            email_lines.len(),
            1,
            "injection must never smuggle extra EMAIL properties for {version:?}"
        );
        assert!(
            !cards[0].lines.iter().any(|l| l.name == "X-EVIL"),
            "label injection must never smuggle X-EVIL property for {version:?}"
        );
        assert!(
            !cards[0].lines.iter().any(|l| l.name == "PHOTO"),
            "ORG injection must never smuggle PHOTO property for {version:?}"
        );
    }

    // Also verify surgical patching neutralizes injected fields & labels.
    let base_vcf = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:u1\r\nFN:Clean\r\nEND:VCARD\r\n";
    let base_doc = VcardDocument::parse_single(base_vcf).unwrap();
    let patched = patch_vcard(&base_doc, &injected, None).unwrap();
    let reparsed = VcardDocument::parse_many(&patched.vcard, &VcardParseLimits::default()).unwrap();
    assert_eq!(reparsed.len(), 1);
    assert_eq!(
        reparsed[0]
            .lines
            .iter()
            .filter(|l| l.name == "EMAIL")
            .count(),
        1
    );
}

#[test]
fn vcard_folding_handles_multibyte_utf8_without_panicking_and_roundtrips() {
    let now = Utc::now();
    let long_utf8 = "日本語テスト🦀🔥éüñ".repeat(12);
    let contact = core_model::SavedContact {
        id: core_model::ContactId::new_v7(),
        address_book_id: AddressBookId::new_v7(),
        account_id: AccountId::new_v7(),
        uid: "utf8-fold-1".to_owned(),
        full_name: long_utf8.clone(),
        given_name: None,
        family_name: None,
        nickname: None,
        organization: None,
        title: None,
        notes: Some(format!("Prefix-{long_utf8}")),
        values: Vec::new(),
        groups: Vec::new(),
        photo_blob_sha256: None,
        etag: None,
        has_conflict: false,
        created_at: now,
        updated_at: now,
    };

    let vcf = VcardDocument::from_saved_contact(&contact, None, VcardVersion::V4_0);
    for physical_line in vcf.split("\r\n").filter(|l| !l.is_empty()) {
        assert!(
            physical_line.len() <= 75,
            "folded physical line exceeded 75 octets: {} bytes",
            physical_line.len()
        );
    }
    let reparsed = VcardDocument::parse_single(&vcf)
        .unwrap()
        .to_saved_contact(contact.account_id, contact.address_book_id, now)
        .unwrap();
    assert_eq!(reparsed.contact.full_name, long_utf8);
    assert_eq!(
        reparsed.contact.notes.as_deref(),
        Some(format!("Prefix-{long_utf8}").as_str())
    );
}

#[test]
fn vcard_single_unfolded_line_enforces_max_property_bytes_and_qp_preserves_end_vcard() {
    let huge_note = "A".repeat(256);
    let single_line_vcf =
        format!("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Big\r\nNOTE:{huge_note}\r\nEND:VCARD\r\n");
    let err = VcardDocument::parse_many(
        &single_line_vcf,
        &VcardParseLimits {
            max_property_bytes: 128,
            ..VcardParseLimits::default()
        },
    )
    .unwrap_err();
    assert!(matches!(
        err,
        ContactsError::LimitExceeded {
            kind: "vcard_property_bytes",
            ..
        }
    ));

    // Malformed vCard 2.1 trailing `=` right before END:VCARD must NOT swallow END:VCARD!
    let qp_eof_vcf = "BEGIN:VCARD\r\nVERSION:2.1\r\nFN:QP Test\r\nNOTE;ENCODING=QUOTED-PRINTABLE:Trailing=\r\nEND:VCARD\r\n";
    let doc = VcardDocument::parse_single(qp_eof_vcf).unwrap();
    assert!(doc.lines.iter().any(|l| l.name == "END"));
    let parsed = doc
        .to_saved_contact(AccountId::new_v7(), AddressBookId::new_v7(), Utc::now())
        .unwrap();
    assert_eq!(parsed.contact.notes.as_deref(), Some("Trailing="));
}

#[test]
fn surgical_patch_handles_empty_email_alignment_and_cleans_orphaned_ablabel_on_edit() {
    let original_vcf = concat!(
        "BEGIN:VCARD\r\n",
        "VERSION:3.0\r\n",
        "UID:align-1\r\n",
        "FN:Grace Hopper\r\n",
        "EMAIL:\r\n",
        "EMAIL;type=WORK:keep@navy.mil\r\n",
        "ITEM1.EMAIL;type=INTERNET:old@navy.mil\r\n",
        "ITEM1.X-ABLabel:OldCustom\r\n",
        "X-KEEP:verbatim\r\n",
        "END:VCARD\r\n",
    );

    let doc = VcardDocument::parse_single(original_vcf).unwrap();
    let mut contact = doc
        .to_saved_contact(AccountId::new_v7(), AddressBookId::new_v7(), Utc::now())
        .unwrap()
        .contact;

    // Modify ITEM1.EMAIL while keeping `keep@navy.mil` untouched.
    for v in &mut contact.values {
        if v.value == "old@navy.mil" {
            v.value = "new@navy.mil".to_owned();
        }
    }

    let patched = patch_vcard(&doc, &contact, None).unwrap();
    assert!(patched.vcard.contains("EMAIL;type=WORK:keep@navy.mil\r\n"));
    assert!(patched.vcard.contains("new@navy.mil"));
    assert!(!patched.vcard.contains("old@navy.mil"));
    // Because ITEM1.EMAIL was replaced with an ungrouped EMAIL line, ITEM1.X-ABLabel must not be orphaned!
    assert!(!patched.vcard.contains("ITEM1.X-ABLabel:OldCustom"));
    assert!(patched.vcard.contains("X-KEEP:verbatim\r\n"));
}

#[test]
fn shrink_contact_photo_rejects_oversized_bytes_and_png_decompression_bomb() {
    let oversized = vec![0u8; mime_context::photo_shrink::MAX_PHOTO_INPUT_BYTES + 1];
    let err = mime_context::shrink_contact_photo(&oversized).unwrap_err();
    assert!(matches!(
        err,
        mime_context::MimeContextError::SizeLimitExceeded { .. }
    ));

    // Craft a minimal valid PNG IHDR claiming 30_000 x 30_000 pixels (decompression bomb > 16384px).
    let mut bomb_png = vec![
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, // PNG signature
        0x00, 0x00, 0x00, 0x0D, // IHDR length = 13
        b'I', b'H', b'D', b'R',
    ];
    bomb_png.extend_from_slice(&30_000u32.to_be_bytes()); // width = 30000
    bomb_png.extend_from_slice(&30_000u32.to_be_bytes()); // height = 30000
    bomb_png.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB
    // Append dummy CRC + IEND chunk
    bomb_png.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    bomb_png.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82,
    ]);

    let bomb_err = mime_context::shrink_contact_photo(&bomb_png).unwrap_err();
    assert!(matches!(bomb_err, mime_context::MimeContextError::Image(_)));
}
