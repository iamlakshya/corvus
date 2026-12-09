#![allow(clippy::expect_used, clippy::unwrap_used)]
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::Cursor;

use image::codecs::jpeg::JpegEncoder;
use image::{ImageBuffer, Rgb};
use mime_context::crypto::{
    CryptoEnvelopeKind, decrypt_multipart_mime, encrypt_multipart_mime, generate_pgp_keypair,
    inspect_crypto_envelope, seven_bit_for_signing, sign_multipart_mime, verify_multipart_signed,
};
use mime_context::inbound::{EmailAddress, parse_raw_mime};
use mime_context::outbound::{
    ActorType, OutboundAttachment, OutboundCalendarInvite, OutboundMessageRequest, ReplyContext,
    build_outbound_mime, build_references_chain, normalize_reply_subject, strip_bcc_headers,
};
use mime_context::photo_shrink::{
    DEFAULT_JPEG_QUALITY, DEFAULT_MAX_PHOTO_EDGE, jpeg_contains_app_metadata, shrink_jpeg_photo,
};
use mime_context::preflight::{
    PreflightWarning, detect_forgotten_attachment, expand_template, run_preflight_checks,
};
use mime_context::signals::Importance;

#[test]
fn seven_bit_canonicalizer_escapes_from_and_trailing_whitespace() {
    let raw = "From Alice\nHello world   \nCafé = good\t\n";
    let canon = seven_bit_for_signing(raw);
    assert!(canon.starts_with("=46rom Alice\r\n"));
    assert!(canon.contains("Hello world  =20\r\n"));
    assert!(canon.contains("Caf=C3=A9 =3D good=09\r\n"));
    assert!(canon.is_ascii());
}

#[test]
fn openpgp_sign_verify_tamper_reject_and_encrypt_decrypt_roundtrip() {
    let kp = generate_pgp_keypair("Corvus Test <test@corvus.local>", Some("s3cr3t"))
        .expect("generate keypair");

    let canonical_entity = concat!(
        "Content-Type: text/plain; charset=\"utf-8\"\r\n",
        "Content-Transfer-Encoding: quoted-printable\r\n",
        "\r\n",
        "Hello signed world!"
    );

    let signed = sign_multipart_mime(canonical_entity, &kp.secret_key_armored, Some("s3cr3t"))
        .expect("sign multipart/signed");
    let env = inspect_crypto_envelope(&signed.raw_mime);
    assert_eq!(env.kind, CryptoEnvelopeKind::PgpSigned);
    assert!(env.signed && !env.encrypted);

    let verified =
        verify_multipart_signed(&signed.raw_mime, &kp.public_key_armored).expect("verify signed");
    assert!(verified.valid);
    assert_eq!(verified.micalg.as_deref(), Some("pgp-sha256"));

    // Tamper a single byte in the signed body -> verification MUST fail!
    let mut tampered = signed.raw_mime.clone();
    let idx = tampered
        .windows(b"world!".len())
        .position(|w| w == b"world!")
        .expect("find signed text");
    tampered[idx] = b'W';
    let tampered_res =
        verify_multipart_signed(&tampered, &kp.public_key_armored).expect("verify tampered");
    assert!(!tampered_res.valid);

    // Encrypt + inspect + decrypt roundtrip
    let encrypted = encrypt_multipart_mime(&signed.raw_mime, &[kp.public_key_armored.as_str()])
        .expect("encrypt multipart/encrypted");
    let enc_env = inspect_crypto_envelope(&encrypted);
    assert_eq!(enc_env.kind, CryptoEnvelopeKind::PgpEncrypted);
    assert!(enc_env.encrypted);
    assert_eq!(
        enc_env.content_unavailable_reason.as_deref(),
        Some("encrypted")
    );

    let decrypted = decrypt_multipart_mime(&encrypted, &kp.secret_key_armored, Some("s3cr3t"))
        .expect("decrypt multipart/encrypted");
    assert_eq!(decrypted, signed.raw_mime);
}

#[test]
fn smime_envelope_inspection_detects_p7m_and_p7s() {
    let p7m = concat!(
        "From: corp@example.com\r\n",
        "To: user@example.com\r\n",
        "Subject: Encrypted\r\n",
        "Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\"\r\n",
        "\r\n",
        "BINARY"
    );
    let info = inspect_crypto_envelope(p7m.as_bytes());
    assert_eq!(info.kind, CryptoEnvelopeKind::SmimePkcs7Encrypted);
    assert!(info.encrypted);
    assert_eq!(
        info.content_unavailable_reason.as_deref(),
        Some("encrypted")
    );

    let p7s = concat!(
        "From: corp@example.com\r\n",
        "To: user@example.com\r\n",
        "Subject: Signed\r\n",
        "Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"S1\"\r\n",
        "\r\n",
        "--S1\r\nContent-Type: text/plain\r\n\r\nHello\r\n--S1\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\n\r\nSIG\r\n--S1--\r\n"
    );
    let sinfo = inspect_crypto_envelope(p7s.as_bytes());
    assert_eq!(sinfo.kind, CryptoEnvelopeKind::SmimeSignedMultipart);
    assert!(sinfo.signed && !sinfo.encrypted);
}

#[test]
fn outbound_enforces_4_rule_reply_threading_and_middle_truncates_references() {
    let mut parent_refs = Vec::new();
    for i in 1..=25 {
        parent_refs.push(format!("<msg-{i}@example.com>"));
    }
    let refs = build_references_chain(&parent_refs, "<msg-26@example.com>");
    assert_eq!(refs.len(), 20);
    assert_eq!(refs[0], "msg-1@example.com");
    assert_eq!(refs[1], "msg-8@example.com");
    assert_eq!(refs[19], "msg-26@example.com");

    assert_eq!(
        normalize_reply_subject("Re: Fwd: AW: Re[3]: Quarterly Budget"),
        "Re: Quarterly Budget"
    );

    let req = OutboundMessageRequest {
        from: EmailAddress {
            name: Some("Agent".into()),
            address: "agent@corvus.local".into(),
        },
        to: vec![EmailAddress {
            name: Some("Alice".into()),
            address: "alice@example.com".into(),
        }],
        cc: vec![],
        bcc: vec![EmailAddress {
            name: None,
            address: "secret-bcc@example.com".into(),
        }],
        reply_to: vec![],
        subject: "Re: Re: Quarterly Budget".into(),
        text_body: Some("Approved.".into()),
        html_body: Some("<p>Approved. <img src=\"data:image/png;base64,iVBORw0KGgo=\"></p>".into()),
        attachments: vec![OutboundAttachment {
            filename: "notes.txt".into(),
            mime_type: "text/plain".into(),
            bytes: b"hello".to_vec(),
        }],
        calendar_invite: Some(OutboundCalendarInvite {
            method: "REQUEST".into(),
            ics_content: "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n".into(),
            filename: None,
        }),
        reply_context: Some(ReplyContext {
            parent_message_id: "<msg-26@example.com>".into(),
            parent_references: parent_refs,
            parent_subject: "Quarterly Budget".into(),
            thread_id: Some("thd_abc123".into()),
        }),
        submission_id: Some("sub_999".into()),
        message_id: None,
        actor_type: ActorType::AiAgent,
        importance: Importance::High,
        use_format_flowed: true,
        strip_bcc_from_wire: true,
    };

    let built = build_outbound_mime(&req).expect("build outbound mime");
    assert_eq!(built.subject, "Re: Quarterly Budget");
    assert_eq!(built.in_reply_to.as_deref(), Some("<msg-26@example.com>"));
    assert_eq!(built.references.len(), 20);
    assert_eq!(built.thread_id.as_deref(), Some("thd_abc123"));
    assert_eq!(built.extracted_inline_cids.len(), 1);

    let wire = String::from_utf8_lossy(&built.raw_mime);
    assert!(wire.contains("X-Corvus-Submission-Id: sub_999"));
    assert!(wire.contains("Auto-Submitted: auto-replied"));
    assert!(wire.contains("Importance: high"));
    assert!(wire.contains("X-Priority: 1 (Highest)"));
    assert!(!wire.contains("secret-bcc@example.com"));
    assert!(wire.contains("multipart/related"));
    assert!(wire.contains("text/calendar"));
    assert!(wire.contains("invite.ics"));

    // Roundtrip parse back via inbound parser!
    let parsed = parse_raw_mime(&built.raw_mime).expect("re-parse outbound mime");
    assert_eq!(parsed.inline_assets.len(), 1);
    assert!(!parsed.calendar_parts.is_empty());
    assert!(
        parsed
            .attachments
            .iter()
            .any(|a| a.filename.as_deref() == Some("notes.txt"))
    );
}

#[test]
fn strip_bcc_headers_removes_folded_bcc_without_touching_body() {
    let raw = concat!(
        "From: a@example.com\r\n",
        "To: b@example.com\r\n",
        "Bcc: hidden1@example.com,\r\n",
        " hidden2@example.com\r\n",
        "Subject: Hi\r\n",
        "\r\n",
        "Body mentions Bcc: keep this line!"
    );
    let stripped = String::from_utf8(strip_bcc_headers(raw.as_bytes())).expect("utf8");
    assert!(!stripped.contains("hidden1@example.com"));
    assert!(!stripped.contains("hidden2@example.com"));
    assert!(stripped.contains("Body mentions Bcc: keep this line!"));
}

#[test]
fn preflight_template_expansion_and_multilingual_forgotten_attachment() {
    let mut vars = HashMap::new();
    vars.insert("company".to_string(), "Acme".to_string());

    let res = expand_template(
        "Hi {{recipient.first_name | 'there'}}, welcome to {{company}}! Ref: {{ticket_id}}",
        &vars,
    );
    assert_eq!(
        res.rendered,
        "Hi there, welcome to Acme! Ref: {{ticket_id}}"
    );
    assert_eq!(res.unfilled_placeholders, vec!["{{ticket_id}}"]);

    // Multilingual forgotten attachment detection
    assert!(detect_forgotten_attachment("Please find attached the Q4 deck.", 0).is_some());
    assert!(detect_forgotten_attachment("Te adjunto la factura.", 0).is_some());
    assert!(
        detect_forgotten_attachment("Veuillez trouver en pièce jointe le contrat.", 0).is_some()
    );
    assert!(detect_forgotten_attachment("Die Rechnung befindet sich im Anhang.", 0).is_some());
    assert!(detect_forgotten_attachment("資料を添付いたします。", 0).is_some());
    // When attachment IS present -> no warning
    assert!(detect_forgotten_attachment("Please find attached the Q4 deck.", 1).is_none());

    // MUST ignore quotes, signatures, and URLs!
    let clean_body = concat!(
        "Looks great! Check https://docs.example.com/attached-storage for details.\n",
        "> On Mon Alice wrote: please find attached the file.\n",
        "-- \n",
        "Sent from my phone - no attachment policy"
    );
    assert!(detect_forgotten_attachment(clean_body, 0).is_none());

    let report = run_preflight_checks("   ", "Hi {{name}}, see attached.", 0);
    assert!(report.has_warnings);
    assert!(report.warnings.contains(&PreflightWarning::EmptySubject));
    assert!(
        report
            .warnings
            .iter()
            .any(|w| matches!(w, PreflightWarning::UnfilledPlaceholders { .. }))
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| matches!(w, PreflightWarning::ForgottenAttachment { .. }))
    );
}

#[test]
fn jpeg_photo_shrinker_resizes_above_1600px_and_strips_exif() {
    // Synthesize a 2400x1200 JPEG and inject a fake APP1 EXIF GPS segment.
    let img: ImageBuffer<Rgb<u8>, Vec<u8>> = ImageBuffer::from_fn(2400, 1200, |x, y| {
        Rgb([(x % 256) as u8, (y % 256) as u8, 128])
    });
    let mut base_jpeg = Vec::new();
    JpegEncoder::new_with_quality(&mut base_jpeg, 80)
        .encode_image(&img)
        .expect("encode test jpeg");

    // Insert APP1 EXIF marker right after SOI (`FF D8`).
    let mut with_exif = Vec::with_capacity(base_jpeg.len() + 32);
    with_exif.extend_from_slice(&base_jpeg[..2]);
    let exif_payload = b"Exif\0\0GPS_FAKE_COORDS";
    let seg_len = (exif_payload.len() + 2) as u16;
    with_exif.extend_from_slice(&[0xFF, 0xE1]);
    with_exif.extend_from_slice(&seg_len.to_be_bytes());
    with_exif.extend_from_slice(exif_payload);
    with_exif.extend_from_slice(&base_jpeg[2..]);

    assert!(jpeg_contains_app_metadata(&with_exif));

    let shrunk = shrink_jpeg_photo(&with_exif, DEFAULT_MAX_PHOTO_EDGE, DEFAULT_JPEG_QUALITY)
        .expect("shrink jpeg");
    assert!(shrunk.resized);
    assert!(shrunk.exif_stripped);
    assert_eq!(shrunk.original_width, 2400);
    assert_eq!(shrunk.original_height, 1200);
    assert_eq!(shrunk.width, 1600);
    assert_eq!(shrunk.height, 800);
    assert!(!jpeg_contains_app_metadata(&shrunk.bytes));

    // Verify re-encoded bytes are a valid readable JPEG.
    let decoded =
        image::ImageReader::with_format(Cursor::new(&shrunk.bytes), image::ImageFormat::Jpeg)
            .decode()
            .expect("decode shrunk jpeg");
    assert_eq!(decoded.width(), 1600);
    assert_eq!(decoded.height(), 800);
}

#[test]
fn outbound_rejects_non_rfc_gmail_hex_parent_message_id() {
    let req = OutboundMessageRequest {
        from: EmailAddress {
            name: None,
            address: "me@example.com".into(),
        },
        to: vec![EmailAddress {
            name: None,
            address: "you@example.com".into(),
        }],
        cc: vec![],
        bcc: vec![],
        reply_to: vec![],
        subject: "Test".into(),
        text_body: Some("Hi".into()),
        html_body: None,
        attachments: vec![],
        calendar_invite: None,
        reply_context: Some(ReplyContext {
            parent_message_id: "18c4a9b2f10000ab".into(),
            parent_references: vec![],
            parent_subject: "Test".into(),
            thread_id: None,
        }),
        submission_id: None,
        message_id: None,
        actor_type: ActorType::Human,
        importance: Importance::Normal,
        use_format_flowed: false,
        strip_bcc_from_wire: true,
    };
    assert!(build_outbound_mime(&req).is_err());
}

#[test]
fn jpeg_shrinker_strips_exif_even_when_under_1600px() {
    let img: ImageBuffer<Rgb<u8>, Vec<u8>> =
        ImageBuffer::from_fn(800, 600, |_, _| Rgb([10, 20, 30]));
    let mut base_jpeg = Vec::new();
    JpegEncoder::new_with_quality(&mut base_jpeg, 85)
        .encode_image(&img)
        .expect("encode small jpeg");

    let mut with_exif = Vec::new();
    with_exif.extend_from_slice(&base_jpeg[..2]);
    let payload = b"Exif\0\0CAMERA_SERIAL";
    with_exif.extend_from_slice(&[0xFF, 0xE1]);
    with_exif.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
    with_exif.extend_from_slice(payload);
    with_exif.extend_from_slice(&base_jpeg[2..]);

    let res = shrink_jpeg_photo(&with_exif, DEFAULT_MAX_PHOTO_EDGE, DEFAULT_JPEG_QUALITY)
        .expect("strip exif");
    assert!(!res.resized);
    assert!(res.exif_stripped);
    assert_eq!(res.width, 800);
    assert_eq!(res.height, 600);
    assert!(!jpeg_contains_app_metadata(&res.bytes));
}

#[test]
fn openpgp_rejects_weak_sha1_and_md5_and_normalizes_lf_to_crlf_on_verify() {
    use pgp::composed::{ArmorOptions, DetachedSignature, KeyType, SecretKeyParamsBuilder};
    use pgp::crypto::hash::HashAlgorithm;
    use pgp::types::Password;

    let mut rng = rand::thread_rng();
    let rsa_secret = SecretKeyParamsBuilder::default()
        .key_type(KeyType::Rsa(2048))
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("RSA Weak Test <rsa@corvus.local>".to_string())
        .build()
        .expect("rsa params")
        .generate(&mut rng)
        .expect("rsa keygen");
    let rsa_pub_armored = rsa_secret
        .to_public_key()
        .to_armored_string(ArmorOptions::default())
        .expect("rsa pub armor");

    let payload = b"Content-Type: text/plain\r\n\r\nHello RFC 3156!\r\n";

    // Reject cryptographically valid RSA+SHA-1 & RSA+MD5 signatures on verify.
    for weak_alg in [HashAlgorithm::Sha1, HashAlgorithm::Md5] {
        let weak_sig = DetachedSignature::sign_binary_data(
            &mut rng,
            &rsa_secret.primary_key,
            &Password::empty(),
            weak_alg,
            Cursor::new(payload),
        )
        .expect("sign with weak hash");
        let armored = weak_sig
            .to_armored_string(ArmorOptions::default())
            .expect("armor");
        let res = mime_context::crypto::verify_detached_sha256(payload, &armored, &rsa_pub_armored)
            .expect("verify weak hash");
        assert!(!res.valid, "weak hash {weak_alg} MUST be rejected");
        assert!(res.error.as_deref().unwrap_or("").contains("weak"));
    }

    // RFC 3156 §5: LF-converted multipart/signed message verifies cleanly after CRLF normalization.
    let kp = generate_pgp_keypair("Weak Hash Test <sec@corvus.local>", None).expect("keygen");
    let entity = "Content-Type: text/plain; charset=\"utf-8\"\r\n\r\nLine one\r\nLine two";
    let signed = sign_multipart_mime(entity, &kp.secret_key_armored, None).expect("sign");
    let lf_wire = String::from_utf8(signed.raw_mime.clone())
        .expect("utf8")
        .replace("\r\n", "\n")
        .into_bytes();
    let lf_verified =
        verify_multipart_signed(&lf_wire, &kp.public_key_armored).expect("verify lf wire");
    assert!(lf_verified.valid);

    // Weak declared `micalg="pgp-sha1"` in Content-Type header MUST also be rejected.
    let downgraded = String::from_utf8(signed.raw_mime)
        .expect("utf8")
        .replace("pgp-sha256", "pgp-sha1")
        .into_bytes();
    let downgraded_res =
        verify_multipart_signed(&downgraded, &kp.public_key_armored).expect("verify downgraded");
    assert!(!downgraded_res.valid);
}

#[test]
fn outbound_blocks_header_injection_and_handles_utf8_bcc_stripping_and_malformed_template() {
    let base = OutboundMessageRequest {
        from: EmailAddress {
            name: Some("Alice".into()),
            address: "alice@example.com".into(),
        },
        to: vec![EmailAddress {
            name: Some("Bob".into()),
            address: "bob@example.com".into(),
        }],
        cc: vec![],
        bcc: vec![],
        reply_to: vec![],
        subject: "Hello".into(),
        text_body: Some("Body".into()),
        html_body: None,
        attachments: vec![],
        calendar_invite: None,
        reply_context: None,
        submission_id: None,
        message_id: None,
        actor_type: ActorType::Human,
        importance: Importance::Normal,
        use_format_flowed: false,
        strip_bcc_from_wire: true,
    };

    let mut bad_subject = base.clone();
    bad_subject.subject = "Hi\r\nBcc: evil@attacker.example".into();
    assert!(build_outbound_mime(&bad_subject).is_err());

    let mut bad_addr = base.clone();
    bad_addr.to[0].address = "bob@example.com\r\nBcc: evil@attacker.example".into();
    assert!(build_outbound_mime(&bad_addr).is_err());

    let mut bad_sub_id = base.clone();
    bad_sub_id.submission_id = Some("sub_1\nX-Injected: pwn".into());
    assert!(build_outbound_mime(&bad_sub_id).is_err());

    let mut bad_att = base.clone();
    bad_att.attachments.push(OutboundAttachment {
        filename: "ok.txt".into(),
        mime_type: "text/plain\r\nX-Evil: 1".into(),
        bytes: b"x".to_vec(),
    });
    assert!(build_outbound_mime(&bad_att).is_err());

    // Multi-byte UTF-8 header line must not panic on 4-byte `bcc:` check.
    let utf8_raw = "From: a@example.com\r\n€€€: non-ascii\r\nBcc: hidden@example.com\r\n\r\nBody";
    let stripped = String::from_utf8(strip_bcc_headers(utf8_raw.as_bytes())).expect("utf8");
    assert!(!stripped.contains("hidden@example.com"));
    assert!(stripped.contains("€€€: non-ascii"));

    // Single-quote fallback placeholder must not panic.
    let res = expand_template("Hi {{name | '}}!", &HashMap::new());
    assert_eq!(res.rendered, "Hi '!");
}
