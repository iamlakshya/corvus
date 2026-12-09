#![allow(clippy::expect_used, clippy::unwrap_used)]
#![forbid(unsafe_code)]

use std::collections::HashMap;

use mime_context::inbound::parse_raw_mime;
use mime_context::otp::extract_otp;
use mime_context::signals::{
    AuthResultStatus, Importance, evaluate_auto_reply_safety, evaluate_rfc8058_unsubscribe,
    extract_message_signals, extract_read_receipt_request, is_server_vouched, parse_bounce_report,
    parse_disposition_report, parse_feedback_report, parse_importance, parse_topmost_auth_results,
    resolve_via_transmitter, strip_rfc5322_comments,
};

#[test]
fn topmost_auth_results_strips_nested_forged_comments() {
    let forged = concat!(
        "mx.receiver.example; ",
        "spf=fail (forged (dmarc=pass; dkim=pass)) smtp.mailfrom=evil.example; ",
        "dkim=fail (comment (nested) dkim=pass) header.d=evil.example; ",
        "dmarc=fail"
    );
    let lower_forged = "attacker.example; spf=pass; dkim=pass; dmarc=pass";

    assert!(!strip_rfc5322_comments(forged).contains("dmarc=pass"));

    let trust = parse_topmost_auth_results(
        &[forged.to_string(), lower_forged.to_string()],
        Some("ceo@company.example"),
    );
    assert_eq!(trust.authserv_id.as_deref(), Some("mx.receiver.example"));
    assert_eq!(trust.spf, AuthResultStatus::Fail);
    assert_eq!(trust.dkim, AuthResultStatus::Fail);
    assert_eq!(trust.dmarc, AuthResultStatus::Fail);
}

#[test]
fn server_vouching_threshold_and_via_misalignment() {
    assert!(is_server_vouched(4, 5)); // 80%
    assert!(is_server_vouched(8, 10));
    assert!(!is_server_vouched(3, 5)); // 60%
    assert!(!is_server_vouched(0, 0));

    // Aligned subdomains -> no `via`
    assert_eq!(
        resolve_via_transmitter("acme.com", Some("mail.acme.com"), None),
        None
    );
    // Misaligned third-party ESP -> reports `via`
    assert_eq!(
        resolve_via_transmitter("acme.com", Some("sendgrid.net"), None).as_deref(),
        Some("sendgrid.net")
    );
}

#[test]
fn rfc8058_one_click_requires_single_headers_and_passing_dkim_coverage() {
    let trust = parse_topmost_auth_results(
        &["mx.google.com; dkim=pass header.d=news.example.com".to_string()],
        Some("digest@news.example.com"),
    );

    let mut headers: HashMap<String, Vec<String>> = HashMap::new();
    headers.insert(
        "list-unsubscribe".to_string(),
        vec!["<https://news.example.com/unsub/abc>, <mailto:unsub@news.example.com>".to_string()],
    );
    headers.insert(
        "list-unsubscribe-post".to_string(),
        vec!["List-Unsubscribe=One-Click".to_string()],
    );
    headers.insert(
        "dkim-signature".to_string(),
        vec![
            "v=1; a=rsa-sha256; d=news.example.com; s=s1; h=From:To:Subject:List-Unsubscribe:List-Unsubscribe-Post; b=abc"
                .to_string(),
        ],
    );

    let ok = evaluate_rfc8058_unsubscribe(&headers, &trust);
    assert!(ok.dkim_covers_unsubscribe);
    assert_eq!(
        ok.rfc8058_one_click_https_url.as_deref(),
        Some("https://news.example.com/unsub/abc")
    );
    assert_eq!(
        ok.mailto_url.as_deref(),
        Some("mailto:unsub@news.example.com")
    );

    // Missing `list-unsubscribe-post` in DKIM `h=` MUST reject one-click.
    headers.insert(
        "dkim-signature".to_string(),
        vec![
            "v=1; a=rsa-sha256; d=news.example.com; h=From:Subject:List-Unsubscribe; b=abc"
                .to_string(),
        ],
    );
    let uncovered = evaluate_rfc8058_unsubscribe(&headers, &trust);
    assert!(!uncovered.dkim_covers_unsubscribe);
    assert!(uncovered.rfc8058_one_click_https_url.is_none());

    // Duplicate `List-Unsubscribe` header smuggling MUST reject one-click.
    headers.insert(
        "list-unsubscribe".to_string(),
        vec![
            "<https://news.example.com/unsub/1>".to_string(),
            "<https://evil.example/unsub/2>".to_string(),
        ],
    );
    let dup = evaluate_rfc8058_unsubscribe(&headers, &trust);
    assert_eq!(
        dup.rejection_reason.as_deref(),
        Some("duplicate_unsubscribe_headers")
    );
    assert!(dup.rfc8058_one_click_https_url.is_none());
}

#[test]
fn parses_dsn_bounce_arf_feedback_mdn_and_importance() {
    let dsn = concat!(
        "Reporting-MTA: dns; mx.example.net\r\n",
        "\r\n",
        "Final-Recipient: rfc822; missing@example.org\r\n",
        "Action: failed\r\n",
        "Status: 5.1.1\r\n",
        "Diagnostic-Code: smtp; 550 5.1.1 User unknown\r\n"
    );
    let bounce = parse_bounce_report(dsn);
    assert!(bounce.is_permanent);
    assert_eq!(
        bounce.final_recipient.as_deref(),
        Some("missing@example.org")
    );
    assert_eq!(bounce.status.as_deref(), Some("5.1.1"));

    let arf = concat!(
        "Feedback-Type: abuse\r\n",
        "User-Agent: SomeGenerator/1.0\r\n",
        "Version: 1\r\n",
        "Original-Mail-From: spammer@bad.example\r\n",
        "Source-IP: 198.51.100.22\r\n"
    );
    let fb = parse_feedback_report(arf);
    assert_eq!(fb.feedback_type.as_deref(), Some("abuse"));
    assert_eq!(fb.source_ip.as_deref(), Some("198.51.100.22"));

    let mdn = concat!(
        "Reporting-UA: corvus/1.0\r\n",
        "Final-Recipient: rfc822; bob@example.com\r\n",
        "Original-Message-ID: <orig-1@example.com>\r\n",
        "Disposition: manual-action/MDN-sent-manually; displayed\r\n"
    );
    let disp = parse_disposition_report(mdn);
    assert_eq!(disp.final_recipient.as_deref(), Some("bob@example.com"));
    assert_eq!(
        disp.original_message_id.as_deref(),
        Some("<orig-1@example.com>")
    );

    // Read receipt mismatch flags `confirm_required = true`.
    let mut hdrs = HashMap::new();
    hdrs.insert(
        "disposition-notification-to".to_string(),
        vec!["tracker@other.example".to_string()],
    );
    hdrs.insert(
        "return-path".to_string(),
        vec!["<alice@example.com>".to_string()],
    );
    hdrs.insert("x-priority".to_string(), vec!["1 (Highest)".to_string()]);

    let rr = extract_read_receipt_request(&hdrs).expect("read receipt");
    assert!(rr.confirm_required);
    assert_eq!(parse_importance(&hdrs), Importance::High);

    hdrs.insert(
        "disposition-notification-to".to_string(),
        vec!["<alice@example.com>".to_string()],
    );
    assert!(
        !extract_read_receipt_request(&hdrs)
            .expect("matching rr")
            .confirm_required
    );
}

#[test]
fn auto_reply_safety_blocks_all_eight_loop_conditions() {
    let unsafe_raw = concat!(
        "Return-Path: <>\r\n",
        "From: noreply@example.com\r\n",
        "To: user@example.com\r\n",
        "Subject: Delivery Failed\r\n",
        "Auto-Submitted: auto-replied\r\n",
        "X-Auto-Response-Suppress: All\r\n",
        "Precedence: bulk\r\n",
        "List-Id: <alerts.example.com>\r\n",
        "Content-Type: multipart/report; report-type=delivery-status; boundary=\"R1\"\r\n",
        "\r\n",
        "--R1\r\n",
        "Content-Type: message/delivery-status\r\n",
        "\r\n",
        "Status: 5.1.1\r\n",
        "--R1--\r\n"
    );
    let parsed = parse_raw_mime(unsafe_raw.as_bytes()).expect("parse unsafe");
    let safety = evaluate_auto_reply_safety(&parsed, 5, 3);
    assert!(!safety.allowed);
    assert_eq!(safety.block_reasons.len(), 8);
    assert!(safety.recommended_reply_target.is_none());

    let safe_raw = concat!(
        "Return-Path: <friend@example.com>\r\n",
        "From: Friend <friend@example.com>\r\n",
        "To: user@example.com\r\n",
        "Subject: Coffee tomorrow?\r\n",
        "Auto-Submitted: no\r\n",
        "\r\n",
        "Are you free at 3pm?"
    );
    let safe_msg = parse_raw_mime(safe_raw.as_bytes()).expect("parse safe");
    let signals = extract_message_signals(&safe_msg, 0, 3);
    assert!(signals.auto_reply_safety.allowed);
    assert_eq!(
        signals
            .auto_reply_safety
            .recommended_reply_target
            .as_deref(),
        Some("friend@example.com")
    );
}

#[test]
fn otp_scanner_extracts_valid_2fa_codes() {
    let c1 = extract_otp(
        Some("Your verification code"),
        "Use security code 482910 to sign in.",
    )
    .expect("6-digit otp");
    assert_eq!(c1.code, "482910");
    assert_eq!(c1.normalized, "482910");

    let c2 = extract_otp(
        Some("Google verification code"),
        "G-918273 is your Google verification code.",
    )
    .expect("prefixed otp");
    assert_eq!(c2.code, "G-918273");
    assert_eq!(c2.normalized, "G918273");

    let c3 = extract_otp(
        Some("Login code"),
        "Enter the one-time code 123-456 to confirm your account.",
    )
    .expect("hyphenated otp");
    assert_eq!(c3.code, "123-456");
    assert_eq!(c3.normalized, "123456");

    let c4 = extract_otp(
        Some("2FA Authentication Code"),
        "Your authentication code is AB12-CD34.",
    )
    .expect("alphanumeric otp");
    assert_eq!(c4.code, "AB12-CD34");
    assert_eq!(c4.normalized, "AB12CD34");
}

#[test]
fn otp_scanner_rejects_years_prices_cards_urls_backup_lists_and_zoom_passcodes() {
    // Years & year ranges
    assert!(
        extract_otp(
            Some("Your verification code policy 2025-2026"),
            "Copyright 2026 Acme Corp. Verification code policy updated for 2025-2026."
        )
        .is_none()
    );

    // Prices
    assert!(
        extract_otp(
            Some("Confirm your purchase"),
            "Your confirmation code receipt total is $1234 or USD 4500 and 1299.00."
        )
        .is_none()
    );

    // Masked cards
    assert!(
        extract_otp(
            Some("Confirm your card"),
            "We authorized your security code check on Visa ****1234 (card ending in 4242)."
        )
        .is_none()
    );

    // URL query strings
    assert!(
        extract_otp(
            Some("Verify your email"),
            "Click https://app.example.com/verify?code=847291&ref=112233 to verify your account."
        )
        .is_none()
    );

    // Backup / recovery code lists
    assert!(
        extract_otp(
            Some("Your 2FA backup codes"),
            "Save these recovery codes: 111222 333444 555666 777888."
        )
        .is_none()
    );

    // Zoom / Meet / Teams meeting passcodes
    assert!(
        extract_otp(
            Some("Invitation: Weekly Sync"),
            "Join Zoom Meeting https://us02web.zoom.us/j/89123456789\nMeeting ID: 891 2345 6789\nPasscode: 593821"
        )
        .is_none()
    );
}

#[test]
fn otp_rejects_meet_and_teams_and_accepts_spaced_code() {
    assert!(
        extract_otp(
            Some("Microsoft Teams Meeting"),
            "Join on teams.microsoft.com\nMeeting ID: 294 812 910\nPasscode: 482910"
        )
        .is_none()
    );
    assert!(
        extract_otp(
            Some("Google Meet Invite"),
            "meet.google.com/abc-defg-hij Dial-in conference id passcode: 998123"
        )
        .is_none()
    );

    let spaced = extract_otp(
        Some("One-time passcode"),
        "Enter your one-time verification code: 741 852",
    )
    .expect("spaced 6-digit otp");
    assert_eq!(spaced.code, "741 852");
    assert_eq!(spaced.normalized, "741852");
}

#[test]
fn signals_roundtrip_via_serde_json() {
    let raw = concat!(
        "From: friend@example.com\r\n",
        "To: me@example.com\r\n",
        "Subject: Hello\r\n",
        "Importance: low\r\n",
        "\r\n",
        "Body"
    );
    let parsed = parse_raw_mime(raw.as_bytes()).expect("parse");
    let sigs = extract_message_signals(&parsed, 0, 3);
    assert_eq!(sigs.importance, Importance::Low);
    let json = serde_json::to_string(&sigs).expect("serialize signals");
    let back: mime_context::signals::MessageSignals =
        serde_json::from_str(&json).expect("deserialize signals");
    assert_eq!(back, sigs);
}

#[test]
fn otp_leading_equals_does_not_underflow_and_rfc8058_rejects_comment_spoofing() {
    // Leading `code=123456` at byte offset 0 must not underflow in `is_query_param`.
    let otp = extract_otp(Some("code=123456"), "Your verification code is 987654.")
        .expect("extract real otp");
    assert_eq!(otp.normalized, "987654");

    // RFC 8058 rejects `List-Unsubscribe=One-Click` smuggled inside an RFC 5322 comment.
    let trust = parse_topmost_auth_results(
        &["mx.google.com; dkim=pass header.d=news.example.com".to_string()],
        Some("digest@news.example.com"),
    );
    let mut headers: HashMap<String, Vec<String>> = HashMap::new();
    headers.insert(
        "list-unsubscribe".to_string(),
        vec!["<https://news.example.com/unsub/abc>".to_string()],
    );
    headers.insert(
        "list-unsubscribe-post".to_string(),
        vec!["(List-Unsubscribe=One-Click)".to_string()],
    );
    headers.insert(
        "dkim-signature".to_string(),
        vec![
            "v=1; a=rsa-sha256; d=news.example.com; h=List-Unsubscribe:List-Unsubscribe-Post; b=x"
                .to_string(),
        ],
    );
    let spoofed = evaluate_rfc8058_unsubscribe(&headers, &trust);
    assert!(spoofed.rfc8058_one_click_https_url.is_none());
    assert_eq!(
        spoofed.rejection_reason.as_deref(),
        Some("missing_one_click_post_directive")
    );
}
