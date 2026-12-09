# Context Extraction, Machine Signals, Outbound Composition & Crypto API Reference

This document maps the `mime-context` Rust crate (`crates/mime-context`) to the downstream Corvus HTTP/CLI endpoints and pipeline stages.

---

## 1. Message Context & Thread Context (`GET /v1/messages/:id`, `GET /v1/threads/:id/context`)

### Inbound Parsing (`mime_context::inbound`)
- `parse_raw_mime(bytes: &[u8]) -> Result<ParsedMimeMessage, MimeContextError>`
  - Enforces `MAX_RAW_MIME_BYTES` (50 MiB), `MAX_MIME_PARTS` (500), and `MAX_EMBEDDED_MESSAGE_DEPTH` (3).
  - Pre-decodes UTF-7, repairs gateway-mangled `quoted-printable` (`>= 8` `=XX` artifacts), decodes RFC 3676 `format=flowed` parts, strips `Bidi_Control` characters, disambiguates `Content-Disposition: attachment` vs `inline` `cid:` assets, and isolates `.eml` parts into `attached_messages`.
- `decode_gmail_inline_part(bytes, declared_charset)` vs `decode_raw_charset_part(bytes, declared_charset)`
  - Protects Gmail REST `format=full` inline bodies from double-UTF-8 mojibake (`ç` -> `Ã§`) while decoding raw attachment blobs according to their declared charset.

### Selective Fetch Planning (`mime_context::mime_plan`)
- `MimePlan::from_body_structure(&node, max_eager_bytes)` & `MimePlan::imap_fetch_items()`
  - Emits RFC 3501 `BODY.PEEK[HEADER.FIELDS (...)]` + `BODY.PEEK[TEXT]` when `whole_body == true` (single-part), and `BODY.PEEK[<sec>.MIME]` + `BODY.PEEK[<sec>]` when `whole_body == false` (multipart), deferring oversized binary attachments.

### 4-Stage Context Slicer (`mime_context::dom_slicer`)
- `slice_email_context(html, plain_text, &CidRewriter) -> SlicedContext`
  - Returns `latest_markdown`, `latest_text`, `sanitized_html`, ordered `segments[]` (`reply`, `inline_quote_context`, `trailing_quote`, `signature`, `disclaimer`), `clean_fallback_used`, `dos_fallback_used`, and `hidden_elements_dropped`.
- `sanitize_email_html(html, &CidRewriter) -> String`
  - Blocks `data:`/`javascript:`/`cid:` on `<a href>`, allows `cid:` (rewritten via template or callback) and safe raster `data:image/*` (excluding SVG) on `<img src>`.

---

## 2. Machine Signals & OTP (`signals` & `otp` Sub-Objects)

### Signals (`mime_context::signals`)
- `extract_message_signals(parsed, recent_replies_to_sender, max_recent_replies) -> MessageSignals`
  - **`trust`:** Topmost `Authentication-Results` (`spf`, `dkim`, `dmarc`, `arc`, `dkim_passing_domains`, `via_transmitter`) with nested RFC 5322 comments stripped. Pair with `is_server_vouched(stamped, total)` (`>= 80%`) at the mailbox level.
  - **`unsubscribe`:** RFC 8058 One-Click validator populating `rfc8058_one_click_https_url` only when single `List-Unsubscribe` + `List-Unsubscribe-Post` headers are covered by passing DKIM `h=`.
  - **`bounce_report` / `feedback_report` / `disposition_report` / `read_receipt_request`:** Structured RFC 3464 DSN, RFC 5965 ARF, and RFC 8098 MDN parsers (`confirm_required = true` on `Return-Path` mismatch).
  - **`importance`:** Normalized `high | normal | low`.
  - **`auto_reply_safety`:** 8-check RFC 3834 loop-prevention gate (`null_return_path`, `automated_sender`, `auto_submitted`, `x_auto_response_suppress`, `bulk_precedence`, `mailing_list_header`, `report_message`, `sender_rate_limited`).

### Zero-Regex 2FA/OTP Scanner (`mime_context::otp`)
- `extract_otp(subject, body) -> Option<ExtractedOtp>`
  - Extracts 4–10 character codes (`123456`, `G-123456`, `123-456`, `AB12-CD34`) near verification keywords while rejecting years, prices, masked card numbers, URL query strings, backup code dumps, and Zoom/Meet/Teams meeting passcodes.

---

## 3. OpenPGP/MIME & S/MIME Crypto (`POST /v1/crypto/*`, Message Envelope Inspection)

All cryptographic operations use pure-Rust `pgp` (`rPGP`):
- `seven_bit_for_signing(input) -> String` — Canonicalizes CRLF, `From ` (`=46rom `), and trailing spaces (`=20`) before signing.
- `generate_pgp_keypair(user_id, passphrase)` / `import_public_key` / `import_secret_key`
- `sign_multipart_mime(mime_entity, secret_key_armored, passphrase) -> SignedMimeEnvelope` — Produces RFC 3156 §5 `multipart/signed` (`micalg="pgp-sha256"`).
- `verify_multipart_signed(raw_mime, public_key_armored) -> PgpVerificationResult` — Wire-exact verification rejecting any byte mutation.
- `encrypt_multipart_mime(plaintext_mime, recipient_public_keys_armored)` / `decrypt_multipart_mime(raw_mime, secret_key_armored, passphrase)` — RFC 3156 §4 `multipart/encrypted` (SEIPDv1 AES-256).
- `inspect_crypto_envelope(raw_mime) -> CryptoEnvelopeInfo` — Classifies OpenPGP signed/encrypted, inline PGP, and S/MIME `.p7m`/`.p7s` (`content_unavailable_reason: "encrypted"` when ciphertext cannot be indexed).

---

## 4. Outbound Composition, Preflight & Media Hygiene (`POST /v1/messages/send`, `POST /v1/messages/:id/reply`)

- `build_outbound_mime(&OutboundMessageRequest) -> Result<BuiltOutboundMime, MimeContextError>`
  - Enforces all 4 reply-threading invariants: validated parent RFC `Message-ID`, middle-truncated `[root, ..last19]` `References`, normalized `Subject: Re: <base>`, and `thread_id` passthrough.
  - Emits `X-Corvus-Submission-Id`, extracts `data:image/*` into `multipart/related` `cid:` parts, emits dual iMIP (`text/calendar; method=...` + `invite.ics`), strips `Bcc` headers (`strip_bcc_headers`), stamps `Auto-Submitted` + `X-Auto-Response-Suppress` for `Automation`/`AiAgent` actors, and sets `Importance` + `X-Priority`.
- `expand_template(template, &vars)` & `run_preflight_checks(subject, body_text, attachment_count) -> PreflightReport`
  - Surfaces `empty_subject`, `unfilled_placeholders`, and multilingual `forgotten_attachment` warnings while ignoring `>` quotes, `-- ` signatures, and URLs.
- `shrink_jpeg_photo(bytes, DEFAULT_MAX_PHOTO_EDGE, DEFAULT_JPEG_QUALITY) -> Result<ShrunkPhoto, MimeContextError>`
  - Resizes JPEGs `> 1600px` down to `<= 1600px` on the longest edge and re-encodes fresh RGB8 pixels to guarantee complete EXIF/GPS metadata removal.
