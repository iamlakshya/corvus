# PRD — PR-05: `mime-context` Inbound Parser, 4-Stage DOM Slicer, Pure-Rust OpenPGP, Signals & Composer

**Status:** Implemented (`crates/mime-context`)  
**Crate License:** `MIT OR Apache-2.0` (strictly permissive dependency tree; zero LGPL / zero `gpg` subprocesses)  
**Safety Invariants:** `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used)]`, all `.rs` files `< 800` lines

---

## 1. Objective & Scope

`crates/mime-context` is the protocol-agnostic MIME, context engineering, cryptographic envelope, machine-signal, and outbound composition engine for Corvus. Downstream HTTP/CLI/agent consumers rely on it to transform hostile, multi-client RFC 5322 email into deterministic, prompt-injection-resistant GFM Markdown, structured trust/bounce/OTP signals, verified OpenPGP/MIME payloads, and 4-rule-compliant outbound replies.

### Deliverables

| Module | Responsibilities |
| --- | --- |
| `inbound.rs` | `mail-parser` (`full_encoding`) ingestion, UTF-7 pre-decoding, lenient gateway-mangled QP recovery (`>= 8` `=XX` artifacts), Gmail REST double-UTF-8 guard vs raw charset decoding, Unicode `Bidi_Control` stripping, inline `cid:` vs `Content-Disposition: attachment` disambiguation, bounded recursive `message/rfc822` / `message/global` `.eml` isolation (`depth <= 3`). |
| `mime_plan.rs` | Selective IMAP/provider section planning (`MimePlan`: RFC 3501 `whole_body` `HEADER.FIELDS`+`TEXT` vs multipart `<section>.MIME`+`<section>` with lazy attachment deferral). |
| `flowed.rs` | RFC 3676 `format=flowed` (`delsp=yes\|no`) decoder preserving `"-- "` signature separators and leading spaces on unquoted `" >2"` lines + 72-column CJK-aware `unicode-width` encoder (`MIN_WRAP_WIDTH = 20`). |
| `dom_scrub.rs` & `dom_slicer.rs` | 4-stage HTML DoS guard (`<= 8 MiB`, `<= 256` open nesting depth), MSO/VML & preheader flood scrubber, 0DIN hidden-CSS & tracking-pixel pruner, `ammonia` sanitizer (`cid:` rewriter, blocks `<a href="data:...">` & SVG data URIs), layout-vs-data table classifier, client quote wrapper slicer preserving interleaved inline replies, `htmd` GFM renderer, and plain-text state-machine / pure-forward fallbacks. |
| `signals.rs` & `reports.rs` | Nested-comment-stripping topmost `Authentication-Results` parser, statistical server-vouching (`stamped * 5 >= total * 4`), `via` misaligned transmitter resolver, DKIM-verified RFC 8058 One-Click Unsubscribe, RFC 3464 DSN `BounceReport`, RFC 5965 ARF `FeedbackReport`, RFC 8098 MDN `ReadReceiptRequest`/`DispositionReport`, `Importance`, and 8-check RFC 3834 `AutoReplySafety`. |
| `otp.rs` | Zero-regex character/token 2FA/OTP extractor (`4-10` chars) with strict rejection of years, prices, masked cards, URL query parameters, backup code lists, and Zoom/Meet/Teams meeting passcodes. |
| `crypto.rs` | Pure-Rust `rPGP` (`pgp`) OpenPGP keygen/import, RFC 3156 `multipart/signed` (`pgp-sha256`) detached sign & verify, `multipart/encrypted` encrypt & decrypt, 7-bit MTA-safe signing canonicalizer (`seven_bit_for_signing`), and S/MIME (`.p7m`/`.p7s`) envelope inspection. |
| `outbound.rs` | `mail-builder` RFC 5322 composer enforcing all 4 reply-threading invariants, `X-Corvus-Submission-Id`, `data:image/*` -> `multipart/related` `cid:` extraction, dual iMIP `text/calendar` + `invite.ics`, `Bcc` wire stripping, non-human `Auto-Submitted` stamping, and `Importance`/`X-Priority`. |
| `preflight.rs` | Empty subject check, `{{var \| 'default'}}` template expander & unfilled-placeholder detector, and multilingual forgotten-attachment detector ignoring `>` quotes, `-- ` signatures, and URLs. |
| `photo_shrink.rs` | Outbound JPEG photo shrinker resizing longest edge `> 1600px` down to `<= 1600px` and re-encoding fresh RGB8 pixels to strip all GPS/camera EXIF/IPTC/XMP metadata. |

---

## 2. Four-Stage HTML Context Slicing Pipeline

```mermaid
flowchart TD
    A["Raw Email HTML + Optional Plain Text"] --> B{"Stage 0: DoS Guard\n<= 8 MiB & Depth <= 256?"}
    B -- "No (Nesting Bomb / Oversized)" --> P["Linear Tag Strip + Plain-Text State Machine\n(dos_fallback_used = true)"]
    B -- "Yes" --> C["Stage 1: Pre-DOM Scrubber\nMSO Conditionals, o:/v: VML, &zwnj;/&#847; Preheader Floods"]
    C --> D["Stage 2: Single-Pass scraper DOM Walk"]
    D --> D1["0DIN Hidden-CSS & 1x1 Pixel Pruner\n(hidden, aria-hidden, display:none, opacity<=0.01,\nfont-size<2px, transparent, off-screen)"]
    D1 --> D2["Table Classifier\nUnwrap role=presentation / Layout Tables\nPreserve Data Tables with th/caption"]
    D2 --> D3["Client Quote Wrapper Partitioner\n(.gmail_quote, #divRplyFwdMsg, blockquote[type=cite], etc.)\nInspects Subtrees for Interleaved Inline Replies"]
    D3 --> E["Stage 3: ammonia Sanitizer + htmd GFM Renderer\nBlock <a href=data:...>, Rewrite img cid: URLs"]
    E --> F["Segment Classification\nReply | InlineQuoteContext | TrailingQuote | Signature | Disclaimer"]
    F --> G{"Any Reply Segments?"}
    G -- "Yes" --> H["Compose latest_markdown\n(Reply + Interleaved InlineQuoteContext)"]
    G -- "No (Pure Forward)" --> I["Full Cleaned Body Fallback\n(clean_fallback_used = true)"]
    P --> H
```

---

## 3. Security & Cryptographic Invariants

### 3.1 Prompt-Injection & Smuggling Defenses
1. **UTF-7 Pre-Decoding Before DOM Parsing:** Parts declaring `charset=utf-7` are decoded via `decode_utf7` prior to `ammonia` sanitization so `+ADw-script+AD4-` is neutralized as `<script>`.
2. **0DIN Hidden-CSS Pruning:** Hidden text frequently used for indirect LLM prompt injection (`display:none`, `visibility:hidden|collapse`, `mso-hide:all`, `opacity<=0.01`, `font-size<2px`, `color:transparent`, `<2px` `overflow:hidden`, `left/top/text-indent <= -500px`, `[hidden]`, `aria-hidden="true"`) is dropped from the DOM *before* Markdown rendering.
3. **Sub-Message Provenance Isolation:** Attached `message/rfc822` and `message/global` `.eml` parts are recursively parsed up to `MAX_EMBEDDED_MESSAGE_DEPTH = 3` into `attached_messages[]` and are never concatenated into parent bodies.
4. **Unicode Bidi Spoofing Defense:** All 12 Unicode `Bidi_Control` code points (`U+061C`, `U+200E..=U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`) are stripped from attachment filenames, display names, and subjects.
5. **RFC 5322 Comment Stripping & Topmost Trust:** `Authentication-Results` parsing strips nested comments (`(forged (dmarc=pass))`) and reads only the topmost receiving-MTA header.
6. **RFC 8058 One-Click DKIM Binding:** `rfc8058_one_click_https_url` is emitted only when a single `List-Unsubscribe` header and single `List-Unsubscribe-Post: List-Unsubscribe=One-Click` header exist, carry an `https://` URL, and are both covered by a passing `DKIM-Signature` `h=` header list.
7. **RFC 8098 Read-Receipt Anti-Tracking:** Any `Disposition-Notification-To` address that disagrees with `Return-Path` (or lacks `Return-Path`) sets `confirm_required = true`.

### 3.2 Pure-Rust Cryptography & Licensing Invariants
- **Permissive Only:** Uses pure-Rust `pgp` (`rPGP`, `MIT OR Apache-2.0`) — zero `sequoia-openpgp` (LGPL) and zero `gpg` CLI spawning.
- **MTA-Safe Signing Canonicalization:** `seven_bit_for_signing` enforces CRLF, encodes leading `From ` as `=46rom `, encodes trailing spaces/tabs (`=20`/`=09`), and wraps 7-bit lines at `<= 76` chars so transit MTAs cannot invalidate `multipart/signed` digests.
- **Byte-Exact Verification:** `verify_multipart_signed` hashes the exact wire octets between the opening boundary CRLF and the CRLF preceding the second boundary delimiter (RFC 2046 §5.1.1 / RFC 3156 §5); any single-byte mutation fails verification.
- **Zero-EXIF Outbound Photos:** `shrink_jpeg_photo` decodes pixels and re-encodes fresh RGB8 JPEGs, stripping all APP1/APP13 EXIF GPS and camera metadata.
