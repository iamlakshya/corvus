#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use core_model::Keyword;
use driver_conformance::{MailConformanceConfig, run_mail_driver_conformance};
use drivers_mail::{
    DelegatedMailboxAuthMode, DirectTcpConnector, ImapAuth, ImapEndpointConfig, ImapSmtpMailDriver,
    SmtpAuth, SmtpConfig, TransportSecurity,
};
use engine::MessageMutation;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use common::{make_ctx, open_test_storage};

#[derive(Clone)]
struct ImapMsg {
    uid: u32,
    flags: BTreeSet<String>,
    raw_mime: Vec<u8>,
}

struct ImapMailbox {
    uid_validity: u32,
    next_uid: u32,
    role_attr: Option<String>,
    messages: Vec<ImapMsg>,
}

struct ConformanceImapState {
    mailboxes: BTreeMap<String, ImapMailbox>,
}

async fn start_conformance_imap(state: Arc<Mutex<ConformanceImapState>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut selected: Option<String> = None;

                let _ = write_half
                    .write_all(b"* OK [CAPABILITY IMAP4rev2 MOVE UIDPLUS CONDSTORE QRESYNC SPECIAL-USE LIST-STATUS LITERAL- UTF8=ACCEPT] Dovecot ready.\r\n")
                    .await;
                let _ = write_half.flush().await;

                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    let Some((tag, rest)) = trimmed.split_once(' ') else {
                        break;
                    };
                    let upper = rest.to_ascii_uppercase();

                    if upper.starts_with("CAPABILITY") {
                        let _ = write_half
                            .write_all(
                                format!(
                                    "* CAPABILITY IMAP4rev2 MOVE UIDPLUS CONDSTORE QRESYNC SPECIAL-USE LIST-STATUS LITERAL- UTF8=ACCEPT\r\n{tag} OK CAPABILITY completed\r\n"
                                )
                                .as_bytes(),
                            )
                            .await;
                    } else if upper.starts_with("LOGIN ") || upper.starts_with("ID ") {
                        let _ = write_half
                            .write_all(format!("{tag} OK completed\r\n").as_bytes())
                            .await;
                    } else if upper.starts_with("ENABLE ") {
                        let _ = write_half
                            .write_all(
                                format!(
                                    "* ENABLED QRESYNC UTF8=ACCEPT\r\n{tag} OK ENABLE completed\r\n"
                                )
                                .as_bytes(),
                            )
                            .await;
                    } else if upper.starts_with("LIST ") {
                        let out = {
                            let st = state.lock().unwrap();
                            let mut buf = String::new();
                            for (name, mbx) in &st.mailboxes {
                                let attr = mbx
                                    .role_attr
                                    .as_deref()
                                    .map(|a| format!("\\HasNoChildren {a}"))
                                    .unwrap_or_else(|| "\\HasNoChildren".to_owned());
                                buf.push_str(&format!("* LIST ({attr}) \"/\" \"{name}\"\r\n"));
                                buf.push_str(&format!(
                                    "* STATUS \"{name}\" (MESSAGES {} UNSEEN 0)\r\n",
                                    mbx.messages.len()
                                ));
                            }
                            buf.push_str(&format!("{tag} OK LIST completed\r\n"));
                            buf
                        };
                        let _ = write_half.write_all(out.as_bytes()).await;
                    } else if upper.starts_with("CREATE ") {
                        let name = unquote_first(rest.get(7..).unwrap_or(""));
                        state.lock().unwrap().mailboxes.insert(
                            name,
                            ImapMailbox {
                                uid_validity: 2001,
                                next_uid: 1,
                                role_attr: None,
                                messages: Vec::new(),
                            },
                        );
                        let _ = write_half
                            .write_all(format!("{tag} OK CREATE completed\r\n").as_bytes())
                            .await;
                    } else if upper.starts_with("RENAME ") {
                        let (old, new) = unquote_pair(rest.get(7..).unwrap_or(""));
                        {
                            let mut st = state.lock().unwrap();
                            if let Some(mbx) = st.mailboxes.remove(&old) {
                                st.mailboxes.insert(new, mbx);
                            }
                        }
                        let _ = write_half
                            .write_all(format!("{tag} OK RENAME completed\r\n").as_bytes())
                            .await;
                    } else if upper.starts_with("DELETE ") {
                        let name = unquote_first(rest.get(7..).unwrap_or(""));
                        state.lock().unwrap().mailboxes.remove(&name);
                        let _ = write_half
                            .write_all(format!("{tag} OK DELETE completed\r\n").as_bytes())
                            .await;
                    } else if upper.starts_with("SELECT ") {
                        let name = unquote_first(rest.get(7..).unwrap_or(""));
                        selected = Some(name.clone());
                        let out = {
                            let st = state.lock().unwrap();
                            if let Some(mbx) = st.mailboxes.get(&name) {
                                format!(
                                    "* {} EXISTS\r\n* OK [UIDVALIDITY {}]\r\n* OK [UIDNEXT {}]\r\n* OK [HIGHESTMODSEQ 10]\r\n{tag} OK [READ-WRITE] SELECT completed\r\n",
                                    mbx.messages.len(),
                                    mbx.uid_validity,
                                    mbx.next_uid
                                )
                            } else {
                                format!("{tag} NO [NONEXISTENT] Mailbox not found\r\n")
                            }
                        };
                        let _ = write_half.write_all(out.as_bytes()).await;
                    } else if upper.starts_with("UID FETCH ") {
                        let mbx_name = selected.clone().unwrap_or_else(|| "INBOX".to_owned());
                        let out = build_uid_fetch_response(&state, &mbx_name, tag, rest);
                        let _ = write_half.write_all(&out).await;
                    } else if upper.starts_with("UID STORE ") {
                        let mbx_name = selected.clone().unwrap_or_else(|| "INBOX".to_owned());
                        apply_uid_store(&state, &mbx_name, rest);
                        let _ = write_half
                            .write_all(format!("{tag} OK UID STORE completed\r\n").as_bytes())
                            .await;
                    } else if upper.starts_with("UID EXPUNGE ") {
                        let mbx_name = selected.clone().unwrap_or_else(|| "INBOX".to_owned());
                        let uid: u32 = rest.get(12..).unwrap_or("").trim().parse().unwrap_or(0);
                        {
                            let mut st = state.lock().unwrap();
                            if let Some(mbx) = st.mailboxes.get_mut(&mbx_name) {
                                mbx.messages
                                    .retain(|m| !(m.uid == uid && m.flags.contains("\\Deleted")));
                            }
                        }
                        let _ = write_half
                            .write_all(format!("{tag} OK UID EXPUNGE completed\r\n").as_bytes())
                            .await;
                    } else if upper.starts_with("APPEND ") {
                        let mbx_name = unquote_first(rest.get(7..).unwrap_or(""));
                        let (lit_len, non_sync) = parse_literal_len(trimmed);
                        if !non_sync {
                            let _ = write_half.write_all(b"+ Ready for literal\r\n").await;
                            let _ = write_half.flush().await;
                        }
                        let mut payload = vec![0u8; lit_len];
                        let _ = reader.read_exact(&mut payload).await;
                        let mut crlf = String::new();
                        let _ = reader.read_line(&mut crlf).await;

                        let (uv, uid) = {
                            let mut st = state.lock().unwrap();
                            let mbx = st.mailboxes.get_mut(&mbx_name).unwrap();
                            let uid = mbx.next_uid;
                            mbx.next_uid += 1;
                            mbx.messages.push(ImapMsg {
                                uid,
                                flags: BTreeSet::from(["\\Seen".to_owned()]),
                                raw_mime: payload,
                            });
                            (mbx.uid_validity, uid)
                        };
                        let _ = write_half
                            .write_all(
                                format!("{tag} OK [APPENDUID {uv} {uid}] APPEND completed\r\n")
                                    .as_bytes(),
                            )
                            .await;
                    } else if upper.starts_with("UID SEARCH ") {
                        let mbx_name = selected.clone().unwrap_or_else(|| "INBOX".to_owned());
                        let uids: Vec<String> = {
                            let st = state.lock().unwrap();
                            st.mailboxes
                                .get(&mbx_name)
                                .map(|m| m.messages.iter().map(|x| x.uid.to_string()).collect())
                                .unwrap_or_default()
                        };
                        let _ = write_half
                            .write_all(
                                format!(
                                    "* SEARCH {}\r\n{tag} OK UID SEARCH completed\r\n",
                                    uids.join(" ")
                                )
                                .as_bytes(),
                            )
                            .await;
                    } else if upper.starts_with("LOGOUT") {
                        let _ = write_half
                            .write_all(format!("* BYE\r\n{tag} OK LOGOUT completed\r\n").as_bytes())
                            .await;
                        let _ = write_half.flush().await;
                        break;
                    } else {
                        let _ = write_half
                            .write_all(format!("{tag} OK ignored\r\n").as_bytes())
                            .await;
                    }
                    let _ = write_half.flush().await;
                }
            });
        }
    });

    port
}

fn build_uid_fetch_response(
    state: &Arc<Mutex<ConformanceImapState>>,
    mbx_name: &str,
    tag: &str,
    rest: &str,
) -> Vec<u8> {
    let upper = rest.to_ascii_uppercase();
    let mut out = Vec::new();
    if upper.contains("CHANGEDSINCE") {
        out.extend_from_slice(format!("{tag} OK UID FETCH completed\r\n").as_bytes());
        return out;
    }

    let uid_spec = rest.split_whitespace().nth(2).unwrap_or("1:*");
    let st = state.lock().unwrap();
    if let Some(mbx) = st.mailboxes.get(mbx_name) {
        for (idx, msg) in mbx.messages.iter().enumerate() {
            if !uid_matches(msg.uid, uid_spec) {
                continue;
            }
            let seq = idx + 1;
            let flags = msg.flags.iter().cloned().collect::<Vec<_>>().join(" ");
            if upper.contains("BODY.PEEK[]") {
                out.extend_from_slice(
                    format!(
                        "* {seq} FETCH (UID {} FLAGS ({flags}) BODY[] {{{}}}\r\n",
                        msg.uid,
                        msg.raw_mime.len()
                    )
                    .as_bytes(),
                );
                out.extend_from_slice(&msg.raw_mime);
                out.extend_from_slice(b")\r\n");
            } else {
                out.extend_from_slice(
                    format!(
                        "* {seq} FETCH (UID {} FLAGS ({flags}) MODSEQ (10))\r\n",
                        msg.uid
                    )
                    .as_bytes(),
                );
            }
        }
    }
    out.extend_from_slice(format!("{tag} OK UID FETCH completed\r\n").as_bytes());
    out
}

fn apply_uid_store(state: &Arc<Mutex<ConformanceImapState>>, mbx_name: &str, rest: &str) {
    let parts: Vec<&str> = rest.split_whitespace().collect();
    let uid: u32 = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
    let action = parts.get(3).copied().unwrap_or("");
    let flags_raw = rest
        .split_once('(')
        .and_then(|(_, r)| r.rsplit_once(')'))
        .map(|(inside, _)| inside)
        .unwrap_or("");
    let mut st = state.lock().unwrap();
    if let Some(mbx) = st.mailboxes.get_mut(mbx_name)
        && let Some(msg) = mbx.messages.iter_mut().find(|m| m.uid == uid)
    {
        for flag in flags_raw.split_whitespace() {
            if action.starts_with('+') {
                msg.flags.insert(flag.to_owned());
            } else if action.starts_with('-') {
                msg.flags.remove(flag);
            }
        }
    }
}

fn uid_matches(uid: u32, spec: &str) -> bool {
    if let Some((start_s, end_s)) = spec.split_once(':') {
        let start = start_s.parse::<u32>().unwrap_or(1);
        let end = if end_s == "*" {
            u32::MAX
        } else {
            end_s.parse::<u32>().unwrap_or(u32::MAX)
        };
        uid >= start && uid <= end
    } else {
        spec.parse::<u32>().is_ok_and(|target| target == uid)
    }
}

fn unquote_first(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('"')
        && let Some((inside, _)) = rest.split_once('"')
    {
        return inside.to_owned();
    }
    trimmed.split_whitespace().next().unwrap_or("").to_owned()
}

fn unquote_pair(raw: &str) -> (String, String) {
    let mut out = Vec::new();
    let mut rest = raw.trim();
    while !rest.is_empty() && out.len() < 2 {
        if let Some(after) = rest.strip_prefix('"')
            && let Some((inside, tail)) = after.split_once('"')
        {
            out.push(inside.to_owned());
            rest = tail.trim();
        } else if let Some((tok, tail)) = rest.split_once(' ') {
            out.push(tok.to_owned());
            rest = tail.trim();
        } else {
            out.push(rest.to_owned());
            break;
        }
    }
    (
        out.first().cloned().unwrap_or_default(),
        out.get(1).cloned().unwrap_or_default(),
    )
}

fn parse_literal_len(line: &str) -> (usize, bool) {
    let Some(start) = line.rfind('{') else {
        return (0, false);
    };
    let Some(end) = line[start..].find('}') else {
        return (0, false);
    };
    let inside = &line[start + 1..start + end];
    if let Some(num) = inside.strip_suffix('+') {
        (num.parse().unwrap_or(0), true)
    } else {
        (inside.parse().unwrap_or(0), false)
    }
}

async fn start_conformance_smtp(sent_counter: Arc<Mutex<usize>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let sent_counter = Arc::clone(&sent_counter);
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);

                let _ = write_half
                    .write_all(b"220 smtp.conformance.test ESMTP\r\n")
                    .await;
                let _ = write_half.flush().await;

                let mut in_data = false;
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if in_data {
                        if trimmed == "." {
                            in_data = false;
                            *sent_counter.lock().unwrap() += 1;
                            let _ = write_half
                                .write_all(b"250 2.0.0 OK queued as smtp-conf-1\r\n")
                                .await;
                            let _ = write_half.flush().await;
                        }
                        continue;
                    }
                    let upper = trimmed.to_ascii_uppercase();
                    if upper.starts_with("EHLO") {
                        let _ = write_half
                            .write_all(
                                b"250-smtp.conformance.test\r\n250-SIZE 10485760\r\n250 8BITMIME\r\n",
                            )
                            .await;
                    } else if upper.starts_with("MAIL FROM:") {
                        let _ = write_half.write_all(b"250 OK\r\n").await;
                    } else if upper.starts_with("RCPT TO:") {
                        if trimmed.contains("reject@blocked.test") {
                            let _ = write_half
                                .write_all(b"550 5.1.1 Permanent recipient rejection\r\n")
                                .await;
                        } else {
                            let _ = write_half.write_all(b"250 OK\r\n").await;
                        }
                    } else if upper == "DATA" {
                        in_data = true;
                        let _ = write_half
                            .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                            .await;
                    } else if upper == "QUIT" {
                        let _ = write_half.write_all(b"221 Bye\r\n").await;
                        let _ = write_half.flush().await;
                        break;
                    } else {
                        let _ = write_half.write_all(b"250 OK\r\n").await;
                    }
                    let _ = write_half.flush().await;
                }
            });
        }
    });

    port
}

#[tokio::test]
async fn imap_smtp_driver_passes_protocol_neutral_mail_conformance() {
    let raw_mime = b"From: sender@example.org\r\nTo: alice@example.org\r\nSubject: Conformance IMAP Seed\r\nMessage-ID: <imap-seed@example.org>\r\n\r\nHello IMAP Conformance!\r\n".to_vec();

    let imap_state = Arc::new(Mutex::new(ConformanceImapState {
        mailboxes: BTreeMap::from([
            (
                "INBOX".to_owned(),
                ImapMailbox {
                    uid_validity: 1001,
                    next_uid: 11,
                    role_attr: Some("\\Inbox".to_owned()),
                    messages: vec![ImapMsg {
                        uid: 10,
                        flags: BTreeSet::from(["\\Answered".to_owned()]),
                        raw_mime,
                    }],
                },
            ),
            (
                "Sent".to_owned(),
                ImapMailbox {
                    uid_validity: 1002,
                    next_uid: 1,
                    role_attr: Some("\\Sent".to_owned()),
                    messages: Vec::new(),
                },
            ),
            (
                "Drafts".to_owned(),
                ImapMailbox {
                    uid_validity: 1003,
                    next_uid: 1,
                    role_attr: Some("\\Drafts".to_owned()),
                    messages: Vec::new(),
                },
            ),
            (
                "Archive".to_owned(),
                ImapMailbox {
                    uid_validity: 1004,
                    next_uid: 1,
                    role_attr: Some("\\Archive".to_owned()),
                    messages: Vec::new(),
                },
            ),
        ]),
    }));

    let imap_port = start_conformance_imap(Arc::clone(&imap_state)).await;
    let smtp_sent = Arc::new(Mutex::new(0usize));
    let smtp_port = start_conformance_smtp(Arc::clone(&smtp_sent)).await;

    let imap_cfg = ImapEndpointConfig {
        host: "127.0.0.1".to_owned(),
        port: imap_port,
        security: TransportSecurity::Plaintext,
        auth: ImapAuth::Password {
            username: "alice".to_owned(),
            password: "secret".to_owned(),
        },
        shared_mailbox: None,
        delegated_auth_mode: None,
        io_timeout_ms: 5_000,
        quirk_override: None,
    };
    let smtp_cfg = SmtpConfig {
        host: "127.0.0.1".to_owned(),
        port: smtp_port,
        security: TransportSecurity::Plaintext,
        auth: SmtpAuth::None,
        shared_mailbox: None,
        delegated_auth_mode: DelegatedMailboxAuthMode::ExchangeSharedUser,
        ehlo_domain: "corvus.test".to_owned(),
        request_dsn: false,
        io_timeout_ms: 5_000,
    };

    let driver = ImapSmtpMailDriver::with_connector(
        imap_cfg,
        Some(smtp_cfg),
        Arc::new(DirectTcpConnector::new()),
    );
    let ctx = make_ctx();
    let storage = open_test_storage().await;

    let cfg = MailConformanceConfig {
        seeded_message_id: "INBOX/1001:10".to_owned(),
        seeded_message_expected_snippet: "Hello IMAP Conformance!".to_owned(),
        mutation: MessageMutation {
            add_remote_containers: Vec::new(),
            remove_remote_containers: Vec::new(),
            add_keywords: vec![Keyword::Seen, Keyword::Flagged],
            remove_keywords: Vec::new(),
        },
        supports_container_crud: true,
        crud_parent_remote_id: None,
        crud_created_remote_id: Some("ConformanceFolder".to_owned()),
        crud_delete_remote_id: Some("ConformanceFolderRenamed".to_owned()),
        supports_server_search: true,
        search_query: None,
        expected_search_hit: Some("INBOX::1001::10".to_owned()),
        supports_send: true,
        guardrail_storage: Some(storage),
        sender_email: "alice@example.org".to_owned(),
        recipient_email: "bob@example.org".to_owned(),
        rejected_recipient_email: Some("reject@blocked.test".to_owned()),
        supports_cursor_expired_test: false,
        expired_checkpoint: None,
    };

    let report = run_mail_driver_conformance(&driver, &ctx, &cfg).await;
    assert!(report.container_crud_verified);
    assert!(report.draft_roundtrip_verified);
    assert!(report.send_verified);
    assert!(report.rejection_verified);
    assert_eq!(report.search_hits, 1);

    // Verify incremental UID STORE preserved pre-existing `\Answered` flag while adding `\Seen` + `\Flagged`!
    let st = imap_state.lock().unwrap();
    let msg = &st.mailboxes["INBOX"].messages[0];
    assert!(msg.flags.contains("\\Answered"));
    assert!(msg.flags.contains("\\Seen"));
    assert!(msg.flags.contains("\\Flagged"));
    assert!(st.mailboxes["Drafts"].messages.is_empty());
    assert_eq!(st.mailboxes["Sent"].messages.len(), 1);
    assert_eq!(*smtp_sent.lock().unwrap(), 1);
}
