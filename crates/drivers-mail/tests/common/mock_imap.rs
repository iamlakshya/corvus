#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

#[derive(Debug, Clone)]
pub struct MockImapMessage {
    pub uid: u32,
    pub modseq: u64,
    pub flags: Vec<String>,
    pub raw_mime: Vec<u8>,
    pub bodystructure: Option<String>,
    pub parts: BTreeMap<String, Vec<u8>>,
    pub gm_msgid: Option<String>,
    pub gm_thrid: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MockImapMailbox {
    pub name: String,
    pub attributes: Vec<String>,
    pub uid_validity: u32,
    pub next_uid: u32,
    pub highest_modseq: u64,
    pub messages: Vec<MockImapMessage>,
    pub vanished_uids: Vec<u32>,
}

#[derive(Debug)]
pub struct MockImapState {
    pub greeting: String,
    pub capabilities: Vec<String>,
    pub id_response: Option<String>,
    pub inject_starttls_trailing: bool,
    pub mailboxes: BTreeMap<String, MockImapMailbox>,
    pub commands: Vec<String>,
    pub decoded_xoauth2: Vec<String>,
}

impl Default for MockImapState {
    fn default() -> Self {
        let mut mailboxes = BTreeMap::new();
        mailboxes.insert(
            "INBOX".to_owned(),
            MockImapMailbox {
                name: "INBOX".to_owned(),
                attributes: vec!["\\HasNoChildren".to_owned()],
                uid_validity: 1001,
                next_uid: 10,
                highest_modseq: 50,
                messages: Vec::new(),
                vanished_uids: Vec::new(),
            },
        );
        mailboxes.insert(
            "Sent".to_owned(),
            MockImapMailbox {
                name: "Sent".to_owned(),
                attributes: vec!["\\HasNoChildren".to_owned(), "\\Sent".to_owned()],
                uid_validity: 1002,
                next_uid: 1,
                highest_modseq: 1,
                messages: Vec::new(),
                vanished_uids: Vec::new(),
            },
        );
        mailboxes.insert(
            "Drafts".to_owned(),
            MockImapMailbox {
                name: "Drafts".to_owned(),
                attributes: vec!["\\HasNoChildren".to_owned(), "\\Drafts".to_owned()],
                uid_validity: 1003,
                next_uid: 1,
                highest_modseq: 1,
                messages: Vec::new(),
                vanished_uids: Vec::new(),
            },
        );
        mailboxes.insert(
            "Archive".to_owned(),
            MockImapMailbox {
                name: "Archive".to_owned(),
                attributes: vec!["\\HasNoChildren".to_owned(), "\\Archive".to_owned()],
                uid_validity: 1004,
                next_uid: 1,
                highest_modseq: 1,
                messages: Vec::new(),
                vanished_uids: Vec::new(),
            },
        );
        Self {
            greeting: "* OK [CAPABILITY IMAP4rev2 CONDSTORE QRESYNC IDLE MOVE UIDPLUS SPECIAL-USE LIST-STATUS LITERAL- UTF8=ACCEPT SASL-IR AUTH=XOAUTH2 ENABLE ID] Dovecot ready.".to_owned(),
            capabilities: vec![
                "IMAP4rev2",
                "CONDSTORE",
                "QRESYNC",
                "IDLE",
                "MOVE",
                "UIDPLUS",
                "SPECIAL-USE",
                "LIST-STATUS",
                "LITERAL-",
                "UTF8=ACCEPT",
                "SASL-IR",
                "AUTH=XOAUTH2",
                "ENABLE",
                "ID",
            ]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
            id_response: Some("* ID (\"name\" \"Dovecot\" \"vendor\" \"Dovecot\")".to_owned()),
            inject_starttls_trailing: false,
            mailboxes,
            commands: Vec::new(),
            decoded_xoauth2: Vec::new(),
        }
    }
}

pub struct MockImapServer {
    pub port: u16,
    pub state: Arc<Mutex<MockImapState>>,
    pub idle_push_tx: broadcast::Sender<String>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockImapServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockImapServer {
    pub async fn start(initial_state: MockImapState) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(initial_state));
        let (idle_push_tx, _) = broadcast::channel(32);

        let st_clone = Arc::clone(&state);
        let push_clone = idle_push_tx.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st_clone);
                let rx = push_clone.subscribe();
                tokio::spawn(async move {
                    let _ = handle_imap_conn(socket, st, rx).await;
                });
            }
        });

        Self {
            port,
            state,
            idle_push_tx,
            handle,
        }
    }
}

async fn handle_imap_conn(
    socket: tokio::net::TcpStream,
    state: Arc<Mutex<MockImapState>>,
    mut idle_push_rx: broadcast::Receiver<String>,
) -> std::io::Result<()> {
    let (read_half, mut write_half) = socket.into_split();
    let mut reader = BufReader::new(read_half);

    let greeting = state.lock().unwrap().greeting.clone();
    write_half
        .write_all(format!("{greeting}\r\n").as_bytes())
        .await?;
    write_half.flush().await?;

    let mut selected_mbx: Option<String> = None;
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
        state.lock().unwrap().commands.push(trimmed.clone());

        let Some((tag, rest)) = trimmed.split_once(' ') else {
            continue;
        };
        let rest_upper = rest.to_ascii_uppercase();

        if rest_upper == "CAPABILITY" {
            let caps = state.lock().unwrap().capabilities.join(" ");
            write_half
                .write_all(
                    format!("* CAPABILITY {caps}\r\n{tag} OK CAPABILITY completed\r\n").as_bytes(),
                )
                .await?;
            write_half.flush().await?;
        } else if rest_upper == "STARTTLS" {
            let inject = state.lock().unwrap().inject_starttls_trailing;
            if inject {
                write_half
                    .write_all(format!("{tag} OK Begin TLS\r\n* OK INJECTED\r\n").as_bytes())
                    .await?;
                write_half.flush().await?;
                break;
            }
            write_half
                .write_all(format!("{tag} OK Begin TLS\r\n").as_bytes())
                .await?;
            write_half.flush().await?;
        } else if rest_upper.starts_with("ID ") {
            let id_resp_opt = state.lock().unwrap().id_response.clone();
            if let Some(id_resp) = id_resp_opt {
                write_half
                    .write_all(format!("{id_resp}\r\n").as_bytes())
                    .await?;
            }
            write_half
                .write_all(format!("{tag} OK ID completed\r\n").as_bytes())
                .await?;
            write_half.flush().await?;
        } else if rest_upper.starts_with("LOGIN ") {
            write_half
                .write_all(format!("{tag} OK LOGIN completed\r\n").as_bytes())
                .await?;
            write_half.flush().await?;
        } else if rest_upper.starts_with("AUTHENTICATE XOAUTH2") {
            let b64 = if let Some(inline) = rest.strip_prefix("AUTHENTICATE XOAUTH2 ") {
                inline.trim().to_owned()
            } else {
                write_half.write_all(b"+ \r\n").await?;
                write_half.flush().await?;
                let mut cont = String::new();
                let _ = reader.read_line(&mut cont).await?;
                cont.trim().to_owned()
            };
            if let Ok(decoded) = BASE64_STANDARD.decode(&b64) {
                state
                    .lock()
                    .unwrap()
                    .decoded_xoauth2
                    .push(String::from_utf8_lossy(&decoded).into_owned());
            }
            write_half
                .write_all(format!("{tag} OK AUTHENTICATE completed\r\n").as_bytes())
                .await?;
            write_half.flush().await?;
        } else if rest_upper.starts_with("ENABLE ") {
            let enabled = &rest["ENABLE ".len()..];
            write_half
                .write_all(
                    format!("* ENABLED {enabled}\r\n{tag} OK ENABLE completed\r\n").as_bytes(),
                )
                .await?;
            write_half.flush().await?;
        } else if rest_upper.starts_with("LIST ") {
            let include_status = rest_upper.contains("STATUS");
            let list_data: Vec<(String, Vec<String>, usize, usize)> = {
                let st = state.lock().unwrap();
                st.mailboxes
                    .values()
                    .map(|m| {
                        let unseen = m
                            .messages
                            .iter()
                            .filter(|msg| {
                                !msg.flags.iter().any(|f| f.eq_ignore_ascii_case("\\Seen"))
                            })
                            .count();
                        (
                            m.name.clone(),
                            m.attributes.clone(),
                            m.messages.len(),
                            unseen,
                        )
                    })
                    .collect()
            };
            for (name, attrs, total, unseen) in list_data {
                write_half
                    .write_all(
                        format!("* LIST ({}) \"/\" \"{name}\"\r\n", attrs.join(" ")).as_bytes(),
                    )
                    .await?;
                if include_status {
                    write_half
                        .write_all(
                            format!("* STATUS \"{name}\" (MESSAGES {total} UNSEEN {unseen})\r\n")
                                .as_bytes(),
                        )
                        .await?;
                }
            }
            write_half
                .write_all(format!("{tag} OK LIST completed\r\n").as_bytes())
                .await?;
            write_half.flush().await?;
        } else if rest_upper.starts_with("CREATE ") {
            let name = extract_first_quoted(&rest["CREATE ".len()..]);
            state.lock().unwrap().mailboxes.insert(
                name.clone(),
                MockImapMailbox {
                    name,
                    attributes: vec!["\\HasNoChildren".to_owned()],
                    uid_validity: 2000,
                    next_uid: 1,
                    highest_modseq: 1,
                    messages: Vec::new(),
                    vanished_uids: Vec::new(),
                },
            );
            write_half
                .write_all(format!("{tag} OK CREATE completed\r\n").as_bytes())
                .await?;
            write_half.flush().await?;
        } else if rest_upper.starts_with("RENAME ") {
            let args = extract_all_quoted(&rest["RENAME ".len()..]);
            if args.len() >= 2 {
                let mut st = state.lock().unwrap();
                if let Some(mut mbx) = st.mailboxes.remove(&args[0]) {
                    mbx.name = args[1].clone();
                    st.mailboxes.insert(args[1].clone(), mbx);
                }
            }
            write_half
                .write_all(format!("{tag} OK RENAME completed\r\n").as_bytes())
                .await?;
            write_half.flush().await?;
        } else if rest_upper.starts_with("DELETE ") {
            let name = extract_first_quoted(&rest["DELETE ".len()..]);
            state.lock().unwrap().mailboxes.remove(&name);
            write_half
                .write_all(format!("{tag} OK DELETE completed\r\n").as_bytes())
                .await?;
            write_half.flush().await?;
        } else if rest_upper.starts_with("SELECT ") {
            let mbx_name = extract_first_quoted(&rest["SELECT ".len()..]);
            let has_qresync = rest_upper.contains("QRESYNC");
            let mbx_opt = state.lock().unwrap().mailboxes.get(&mbx_name).cloned();
            if let Some(mbx) = mbx_opt {
                selected_mbx = Some(mbx_name);
                let mut resp = format!(
                    "* {} EXISTS\r\n\
                     * OK [UIDVALIDITY {}]\r\n\
                     * OK [UIDNEXT {}]\r\n\
                     * OK [HIGHESTMODSEQ {}]\r\n",
                    mbx.messages.len(),
                    mbx.uid_validity,
                    mbx.next_uid,
                    mbx.highest_modseq
                );
                if has_qresync && !mbx.vanished_uids.is_empty() {
                    let uids: Vec<String> = mbx.vanished_uids.iter().map(u32::to_string).collect();
                    resp.push_str(&format!("* VANISHED (EARLIER) {}\r\n", uids.join(",")));
                }
                resp.push_str(&format!("{tag} OK [READ-WRITE] SELECT completed\r\n"));
                write_half.write_all(resp.as_bytes()).await?;
            } else {
                write_half
                    .write_all(
                        format!("{tag} NO [NONEXISTENT] Mailbox does not exist\r\n").as_bytes(),
                    )
                    .await?;
            }
            write_half.flush().await?;
        } else if rest_upper.starts_with("UID FETCH ") {
            handle_uid_fetch(
                tag,
                &rest["UID FETCH ".len()..],
                &selected_mbx,
                &state,
                &mut write_half,
            )
            .await?;
        } else if rest_upper.starts_with("UID STORE ") {
            handle_uid_store(
                tag,
                &rest["UID STORE ".len()..],
                &selected_mbx,
                &state,
                &mut write_half,
            )
            .await?;
        } else if rest_upper.starts_with("UID MOVE ") {
            handle_uid_move_or_copy(
                tag,
                &rest["UID MOVE ".len()..],
                &selected_mbx,
                true,
                &state,
                &mut write_half,
            )
            .await?;
        } else if rest_upper.starts_with("UID COPY ") {
            handle_uid_move_or_copy(
                tag,
                &rest["UID COPY ".len()..],
                &selected_mbx,
                false,
                &state,
                &mut write_half,
            )
            .await?;
        } else if rest_upper.starts_with("UID EXPUNGE ") || rest_upper == "EXPUNGE" {
            if let Some(ref mbx_name) = selected_mbx {
                let mut st = state.lock().unwrap();
                if let Some(mbx) = st.mailboxes.get_mut(mbx_name) {
                    mbx.messages
                        .retain(|m| !m.flags.iter().any(|f| f.eq_ignore_ascii_case("\\Deleted")));
                }
            }
            write_half
                .write_all(format!("{tag} OK EXPUNGE completed\r\n").as_bytes())
                .await?;
            write_half.flush().await?;
        } else if rest_upper.starts_with("APPEND ") {
            handle_append(
                tag,
                &rest["APPEND ".len()..],
                &mut reader,
                &state,
                &mut write_half,
            )
            .await?;
        } else if rest_upper.starts_with("UID SEARCH ") {
            let uids: Vec<String> = {
                let st = state.lock().unwrap();
                selected_mbx
                    .as_ref()
                    .and_then(|name| st.mailboxes.get(name))
                    .map(|mbx| mbx.messages.iter().map(|m| m.uid.to_string()).collect())
                    .unwrap_or_default()
            };
            write_half
                .write_all(
                    format!(
                        "* SEARCH {}\r\n{tag} OK UID SEARCH completed\r\n",
                        uids.join(" ")
                    )
                    .as_bytes(),
                )
                .await?;
            write_half.flush().await?;
        } else if rest_upper == "IDLE" {
            write_half.write_all(b"+ idling\r\n").await?;
            write_half.flush().await?;
            let mut done_line = String::new();
            loop {
                tokio::select! {
                    push = idle_push_rx.recv() => {
                        if let Ok(msg) = push {
                            write_half.write_all(format!("{msg}\r\n").as_bytes()).await?;
                            write_half.flush().await?;
                        }
                    }
                    read_res = reader.read_line(&mut done_line) => {
                        let read_n = read_res?;
                        if read_n == 0 {
                            return Ok(());
                        }
                        if done_line.trim().eq_ignore_ascii_case("DONE") {
                            write_half.write_all(format!("{tag} OK IDLE terminated\r\n").as_bytes()).await?;
                            write_half.flush().await?;
                            break;
                        }
                        done_line.clear();
                    }
                }
            }
        } else if rest_upper == "LOGOUT" {
            write_half
                .write_all(format!("* BYE logging out\r\n{tag} OK LOGOUT completed\r\n").as_bytes())
                .await?;
            write_half.flush().await?;
            break;
        } else {
            write_half
                .write_all(format!("{tag} OK ignored\r\n").as_bytes())
                .await?;
            write_half.flush().await?;
        }
    }

    Ok(())
}

async fn handle_uid_fetch(
    tag: &str,
    args: &str,
    selected_mbx: &Option<String>,
    state: &Arc<Mutex<MockImapState>>,
    write_half: &mut tokio::net::tcp::OwnedWriteHalf,
) -> std::io::Result<()> {
    let mut parts = args.splitn(2, ' ');
    let uid_spec = parts.next().unwrap_or("1:*");
    let items_spec = parts.next().unwrap_or("");
    let items_upper = items_spec.to_ascii_uppercase();

    let changed_since: Option<u64> = items_upper.find("CHANGEDSINCE ").and_then(|idx| {
        items_upper[idx + "CHANGEDSINCE ".len()..]
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|s| s.parse().ok())
    });

    let messages = {
        let st = state.lock().unwrap();
        selected_mbx
            .as_ref()
            .and_then(|n| st.mailboxes.get(n))
            .map(|m| m.messages.clone())
            .unwrap_or_default()
    };

    for (idx, msg) in messages.iter().enumerate() {
        if !uid_matches(msg.uid, uid_spec) {
            continue;
        }
        if let Some(cs) = changed_since
            && msg.modseq <= cs
        {
            continue;
        }
        let seq = idx + 1;
        let mut head = format!(
            "* {seq} FETCH (UID {} FLAGS ({}) MODSEQ ({})",
            msg.uid,
            msg.flags.join(" "),
            msg.modseq
        );
        if items_upper.contains("X-GM-MSGID")
            && let Some(ref gm) = msg.gm_msgid
        {
            head.push_str(&format!(" X-GM-MSGID {gm}"));
        }
        if items_upper.contains("X-GM-THRID")
            && let Some(ref gt) = msg.gm_thrid
        {
            head.push_str(&format!(" X-GM-THRID {gt}"));
        }
        if items_upper.contains("BODYSTRUCTURE")
            && let Some(ref bs) = msg.bodystructure
        {
            head.push_str(&format!(" BODYSTRUCTURE {bs}"));
        }

        // Handle BODY.PEEK[...] literal items
        let requested_sections = extract_body_peek_sections(items_spec);
        if requested_sections.is_empty() {
            head.push_str(")\r\n");
            write_half.write_all(head.as_bytes()).await?;
        } else {
            write_half.write_all(head.as_bytes()).await?;
            for sec in requested_sections {
                let bytes = if sec.is_empty() {
                    msg.raw_mime.clone()
                } else {
                    msg.parts
                        .get(&sec.to_ascii_uppercase())
                        .cloned()
                        .unwrap_or_else(|| msg.raw_mime.clone())
                };
                write_half
                    .write_all(format!(" BODY[{sec}] {{{}}}\r\n", bytes.len()).as_bytes())
                    .await?;
                write_half.write_all(&bytes).await?;
            }
            write_half.write_all(b")\r\n").await?;
        }
    }

    write_half
        .write_all(format!("{tag} OK UID FETCH completed\r\n").as_bytes())
        .await?;
    write_half.flush().await?;
    Ok(())
}

async fn handle_uid_store(
    tag: &str,
    args: &str,
    selected_mbx: &Option<String>,
    state: &Arc<Mutex<MockImapState>>,
    write_half: &mut tokio::net::tcp::OwnedWriteHalf,
) -> std::io::Result<()> {
    let uid_spec = args.split_ascii_whitespace().next().unwrap_or("");
    let is_add = args.contains('+');
    let is_rem = args.contains('-');
    let flags: Vec<String> = args
        .find('(')
        .and_then(|s| args[s + 1..].find(')').map(|e| &args[s + 1..s + 1 + e]))
        .map(|inner| {
            inner
                .split_ascii_whitespace()
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    if let Some(mbx_name) = selected_mbx {
        let mut st = state.lock().unwrap();
        if let Some(mbx) = st.mailboxes.get_mut(mbx_name) {
            for msg in &mut mbx.messages {
                if uid_matches(msg.uid, uid_spec) {
                    if is_add {
                        for f in &flags {
                            if !msg.flags.contains(f) {
                                msg.flags.push(f.clone());
                            }
                        }
                    } else if is_rem {
                        msg.flags.retain(|f| !flags.contains(f));
                    }
                    mbx.highest_modseq += 1;
                    msg.modseq = mbx.highest_modseq;
                }
            }
        }
    }
    write_half
        .write_all(format!("{tag} OK UID STORE completed\r\n").as_bytes())
        .await?;
    write_half.flush().await?;
    Ok(())
}

async fn handle_uid_move_or_copy(
    tag: &str,
    args: &str,
    selected_mbx: &Option<String>,
    remove_source: bool,
    state: &Arc<Mutex<MockImapState>>,
    write_half: &mut tokio::net::tcp::OwnedWriteHalf,
) -> std::io::Result<()> {
    let uid_spec = args.split_ascii_whitespace().next().unwrap_or("");
    let dest = extract_first_quoted(args);
    let mut copyuid_info: Option<(u32, u32)> = None;

    if let Some(src_name) = selected_mbx {
        let mut st = state.lock().unwrap();
        let mut moved = Vec::new();
        if let Some(src) = st.mailboxes.get_mut(src_name) {
            for m in &src.messages {
                if uid_matches(m.uid, uid_spec) {
                    moved.push(m.clone());
                }
            }
            if remove_source {
                src.messages.retain(|m| !uid_matches(m.uid, uid_spec));
            }
        }
        if let Some(dst) = st.mailboxes.get_mut(&dest) {
            for mut m in moved {
                let new_uid = dst.next_uid;
                dst.next_uid += 1;
                m.uid = new_uid;
                dst.messages.push(m);
                copyuid_info = Some((dst.uid_validity, new_uid));
            }
        }
    }

    let resp = match copyuid_info {
        Some((uv, new_uid)) => {
            format!("{tag} OK [COPYUID {uv} {uid_spec} {new_uid}] completed\r\n")
        }
        None => format!("{tag} OK completed\r\n"),
    };
    write_half.write_all(resp.as_bytes()).await?;
    write_half.flush().await?;
    Ok(())
}

async fn handle_append(
    tag: &str,
    args: &str,
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    state: &Arc<Mutex<MockImapState>>,
    write_half: &mut tokio::net::tcp::OwnedWriteHalf,
) -> std::io::Result<()> {
    let mbx_name = extract_first_quoted(args);
    let flags: Vec<String> = args
        .find('(')
        .and_then(|s| args[s + 1..].find(')').map(|e| &args[s + 1..s + 1 + e]))
        .map(|inner| {
            inner
                .split_ascii_whitespace()
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let non_sync = args.ends_with("+}");
    let lit_len: usize = args
        .rfind('{')
        .map(|open| {
            let inner = &args[open + 1..args.len().saturating_sub(1)];
            inner.trim_end_matches('+').parse().unwrap_or(0)
        })
        .unwrap_or(0);

    if !non_sync {
        write_half
            .write_all(b"+ Ready for literal data\r\n")
            .await?;
        write_half.flush().await?;
    }

    let mut body = vec![0u8; lit_len];
    reader.read_exact(&mut body).await?;
    let mut crlf = String::new();
    let _ = reader.read_line(&mut crlf).await?;

    let (uv, uid) = {
        let mut st = state.lock().unwrap();
        let mbx = st
            .mailboxes
            .entry(mbx_name.clone())
            .or_insert_with(|| MockImapMailbox {
                name: mbx_name,
                attributes: Vec::new(),
                uid_validity: 3000,
                next_uid: 1,
                highest_modseq: 1,
                messages: Vec::new(),
                vanished_uids: Vec::new(),
            });
        let assigned_uid = mbx.next_uid;
        mbx.next_uid += 1;
        mbx.highest_modseq += 1;
        mbx.messages.push(MockImapMessage {
            uid: assigned_uid,
            modseq: mbx.highest_modseq,
            flags,
            raw_mime: body,
            bodystructure: None,
            parts: BTreeMap::new(),
            gm_msgid: None,
            gm_thrid: None,
        });
        (mbx.uid_validity, assigned_uid)
    };

    write_half
        .write_all(format!("{tag} OK [APPENDUID {uv} {uid}] APPEND completed\r\n").as_bytes())
        .await?;
    write_half.flush().await?;
    Ok(())
}

fn extract_first_quoted(input: &str) -> String {
    extract_all_quoted(input)
        .into_iter()
        .next()
        .unwrap_or_default()
}

fn extract_all_quoted(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = input.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            let mut s = String::new();
            for inner in chars.by_ref() {
                if inner == '"' {
                    break;
                }
                s.push(inner);
            }
            out.push(s);
        }
    }
    out
}

fn extract_body_peek_sections(items: &str) -> Vec<String> {
    let mut out = Vec::new();
    let upper = items.to_ascii_uppercase();
    let mut pos = 0usize;
    while let Some(rel) = upper[pos..].find("BODY.PEEK[") {
        let start = pos + rel + "BODY.PEEK[".len();
        if let Some(close) = items[start..].find(']') {
            out.push(items[start..start + close].to_owned());
            pos = start + close + 1;
        } else {
            break;
        }
    }
    out
}

fn uid_matches(uid: u32, spec: &str) -> bool {
    if spec == "*" {
        return true;
    }
    if let Some((a, b)) = spec.split_once(':') {
        let lo = a.parse::<u32>().unwrap_or(1);
        let hi = if b == "*" {
            u32::MAX
        } else {
            b.parse::<u32>().unwrap_or(u32::MAX)
        };
        return uid >= lo && uid <= hi;
    }
    spec.split(',')
        .filter_map(|s| s.parse::<u32>().ok())
        .any(|target| target == uid)
}
