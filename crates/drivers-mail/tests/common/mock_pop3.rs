#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
pub struct MockPop3Message {
    pub uidl: String,
    pub raw_mime: String,
}

#[derive(Debug, Default)]
pub struct MockPop3State {
    pub messages: Vec<MockPop3Message>,
    pub inject_stls_trailing: bool,
    pub dele_commands_seen: Vec<u32>,
    pub quit_commands_seen: usize,
    pub deleted_uidls_committed: Vec<String>,
    pub top_commands_seen: Vec<String>,
    pub decoded_xoauth2: Vec<String>,
}

pub struct MockPop3Server {
    pub port: u16,
    pub state: Arc<Mutex<MockPop3State>>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockPop3Server {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockPop3Server {
    pub async fn start(messages: Vec<MockPop3Message>, inject_stls_trailing: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(MockPop3State {
            messages,
            inject_stls_trailing,
            ..MockPop3State::default()
        }));

        let server_state = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&server_state);
                tokio::spawn(async move {
                    let _ = handle_pop3_conn(socket, st).await;
                });
            }
        });

        Self {
            port,
            state,
            handle,
        }
    }
}

async fn handle_pop3_conn(
    socket: tokio::net::TcpStream,
    state: Arc<Mutex<MockPop3State>>,
) -> std::io::Result<()> {
    let (read_half, mut write_half) = socket.into_split();
    let mut reader = BufReader::new(read_half);

    write_half
        .write_all(b"+OK Corvus Mock POP3 ready\r\n")
        .await?;
    write_half.flush().await?;

    let mut pending_deletes: Vec<usize> = Vec::new();
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            // Connection dropped without QUIT -> RFC 1939 rolls back any pending DELEs!
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let upper = trimmed.to_ascii_uppercase();

        if upper == "STLS" {
            let inject = state.lock().unwrap().inject_stls_trailing;
            if inject {
                write_half
                    .write_all(b"+OK Begin TLS negotiation\r\n+OK INJECTED\r\n")
                    .await?;
                write_half.flush().await?;
                break;
            }
            write_half
                .write_all(b"+OK Begin TLS negotiation\r\n")
                .await?;
            write_half.flush().await?;
        } else if upper.starts_with("USER ") || upper.starts_with("PASS ") {
            write_half.write_all(b"+OK\r\n").await?;
            write_half.flush().await?;
        } else if upper.starts_with("AUTH XOAUTH2 ") {
            let b64 = trimmed["AUTH XOAUTH2 ".len()..].trim();
            if let Ok(raw) = BASE64_STANDARD.decode(b64) {
                state
                    .lock()
                    .unwrap()
                    .decoded_xoauth2
                    .push(String::from_utf8_lossy(&raw).into_owned());
            }
            write_half.write_all(b"+OK XOAUTH2 accepted\r\n").await?;
            write_half.flush().await?;
        } else if upper == "STAT" {
            let (count, octets) = {
                let st = state.lock().unwrap();
                let octets: usize = st.messages.iter().map(|m| m.raw_mime.len()).sum();
                (st.messages.len(), octets)
            };
            write_half
                .write_all(format!("+OK {count} {octets}\r\n").as_bytes())
                .await?;
            write_half.flush().await?;
        } else if upper == "UIDL" {
            let list: Vec<(usize, String)> = {
                let st = state.lock().unwrap();
                st.messages
                    .iter()
                    .enumerate()
                    .map(|(i, m)| (i + 1, m.uidl.clone()))
                    .collect()
            };
            write_half.write_all(b"+OK\r\n").await?;
            for (num, uidl) in list {
                write_half
                    .write_all(format!("{num} {uidl}\r\n").as_bytes())
                    .await?;
            }
            write_half.write_all(b".\r\n").await?;
            write_half.flush().await?;
        } else if upper.starts_with("RETR ") {
            let num: usize = trimmed[5..].trim().parse().unwrap_or(0);
            let msg = {
                let st = state.lock().unwrap();
                num.checked_sub(1).and_then(|i| st.messages.get(i).cloned())
            };
            if let Some(m) = msg {
                write_half.write_all(b"+OK message follows\r\n").await?;
                for l in m.raw_mime.lines() {
                    let stuffed = if l.starts_with('.') {
                        format!(".{l}\r\n")
                    } else {
                        format!("{l}\r\n")
                    };
                    write_half.write_all(stuffed.as_bytes()).await?;
                }
                write_half.write_all(b".\r\n").await?;
            } else {
                write_half.write_all(b"-ERR no such message\r\n").await?;
            }
            write_half.flush().await?;
        } else if upper.starts_with("TOP ") {
            state
                .lock()
                .unwrap()
                .top_commands_seen
                .push(trimmed.to_owned());
            let mut parts = trimmed[4..].split_ascii_whitespace();
            let num: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let lines_limit: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let msg = {
                let st = state.lock().unwrap();
                num.checked_sub(1).and_then(|i| st.messages.get(i).cloned())
            };
            if let Some(m) = msg {
                write_half.write_all(b"+OK top follows\r\n").await?;
                let mut in_body = false;
                let mut body_lines = 0usize;
                for l in m.raw_mime.lines() {
                    if !in_body {
                        write_half.write_all(format!("{l}\r\n").as_bytes()).await?;
                        if l.is_empty() {
                            in_body = true;
                        }
                    } else if body_lines < lines_limit {
                        write_half.write_all(format!("{l}\r\n").as_bytes()).await?;
                        body_lines += 1;
                    }
                }
                write_half.write_all(b".\r\n").await?;
            } else {
                write_half.write_all(b"-ERR no such message\r\n").await?;
            }
            write_half.flush().await?;
        } else if upper.starts_with("DELE ") {
            let num: u32 = trimmed[5..].trim().parse().unwrap_or(0);
            state.lock().unwrap().dele_commands_seen.push(num);
            if let Some(idx) = (num as usize).checked_sub(1) {
                pending_deletes.push(idx);
                write_half.write_all(b"+OK marked for deletion\r\n").await?;
            } else {
                write_half.write_all(b"-ERR invalid message\r\n").await?;
            }
            write_half.flush().await?;
        } else if upper == "QUIT" {
            {
                let mut st = state.lock().unwrap();
                st.quit_commands_seen += 1;
                pending_deletes.sort_unstable();
                pending_deletes.dedup();
                for idx in pending_deletes.into_iter().rev() {
                    if idx < st.messages.len() {
                        let removed = st.messages.remove(idx);
                        st.deleted_uidls_committed.push(removed.uidl);
                    }
                }
            }
            write_half.write_all(b"+OK bye\r\n").await?;
            write_half.flush().await?;
            break;
        } else {
            write_half.write_all(b"-ERR unknown command\r\n").await?;
            write_half.flush().await?;
        }
    }

    Ok(())
}
