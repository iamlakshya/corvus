#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpFaultMode {
    None,
    /// Closes TCP socket midway through DATA before receiving terminating `.\r\n`.
    DropMidData,
    /// Receives full DATA including terminating `.\r\n`, then drops TCP before sending `250`.
    DropAfterDot,
    /// Receives full DATA including `.\r\n`, then replies with permanent error code (e.g. 550).
    RejectAfterDot(u16),
    /// Coalesces injected plaintext bytes right after `220 Ready to start TLS` (CVE-2021-3618).
    InjectStarttlsTrailing,
}

#[derive(Debug, Default)]
pub struct MockSmtpState {
    pub ehlo_extensions: Vec<String>,
    pub fault_mode: Option<SmtpFaultMode>,
    pub mail_from: Vec<String>,
    pub rcpt_to: Vec<String>,
    pub received_bodies: Vec<String>,
    pub decoded_auth_payloads: Vec<String>,
    pub commands: Vec<String>,
}

pub struct MockSmtpServer {
    pub port: u16,
    pub state: Arc<Mutex<MockSmtpState>>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockSmtpServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockSmtpServer {
    pub async fn start(extensions: Vec<String>, fault_mode: SmtpFaultMode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(MockSmtpState {
            ehlo_extensions: extensions,
            fault_mode: Some(fault_mode),
            ..MockSmtpState::default()
        }));

        let server_state = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&server_state);
                tokio::spawn(async move {
                    let _ = handle_smtp_conn(socket, st).await;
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

async fn handle_smtp_conn(
    socket: tokio::net::TcpStream,
    state: Arc<Mutex<MockSmtpState>>,
) -> std::io::Result<()> {
    let (read_half, mut write_half) = socket.into_split();
    let mut reader = BufReader::new(read_half);

    write_half
        .write_all(b"220 mock.smtp.local ESMTP CorvusMock\r\n")
        .await?;
    write_half.flush().await?;

    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
        let upper = trimmed.to_ascii_uppercase();
        state.lock().unwrap().commands.push(trimmed.clone());

        if upper.starts_with("EHLO ") || upper.starts_with("HELO ") {
            let exts = state.lock().unwrap().ehlo_extensions.clone();
            if exts.is_empty() {
                write_half.write_all(b"250 mock.smtp.local\r\n").await?;
            } else {
                write_half.write_all(b"250-mock.smtp.local\r\n").await?;
                for (i, ext) in exts.iter().enumerate() {
                    let sep = if i + 1 == exts.len() { ' ' } else { '-' };
                    write_half
                        .write_all(format!("250{sep}{ext}\r\n").as_bytes())
                        .await?;
                }
            }
            write_half.flush().await?;
        } else if upper == "STARTTLS" {
            let fault = state.lock().unwrap().fault_mode;
            if fault == Some(SmtpFaultMode::InjectStarttlsTrailing) {
                // Coalesce injected plaintext command in same write!
                write_half
                    .write_all(b"220 Ready to start TLS\r\n250 INJECTED PLAINTEXT\r\n")
                    .await?;
                write_half.flush().await?;
                break;
            }
            write_half.write_all(b"220 Ready to start TLS\r\n").await?;
            write_half.flush().await?;
        } else if upper.starts_with("AUTH PLAIN ") {
            let b64 = trimmed["AUTH PLAIN ".len()..].trim();
            if let Ok(decoded) = BASE64_STANDARD.decode(b64) {
                state
                    .lock()
                    .unwrap()
                    .decoded_auth_payloads
                    .push(String::from_utf8_lossy(&decoded).into_owned());
            }
            write_half
                .write_all(b"235 2.7.0 Authentication successful\r\n")
                .await?;
            write_half.flush().await?;
        } else if upper == "AUTH LOGIN" {
            write_half.write_all(b"334 VXNlcm5hbWU6\r\n").await?;
            write_half.flush().await?;
            let mut u = String::new();
            let _ = reader.read_line(&mut u).await?;
            write_half.write_all(b"334 UGFzc3dvcmQ6\r\n").await?;
            write_half.flush().await?;
            let mut p = String::new();
            let _ = reader.read_line(&mut p).await?;
            let dec_u = BASE64_STANDARD
                .decode(u.trim())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            state
                .lock()
                .unwrap()
                .decoded_auth_payloads
                .push(format!("LOGIN:{dec_u}"));
            write_half
                .write_all(b"235 2.7.0 Authentication successful\r\n")
                .await?;
            write_half.flush().await?;
        } else if upper.starts_with("AUTH XOAUTH2 ") {
            let b64 = trimmed["AUTH XOAUTH2 ".len()..].trim();
            if let Ok(decoded) = BASE64_STANDARD.decode(b64) {
                state
                    .lock()
                    .unwrap()
                    .decoded_auth_payloads
                    .push(String::from_utf8_lossy(&decoded).into_owned());
            }
            write_half
                .write_all(b"235 2.7.0 Authentication successful\r\n")
                .await?;
            write_half.flush().await?;
        } else if upper.starts_with("MAIL FROM:") {
            state.lock().unwrap().mail_from.push(trimmed);
            write_half.write_all(b"250 2.1.0 Ok\r\n").await?;
            write_half.flush().await?;
        } else if upper.starts_with("RCPT TO:") {
            state.lock().unwrap().rcpt_to.push(trimmed);
            write_half.write_all(b"250 2.1.5 Ok\r\n").await?;
            write_half.flush().await?;
        } else if upper == "DATA" {
            write_half
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await?;
            write_half.flush().await?;

            let fault = state.lock().unwrap().fault_mode;
            if fault == Some(SmtpFaultMode::DropMidData) {
                // Read just one line then immediately slam socket shut BEFORE receiving `.`!
                let mut first = String::new();
                let _ = reader.read_line(&mut first).await;
                drop(write_half);
                return Ok(());
            }

            let mut body = String::new();
            let mut data_line = String::new();
            loop {
                data_line.clear();
                let m = reader.read_line(&mut data_line).await?;
                if m == 0 {
                    return Ok(());
                }
                if data_line == ".\r\n" || data_line == ".\n" {
                    break;
                }
                body.push_str(&data_line);
            }
            state.lock().unwrap().received_bodies.push(body);

            match fault {
                Some(SmtpFaultMode::DropAfterDot) => {
                    // Simulate crash right after server accepted `.` before sending `250`!
                    drop(write_half);
                    return Ok(());
                }
                Some(SmtpFaultMode::RejectAfterDot(code)) => {
                    write_half
                        .write_all(format!("{code} 5.7.1 Rejected by policy\r\n").as_bytes())
                        .await?;
                    write_half.flush().await?;
                }
                _ => {
                    write_half
                        .write_all(b"250 2.0.0 Ok: queued as QUEUE98765\r\n")
                        .await?;
                    write_half.flush().await?;
                }
            }
        } else if upper == "NOOP" {
            write_half.write_all(b"250 Ok\r\n").await?;
            write_half.flush().await?;
        } else if upper == "QUIT" {
            write_half.write_all(b"221 2.0.0 Bye\r\n").await?;
            write_half.flush().await?;
            break;
        } else {
            write_half.write_all(b"500 Unknown command\r\n").await?;
            write_half.flush().await?;
        }
    }
    Ok(())
}
