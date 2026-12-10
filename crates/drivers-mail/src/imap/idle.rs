//! RFC 2177 IMAP `IDLE` push-wakeup loop with 14-minute re-IDLE renewal.
//!
//! Renews `IDLE` every 14 minutes (`DEFAULT_IDLE_RENEWAL_SECS = 840`) — well inside
//! the 29-minute RFC 2177 ceiling and typical 15-minute NAT/firewall idle timeouts —
//! while forwarding unsolicited `* <n> EXISTS`, `* <n> EXPUNGE`, and `* <n> FETCH`
//! wakeups immediately to the sync supervisor.

use std::time::Duration;

use engine::{DriverCtx, DriverError, DriverResult};
use tokio::sync::mpsc;
use tokio::time::sleep;

use crate::imap::parse::strip_prefix_ci;
use crate::imap::protocol::ImapSession;
use crate::transport::DEFAULT_MAX_LINE_BYTES;

/// Default RFC 2177 `IDLE` renewal interval (14 minutes = 840 seconds).
pub const DEFAULT_IDLE_RENEWAL_SECS: u64 = 14 * 60;

/// Maximum untagged lines tolerated while waiting for `+ idling` continuation.
const MAX_IDLE_PRE_CONTINUATION_LINES: usize = 1024;

/// Push-wakeup events emitted by [`ImapIdleLoop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdleEvent {
    /// Mailbox message count changed (`* <n> EXISTS`).
    Exists(u32),
    /// Message sequence number was expunged (`* <n> EXPUNGE`).
    Expunge(u32),
    /// Unsolicited flag/metadata update (`* <seq> FETCH ...`).
    FetchUpdate { seq: u32 },
    /// Periodic `DONE` -> `IDLE` keepalive renewal completed cleanly.
    Renewed,
    /// Server gracefully terminated the connection with `* BYE`.
    ServerBye(String),
}

/// Configuration for [`ImapIdleLoop`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdleConfig {
    /// How long to hold each `IDLE` command before issuing `DONE` and re-entering `IDLE`.
    pub renewal_interval: Duration,
}

impl Default for IdleConfig {
    fn default() -> Self {
        Self {
            renewal_interval: Duration::from_secs(DEFAULT_IDLE_RENEWAL_SECS),
        }
    }
}

/// Runs an RFC 2177 `IDLE` loop on an already-selected [`ImapSession`], pushing
/// wakeups to `events_tx` until `ctx.cancel` is triggered or the peer disconnects.
pub async fn run_idle_loop(
    session: &mut ImapSession,
    ctx: &DriverCtx,
    config: IdleConfig,
    events_tx: mpsc::Sender<IdleEvent>,
) -> DriverResult<()> {
    if !session.quirks.supports_idle {
        return Err(DriverError::NotSupported {
            detail: "IMAP server does not advertise IDLE".to_owned(),
        });
    }

    loop {
        if ctx.cancel.is_cancelled() {
            return Ok(());
        }

        let tag = session.next_tag();
        session
            .stream_mut()
            .write_all_and_flush(format!("{tag} IDLE\r\n").as_bytes())
            .await?;

        // Wait for the `+ idling` continuation line (consuming any queued untagged updates).
        let mut pre_cont_lines = 0usize;
        loop {
            let line = session
                .stream_mut()
                .read_line(DEFAULT_MAX_LINE_BYTES)
                .await?;
            if line.starts_with('+') {
                break;
            }
            if line
                .strip_prefix(&tag)
                .is_some_and(|rest| rest.starts_with(' '))
            {
                return Err(DriverError::Transient {
                    detail: format!("IMAP IDLE rejected before continuation: '{line}'"),
                });
            }
            pre_cont_lines += 1;
            if pre_cont_lines > MAX_IDLE_PRE_CONTINUATION_LINES {
                return Err(DriverError::Transport {
                    detail: "IMAP IDLE exceeded maximum pre-continuation response lines".to_owned(),
                });
            }
            if let Some(ev) = parse_idle_untagged(&line) {
                let is_bye = matches!(ev, IdleEvent::ServerBye(_));
                if events_tx.send(ev).await.is_err() || is_bye {
                    return Ok(());
                }
            }
        }

        // Stay inside IDLE until renewal timer expires, cancellation fires, or server sends BYE.
        let renewal_timer = sleep(config.renewal_interval);
        tokio::pin!(renewal_timer);

        let mut should_exit = false;
        let mut server_closed = false;

        loop {
            tokio::select! {
                () = ctx.cancel.cancelled() => {
                    should_exit = true;
                    break;
                }
                () = &mut renewal_timer => {
                    break;
                }
                line_res = session.stream_mut().read_line_with_timeout(
                    DEFAULT_MAX_LINE_BYTES,
                    config.renewal_interval + Duration::from_secs(5),
                ) => {
                    let line = line_res?;
                    if let Some(ev) = parse_idle_untagged(&line) {
                        let is_bye = matches!(ev, IdleEvent::ServerBye(_));
                        let receiver_closed = events_tx.send(ev).await.is_err();
                        if is_bye {
                            server_closed = true;
                            should_exit = true;
                            break;
                        }
                        if receiver_closed {
                            should_exit = true;
                            break;
                        }
                    }
                }
            }
        }

        if server_closed {
            return Ok(());
        }

        // Terminate current IDLE cycle cleanly via `DONE` and consume its tagged OK.
        session
            .stream_mut()
            .write_all_and_flush(b"DONE\r\n")
            .await?;
        let (trailing, _) = session.read_until_tagged(&tag).await?;
        for line in trailing {
            if let Some(ev) = parse_idle_untagged(&line)
                && events_tx.send(ev).await.is_err()
            {
                return Ok(());
            }
        }

        if should_exit {
            return Ok(());
        }

        if events_tx.send(IdleEvent::Renewed).await.is_err() {
            return Ok(());
        }
    }
}

/// Parses an untagged IMAP line observed during `IDLE` into an [`IdleEvent`].
#[must_use]
pub fn parse_idle_untagged(line: &str) -> Option<IdleEvent> {
    let trimmed = line.trim();
    if let Some(bye) = strip_prefix_ci(trimmed, "* BYE") {
        return Some(IdleEvent::ServerBye(bye.trim().to_owned()));
    }
    let rest = trimmed.strip_prefix("* ")?;
    let mut parts = rest.split_ascii_whitespace();
    let num = parts.next()?.parse::<u32>().ok()?;
    let verb = parts.next()?;
    if verb.eq_ignore_ascii_case("EXISTS") {
        Some(IdleEvent::Exists(num))
    } else if verb.eq_ignore_ascii_case("EXPUNGE") {
        Some(IdleEvent::Expunge(num))
    } else if verb.eq_ignore_ascii_case("FETCH") {
        Some(IdleEvent::FetchUpdate { seq: num })
    } else {
        None
    }
}
