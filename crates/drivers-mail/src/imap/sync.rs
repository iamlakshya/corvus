//! IMAP container role resolution (`SPECIAL-USE` + multilingual fallback),
//! `QRESYNC`/`VANISHED` & UID-watermark incremental sync, and selective `MimePlan` fetching.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use bytes::Bytes;
use core_model::{
    AccountId, Container, ContainerId, ContainerKind, Keyword, StandardContainerRole,
};
use engine::{DriverError, DriverResult, SyncBatch};
use mime_context::mime_plan::{DEFAULT_EAGER_ATTACHMENT_MAX_BYTES, MimePlan};
use serde::{Deserialize, Serialize};

use crate::imap::parse::ImapMailboxInfo;
use crate::imap::protocol::ImapSession;

/// Parsed remote locator for an IMAP message (`<mailbox>::<uidvalidity>::<uid>`
/// or `<mailbox>/<uidvalidity>:<uid>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImapMessageLocator {
    pub mailbox: String,
    pub uid_validity: u32,
    pub uid: u32,
}

impl ImapMessageLocator {
    /// Formats this locator into a canonical `remote_id` string (`<mailbox>::<uidvalidity>::<uid>`).
    #[must_use]
    pub fn to_remote_id(&self) -> String {
        format!("{}::{}::{}", self.mailbox, self.uid_validity, self.uid)
    }

    /// Formats this locator into compact composite form (`<mailbox>/<uidvalidity>:<uid>`).
    #[must_use]
    pub fn to_composite_slash_id(&self) -> String {
        format!("{}/{}:{}", self.mailbox, self.uid_validity, self.uid)
    }

    /// Parses `<mailbox>::<uidvalidity>::<uid>`, `<mailbox>/<uidvalidity>:<uid>`
    /// (splitting from the right so nested mailbox names remain intact), or a bare
    /// numeric UID defaulting to `INBOX`.
    pub fn parse(raw: &str) -> DriverResult<Self> {
        let trimmed = raw.trim();
        if let Some((prefix, uid_str)) = trimmed.rsplit_once("::")
            && let Some((mailbox, uv_str)) = prefix.rsplit_once("::")
        {
            return Self::from_parts(raw, mailbox, uv_str, uid_str);
        }

        if let Some((prefix, uid_str)) = trimmed.rsplit_once(':')
            && let Some((mailbox, uv_str)) = prefix.rsplit_once('/')
        {
            return Self::from_parts(raw, mailbox, uv_str, uid_str);
        }

        if let Ok(uid) = trimmed.parse::<u32>()
            && uid > 0
        {
            return Ok(Self {
                mailbox: "INBOX".to_owned(),
                uid_validity: 0,
                uid,
            });
        }

        Err(DriverError::InvalidInput {
            detail: format!(
                "invalid IMAP remote_id '{raw}'; expected '<mailbox>::<uidvalidity>::<uid>' or '<mailbox>/<uidvalidity>:<uid>'"
            ),
        })
    }

    fn from_parts(raw: &str, mailbox: &str, uv_str: &str, uid_str: &str) -> DriverResult<Self> {
        if mailbox.is_empty() {
            return Err(DriverError::InvalidInput {
                detail: format!("empty IMAP mailbox in remote_id '{raw}'"),
            });
        }
        let uid_validity = uv_str
            .parse::<u32>()
            .map_err(|_| DriverError::InvalidInput {
                detail: format!("invalid IMAP UIDVALIDITY in remote_id '{raw}'"),
            })?;
        let uid = uid_str
            .parse::<u32>()
            .map_err(|_| DriverError::InvalidInput {
                detail: format!("invalid IMAP UID in remote_id '{raw}'"),
            })?;
        if uid == 0 {
            return Err(DriverError::InvalidInput {
                detail: format!("IMAP UID must be non-zero in remote_id '{raw}'"),
            });
        }
        Ok(Self {
            mailbox: mailbox.to_owned(),
            uid_validity,
            uid,
        })
    }
}

/// Resolves a canonical [`StandardContainerRole`] from RFC 6154 `SPECIAL-USE` attributes,
/// falling back to localized folder names across major mail clients and locales.
#[must_use]
pub fn resolve_container_role(
    attributes: &[String],
    full_path: &str,
) -> Option<StandardContainerRole> {
    for attr in attributes {
        match attr.to_ascii_lowercase().as_str() {
            "\\inbox" => return Some(StandardContainerRole::Inbox),
            "\\sent" => return Some(StandardContainerRole::Sent),
            "\\drafts" => return Some(StandardContainerRole::Drafts),
            "\\trash" => return Some(StandardContainerRole::Trash),
            "\\junk" => return Some(StandardContainerRole::Junk),
            "\\archive" => return Some(StandardContainerRole::Archive),
            "\\flagged" => return Some(StandardContainerRole::Flagged),
            "\\all" => return Some(StandardContainerRole::All),
            "\\important" => return Some(StandardContainerRole::Important),
            _ => {}
        }
    }

    let leaf = full_path
        .rsplit(['/', '.'])
        .next()
        .unwrap_or(full_path)
        .trim()
        .to_ascii_lowercase();

    match leaf.as_str() {
        "inbox"
        | "posteingang"
        | "boîte de réception"
        | "bandeja de entrada"
        | "posta in arrivo"
        | "受信トレイ" => Some(StandardContainerRole::Inbox),

        "sent"
        | "sent items"
        | "sent messages"
        | "sent mail"
        | "gesendet"
        | "gesendete objekte"
        | "gesendete elemente"
        | "envoyés"
        | "éléments envoyés"
        | "messages envoyés"
        | "enviados"
        | "elementos enviados"
        | "posta inviata"
        | "verzonden"
        | "wysłane"
        | "送信済み" => Some(StandardContainerRole::Sent),

        "drafts" | "draft" | "entwürfe" | "brouillons" | "borradores" | "bozze" | "concepten"
        | "wersje robocze" | "下書き" => Some(StandardContainerRole::Drafts),

        "trash"
        | "deleted"
        | "deleted items"
        | "deleted messages"
        | "bin"
        | "papierkorb"
        | "gelöschte elemente"
        | "corbeille"
        | "éléments supprimés"
        | "papelera"
        | "cestino"
        | "prullenbak"
        | "kosz"
        | "ゴミ箱" => Some(StandardContainerRole::Trash),

        "junk"
        | "junk email"
        | "junk e-mail"
        | "spam"
        | "bulk mail"
        | "indésirables"
        | "courrier indésirable"
        | "correo no deseado"
        | "posta indesiderata"
        | "ongewenste e-mail"
        | "迷惑メール" => Some(StandardContainerRole::Junk),

        "archive" | "archives" | "archiv" | "archivio" | "archiwum" | "アーカイブ" => {
            Some(StandardContainerRole::Archive)
        }

        "all mail" | "alle nachrichten" | "tous les messages" | "todos" => {
            Some(StandardContainerRole::All)
        }

        "starred" | "flagged" | "markiert" | "suivis" | "destacados" => {
            Some(StandardContainerRole::Flagged)
        }

        "important" | "wichtig" | "importantes" => Some(StandardContainerRole::Important),
        _ => None,
    }
}

/// Converts a discovered [`ImapMailboxInfo`] into a canonical [`core_model::Container`].
#[must_use]
pub fn mailbox_to_container(account_id: AccountId, info: &ImapMailboxInfo) -> Container {
    let role = resolve_container_role(&info.attributes, &info.name);
    let is_noselect = info
        .attributes
        .iter()
        .any(|a| a.eq_ignore_ascii_case("\\Noselect") || a.eq_ignore_ascii_case("\\NonExistent"));
    let kind = if matches!(role, Some(StandardContainerRole::All)) {
        ContainerKind::Virtual
    } else {
        ContainerKind::Folder
    };
    let display_name = info
        .delimiter
        .as_deref()
        .and_then(|delim| info.name.rsplit(delim).next())
        .unwrap_or(&info.name)
        .to_owned();

    Container {
        id: ContainerId::new_v7(),
        account_id,
        parent_id: None,
        name: display_name,
        full_path: info.name.clone(),
        kind,
        role,
        role_override: None,
        is_exclusive: !matches!(kind, ContainerKind::Virtual),
        is_selectable: !is_noselect,
        sync_enabled: !is_noselect,
        visible: true,
        oldest_first: false,
        color: None,
        total_messages: info.total_messages,
        unread_messages: info.unread_messages,
    }
}

/// Per-mailbox incremental sync cursor persisted inside [`ImapSyncCheckpoint`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MailboxSyncState {
    pub uid_validity: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub highest_modseq: Option<u64>,
    pub last_uid: u32,
    pub known_uids: BTreeSet<u32>,
}

/// Serializable account-level IMAP sync checkpoint stored in `SyncBatch::next_checkpoint`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ImapSyncCheckpoint {
    pub mailboxes: BTreeMap<String, MailboxSyncState>,
}

impl ImapSyncCheckpoint {
    pub fn decode(raw: Option<&str>) -> DriverResult<Self> {
        let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self::default());
        };
        serde_json::from_str(text).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid IMAP sync checkpoint JSON: {err}"),
        })
    }

    pub fn encode(&self) -> DriverResult<String> {
        serde_json::to_string(self).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to serialize IMAP sync checkpoint: {err}"),
        })
    }
}

/// Synced IMAP message snapshot delivered to an [`ImapMessageSink`].
#[derive(Debug, Clone)]
pub struct SyncedImapMessage {
    pub locator: ImapMessageLocator,
    pub modseq: Option<u64>,
    pub gm_msgid: Option<String>,
    pub gm_thrid: Option<String>,
    pub keywords: Vec<Keyword>,
    pub mime_plan: Option<MimePlan>,
    pub sections: BTreeMap<String, Bytes>,
}

/// Pluggable sink receiving newly fetched or modified messages and vanished UIDs during sync.
#[async_trait]
pub trait ImapMessageSink: Send + Sync {
    async fn on_message_synced(&self, msg: SyncedImapMessage) -> DriverResult<()>;
    async fn on_messages_vanished(
        &self,
        mailbox: &str,
        uid_validity: u32,
        uids: &[u32],
    ) -> DriverResult<()>;
}

/// Default no-op sink used when callers only need sync delta counts and checkpoint advancement.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopImapSink;

#[async_trait]
impl ImapMessageSink for NoopImapSink {
    async fn on_message_synced(&self, _msg: SyncedImapMessage) -> DriverResult<()> {
        Ok(())
    }

    async fn on_messages_vanished(
        &self,
        _mailbox: &str,
        _uid_validity: u32,
        _uids: &[u32],
    ) -> DriverResult<()> {
        Ok(())
    }
}

/// Runs incremental delta sync across selectable mailboxes using `QRESYNC`/`VANISHED` when
/// available or UID-watermark reconciliation otherwise, paired with `mime_context::MimePlan`
/// selective `BODYSTRUCTURE` fetching.
pub async fn run_incremental_sync(
    session: &mut ImapSession,
    checkpoint_raw: Option<&str>,
    max_eager_attachment_bytes: u64,
    sink: &dyn ImapMessageSink,
) -> DriverResult<SyncBatch> {
    let mut checkpoint = ImapSyncCheckpoint::decode(checkpoint_raw)?;
    let mailboxes = session.list_mailboxes().await?;
    let eager_cap = if max_eager_attachment_bytes == 0 {
        DEFAULT_EAGER_ATTACHMENT_MAX_BYTES
    } else {
        max_eager_attachment_bytes
    };

    let mut upserted_count = 0usize;
    let mut deleted_count = 0usize;

    for mbx in mailboxes {
        let is_noselect = mbx.attributes.iter().any(|a| {
            a.eq_ignore_ascii_case("\\Noselect") || a.eq_ignore_ascii_case("\\NonExistent")
        });
        if is_noselect {
            continue;
        }

        let prev = checkpoint.mailboxes.get(&mbx.name).cloned();
        let qresync_arg = prev.as_ref().and_then(|s| {
            s.highest_modseq
                .filter(|&m| m > 0 && s.uid_validity > 0)
                .map(|m| (s.uid_validity, m))
        });

        let selected = session.select_mailbox(&mbx.name, qresync_arg).await?;

        let mut state = match prev {
            Some(old) if old.uid_validity == selected.uid_validity && selected.uid_validity > 0 => {
                old
            }
            Some(old) => {
                // RFC 9051 §2.3.1.1: UIDVALIDITY changed — purge all stale UIDs from the
                // previous epoch and trigger a full resync of the mailbox.
                if !old.known_uids.is_empty() {
                    let stale: Vec<u32> = old.known_uids.into_iter().collect();
                    deleted_count += stale.len();
                    sink.on_messages_vanished(&mbx.name, old.uid_validity, &stale)
                        .await?;
                }
                MailboxSyncState {
                    uid_validity: selected.uid_validity,
                    ..MailboxSyncState::default()
                }
            }
            None => MailboxSyncState {
                uid_validity: selected.uid_validity,
                ..MailboxSyncState::default()
            },
        };

        // 1. Apply QRESYNC `VANISHED (EARLIER)` deletions immediately.
        if !selected.vanished_earlier.is_empty() {
            let mut removed = Vec::new();
            for &uid in &selected.vanished_earlier {
                if state.known_uids.remove(&uid) {
                    removed.push(uid);
                }
            }
            if !removed.is_empty() {
                deleted_count += removed.len();
                sink.on_messages_vanished(&mbx.name, selected.uid_validity, &removed)
                    .await?;
            }
        }

        // 2. Reconcile deletions when QRESYNC is unavailable.
        if !session.qresync_enabled && !state.known_uids.is_empty() {
            let live_uids: BTreeSet<u32> = session
                .uid_search("ALL", false)
                .await?
                .into_iter()
                .collect();
            let vanished: Vec<u32> = state.known_uids.difference(&live_uids).copied().collect();
            if !vanished.is_empty() {
                for uid in &vanished {
                    state.known_uids.remove(uid);
                }
                deleted_count += vanished.len();
                sink.on_messages_vanished(&mbx.name, selected.uid_validity, &vanished)
                    .await?;
            }
        }

        // 3. Pull changed flags for existing UIDs when CONDSTORE/QRESYNC is active.
        if session.quirks.supports_condstore
            && let Some(prev_modseq) = state.highest_modseq
            && prev_modseq > 0
            && state.last_uid > 0
        {
            let range = format!("1:{}", state.last_uid);
            let changed = session
                .uid_fetch(&range, "UID FLAGS MODSEQ", Some(prev_modseq))
                .await?;
            for item in changed {
                if item.uid == 0 {
                    continue;
                }
                state.known_uids.insert(item.uid);
                if let Some(m) = item.modseq {
                    state.highest_modseq = Some(state.highest_modseq.unwrap_or(0).max(m));
                }
                let synced = SyncedImapMessage {
                    locator: ImapMessageLocator {
                        mailbox: mbx.name.clone(),
                        uid_validity: selected.uid_validity,
                        uid: item.uid,
                    },
                    modseq: item.modseq,
                    gm_msgid: item.gm_msgid.clone(),
                    gm_thrid: item.gm_thrid.clone(),
                    keywords: item.normalized_keywords(),
                    mime_plan: None,
                    sections: BTreeMap::new(),
                };
                sink.on_message_synced(synced).await?;
                upserted_count += 1;
            }
        }

        // 4. Fetch new messages above `last_uid` using selective `BODYSTRUCTURE` -> `MimePlan`.
        if selected.exists > 0 {
            let start_uid = state.last_uid.saturating_add(1);
            let mut meta_items = vec!["UID", "FLAGS", "BODYSTRUCTURE"];
            if session.quirks.supports_condstore {
                meta_items.push("MODSEQ");
            }
            if session.quirks.supports_gmail_extensions {
                meta_items.push("X-GM-MSGID");
                meta_items.push("X-GM-THRID");
            }
            let fetch_spec = meta_items.join(" ");
            let new_items = session
                .uid_fetch(&format!("{start_uid}:*"), &fetch_spec, None)
                .await?;

            for meta in new_items {
                if meta.uid == 0 || meta.uid <= state.last_uid {
                    continue;
                }

                let mime_plan = meta
                    .bodystructure
                    .as_ref()
                    .map(|bs| MimePlan::from_body_structure(bs, eager_cap));

                let body_fetch_spec = match &mime_plan {
                    Some(plan) => plan.imap_fetch_items().join(" "),
                    None => "BODY.PEEK[]".to_owned(),
                };

                let body_items = session
                    .uid_fetch(&meta.uid.to_string(), &body_fetch_spec, None)
                    .await?;
                let sections = body_items
                    .into_iter()
                    .next()
                    .map(|b| b.sections)
                    .unwrap_or_default();

                state.last_uid = state.last_uid.max(meta.uid);
                state.known_uids.insert(meta.uid);
                if let Some(m) = meta.modseq {
                    state.highest_modseq = Some(state.highest_modseq.unwrap_or(0).max(m));
                }

                let synced = SyncedImapMessage {
                    locator: ImapMessageLocator {
                        mailbox: mbx.name.clone(),
                        uid_validity: selected.uid_validity,
                        uid: meta.uid,
                    },
                    modseq: meta.modseq,
                    gm_msgid: meta.gm_msgid.clone(),
                    gm_thrid: meta.gm_thrid.clone(),
                    keywords: meta.normalized_keywords(),
                    mime_plan,
                    sections,
                };
                sink.on_message_synced(synced).await?;
                upserted_count += 1;
            }
        }

        if let Some(hm) = selected.highest_modseq {
            state.highest_modseq = Some(state.highest_modseq.unwrap_or(0).max(hm));
        }

        checkpoint.mailboxes.insert(mbx.name, state);
    }

    Ok(SyncBatch {
        next_checkpoint: Some(checkpoint.encode()?),
        has_more: false,
        upserted_count,
        deleted_count,
    })
}
