//! Conformance suite for [`storage_core::AgentMailboxStore`] split across
//! mailbox/channel/heartbeat contracts (`mailboxes`) and messaging/delivery/blob contracts (`messages`).

mod mailboxes;
mod messages;

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use core_model::{
    ActorKind, AgentChannel, AgentChannelId, AgentDelivery, AgentDeliveryId,
    AgentDeliveryState as Ds, AgentMailbox, AgentMailboxId, AgentMailboxStatus as Ms, AgentMessage,
    AgentMessageId, AgentMessageKind as Mk, AgentMessagePart, AgentMessagePriority as Mp,
    AgentRuntimeKind as Rk, AgentThreadId, ContentFraming, E2eePolicy, GuardrailConfig,
    PermissionPreset, PolicyLayer, Principal, PrincipalId, ResourceScope, SendMode,
    SenderContextSnapshot,
};
use serde_json::json;
use storage_core::{AgentInboxFilter, AgentMailboxFilter, AgentMailboxStore, StorageBundle};

use crate::{must, must_some, ts};

/// Exercises all [`storage_core::AgentMailboxStore`] contracts.
pub async fn run_agent_mail_suite(bundle: &StorageBundle) {
    let base = ts(1_735_080_000);
    let tag = uuid::Uuid::now_v7().simple().to_string();
    let owner_a = seed_principal(bundle, &format!("agent-owner-a-{tag}"), base).await;
    let owner_b = seed_principal(bundle, &format!("agent-owner-b-{tag}"), base).await;
    let h = Harness(bundle.agent_mail.as_ref());

    let (coord, w1, w2) =
        mailboxes::test_mailboxes_and_filtering(h, owner_a, owner_b, &tag, base).await;
    mailboxes::test_mailbox_lifecycle(h, owner_a, &tag, base).await;
    let ch_id = mailboxes::test_channels(h, owner_a, coord.id, w1.id, w2.id, &tag, base).await;
    messages::test_messages_and_idempotency(h, &coord, &w1, &w2, ch_id, &tag, base).await;
    messages::test_inbox_and_delivery_states(h, &coord, owner_a, &tag, base).await;
    messages::test_summarize_inbox(h, &coord, owner_a, &tag, base).await;
    messages::test_expire_stale_deliveries(h, &coord, owner_a, &tag, base).await;
    messages::test_agent_blobs(h, owner_a, owner_b, &tag, base).await;
    mailboxes::test_expire_stale_heartbeats(h, owner_a, &tag, base).await;
}

#[derive(Clone, Copy)]
pub(super) struct Harness<'a>(pub(super) &'a dyn AgentMailboxStore);

impl Harness<'_> {
    pub(super) async fn put_mbx(self, m: &AgentMailbox) {
        must(self.0.upsert_mailbox(m).await, "upsert_mailbox");
    }

    pub(super) async fn get_mbx(self, id: AgentMailboxId) -> AgentMailbox {
        must_some(must(self.0.get_mailbox(id).await, "get_mailbox"), "mailbox")
    }

    pub(super) async fn mbx_ids(
        self,
        cfg: impl FnOnce(&mut AgentMailboxFilter),
    ) -> HashSet<AgentMailboxId> {
        let mut f = AgentMailboxFilter::default();
        cfg(&mut f);
        must(self.0.list_mailboxes(&f).await, "list_mailboxes")
            .into_iter()
            .map(|m| m.id)
            .collect()
    }

    pub(super) async fn mbx_eq(
        self,
        cfg: impl FnOnce(&mut AgentMailboxFilter),
        want: &[AgentMailboxId],
    ) {
        assert_eq!(self.mbx_ids(cfg).await, want.iter().copied().collect());
    }

    pub(super) async fn get_del(self, id: AgentDeliveryId) -> AgentDelivery {
        must_some(
            must(self.0.get_delivery(id).await, "get_delivery"),
            "delivery",
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn step_del(
        self,
        d: &mut AgentDelivery,
        state: Ds,
        del_at: Option<DateTime<Utc>>,
        rd_at: Option<DateTime<Utc>>,
        ack_at: Option<DateTime<Utc>>,
        nack: Option<&str>,
        at: DateTime<Utc>,
    ) {
        let prev_state = d.state;
        d.state = state;
        d.delivered_at = del_at;
        d.read_at = rd_at;
        d.acked_at = ack_at;
        d.nack_reason = nack.map(str::to_owned);
        d.updated_at = at;
        assert!(
            must(
                self.0.transition_delivery_state(d, &[prev_state]).await,
                "transition_delivery_state",
            ),
            "expected CAS transition from {prev_state:?} to {state:?} to succeed"
        );
        assert_eq!(self.get_del(d.id).await, *d);
    }

    pub(super) async fn insert_one(self, m: &AgentMessage, d: &AgentDelivery) {
        must(
            self.0
                .insert_message_with_deliveries(m, std::slice::from_ref(d))
                .await,
            "insert msg",
        );
    }

    pub(super) async fn by_handle(self, handle: &str) -> Option<AgentMailbox> {
        must(self.0.get_mailbox_by_handle(handle).await, "by_handle")
    }

    pub(super) async fn by_session(self, rt: Rk, sid: &str) -> Option<AgentMailbox> {
        must(self.0.get_mailbox_by_session(rt, sid).await, "by_session")
    }

    pub(super) async fn get_ch(self, id: AgentChannelId) -> Option<AgentChannel> {
        must(self.0.get_channel(id).await, "get_channel")
    }

    pub(super) async fn by_slug(self, slug: &str) -> Option<AgentChannel> {
        must(self.0.get_channel_by_slug(slug).await, "by_slug")
    }

    pub(super) async fn get_msg(self, id: AgentMessageId) -> Option<AgentMessage> {
        must(self.0.get_message(id).await, "get_message")
    }

    pub(super) async fn idem(self, sender: AgentMailboxId, key: &str) -> Option<AgentMessage> {
        must(
            self.0.find_message_by_idempotency(sender, key).await,
            "idem",
        )
    }

    pub(super) async fn ch_members(self, id: AgentChannelId) -> HashSet<AgentMailboxId> {
        let ch = must_some(self.get_ch(id).await, "channel");
        let set: HashSet<_> = ch.member_mailbox_ids.iter().copied().collect();
        assert_eq!(set.len(), ch.member_mailbox_ids.len(), "dup member");
        set
    }

    pub(super) async fn inbox_eq(
        self,
        rec: AgentMailboxId,
        cfg: impl FnOnce(&mut AgentInboxFilter),
        want: &[AgentDeliveryId],
    ) {
        let mut f = AgentInboxFilter::for_mailbox(rec);
        cfg(&mut f);
        let got: HashSet<_> = must(self.0.list_inbox(&f).await, "list_inbox")
            .into_iter()
            .map(|i| i.delivery.id)
            .collect();
        assert_eq!(got, want.iter().copied().collect());
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn seed_del(
        self,
        sender: &AgentMailbox,
        rec: AgentMailboxId,
        prio: Mp,
        req_ack: bool,
        ack_dl: Option<DateTime<Utc>>,
        exp: Option<DateTime<Utc>>,
        state: Ds,
        at: DateTime<Utc>,
        lbl: &str,
    ) -> AgentDeliveryId {
        let mut msg = mk_msg(
            sender,
            AgentThreadId::new_v7(),
            vec![rec],
            Mk::Request,
            prio,
            lbl,
            at,
        );
        msg.requires_ack = req_ack;
        msg.ack_deadline_at = ack_dl;
        msg.expires_at = exp;

        let mut del = mk_del(&msg, rec, at);
        del.state = state;
        del.expires_at = exp;
        match state {
            Ds::Delivered => del.delivered_at = Some(at),
            Ds::Read => {
                del.delivered_at = Some(at);
                del.read_at = Some(at);
            }
            Ds::Acked => {
                del.delivered_at = Some(at);
                del.read_at = Some(at);
                del.acked_at = Some(at);
            }
            Ds::Nacked => {
                del.delivered_at = Some(at);
                del.nack_reason = Some("declined".to_owned());
            }
            Ds::Queued | Ds::Expired => {}
        }
        must(
            self.0
                .insert_message_with_deliveries(&msg, &[del.clone()])
                .await,
            lbl,
        );
        del.id
    }
}

async fn seed_principal(bundle: &StorageBundle, name: &str, now: DateTime<Utc>) -> PrincipalId {
    let p = Principal {
        id: PrincipalId::new_v7(),
        name: name.to_owned(),
        actor_kind: ActorKind::AiAgent,
        policy: PolicyLayer::from_preset(PermissionPreset::Standard),
        scope: ResourceScope::default(),
        send_mode: SendMode::Autonomous,
        e2ee_policy: E2eePolicy::WithholdEncrypted,
        content_framing: ContentFraming::UntrustedSpotlighting,
        guardrails: GuardrailConfig::default(),
        token_hash: format!("sha256:{}", uuid::Uuid::now_v7()),
        revoked: false,
        expires_at: None,
        created_at: now,
        updated_at: now,
    };
    must(bundle.accounts.upsert_principal(&p).await, "seed_principal");
    p.id
}

pub(super) fn mk_mbx(
    owner: PrincipalId,
    name: &str,
    tag: &str,
    rt: Rk,
    now: DateTime<Utc>,
) -> AgentMailbox {
    let handle = format!("{name}-{tag}");
    AgentMailbox {
        id: AgentMailboxId::new_v7(),
        handle: handle.clone(),
        display_name: format!("Display {handle}"),
        owner_principal_id: owner,
        runtime: rt,
        session_id: format!("sess-{name}-{tag}"),
        machine_id: Some("mbp-conformance".to_owned()),
        workspace_root: Some("/workspace/corvus".to_owned()),
        git_repo: None,
        git_branch: None,
        swarm_id: None,
        parent_mailbox_id: None,
        role: None,
        capabilities: Vec::new(),
        tags: Vec::new(),
        status: Ms::Active,
        lease_generation: 1,
        last_heartbeat_at: now,
        heartbeat_ttl_secs: 86_400,
        transcript_path: None,
        metadata: json!({"suite": "agent_mail"}),
        created_at: now,
        updated_at: now,
        archived_at: None,
    }
}

pub(super) fn mk_ch(
    slug: String,
    name: &str,
    swarm: Option<String>,
    members: Vec<AgentMailboxId>,
    by: PrincipalId,
    now: DateTime<Utc>,
) -> AgentChannel {
    AgentChannel {
        id: AgentChannelId::new_v7(),
        slug,
        name: name.to_owned(),
        description: None,
        swarm_id: swarm,
        member_mailbox_ids: members,
        archived: false,
        created_by: by,
        created_at: now,
        updated_at: now,
    }
}

pub(super) fn mk_msg(
    sender: &AgentMailbox,
    thread_id: AgentThreadId,
    to: Vec<AgentMailboxId>,
    kind: Mk,
    priority: Mp,
    subject: &str,
    now: DateTime<Utc>,
) -> AgentMessage {
    AgentMessage {
        id: AgentMessageId::new_v7(),
        thread_id,
        sender_mailbox_id: sender.id,
        sender_handle: sender.handle.clone(),
        sender_context: SenderContextSnapshot::from_mailbox(sender),
        channel_id: None,
        to_mailbox_ids: to,
        cc_mailbox_ids: Vec::new(),
        kind,
        priority,
        subject: Some(subject.to_owned()),
        parts: vec![AgentMessagePart::Text {
            text: format!("Body for {subject}"),
            media_type: Some("text/plain".to_owned()),
        }],
        in_reply_to: None,
        task_id: None,
        correlation_id: None,
        idempotency_key: None,
        requires_ack: false,
        ack_deadline_at: None,
        expires_at: None,
        metadata: json!({}),
        created_at: now,
    }
}

pub(super) fn mk_del(msg: &AgentMessage, rec: AgentMailboxId, now: DateTime<Utc>) -> AgentDelivery {
    AgentDelivery {
        id: AgentDeliveryId::new_v7(),
        message_id: msg.id,
        thread_id: msg.thread_id,
        recipient_mailbox_id: rec,
        state: Ds::Queued,
        delivered_at: None,
        read_at: None,
        acked_at: None,
        nack_reason: None,
        expires_at: msg.expires_at,
        created_at: now,
        updated_at: now,
    }
}
