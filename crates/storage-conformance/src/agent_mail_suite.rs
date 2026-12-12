use std::collections::HashSet;

use chrono::{DateTime, Duration, Utc};
use core_model::{
    ActorKind, AgentChannel, AgentChannelId, AgentDelivery, AgentDeliveryId,
    AgentDeliveryState as Ds, AgentMailbox, AgentMailboxId, AgentMailboxStatus as Ms, AgentMessage,
    AgentMessageId, AgentMessageKind as Mk, AgentMessagePart, AgentMessagePriority as Mp,
    AgentRuntimeKind as Rk, AgentTaskId, AgentThreadId, ContentFraming, E2eePolicy,
    GuardrailConfig, PermissionPreset, PolicyLayer, Principal, PrincipalId, ResourceScope,
    SendMode, SenderContextSnapshot,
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

    let (coord, w1, w2) = test_mailboxes_and_filtering(h, owner_a, owner_b, &tag, base).await;
    test_mailbox_lifecycle(h, owner_a, &tag, base).await;
    let ch_id = test_channels(h, owner_a, coord.id, w1.id, w2.id, &tag, base).await;
    test_messages_and_idempotency(h, &coord, &w1, &w2, ch_id, &tag, base).await;
    test_inbox_and_delivery_states(h, &coord, owner_a, &tag, base).await;
    test_summarize_inbox(h, &coord, owner_a, &tag, base).await;
    test_expire_stale_deliveries(h, &coord, owner_a, &tag, base).await;
    test_expire_stale_heartbeats(h, owner_a, &tag, base).await;
}

#[derive(Clone, Copy)]
struct Harness<'a>(&'a dyn AgentMailboxStore);

impl Harness<'_> {
    async fn put_mbx(self, m: &AgentMailbox) {
        must(self.0.upsert_mailbox(m).await, "upsert_mailbox");
    }

    async fn get_mbx(self, id: AgentMailboxId) -> AgentMailbox {
        must_some(must(self.0.get_mailbox(id).await, "get_mailbox"), "mailbox")
    }

    async fn mbx_ids(self, cfg: impl FnOnce(&mut AgentMailboxFilter)) -> HashSet<AgentMailboxId> {
        let mut f = AgentMailboxFilter::default();
        cfg(&mut f);
        must(self.0.list_mailboxes(&f).await, "list_mailboxes")
            .into_iter()
            .map(|m| m.id)
            .collect()
    }

    async fn mbx_eq(self, cfg: impl FnOnce(&mut AgentMailboxFilter), want: &[AgentMailboxId]) {
        assert_eq!(self.mbx_ids(cfg).await, want.iter().copied().collect());
    }

    async fn get_del(self, id: AgentDeliveryId) -> AgentDelivery {
        must_some(
            must(self.0.get_delivery(id).await, "get_delivery"),
            "delivery",
        )
    }

    async fn put_del_state(self, d: &AgentDelivery) {
        must(
            self.0.update_delivery_state(d).await,
            "update_delivery_state",
        );
    }

    #[allow(clippy::too_many_arguments)]
    async fn step_del(
        self,
        d: &mut AgentDelivery,
        state: Ds,
        del_at: Option<DateTime<Utc>>,
        rd_at: Option<DateTime<Utc>>,
        ack_at: Option<DateTime<Utc>>,
        nack: Option<&str>,
        at: DateTime<Utc>,
    ) {
        d.state = state;
        d.delivered_at = del_at;
        d.read_at = rd_at;
        d.acked_at = ack_at;
        d.nack_reason = nack.map(str::to_owned);
        d.updated_at = at;
        self.put_del_state(d).await;
        assert_eq!(self.get_del(d.id).await, *d);
    }

    async fn insert_one(self, m: &AgentMessage, d: &AgentDelivery) {
        must(
            self.0
                .insert_message_with_deliveries(m, std::slice::from_ref(d))
                .await,
            "insert msg",
        );
    }

    async fn by_handle(self, handle: &str) -> Option<AgentMailbox> {
        must(self.0.get_mailbox_by_handle(handle).await, "by_handle")
    }

    async fn by_session(self, rt: Rk, sid: &str) -> Option<AgentMailbox> {
        must(self.0.get_mailbox_by_session(rt, sid).await, "by_session")
    }

    async fn get_ch(self, id: AgentChannelId) -> Option<AgentChannel> {
        must(self.0.get_channel(id).await, "get_channel")
    }

    async fn by_slug(self, slug: &str) -> Option<AgentChannel> {
        must(self.0.get_channel_by_slug(slug).await, "by_slug")
    }

    async fn get_msg(self, id: AgentMessageId) -> Option<AgentMessage> {
        must(self.0.get_message(id).await, "get_message")
    }

    async fn idem(self, sender: AgentMailboxId, key: &str) -> Option<AgentMessage> {
        must(
            self.0.find_message_by_idempotency(sender, key).await,
            "idem",
        )
    }

    async fn ch_members(self, id: AgentChannelId) -> HashSet<AgentMailboxId> {
        let ch = must_some(self.get_ch(id).await, "channel");
        let set: HashSet<_> = ch.member_mailbox_ids.iter().copied().collect();
        assert_eq!(set.len(), ch.member_mailbox_ids.len(), "dup member");
        set
    }

    async fn inbox_eq(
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
    async fn seed_del(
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

fn mk_mbx(owner: PrincipalId, name: &str, tag: &str, rt: Rk, now: DateTime<Utc>) -> AgentMailbox {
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

fn mk_ch(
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

fn mk_msg(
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

fn mk_del(msg: &AgentMessage, rec: AgentMailboxId, now: DateTime<Utc>) -> AgentDelivery {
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

async fn test_mailboxes_and_filtering(
    h: Harness<'_>,
    owner_a: PrincipalId,
    owner_b: PrincipalId,
    tag: &str,
    base: DateTime<Utc>,
) -> (AgentMailbox, AgentMailbox, AgentMailbox) {
    let sec = Duration::seconds;
    let (swarm_a, swarm_b) = (format!("swarm-a-{tag}"), format!("swarm-b-{tag}"));
    let (role_c, role_i) = (format!("coord-{tag}"), format!("impl-{tag}"));
    let (cap_rust, tag_st) = (format!("rust-{tag}"), format!("storage-{tag}"));
    let (repo, branch) = (format!("corvus-{tag}"), format!("feat/agent-mail-{tag}"));

    let mut coord = mk_mbx(owner_a, "coord", tag, Rk::Claude, base);
    coord.swarm_id = Some(swarm_a.clone());
    coord.role = Some(role_c.clone());
    coord.capabilities = vec![format!("plan-{tag}"), format!("review-{tag}")];
    coord.tags = vec![format!("lead-{tag}")];
    coord.git_repo = Some(repo.clone());
    coord.git_branch = Some("main".to_owned());
    coord.transcript_path = Some("/tmp/coord.jsonl".to_owned());

    let mut w1 = mk_mbx(owner_a, "w1", tag, Rk::Codex, base + sec(1));
    w1.swarm_id = Some(swarm_a.clone());
    w1.parent_mailbox_id = Some(coord.id);
    w1.role = Some(role_i.clone());
    w1.capabilities = vec![cap_rust.clone(), format!("sql-{tag}")];
    w1.tags = vec![tag_st.clone()];
    w1.git_repo = Some(repo.clone());
    w1.git_branch = Some(branch.clone());

    let mut w2 = mk_mbx(owner_b, "w2", tag, Rk::Agy, base + sec(2));
    w2.swarm_id = Some(swarm_b);
    w2.role = Some(format!("reviewer-{tag}"));
    w2.capabilities = vec![cap_rust.clone(), format!("sec-{tag}")];
    w2.status = Ms::Dormant;

    let mut arch = mk_mbx(owner_b, "arch", tag, Rk::A2aRemote, base + sec(3));
    arch.swarm_id = Some(swarm_a.clone());
    arch.role = Some(role_i);
    arch.capabilities = vec![cap_rust.clone()];
    arch.status = Ms::Archived;
    arch.archived_at = Some(base + sec(10));

    for m in [&coord, &w1, &w2, &arch] {
        h.put_mbx(m).await;
    }

    // Lookup by id, handle, and (runtime, session_id)
    assert_eq!(h.get_mbx(coord.id).await, coord);
    assert_eq!(
        must(h.0.get_mailbox(AgentMailboxId::new_v7()).await, "m"),
        None
    );
    assert_eq!(h.by_handle(&w1.handle).await, Some(w1.clone()));
    assert_eq!(h.by_handle(&format!("no-{tag}")).await, None);
    let sess = &w1.session_id;
    assert_eq!(h.by_session(w1.runtime, sess).await, Some(w1.clone()));
    assert_eq!(h.by_session(Rk::Claude, sess).await, None);
    assert_eq!(h.by_session(w1.runtime, &format!("no-{tag}")).await, None);

    // Upsert update
    w1.display_name = "Worker 1 Updated".to_owned();
    w1.lease_generation = 2;
    w1.metadata = json!({"suite": "agent_mail", "updated": true});
    w1.updated_at = base + sec(20);
    h.put_mbx(&w1).await;
    assert_eq!(h.get_mbx(w1.id).await, w1);

    // Filtering by swarm_id, status, runtime, role, capability, owner_principal_id, parent, tag/git
    let (cid, w1i, w2i, ai) = (coord.id, w1.id, w2.id, arch.id);
    let sa = swarm_a.clone();
    h.mbx_eq(|f| f.swarm_id = Some(sa.clone()), &[cid, w1i])
        .await;
    h.mbx_eq(
        |f| {
            f.swarm_id = Some(sa.clone());
            f.include_archived = true;
        },
        &[cid, w1i, ai],
    )
    .await;
    h.mbx_eq(
        |f| {
            f.swarm_id = Some(sa.clone());
            f.status = Some(Ms::Archived);
            f.include_archived = true;
        },
        &[ai],
    )
    .await;
    h.mbx_eq(|f| f.role = Some(role_c), &[cid]).await;
    h.mbx_eq(|f| f.capability = Some(cap_rust), &[w1i, w2i])
        .await;
    h.mbx_eq(|f| f.owner_principal_id = Some(owner_a), &[cid, w1i])
        .await;
    h.mbx_eq(
        |f| {
            f.owner_principal_id = Some(owner_b);
            f.include_archived = true;
        },
        &[w2i, ai],
    )
    .await;
    h.mbx_eq(|f| f.parent_mailbox_id = Some(cid), &[w1i]).await;
    h.mbx_eq(
        |f| {
            f.tag = Some(tag_st);
            f.git_repo = Some(repo);
            f.git_branch = Some(branch);
        },
        &[w1i],
    )
    .await;

    let dormant = h.mbx_ids(|f| f.status = Some(Ms::Dormant)).await;
    assert!(dormant.contains(&w2i) && !dormant.contains(&cid) && !dormant.contains(&w1i));
    let codex = h.mbx_ids(|f| f.runtime = Some(Rk::Codex)).await;
    assert!(codex.contains(&w1i) && !codex.contains(&cid) && !codex.contains(&w2i));
    let lim = must(
        h.0.list_mailboxes(&AgentMailboxFilter {
            swarm_id: Some(swarm_a),
            limit: 1,
            ..Default::default()
        })
        .await,
        "limit 1",
    );
    assert_eq!(lim.len(), 1);
    (coord, w1, w2)
}

async fn test_mailbox_lifecycle(
    h: Harness<'_>,
    owner: PrincipalId,
    tag: &str,
    base: DateTime<Utc>,
) {
    let sec = Duration::seconds;
    let swarm = format!("swarm-life-{tag}");
    let mut mbx = mk_mbx(owner, "life", tag, Rk::Custom, base);
    mbx.swarm_id = Some(swarm.clone());
    h.put_mbx(&mbx).await;

    let (t1, t2, t3) = (base + sec(10), base + sec(20), base + sec(30));
    assert!(!must(
        h.0.transition_mailbox_status(AgentMailboxId::new_v7(), Ms::Dormant, t1)
            .await,
        "miss"
    ));

    for (next, at, expected_arch) in [
        (Ms::Dormant, t1, None),
        (Ms::Active, t2, None),
        (Ms::Archived, t3, Some(t3)),
    ] {
        assert!(must(
            h.0.transition_mailbox_status(mbx.id, next, at).await,
            "transition"
        ));
        let got = h.get_mbx(mbx.id).await;
        assert_eq!(
            (got.status, got.updated_at, got.archived_at),
            (next, at, expected_arch)
        );
    }

    h.mbx_eq(|f| f.swarm_id = Some(swarm.clone()), &[]).await;
    h.mbx_eq(
        |f| {
            f.swarm_id = Some(swarm);
            f.include_archived = true;
        },
        &[mbx.id],
    )
    .await;
}

async fn test_channels(
    h: Harness<'_>,
    created_by: PrincipalId,
    m1: AgentMailboxId,
    m2: AgentMailboxId,
    m3: AgentMailboxId,
    tag: &str,
    base: DateTime<Utc>,
) -> AgentChannelId {
    let sec = Duration::seconds;
    let (swarm_a, swarm_b) = (format!("ch-a-{tag}"), format!("ch-b-{tag}"));
    let mut ch_a = mk_ch(
        format!("storage-{tag}"),
        "Storage Wave",
        Some(swarm_a.clone()),
        vec![m1],
        created_by,
        base,
    );
    ch_a.description = Some("Storage coordination".to_owned());
    let ch_b = mk_ch(
        format!("review-{tag}"),
        "Review Wave",
        Some(swarm_b.clone()),
        vec![m2],
        created_by,
        base + sec(1),
    );

    must(h.0.upsert_channel(&ch_a).await, "upsert ch_a");
    must(h.0.upsert_channel(&ch_b).await, "upsert ch_b");
    assert_eq!(h.get_ch(ch_a.id).await, Some(ch_a.clone()));
    assert_eq!(h.get_ch(AgentChannelId::new_v7()).await, None);
    assert_eq!(h.by_slug(&ch_a.slug).await, Some(ch_a.clone()));
    assert_eq!(h.by_slug(&format!("no-{tag}")).await, None);

    ch_a.name = "Storage Wave v2".to_owned();
    ch_a.updated_at = base + sec(5);
    must(h.0.upsert_channel(&ch_a).await, "update ch_a");
    assert_eq!(h.get_ch(ch_a.id).await, Some(ch_a.clone()));

    assert_eq!(
        must(h.0.list_channels(Some(&swarm_a)).await, "la"),
        vec![ch_a.clone()]
    );
    assert_eq!(
        must(h.0.list_channels(Some(&swarm_b)).await, "lb"),
        vec![ch_b.clone()]
    );
    let all = must(h.0.list_channels(None).await, "list all");
    assert!(all.iter().any(|c| c.id == ch_a.id) && all.iter().any(|c| c.id == ch_b.id));

    let (t_add, t_rem) = (base + sec(10), base + sec(20));
    let (cid, miss_ch) = (ch_a.id, AgentChannelId::new_v7());
    assert!(must(h.0.add_channel_member(cid, m2, t_add).await, "add m2"));
    assert!(!must(h.0.add_channel_member(cid, m2, t_add).await, "dup"));
    assert!(must(h.0.add_channel_member(cid, m3, t_add).await, "add m3"));
    assert!(!must(
        h.0.add_channel_member(miss_ch, m1, t_add).await,
        "am"
    ));
    assert_eq!(h.ch_members(cid).await, HashSet::from([m1, m2, m3]));

    assert!(must(
        h.0.remove_channel_member(cid, m3, t_rem).await,
        "r m3"
    ));
    assert!(!must(h.0.remove_channel_member(cid, m3, t_rem).await, "rd"));
    assert!(!must(
        h.0.remove_channel_member(miss_ch, m1, t_rem).await,
        "rm"
    ));
    assert_eq!(h.ch_members(cid).await, HashSet::from([m1, m2]));
    cid
}

async fn test_messages_and_idempotency(
    h: Harness<'_>,
    sender: &AgentMailbox,
    rec_a: &AgentMailbox,
    rec_b: &AgentMailbox,
    ch_id: AgentChannelId,
    tag: &str,
    base: DateTime<Utc>,
) {
    let sec = Duration::seconds;
    let (th_main, th_other) = (AgentThreadId::new_v7(), AgentThreadId::new_v7());
    let (tk_main, tk_other) = (AgentTaskId::new_v7(), AgentTaskId::new_v7());
    let idem = format!("idem-{tag}");
    let (t1, t2, t3) = (base + sec(10), base + sec(20), base + sec(30));

    let mut m1 = mk_msg(
        sender,
        th_main,
        vec![rec_a.id],
        Mk::Request,
        Mp::High,
        "Kickoff",
        t1,
    );
    m1.channel_id = Some(ch_id);
    m1.cc_mailbox_ids = vec![rec_b.id];
    m1.parts = vec![
        AgentMessagePart::Text {
            text: "Implement conformance".to_owned(),
            media_type: Some("text/markdown".to_owned()),
        },
        AgentMessagePart::Data {
            data: json!({"wave": 1}),
            media_type: Some("application/json".to_owned()),
        },
        AgentMessagePart::BlobRef {
            blob_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .to_owned(),
            filename: Some("spec.md".to_owned()),
            media_type: "text/markdown".to_owned(),
            size_bytes: 1024,
        },
        AgentMessagePart::Url {
            url: "https://corvus.example/agent-mail".to_owned(),
            filename: None,
            media_type: None,
        },
        AgentMessagePart::CodeRef {
            repo: Some("corvus".to_owned()),
            branch: Some("main".to_owned()),
            commit: Some("abc1234".to_owned()),
            path: "crates/storage-core/src/agent_mail.rs".to_owned(),
            start_line: Some(85),
            end_line: Some(161),
        },
    ];
    m1.task_id = Some(tk_main);
    m1.correlation_id = Some(format!("corr-{tag}"));
    m1.idempotency_key = Some(idem.clone());
    m1.requires_ack = true;
    m1.ack_deadline_at = Some(base + Duration::days(7));
    m1.expires_at = Some(base + Duration::days(30));
    m1.metadata = json!({"phase": "wave1"});

    let (d1_a, d1_b) = (mk_del(&m1, rec_a.id, t1), mk_del(&m1, rec_b.id, t1));
    must(
        h.0.insert_message_with_deliveries(&m1, &[d1_a.clone(), d1_b.clone()])
            .await,
        "insert m1",
    );

    assert_eq!(h.get_msg(m1.id).await, Some(m1.clone()));
    assert_eq!(h.get_msg(AgentMessageId::new_v7()).await, None);
    assert_eq!(h.idem(sender.id, &idem).await, Some(m1.clone()));
    assert_eq!(h.idem(rec_a.id, &idem).await, None);
    assert_eq!(h.idem(sender.id, &format!("no-{tag}")).await, None);

    assert_eq!(h.get_del(d1_a.id).await, d1_a);
    assert_eq!(
        must(h.0.get_delivery(AgentDeliveryId::new_v7()).await, "dm"),
        None
    );
    let dels = must(h.0.list_deliveries_for_message(m1.id).await, "dels");
    assert_eq!(dels.len(), 2);
    assert!(dels.contains(&d1_a) && dels.contains(&d1_b));

    let mut m2 = mk_msg(
        rec_a,
        th_main,
        vec![sender.id],
        Mk::Response,
        Mp::Normal,
        "Re",
        t2,
    );
    m2.in_reply_to = Some(m1.id);
    m2.task_id = Some(tk_main);
    h.insert_one(&m2, &mk_del(&m2, sender.id, t2)).await;

    let mut m3 = mk_msg(
        sender,
        th_other,
        vec![rec_b.id],
        Mk::Status,
        Mp::Low,
        "Other",
        t3,
    );
    m3.task_id = Some(tk_other);
    h.insert_one(&m3, &mk_del(&m3, rec_b.id, t3)).await;

    let th = must(h.0.list_thread_messages(th_main, 10).await, "list thread");
    assert_eq!(th.len(), 2);
    assert!(th.contains(&m1) && th.contains(&m2) && !th.contains(&m3));
    assert_eq!(
        must(h.0.list_thread_messages(th_main, 1).await, "thread lim").len(),
        1
    );

    let tk = must(h.0.list_task_messages(tk_main, 10).await, "list task");
    assert_eq!(tk.len(), 2);
    assert!(tk.contains(&m1) && tk.contains(&m2) && !tk.contains(&m3));
    assert_eq!(
        must(h.0.list_task_messages(tk_main, 1).await, "task lim").len(),
        1
    );
}

async fn test_inbox_and_delivery_states(
    h: Harness<'_>,
    sender: &AgentMailbox,
    owner: PrincipalId,
    tag: &str,
    base: DateTime<Utc>,
) {
    let sec = Duration::seconds;
    let rec = mk_mbx(owner, "inbox-rec", tag, Rk::Codex, base);
    h.put_mbx(&rec).await;

    let ch = mk_ch(
        format!("inbox-ch-{tag}"),
        "Inbox Channel",
        None,
        vec![sender.id, rec.id],
        owner,
        base,
    );
    must(h.0.upsert_channel(&ch).await, "upsert inbox ch");

    let (th_sp, tk_sp) = (AgentThreadId::new_v7(), AgentTaskId::new_v7());
    let mk = |k, p, sub, off| {
        mk_msg(
            sender,
            AgentThreadId::new_v7(),
            vec![rec.id],
            k,
            p,
            sub,
            base + sec(off),
        )
    };
    let m_low = mk(Mk::Chat, Mp::Low, "Low", 1);
    let mut m_norm = mk(Mk::Status, Mp::Normal, "Norm", 2);
    m_norm.channel_id = Some(ch.id);
    let mut m_high = mk(Mk::Request, Mp::High, "High", 3);
    m_high.channel_id = Some(ch.id);
    m_high.task_id = Some(tk_sp);
    m_high.requires_ack = true;
    let mut m_int = mk(Mk::Handoff, Mp::Interrupt, "Int", 4);
    m_int.thread_id = th_sp;
    m_int.requires_ack = true;
    let mut m_ack = mk(Mk::Request, Mp::High, "Ack", 5);
    m_ack.requires_ack = true;
    let mut m_nack = mk(Mk::Question, Mp::Normal, "Nack", 6);
    m_nack.requires_ack = true;

    let d_low = mk_del(&m_low, rec.id, m_low.created_at);
    let mut d_norm = mk_del(&m_norm, rec.id, m_norm.created_at);
    let mut d_high = mk_del(&m_high, rec.id, m_high.created_at);
    let d_int = mk_del(&m_int, rec.id, m_int.created_at);
    let mut d_ack = mk_del(&m_ack, rec.id, m_ack.created_at);
    let mut d_nack = mk_del(&m_nack, rec.id, m_nack.created_at);
    for (m, d) in [
        (&m_low, &d_low),
        (&m_norm, &d_norm),
        (&m_high, &d_high),
        (&m_int, &d_int),
        (&m_ack, &d_ack),
        (&m_nack, &d_nack),
    ] {
        h.insert_one(m, d).await;
    }

    let (td, tr, ta, tn) = (
        base + sec(10),
        base + sec(15),
        base + sec(20),
        base + sec(25),
    );
    // Queued -> Delivered (d_norm), Delivered -> Read (d_high), Read -> Acked (d_ack), Nacked (d_nack)
    h.step_del(&mut d_norm, Ds::Delivered, Some(td), None, None, None, td)
        .await;
    h.step_del(&mut d_high, Ds::Delivered, Some(td), None, None, None, td)
        .await;
    h.step_del(&mut d_high, Ds::Read, Some(td), Some(tr), None, None, tr)
        .await;
    h.step_del(&mut d_ack, Ds::Delivered, Some(td), None, None, None, td)
        .await;
    h.step_del(&mut d_ack, Ds::Read, Some(td), Some(tr), None, None, tr)
        .await;
    h.step_del(
        &mut d_ack,
        Ds::Acked,
        Some(td),
        Some(tr),
        Some(ta),
        None,
        ta,
    )
    .await;
    h.step_del(&mut d_nack, Ds::Delivered, Some(td), None, None, None, td)
        .await;
    h.step_del(
        &mut d_nack,
        Ds::Nacked,
        Some(td),
        None,
        None,
        Some("blocked"),
        tn,
    )
    .await;

    let r = rec.id;
    let (dl, dn, dh, di, da, dx) = (
        d_low.id, d_norm.id, d_high.id, d_int.id, d_ack.id, d_nack.id,
    );
    let all = must(
        h.0.list_inbox(&AgentInboxFilter::for_mailbox(r)).await,
        "all",
    );
    assert_eq!(all.len(), 6);
    let int_item = must_some(all.iter().find(|i| i.delivery.id == di), "int item");
    assert_eq!((&int_item.message, &int_item.delivery), (&m_int, &d_int));

    h.inbox_eq(r, |f| f.unread_only = true, &[dl, dn, di]).await;
    h.inbox_eq(r, |f| f.requires_ack_only = true, &[dh, di])
        .await;
    h.inbox_eq(r, |f| f.min_priority = Some(Mp::High), &[dh, di, da])
        .await;
    h.inbox_eq(r, |f| f.min_priority = Some(Mp::Interrupt), &[di])
        .await;
    h.inbox_eq(r, |f| f.channel_id = Some(ch.id), &[dn, dh])
        .await;
    h.inbox_eq(r, |f| f.states = vec![Ds::Read], &[dh]).await;
    h.inbox_eq(r, |f| f.states = vec![Ds::Acked, Ds::Nacked], &[da, dx])
        .await;
    h.inbox_eq(r, |f| f.thread_id = Some(th_sp), &[di]).await;
    h.inbox_eq(r, |f| f.task_id = Some(tk_sp), &[dh]).await;
    h.inbox_eq(r, |f| f.kind = Some(Mk::Handoff), &[di]).await;
    let lim = must(
        h.0.list_inbox(&AgentInboxFilter {
            limit: 2,
            ..AgentInboxFilter::for_mailbox(r)
        })
        .await,
        "lim",
    );
    assert_eq!(lim.len(), 2);
}

async fn test_summarize_inbox(
    h: Harness<'_>,
    sender: &AgentMailbox,
    owner: PrincipalId,
    tag: &str,
    base: DateTime<Utc>,
) {
    let rec = mk_mbx(owner, "sum-rec", tag, Rk::Agy, base);
    h.put_mbx(&rec).await;
    let now = base + Duration::minutes(10);
    let fut = Some(now + Duration::minutes(15));
    let past = Some(now - Duration::minutes(3));

    let specs = [
        (Mp::Normal, false, None, Ds::Queued, 1, "sum-1"),
        (Mp::High, true, fut, Ds::Delivered, 2, "sum-2"),
        (Mp::Interrupt, true, past, Ds::Queued, 3, "sum-3"),
        (Mp::Normal, true, past, Ds::Read, 4, "sum-4"),
        (Mp::Interrupt, true, past, Ds::Acked, 5, "sum-5"),
        (Mp::High, true, past, Ds::Nacked, 6, "sum-6"),
        (Mp::High, true, past, Ds::Expired, 7, "sum-7"),
    ];
    let mut ids = Vec::with_capacity(specs.len());
    for (prio, req, dl, st, off, lbl) in specs {
        let at = base + Duration::seconds(off);
        ids.push(
            h.seed_del(sender, rec.id, prio, req, dl, None, st, at, lbl)
                .await,
        );
    }

    let expected_unread = HashSet::from([ids[0], ids[1], ids[2]]);
    let (u, p, o, i, recent_all) = must(h.0.summarize_inbox(rec.id, now, 10).await, "sum 10");
    assert_eq!((u, p, o, i), (3, 3, 2, 1));
    let got_recent: HashSet<_> = recent_all.iter().map(|x| x.delivery.id).collect();
    assert_eq!(got_recent, expected_unread);

    let (u2, p2, o2, i2, cap) = must(h.0.summarize_inbox(rec.id, now, 2).await, "sum 2");
    assert_eq!((u2, p2, o2, i2), (3, 3, 2, 1));
    assert_eq!(cap.len(), 2);
    assert!(cap.iter().all(|x| expected_unread.contains(&x.delivery.id)));
}

async fn test_expire_stale_deliveries(
    h: Harness<'_>,
    sender: &AgentMailbox,
    owner: PrincipalId,
    tag: &str,
    base: DateTime<Utc>,
) {
    let rec = mk_mbx(owner, "exp-rec", tag, Rk::Codex, base);
    h.put_mbx(&rec).await;

    let check_now = base + Duration::seconds(1_000);
    let past = Some(check_now - Duration::seconds(30));
    let future = Some(check_now + Duration::minutes(10));
    let at = base + Duration::seconds(1);

    let specs = [
        (Ds::Queued, past, Ds::Expired, "exp-q"),
        (Ds::Delivered, past, Ds::Expired, "exp-d"),
        (Ds::Read, past, Ds::Expired, "exp-r"),
        (Ds::Queued, future, Ds::Queued, "exp-fut"),
        (Ds::Queued, None, Ds::Queued, "exp-none"),
        (Ds::Acked, past, Ds::Acked, "exp-ack"),
        (Ds::Nacked, past, Ds::Nacked, "exp-nack"),
        (Ds::Expired, past, Ds::Expired, "exp-already"),
    ];
    let mut seeded = Vec::with_capacity(specs.len());
    for (st, exp, expected, lbl) in specs {
        let id = h
            .seed_del(sender, rec.id, Mp::Normal, false, None, exp, st, at, lbl)
            .await;
        seeded.push((id, expected));
    }

    assert_eq!(
        must(h.0.expire_stale_deliveries(check_now).await, "exp1"),
        3
    );
    for &(id, expected) in &seeded {
        assert_eq!(h.get_del(id).await.state, expected);
    }

    let non_exp = [seeded[3].0, seeded[4].0, seeded[5].0, seeded[6].0];
    let all_ids: Vec<_> = seeded.iter().map(|(id, _)| *id).collect();
    h.inbox_eq(rec.id, |f| f.include_expired = false, &non_exp)
        .await;
    h.inbox_eq(rec.id, |f| f.include_expired = true, &all_ids)
        .await;
    assert_eq!(
        must(h.0.expire_stale_deliveries(check_now).await, "exp2"),
        0
    );
}

async fn test_expire_stale_heartbeats(
    h: Harness<'_>,
    owner: PrincipalId,
    tag: &str,
    base: DateTime<Utc>,
) {
    let sec = Duration::seconds;
    let check_now = base + sec(1_000);
    let arch_at = base + sec(10);

    let fixtures = [
        ("hb-s1", Rk::Codex, 0, 60, Ms::Active, Ms::Dormant),
        ("hb-s2", Rk::Claude, 500, 300, Ms::Active, Ms::Dormant),
        ("hb-fr", Rk::Agy, 950, 120, Ms::Active, Ms::Active),
        ("hb-dm", Rk::Custom, 0, 60, Ms::Dormant, Ms::Dormant),
        ("hb-ar", Rk::A2aRemote, 0, 60, Ms::Archived, Ms::Archived),
    ];
    let mut ids = Vec::with_capacity(fixtures.len());
    for (name, rt, off, ttl, st, want) in fixtures {
        let mut m = mk_mbx(owner, name, tag, rt, base + sec(off));
        m.heartbeat_ttl_secs = ttl;
        m.status = st;
        let ar = (st == Ms::Archived).then_some(arch_at);
        m.archived_at = ar;
        h.put_mbx(&m).await;
        ids.push((m.id, want, ar));
    }

    assert_eq!(must(h.0.expire_stale_heartbeats(check_now).await, "hb1"), 2);
    for (id, want_st, want_ar) in ids {
        let got = h.get_mbx(id).await;
        assert_eq!((got.status, got.archived_at), (want_st, want_ar));
    }
    assert_eq!(must(h.0.expire_stale_heartbeats(check_now).await, "hb2"), 0);
}
