//! Conformance tests for agent mailboxes, lifecycle transitions, channels, and heartbeat expiry.

use std::collections::HashSet;

use chrono::{DateTime, Duration, Utc};
use core_model::{
    AgentChannelId, AgentLivenessState, AgentMailbox, AgentMailboxId, AgentMailboxStatus as Ms,
    AgentRuntimeKind as Rk, PrincipalId,
};
use serde_json::json;
use storage_core::{AgentMailboxFilter, StorageError};

use crate::must;

use super::{Harness, mk_ch, mk_mbx};

pub(super) async fn test_mailboxes_and_filtering(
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

    // Handle uniqueness conflict and (runtime, session_id) uniqueness conflict
    let mut dup_handle = mk_mbx(owner_a, "dup-h", tag, Rk::Custom, base);
    dup_handle.handle.clone_from(&coord.handle);
    assert!(matches!(
        h.0.upsert_mailbox(&dup_handle).await,
        Err(StorageError::Conflict { .. })
    ));

    let mut dup_session = mk_mbx(owner_a, "dup-s", tag, coord.runtime, base);
    dup_session.session_id.clone_from(&coord.session_id);
    assert!(matches!(
        h.0.upsert_mailbox(&dup_session).await,
        Err(StorageError::Conflict { .. })
    ));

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

pub(super) async fn test_mailbox_lifecycle(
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

    let (t1, t2, t3, t4) = (
        base + sec(10),
        base + sec(20),
        base + sec(30),
        base + sec(40),
    );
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

    // Archived is strictly terminal for both transition_mailbox_status and upsert_mailbox.
    assert!(!must(
        h.0.transition_mailbox_status(mbx.id, Ms::Active, t4).await,
        "archived->active forbidden"
    ));
    let still_arch = h.get_mbx(mbx.id).await;
    assert_eq!(
        (still_arch.status, still_arch.archived_at),
        (Ms::Archived, Some(t3))
    );

    let mut resurrected = still_arch.clone();
    resurrected.status = Ms::Active;
    resurrected.archived_at = None;
    resurrected.updated_at = t4;
    assert!(matches!(
        h.0.upsert_mailbox(&resurrected).await,
        Err(StorageError::PreconditionFailed { .. })
    ));
    assert_eq!(h.get_mbx(mbx.id).await, still_arch);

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

pub(super) async fn test_channels(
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
    // Adding an unknown mailbox fails with InvalidInput (foreign-key violation).
    assert!(matches!(
        h.0.add_channel_member(cid, AgentMailboxId::new_v7(), t_add)
            .await,
        Err(StorageError::InvalidInput { .. })
    ));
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

pub(super) async fn test_expire_stale_heartbeats(
    h: Harness<'_>,
    owner: PrincipalId,
    tag: &str,
    base: DateTime<Utc>,
) {
    let sec = Duration::seconds;
    let check_now = base + sec(1_000);
    let arch_at = base + sec(10);

    // Only mailboxes strictly past 2 * heartbeat_ttl_secs (Offline) transition to Dormant.
    // Mailboxes in the 1x..=2x TTL grace window (Stale) MUST remain Active.
    let fixtures = [
        ("hb-off1", Rk::Codex, 0, 60, Ms::Active, Ms::Dormant), // elapsed 1000 > 120 -> Offline
        ("hb-stale", Rk::Claude, 550, 300, Ms::Active, Ms::Active), // elapsed 450 (1.5x TTL) -> Stale
        ("hb-off2", Rk::Claude, 399, 300, Ms::Active, Ms::Dormant), // elapsed 601 > 600 (2x) -> Offline
        ("hb-fresh", Rk::Agy, 950, 120, Ms::Active, Ms::Active),    // elapsed 50 <= 120 -> Online
        ("hb-dm", Rk::Custom, 0, 60, Ms::Dormant, Ms::Dormant),
        ("hb-ar", Rk::A2aRemote, 0, 60, Ms::Archived, Ms::Archived),
    ];
    let mut ids = Vec::with_capacity(fixtures.len());
    let mut stale_id = None;
    for (name, rt, off, ttl, st, want) in fixtures {
        let mut m = mk_mbx(owner, name, tag, rt, base + sec(off));
        m.heartbeat_ttl_secs = ttl;
        m.status = st;
        let ar = (st == Ms::Archived).then_some(arch_at);
        m.archived_at = ar;
        h.put_mbx(&m).await;
        if name == "hb-stale" {
            stale_id = Some(m.id);
        }
        ids.push((m.id, want, ar));
    }

    assert_eq!(must(h.0.expire_stale_heartbeats(check_now).await, "hb1"), 2);
    for (id, want_st, want_ar) in ids {
        let got = h.get_mbx(id).await;
        assert_eq!((got.status, got.archived_at), (want_st, want_ar));
    }
    if let Some(sid) = stale_id {
        assert_eq!(
            h.get_mbx(sid).await.liveness_at(check_now),
            AgentLivenessState::Stale
        );
    }
    assert_eq!(must(h.0.expire_stale_heartbeats(check_now).await, "hb2"), 0);
}
