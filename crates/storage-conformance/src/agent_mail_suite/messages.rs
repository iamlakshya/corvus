//! Conformance tests for agent messages, deliveries, CAS transitions, expiry, summaries, and blobs.

use std::collections::HashSet;

use chrono::{DateTime, Duration, Utc};
use core_model::{
    AgentChannelId, AgentDeliveryId, AgentDeliveryState as Ds, AgentMailbox, AgentMailboxId,
    AgentMessageId, AgentMessageKind as Mk, AgentMessagePart, AgentMessagePriority as Mp,
    AgentRuntimeKind as Rk, AgentTaskId, AgentThreadId, PrincipalId,
};
use serde_json::json;
use storage_core::{AgentBlobRecord, AgentInboxFilter, StorageError};

use crate::{must, must_some};

use super::{Harness, mk_ch, mk_del, mk_mbx, mk_msg};

pub(super) async fn test_messages_and_idempotency(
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
    let (t1, t2, t3, t4) = (
        base + sec(10),
        base + sec(20),
        base + sec(30),
        base + sec(40),
    );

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
    m1.metadata = json!({"phase": "build"});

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

    // Duplicate idempotency_key for the same sender fails with Conflict.
    let mut dup_idem = mk_msg(
        sender,
        th_main,
        vec![rec_a.id],
        Mk::Chat,
        Mp::Normal,
        "Dup",
        t1 + sec(1),
    );
    dup_idem.idempotency_key = Some(idem.clone());
    assert!(matches!(
        h.0.insert_message_with_deliveries(&dup_idem, &[]).await,
        Err(StorageError::Conflict { .. })
    ));

    // Atomicity check: invalid recipient FK fails with InvalidInput and rolls back the message row.
    let missing_mbx = AgentMailboxId::new_v7();
    let bad_msg = mk_msg(
        sender,
        th_main,
        vec![missing_mbx],
        Mk::Chat,
        Mp::Normal,
        "BadFK",
        t1 + sec(2),
    );
    let bad_del = mk_del(&bad_msg, missing_mbx, t1 + sec(2));
    assert!(matches!(
        h.0.insert_message_with_deliveries(&bad_msg, &[bad_del])
            .await,
        Err(StorageError::InvalidInput { .. })
    ));
    assert_eq!(h.get_msg(bad_msg.id).await, None);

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
    let d2 = mk_del(&m2, sender.id, t2);
    h.insert_one(&m2, &d2).await;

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
    let d3 = mk_del(&m3, rec_b.id, t3);
    h.insert_one(&m3, &d3).await;

    let mut m4 = mk_msg(
        rec_a,
        th_main,
        vec![sender.id],
        Mk::Artifact,
        Mp::Normal,
        "Final",
        t4,
    );
    m4.task_id = Some(tk_main);
    let d4 = mk_del(&m4, sender.id, t4);
    h.insert_one(&m4, &d4).await;

    // Batch list_deliveries_for_messages: empty slice, multi-message union ordered ASC, unknown ignored.
    assert!(must(h.0.list_deliveries_for_messages(&[]).await, "batch empty").is_empty());
    let batch = must(
        h.0.list_deliveries_for_messages(&[m4.id, m1.id, AgentMessageId::new_v7(), m2.id])
            .await,
        "batch deliveries",
    );
    assert_eq!(batch.len(), 4);
    assert_eq!(batch[2], d2);
    assert_eq!(batch[3], d4);
    let first_two: HashSet<_> = batch[..2].iter().map(|d| d.id).collect();
    assert_eq!(first_two, HashSet::from([d1_a.id, d1_b.id]));
    assert!(
        batch
            .windows(2)
            .all(|w| { (w[0].created_at, w[0].id) <= (w[1].created_at, w[1].id) })
    );

    let th = must(h.0.list_thread_messages(th_main, 10).await, "list thread");
    assert_eq!(th.len(), 3);
    assert!(th.contains(&m1) && th.contains(&m2) && th.contains(&m4) && !th.contains(&m3));
    assert_eq!(
        must(h.0.list_thread_messages(th_main, 1).await, "thread lim").len(),
        1
    );

    let tk = must(h.0.list_task_messages(tk_main, 10).await, "list task");
    assert_eq!(tk, vec![m1.clone(), m2.clone(), m4.clone()]);
    assert_eq!(
        must(h.0.list_task_messages(tk_main, 1).await, "task lim"),
        vec![m1]
    );

    // list_latest_task_messages returns the newest `limit` messages in chronological ASC order.
    let latest_two = must(
        h.0.list_latest_task_messages(tk_main, 2).await,
        "latest task 2",
    );
    assert_eq!(latest_two, vec![m2, m4]);
    assert!(
        must(
            h.0.list_latest_task_messages(tk_main, 0).await,
            "latest task 0"
        )
        .is_empty()
    );
}

pub(super) async fn test_inbox_and_delivery_states(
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
    // Exercise atomic CAS transition_delivery_state on d_norm & d_high.
    d_norm.state = Ds::Delivered;
    d_norm.delivered_at = Some(td);
    d_norm.updated_at = td;
    assert!(must(
        h.0.transition_delivery_state(&d_norm, &[Ds::Queued]).await,
        "cas queued->delivered"
    ));
    // Re-running CAS with stale expected state Queued returns false and leaves row unchanged.
    assert!(!must(
        h.0.transition_delivery_state(&d_norm, &[Ds::Queued]).await,
        "cas stale expected state"
    ));

    h.step_del(&mut d_high, Ds::Delivered, Some(td), None, None, None, td)
        .await;
    h.step_del(&mut d_high, Ds::Read, Some(td), Some(tr), None, None, tr)
        .await;
    // Regressing Read -> Delivered via CAS expecting Queued MUST fail cleanly.
    let mut regressed = d_high.clone();
    regressed.state = Ds::Delivered;
    assert!(!must(
        h.0.transition_delivery_state(&regressed, &[Ds::Queued])
            .await,
        "cas prevents regression"
    ));
    assert_eq!(h.get_del(d_high.id).await.state, Ds::Read);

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

pub(super) async fn test_summarize_inbox(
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
        (Mp::Normal, false, None, None, Ds::Queued, 1, "sum-1"),
        (Mp::High, true, fut, fut, Ds::Delivered, 2, "sum-2"),
        (Mp::Interrupt, true, past, None, Ds::Queued, 3, "sum-3"),
        (Mp::Normal, true, past, None, Ds::Read, 4, "sum-4"),
        (Mp::Interrupt, true, past, None, Ds::Acked, 5, "sum-5"),
        (Mp::High, true, past, None, Ds::Nacked, 6, "sum-6"),
        (Mp::High, true, past, None, Ds::Expired, 7, "sum-7"),
        // Unswept delivery with expires_at <= now MUST be excluded from all counters & recent_unread.
        (
            Mp::Interrupt,
            true,
            past,
            past,
            Ds::Queued,
            8,
            "sum-unswept-exp",
        ),
    ];
    let mut ids = Vec::with_capacity(specs.len());
    for (prio, req, dl, exp, st, off, lbl) in specs {
        let at = base + Duration::seconds(off);
        ids.push(
            h.seed_del(sender, rec.id, prio, req, dl, exp, st, at, lbl)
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

    // Sweep the unswept expired fixture so subsequent suite tests start cleanly.
    assert_eq!(
        must(h.0.expire_stale_deliveries(now).await, "sweep sum-unswept"),
        1
    );
}

pub(super) async fn test_expire_stale_deliveries(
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

    let non_exp = [seeded[3].0, seeded[4].0, seeded[5].0, seeded[6].0];
    let all_ids: Vec<_> = seeded.iter().map(|(id, _)| *id).collect();

    // Even BEFORE expire_stale_deliveries runs, list_inbox with now=check_now excludes unswept expired rows.
    h.inbox_eq(
        rec.id,
        |f| {
            f.include_expired = false;
            f.now = Some(check_now);
        },
        &non_exp,
    )
    .await;

    assert_eq!(
        must(h.0.expire_stale_deliveries(check_now).await, "exp1"),
        3
    );
    for &(id, expected) in &seeded {
        assert_eq!(h.get_del(id).await.state, expected);
    }

    h.inbox_eq(
        rec.id,
        |f| {
            f.include_expired = false;
            f.now = Some(check_now);
        },
        &non_exp,
    )
    .await;
    h.inbox_eq(
        rec.id,
        |f| {
            f.include_expired = true;
            f.now = Some(check_now);
        },
        &all_ids,
    )
    .await;
    assert_eq!(
        must(h.0.expire_stale_deliveries(check_now).await, "exp2"),
        0
    );
}

pub(super) async fn test_agent_blobs(
    h: Harness<'_>,
    owner_a: PrincipalId,
    owner_b: PrincipalId,
    tag: &str,
    base: DateTime<Utc>,
) {
    let sha = format!("sha256-{tag}-blob");
    let rec_a = AgentBlobRecord {
        blob_sha256: sha.clone(),
        owner_principal_id: owner_a,
        size_bytes: 4096,
        media_type: "text/plain".to_owned(),
        created_at: base,
    };
    must(h.0.register_agent_blob(&rec_a).await, "register blob a");
    // Duplicate registration for same (sha, owner) is a no-op (DO NOTHING).
    let dup = AgentBlobRecord {
        size_bytes: 9999,
        ..rec_a.clone()
    };
    must(h.0.register_agent_blob(&dup).await, "register dup blob");

    assert_eq!(
        must(h.0.get_agent_blob(&sha, Some(owner_a)).await, "get owner a"),
        Some(rec_a.clone())
    );
    assert_eq!(
        must(h.0.get_agent_blob(&sha, Some(owner_b)).await, "get owner b"),
        None
    );
    assert_eq!(
        must(h.0.get_agent_blob(&sha, None).await, "get any owner"),
        Some(rec_a)
    );
    assert_eq!(
        must(
            h.0.get_agent_blob("missing-sha", None).await,
            "get missing blob"
        ),
        None
    );
}
