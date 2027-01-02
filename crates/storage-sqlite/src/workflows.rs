use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AutoReplyConfig, MailRule, ReplyReminder, ReplyReminderState, ResourceDomain,
    RuleId, SnoozeRecord, SnoozeState,
};
use sqlx::sqlite::SqliteRow;
use storage_core::{
    AutomationState, ScheduledAutomation, ServerRuleMirror, StorageResult, SyncCheckpoint,
    SyncLease, WorkflowAndLeaseStore,
};

use crate::SqliteStorage;
use crate::codec::{
    enum_tag, fmt_ts, from_json, map_sqlx, parse_enum_tag, parse_id, parse_ts, to_json,
};
use crate::db::{begin_immediate, delete_by_key, fetch_json_opt, row_get};
use crate::leases;

#[async_trait]
impl WorkflowAndLeaseStore for SqliteStorage {
    async fn upsert_rule(&self, rule: &MailRule) -> StorageResult<()> {
        sqlx::query(
            "INSERT INTO mail_rules (id, account_id, priority, payload_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                account_id = excluded.account_id,
                priority = excluded.priority,
                payload_json = excluded.payload_json",
        )
        .bind(rule.id.to_string())
        .bind(rule.account_id.to_string())
        .bind(rule.priority)
        .bind(to_json(rule)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_rule(&self, id: RuleId) -> StorageResult<Option<MailRule>> {
        let row = sqlx::query("SELECT payload_json, priority FROM mail_rules WHERE id = ?1")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx)?;
        row.as_ref().map(decode_rule_row).transpose()
    }

    async fn list_rules(&self, account_id: AccountId) -> StorageResult<Vec<MailRule>> {
        let rows = sqlx::query(
            "SELECT payload_json, priority FROM mail_rules
             WHERE account_id = ?1 ORDER BY priority ASC, id ASC",
        )
        .bind(account_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(decode_rule_row).collect()
    }

    async fn reorder_rules(
        &self,
        account_id: AccountId,
        ordered_rule_ids: &[RuleId],
    ) -> StorageResult<()> {
        let mut tx = begin_immediate(&self.pool).await?;
        let aid = account_id.to_string();
        for (idx, rule_id) in ordered_rule_ids.iter().enumerate() {
            let prio = i32::try_from(idx).unwrap_or(i32::MAX);
            sqlx::query("UPDATE mail_rules SET priority = ?1 WHERE id = ?2 AND account_id = ?3")
                .bind(prio)
                .bind(rule_id.to_string())
                .bind(&aid)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx)?;
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(())
    }

    async fn delete_rule(&self, id: RuleId) -> StorageResult<bool> {
        delete_by_key(
            &self.pool,
            "DELETE FROM mail_rules WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn upsert_server_rule_mirror(&self, mirror: &ServerRuleMirror) -> StorageResult<()> {
        sqlx::query(
            "INSERT INTO server_rule_mirrors (rule_id, account_id, remote_rule_id, synced_hash, synced_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(rule_id) DO UPDATE SET
                account_id = excluded.account_id,
                remote_rule_id = excluded.remote_rule_id,
                synced_hash = excluded.synced_hash,
                synced_at = excluded.synced_at",
        )
        .bind(mirror.rule_id.to_string())
        .bind(mirror.account_id.to_string())
        .bind(&mirror.remote_rule_id)
        .bind(&mirror.synced_hash)
        .bind(fmt_ts(mirror.synced_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn list_server_rule_mirrors(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<ServerRuleMirror>> {
        let rows = sqlx::query(
            "SELECT rule_id, account_id, remote_rule_id, synced_hash, synced_at
             FROM server_rule_mirrors WHERE account_id = ?1 ORDER BY rule_id ASC",
        )
        .bind(account_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter()
            .map(|row| {
                let rid: String = row_get(row, "rule_id")?;
                let aid: String = row_get(row, "account_id")?;
                let synced_raw: String = row_get(row, "synced_at")?;
                Ok(ServerRuleMirror {
                    account_id: parse_id(&aid)?,
                    rule_id: parse_id(&rid)?,
                    remote_rule_id: row_get(row, "remote_rule_id")?,
                    synced_hash: row_get(row, "synced_hash")?,
                    synced_at: parse_ts(&synced_raw)?,
                })
            })
            .collect()
    }

    async fn delete_server_rule_mirror(&self, rule_id: RuleId) -> StorageResult<bool> {
        delete_by_key(
            &self.pool,
            "DELETE FROM server_rule_mirrors WHERE rule_id = ?1",
            &rule_id.to_string(),
        )
        .await
    }

    async fn get_auto_reply(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Option<AutoReplyConfig>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM auto_replies WHERE account_id = ?1",
            &account_id.to_string(),
        )
        .await
    }

    async fn compare_and_swap_auto_reply(
        &self,
        config: &AutoReplyConfig,
        expected_saved_at: Option<DateTime<Utc>>,
    ) -> StorageResult<bool> {
        let payload_json = to_json(config)?;
        let new_saved = fmt_ts(config.saved_at);
        let res = if let Some(expected) = expected_saved_at {
            sqlx::query(
                "UPDATE auto_replies
                 SET saved_at = ?2, payload_json = ?3
                 WHERE account_id = ?1 AND saved_at = ?4",
            )
            .bind(config.account_id.to_string())
            .bind(new_saved)
            .bind(payload_json)
            .bind(fmt_ts(expected))
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?
        } else {
            sqlx::query(
                "INSERT OR IGNORE INTO auto_replies (account_id, saved_at, payload_json)
                 VALUES (?1, ?2, ?3)",
            )
            .bind(config.account_id.to_string())
            .bind(new_saved)
            .bind(payload_json)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?
        };
        Ok(res.rows_affected() == 1)
    }

    async fn upsert_snooze(&self, snooze: &SnoozeRecord) -> StorageResult<()> {
        sqlx::query(
            "INSERT INTO snoozes (id, account_id, snooze_until, state, updated_at, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                account_id = excluded.account_id,
                snooze_until = excluded.snooze_until,
                state = excluded.state,
                updated_at = excluded.updated_at,
                payload_json = excluded.payload_json",
        )
        .bind(&snooze.id)
        .bind(snooze.account_id.to_string())
        .bind(fmt_ts(snooze.snooze_until))
        .bind(enum_tag(&snooze.state)?)
        .bind(fmt_ts(snooze.updated_at))
        .bind(to_json(snooze)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_snooze(&self, id: &str) -> StorageResult<Option<SnoozeRecord>> {
        let row = sqlx::query("SELECT payload_json, state, updated_at FROM snoozes WHERE id = ?1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx)?;
        row.as_ref().map(decode_snooze_row).transpose()
    }

    async fn list_due_snoozes(
        &self,
        as_of: DateTime<Utc>,
        limit: u32,
    ) -> StorageResult<Vec<SnoozeRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT payload_json, state, updated_at FROM snoozes
             WHERE state = 'active' AND snooze_until <= ?1
             ORDER BY snooze_until ASC, id ASC
             LIMIT ?2",
        )
        .bind(fmt_ts(as_of))
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(decode_snooze_row).collect()
    }

    async fn update_snooze_state(
        &self,
        id: &str,
        state: SnoozeState,
        updated_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let res = sqlx::query("UPDATE snoozes SET state = ?2, updated_at = ?3 WHERE id = ?1")
            .bind(id)
            .bind(enum_tag(&state)?)
            .bind(fmt_ts(updated_at))
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_reply_reminder(&self, reminder: &ReplyReminder) -> StorageResult<()> {
        sqlx::query(
            "INSERT INTO reply_reminders (id, account_id, remind_at, state, updated_at, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                account_id = excluded.account_id,
                remind_at = excluded.remind_at,
                state = excluded.state,
                updated_at = excluded.updated_at,
                payload_json = excluded.payload_json",
        )
        .bind(&reminder.id)
        .bind(reminder.account_id.to_string())
        .bind(fmt_ts(reminder.remind_at))
        .bind(enum_tag(&reminder.state)?)
        .bind(fmt_ts(reminder.updated_at))
        .bind(to_json(reminder)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_reply_reminder(&self, id: &str) -> StorageResult<Option<ReplyReminder>> {
        let row = sqlx::query(
            "SELECT payload_json, state, updated_at FROM reply_reminders WHERE id = ?1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        row.as_ref().map(decode_reply_reminder_row).transpose()
    }

    async fn list_due_reply_reminders(
        &self,
        as_of: DateTime<Utc>,
        limit: u32,
    ) -> StorageResult<Vec<ReplyReminder>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT payload_json, state, updated_at FROM reply_reminders
             WHERE state = 'armed' AND remind_at <= ?1
             ORDER BY remind_at ASC, id ASC
             LIMIT ?2",
        )
        .bind(fmt_ts(as_of))
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(decode_reply_reminder_row).collect()
    }

    async fn update_reply_reminder_state(
        &self,
        id: &str,
        state: ReplyReminderState,
        updated_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let res =
            sqlx::query("UPDATE reply_reminders SET state = ?2, updated_at = ?3 WHERE id = ?1")
                .bind(id)
                .bind(enum_tag(&state)?)
                .bind(fmt_ts(updated_at))
                .execute(&self.pool)
                .await
                .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn get_sync_checkpoint(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        scope_key: &str,
    ) -> StorageResult<Option<SyncCheckpoint>> {
        leases::get_sync_checkpoint(&self.pool, account_id, domain, scope_key).await
    }

    async fn upsert_sync_checkpoint(&self, checkpoint: &SyncCheckpoint) -> StorageResult<()> {
        leases::upsert_sync_checkpoint(&self.pool, checkpoint).await
    }

    async fn delete_sync_checkpoint(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        scope_key: &str,
    ) -> StorageResult<bool> {
        leases::delete_sync_checkpoint(&self.pool, account_id, domain, scope_key).await
    }

    async fn acquire_sync_lease(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        holder_id: &str,
        now: DateTime<Utc>,
        ttl_secs: u64,
    ) -> StorageResult<Option<SyncLease>> {
        leases::acquire_sync_lease(&self.pool, account_id, domain, holder_id, now, ttl_secs).await
    }

    async fn renew_sync_lease(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        holder_id: &str,
        lease_epoch: u64,
        now: DateTime<Utc>,
        ttl_secs: u64,
    ) -> StorageResult<Option<SyncLease>> {
        leases::renew_sync_lease(
            &self.pool,
            account_id,
            domain,
            holder_id,
            lease_epoch,
            now,
            ttl_secs,
        )
        .await
    }

    async fn release_sync_lease(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        holder_id: &str,
        lease_epoch: u64,
    ) -> StorageResult<bool> {
        leases::release_sync_lease(&self.pool, account_id, domain, holder_id, lease_epoch).await
    }

    async fn bump_wakeup_seq(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
    ) -> StorageResult<u64> {
        leases::bump_wakeup_seq(&self.pool, &self.sync_wakeup_tx, account_id, domain).await
    }

    async fn ack_wakeup_seq(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        lease_epoch: u64,
        processed_seq: u64,
    ) -> StorageResult<bool> {
        leases::ack_wakeup_seq(&self.pool, account_id, domain, lease_epoch, processed_seq).await
    }

    async fn list_pending_wakeups(&self, domain: ResourceDomain) -> StorageResult<Vec<AccountId>> {
        leases::list_pending_wakeups(&self.pool, domain).await
    }

    async fn enqueue_automation(&self, job: &ScheduledAutomation) -> StorageResult<()> {
        leases::enqueue_automation(&self.pool, job).await
    }

    async fn get_automation(&self, id: &str) -> StorageResult<Option<ScheduledAutomation>> {
        leases::get_automation(&self.pool, id).await
    }

    async fn list_automations(
        &self,
        account_id: AccountId,
        states: &[AutomationState],
    ) -> StorageResult<Vec<ScheduledAutomation>> {
        leases::list_automations(&self.pool, account_id, states).await
    }

    async fn claim_due_automations(
        &self,
        worker_id: &str,
        now: DateTime<Utc>,
        lease_ttl_secs: u64,
        limit: u32,
    ) -> StorageResult<Vec<ScheduledAutomation>> {
        leases::claim_due_automations(&self.pool, worker_id, now, lease_ttl_secs, limit).await
    }

    async fn complete_automation(&self, id: &str, claim_token: &str) -> StorageResult<bool> {
        leases::complete_automation(&self.pool, id, claim_token).await
    }

    async fn fail_automation(
        &self,
        id: &str,
        claim_token: &str,
        error: &str,
        retry_at: Option<DateTime<Utc>>,
    ) -> StorageResult<bool> {
        leases::fail_automation(&self.pool, id, claim_token, error, retry_at).await
    }

    async fn mark_automation_maybe_sent(
        &self,
        id: &str,
        claim_token: &str,
        reason: &str,
    ) -> StorageResult<bool> {
        leases::mark_automation_maybe_sent(&self.pool, id, claim_token, reason).await
    }

    async fn cancel_automation(&self, id: &str) -> StorageResult<bool> {
        leases::cancel_automation(&self.pool, id).await
    }
}

fn decode_rule_row(row: &SqliteRow) -> StorageResult<MailRule> {
    let payload: String = row_get(row, "payload_json")?;
    let mut rule: MailRule = from_json(&payload)?;
    rule.priority = row_get(row, "priority")?;
    Ok(rule)
}

fn decode_snooze_row(row: &SqliteRow) -> StorageResult<SnoozeRecord> {
    let payload: String = row_get(row, "payload_json")?;
    let state_str: String = row_get(row, "state")?;
    let updated: String = row_get(row, "updated_at")?;
    let mut s: SnoozeRecord = from_json(&payload)?;
    s.state = parse_enum_tag(&state_str)?;
    s.updated_at = parse_ts(&updated)?;
    Ok(s)
}

fn decode_reply_reminder_row(row: &SqliteRow) -> StorageResult<ReplyReminder> {
    let payload: String = row_get(row, "payload_json")?;
    let state_str: String = row_get(row, "state")?;
    let updated: String = row_get(row, "updated_at")?;
    let mut r: ReplyReminder = from_json(&payload)?;
    r.state = parse_enum_tag(&state_str)?;
    r.updated_at = parse_ts(&updated)?;
    Ok(r)
}
