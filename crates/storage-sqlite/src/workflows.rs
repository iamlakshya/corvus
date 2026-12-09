use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use core_model::{
    AccountId, AutoReplyConfig, MailRule, ReplyReminder, ReplyReminderState, ResourceDomain,
    RuleId, SnoozeRecord, SnoozeState,
};
use sqlx::Row;
use storage_core::{
    ScheduledAutomation, ServerRuleMirror, StorageResult, SyncCheckpoint, SyncLease,
    WorkflowAndLeaseStore,
};
use uuid::Uuid;

use crate::SqliteStorage;
use crate::codec::{
    EPOCH_ZERO_TS, enum_tag, fmt_opt_ts, fmt_ts, from_json, i64_to_u32, i64_to_u64, map_sqlx,
    parse_enum_tag, parse_id, parse_opt_ts, parse_ts, to_json, u64_to_i64,
};

#[async_trait]
impl WorkflowAndLeaseStore for SqliteStorage {
    async fn upsert_rule(&self, rule: &MailRule) -> StorageResult<()> {
        let payload_json = to_json(rule)?;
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
        .bind(payload_json)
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
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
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
        let res = sqlx::query("DELETE FROM mail_rules WHERE id = ?1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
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
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let rid: String = row.try_get("rule_id").map_err(map_sqlx)?;
            let aid: String = row.try_get("account_id").map_err(map_sqlx)?;
            let synced_raw: String = row.try_get("synced_at").map_err(map_sqlx)?;
            out.push(ServerRuleMirror {
                account_id: parse_id(&aid)?,
                rule_id: parse_id(&rid)?,
                remote_rule_id: row.try_get("remote_rule_id").map_err(map_sqlx)?,
                synced_hash: row.try_get("synced_hash").map_err(map_sqlx)?,
                synced_at: parse_ts(&synced_raw)?,
            });
        }
        Ok(out)
    }

    async fn delete_server_rule_mirror(&self, rule_id: RuleId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM server_rule_mirrors WHERE rule_id = ?1")
            .bind(rule_id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn get_auto_reply(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Option<AutoReplyConfig>> {
        let row: Option<String> =
            sqlx::query_scalar("SELECT payload_json FROM auto_replies WHERE account_id = ?1")
                .bind(account_id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx)?;
        row.as_deref().map(from_json).transpose()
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
        let state = enum_tag(&snooze.state)?;
        let payload_json = to_json(snooze)?;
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
        .bind(state)
        .bind(fmt_ts(snooze.updated_at))
        .bind(payload_json)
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
        let state = enum_tag(&reminder.state)?;
        let payload_json = to_json(reminder)?;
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
        .bind(state)
        .bind(fmt_ts(reminder.updated_at))
        .bind(payload_json)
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
        let row = sqlx::query(
            "SELECT account_id, domain, scope_key, cursor, updated_at
             FROM sync_checkpoints
             WHERE account_id = ?1 AND domain = ?2 AND scope_key = ?3",
        )
        .bind(account_id.to_string())
        .bind(enum_tag(&domain)?)
        .bind(scope_key)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let aid: String = row.try_get("account_id").map_err(map_sqlx)?;
        let dom: String = row.try_get("domain").map_err(map_sqlx)?;
        let upd: String = row.try_get("updated_at").map_err(map_sqlx)?;
        Ok(Some(SyncCheckpoint {
            account_id: parse_id(&aid)?,
            domain: parse_enum_tag(&dom)?,
            scope_key: row.try_get("scope_key").map_err(map_sqlx)?,
            cursor: row.try_get("cursor").map_err(map_sqlx)?,
            updated_at: parse_ts(&upd)?,
        }))
    }

    async fn upsert_sync_checkpoint(&self, checkpoint: &SyncCheckpoint) -> StorageResult<()> {
        sqlx::query(
            "INSERT INTO sync_checkpoints (account_id, domain, scope_key, cursor, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(account_id, domain, scope_key) DO UPDATE SET
                cursor = excluded.cursor,
                updated_at = excluded.updated_at",
        )
        .bind(checkpoint.account_id.to_string())
        .bind(enum_tag(&checkpoint.domain)?)
        .bind(&checkpoint.scope_key)
        .bind(&checkpoint.cursor)
        .bind(fmt_ts(checkpoint.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn delete_sync_checkpoint(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        scope_key: &str,
    ) -> StorageResult<bool> {
        let res = sqlx::query(
            "DELETE FROM sync_checkpoints WHERE account_id = ?1 AND domain = ?2 AND scope_key = ?3",
        )
        .bind(account_id.to_string())
        .bind(enum_tag(&domain)?)
        .bind(scope_key)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn acquire_sync_lease(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        holder_id: &str,
        now: DateTime<Utc>,
        ttl_secs: u64,
    ) -> StorageResult<Option<SyncLease>> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        let aid = account_id.to_string();
        let dom = enum_tag(&domain)?;
        let expires_at = now + Duration::seconds(u64_to_i64(ttl_secs));
        let exp_s = fmt_ts(expires_at);
        let now_s = fmt_ts(now);

        let inserted = sqlx::query(
            "INSERT OR IGNORE INTO sync_leases
             (account_id, domain, holder_id, lease_epoch, expires_at, pending_wakeup_seq, processed_wakeup_seq)
             VALUES (?1, ?2, ?3, 1, ?4, 0, 0)",
        )
        .bind(&aid)
        .bind(&dom)
        .bind(holder_id)
        .bind(&exp_s)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        if inserted.rows_affected() == 1 {
            tx.commit().await.map_err(map_sqlx)?;
            return Ok(Some(SyncLease {
                account_id,
                domain,
                holder_id: holder_id.to_owned(),
                lease_epoch: 1,
                expires_at,
                pending_wakeup_seq: 0,
                processed_wakeup_seq: 0,
            }));
        }

        let row = sqlx::query(
            "UPDATE sync_leases
             SET holder_id = ?3, lease_epoch = lease_epoch + 1, expires_at = ?4
             WHERE account_id = ?1 AND domain = ?2 AND expires_at <= ?5
             RETURNING account_id, domain, holder_id, lease_epoch, expires_at, pending_wakeup_seq, processed_wakeup_seq",
        )
        .bind(&aid)
        .bind(&dom)
        .bind(holder_id)
        .bind(&exp_s)
        .bind(&now_s)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)?;
        row.as_ref().map(decode_lease_row).transpose()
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
        let expires_at = now + Duration::seconds(u64_to_i64(ttl_secs));
        let row = sqlx::query(
            "UPDATE sync_leases
             SET expires_at = ?6
             WHERE account_id = ?1 AND domain = ?2 AND holder_id = ?3
               AND lease_epoch = ?4 AND expires_at > ?5
             RETURNING account_id, domain, holder_id, lease_epoch, expires_at, pending_wakeup_seq, processed_wakeup_seq",
        )
        .bind(account_id.to_string())
        .bind(enum_tag(&domain)?)
        .bind(holder_id)
        .bind(u64_to_i64(lease_epoch))
        .bind(fmt_ts(now))
        .bind(fmt_ts(expires_at))
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        row.as_ref().map(decode_lease_row).transpose()
    }

    async fn release_sync_lease(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        holder_id: &str,
        lease_epoch: u64,
    ) -> StorageResult<bool> {
        let res = sqlx::query(
            "UPDATE sync_leases
             SET holder_id = '', expires_at = ?5
             WHERE account_id = ?1 AND domain = ?2 AND holder_id = ?3 AND lease_epoch = ?4",
        )
        .bind(account_id.to_string())
        .bind(enum_tag(&domain)?)
        .bind(holder_id)
        .bind(u64_to_i64(lease_epoch))
        .bind(EPOCH_ZERO_TS)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn bump_wakeup_seq(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
    ) -> StorageResult<u64> {
        let seq: i64 = sqlx::query_scalar(
            "INSERT INTO sync_leases
             (account_id, domain, holder_id, lease_epoch, expires_at, pending_wakeup_seq, processed_wakeup_seq)
             VALUES (?1, ?2, '', 0, ?3, 1, 0)
             ON CONFLICT(account_id, domain) DO UPDATE SET
                pending_wakeup_seq = sync_leases.pending_wakeup_seq + 1
             RETURNING pending_wakeup_seq",
        )
        .bind(account_id.to_string())
        .bind(enum_tag(&domain)?)
        .bind(EPOCH_ZERO_TS)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx)?;
        let _ = self.sync_wakeup_tx.send((account_id, domain));
        Ok(i64_to_u64(seq))
    }

    async fn ack_wakeup_seq(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        lease_epoch: u64,
        processed_seq: u64,
    ) -> StorageResult<bool> {
        let res = sqlx::query(
            "UPDATE sync_leases
             SET processed_wakeup_seq = MAX(processed_wakeup_seq, ?4)
             WHERE account_id = ?1 AND domain = ?2 AND lease_epoch = ?3",
        )
        .bind(account_id.to_string())
        .bind(enum_tag(&domain)?)
        .bind(u64_to_i64(lease_epoch))
        .bind(u64_to_i64(processed_seq))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn enqueue_automation(&self, job: &ScheduledAutomation) -> StorageResult<()> {
        let payload_json = to_json(&job.payload_json)?;
        sqlx::query(
            "INSERT INTO scheduled_automations
             (id, account_id, kind, state, run_at, payload_json, attempt, max_attempts, claim_token, claim_expires_at, last_error, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(id) DO UPDATE SET
                state = excluded.state,
                run_at = excluded.run_at,
                payload_json = excluded.payload_json,
                attempt = excluded.attempt,
                max_attempts = excluded.max_attempts,
                claim_token = excluded.claim_token,
                claim_expires_at = excluded.claim_expires_at,
                last_error = excluded.last_error,
                updated_at = excluded.updated_at",
        )
        .bind(&job.id)
        .bind(job.account_id.to_string())
        .bind(enum_tag(&job.kind)?)
        .bind(enum_tag(&job.state)?)
        .bind(fmt_ts(job.run_at))
        .bind(payload_json)
        .bind(i64::from(job.attempt))
        .bind(i64::from(job.max_attempts))
        .bind(&job.claim_token)
        .bind(fmt_opt_ts(job.claim_expires_at))
        .bind(&job.last_error)
        .bind(fmt_ts(job.created_at))
        .bind(fmt_ts(job.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_automation(&self, id: &str) -> StorageResult<Option<ScheduledAutomation>> {
        let row = sqlx::query(
            "SELECT id, account_id, kind, state, run_at, payload_json, attempt, max_attempts,
                    claim_token, claim_expires_at, last_error, created_at, updated_at
             FROM scheduled_automations WHERE id = ?1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        row.as_ref().map(decode_automation_row).transpose()
    }

    async fn claim_due_automations(
        &self,
        worker_id: &str,
        now: DateTime<Utc>,
        lease_ttl_secs: u64,
        limit: u32,
    ) -> StorageResult<Vec<ScheduledAutomation>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        let now_s = fmt_ts(now);
        let claim_exp_s = fmt_ts(now + Duration::seconds(u64_to_i64(lease_ttl_secs)));

        let due_ids: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM scheduled_automations
             WHERE (state = 'pending' AND run_at <= ?1)
                OR (state = 'claimed' AND claim_expires_at IS NOT NULL AND claim_expires_at <= ?1)
             ORDER BY run_at ASC, id ASC
             LIMIT ?2",
        )
        .bind(&now_s)
        .bind(i64::from(limit))
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        let mut claimed = Vec::with_capacity(due_ids.len());
        for job_id in due_ids {
            let token = format!("{worker_id}:{}", Uuid::now_v7());
            let row = sqlx::query(
                "UPDATE scheduled_automations
                 SET state = 'claimed',
                     attempt = attempt + 1,
                     claim_token = ?2,
                     claim_expires_at = ?3,
                     updated_at = ?4
                 WHERE id = ?1
                   AND ((state = 'pending' AND run_at <= ?4)
                        OR (state = 'claimed' AND claim_expires_at IS NOT NULL AND claim_expires_at <= ?4))
                 RETURNING id, account_id, kind, state, run_at, payload_json, attempt, max_attempts,
                           claim_token, claim_expires_at, last_error, created_at, updated_at",
            )
            .bind(&job_id)
            .bind(&token)
            .bind(&claim_exp_s)
            .bind(&now_s)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            if let Some(r) = row {
                claimed.push(decode_automation_row(&r)?);
            }
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(claimed)
    }

    async fn complete_automation(&self, id: &str, claim_token: &str) -> StorageResult<bool> {
        let res = sqlx::query(
            "UPDATE scheduled_automations
             SET state = 'completed', claim_token = NULL, claim_expires_at = NULL, updated_at = ?3
             WHERE id = ?1 AND state = 'claimed' AND claim_token = ?2",
        )
        .bind(id)
        .bind(claim_token)
        .bind(fmt_ts(Utc::now()))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn fail_automation(
        &self,
        id: &str,
        claim_token: &str,
        error: &str,
        retry_at: Option<DateTime<Utc>>,
    ) -> StorageResult<bool> {
        let now_s = fmt_ts(Utc::now());
        let res = if let Some(next_run) = retry_at {
            sqlx::query(
                "UPDATE scheduled_automations
                 SET state = 'pending', run_at = ?4, last_error = ?3,
                     claim_token = NULL, claim_expires_at = NULL, updated_at = ?5
                 WHERE id = ?1 AND state = 'claimed' AND claim_token = ?2",
            )
            .bind(id)
            .bind(claim_token)
            .bind(error)
            .bind(fmt_ts(next_run))
            .bind(&now_s)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?
        } else {
            sqlx::query(
                "UPDATE scheduled_automations
                 SET state = 'failed', last_error = ?3,
                     claim_token = NULL, claim_expires_at = NULL, updated_at = ?4
                 WHERE id = ?1 AND state = 'claimed' AND claim_token = ?2",
            )
            .bind(id)
            .bind(claim_token)
            .bind(error)
            .bind(&now_s)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?
        };
        Ok(res.rows_affected() > 0)
    }

    async fn mark_automation_maybe_sent(
        &self,
        id: &str,
        claim_token: &str,
        reason: &str,
    ) -> StorageResult<bool> {
        let res = sqlx::query(
            "UPDATE scheduled_automations
             SET state = 'maybe_sent', last_error = ?3,
                 claim_token = NULL, claim_expires_at = NULL, updated_at = ?4
             WHERE id = ?1 AND state = 'claimed' AND claim_token = ?2",
        )
        .bind(id)
        .bind(claim_token)
        .bind(reason)
        .bind(fmt_ts(Utc::now()))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn cancel_automation(&self, id: &str) -> StorageResult<bool> {
        let res = sqlx::query(
            "UPDATE scheduled_automations
             SET state = 'cancelled', claim_token = NULL, claim_expires_at = NULL, updated_at = ?2
             WHERE id = ?1 AND state IN ('pending', 'claimed')",
        )
        .bind(id)
        .bind(fmt_ts(Utc::now()))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }
}

fn decode_rule_row(row: &sqlx::sqlite::SqliteRow) -> StorageResult<MailRule> {
    let payload: String = row.try_get("payload_json").map_err(map_sqlx)?;
    let priority: i32 = row.try_get("priority").map_err(map_sqlx)?;
    let mut rule: MailRule = from_json(&payload)?;
    rule.priority = priority;
    Ok(rule)
}

fn decode_snooze_row(row: &sqlx::sqlite::SqliteRow) -> StorageResult<SnoozeRecord> {
    let payload: String = row.try_get("payload_json").map_err(map_sqlx)?;
    let state_str: String = row.try_get("state").map_err(map_sqlx)?;
    let updated: String = row.try_get("updated_at").map_err(map_sqlx)?;
    let mut s: SnoozeRecord = from_json(&payload)?;
    s.state = parse_enum_tag(&state_str)?;
    s.updated_at = parse_ts(&updated)?;
    Ok(s)
}

fn decode_reply_reminder_row(row: &sqlx::sqlite::SqliteRow) -> StorageResult<ReplyReminder> {
    let payload: String = row.try_get("payload_json").map_err(map_sqlx)?;
    let state_str: String = row.try_get("state").map_err(map_sqlx)?;
    let updated: String = row.try_get("updated_at").map_err(map_sqlx)?;
    let mut r: ReplyReminder = from_json(&payload)?;
    r.state = parse_enum_tag(&state_str)?;
    r.updated_at = parse_ts(&updated)?;
    Ok(r)
}

fn decode_lease_row(row: &sqlx::sqlite::SqliteRow) -> StorageResult<SyncLease> {
    let aid: String = row.try_get("account_id").map_err(map_sqlx)?;
    let dom: String = row.try_get("domain").map_err(map_sqlx)?;
    let exp: String = row.try_get("expires_at").map_err(map_sqlx)?;
    let epoch: i64 = row.try_get("lease_epoch").map_err(map_sqlx)?;
    let pending: i64 = row.try_get("pending_wakeup_seq").map_err(map_sqlx)?;
    let processed: i64 = row.try_get("processed_wakeup_seq").map_err(map_sqlx)?;
    Ok(SyncLease {
        account_id: parse_id(&aid)?,
        domain: parse_enum_tag(&dom)?,
        holder_id: row.try_get("holder_id").map_err(map_sqlx)?,
        lease_epoch: i64_to_u64(epoch),
        expires_at: parse_ts(&exp)?,
        pending_wakeup_seq: i64_to_u64(pending),
        processed_wakeup_seq: i64_to_u64(processed),
    })
}

fn decode_automation_row(row: &sqlx::sqlite::SqliteRow) -> StorageResult<ScheduledAutomation> {
    let aid: String = row.try_get("account_id").map_err(map_sqlx)?;
    let kind_s: String = row.try_get("kind").map_err(map_sqlx)?;
    let state_s: String = row.try_get("state").map_err(map_sqlx)?;
    let run_at_s: String = row.try_get("run_at").map_err(map_sqlx)?;
    let payload_s: String = row.try_get("payload_json").map_err(map_sqlx)?;
    let attempt: i64 = row.try_get("attempt").map_err(map_sqlx)?;
    let max_attempts: i64 = row.try_get("max_attempts").map_err(map_sqlx)?;
    let claim_exp: Option<String> = row.try_get("claim_expires_at").map_err(map_sqlx)?;
    let created: String = row.try_get("created_at").map_err(map_sqlx)?;
    let updated: String = row.try_get("updated_at").map_err(map_sqlx)?;
    Ok(ScheduledAutomation {
        id: row.try_get("id").map_err(map_sqlx)?,
        account_id: parse_id(&aid)?,
        kind: parse_enum_tag(&kind_s)?,
        state: parse_enum_tag(&state_s)?,
        run_at: parse_ts(&run_at_s)?,
        payload_json: from_json(&payload_s)?,
        attempt: i64_to_u32(attempt),
        max_attempts: i64_to_u32(max_attempts),
        claim_token: row.try_get("claim_token").map_err(map_sqlx)?,
        claim_expires_at: parse_opt_ts(claim_exp)?,
        last_error: row.try_get("last_error").map_err(map_sqlx)?,
        created_at: parse_ts(&created)?,
        updated_at: parse_ts(&updated)?,
    })
}
