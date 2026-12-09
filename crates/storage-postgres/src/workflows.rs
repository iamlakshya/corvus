#![forbid(unsafe_code)]

//! PostgreSQL implementation of [`storage_core::WorkflowAndLeaseStore`] (mail rules,
//! server rule mirrors, CAS out-of-office auto-replies, snoozes, and reply reminders;
//! sync checkpoints, fenced [`SyncLease`]s, and `FOR UPDATE SKIP LOCKED` scheduled
//! automations delegate to [`crate::workflows_leases`]).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AutoReplyConfig, ContainerId, MailRule, MessageId, ReplyReminder,
    ReplyReminderState, ResourceDomain, RuleId, SnoozeRecord, SnoozeState, ThreadId,
};
use sqlx::postgres::PgRow;
use storage_core::{
    ScheduledAutomation, ServerRuleMirror, StorageError, StorageResult, SyncCheckpoint, SyncLease,
    WorkflowAndLeaseStore,
};
use uuid::Uuid;

use crate::{
    PostgresStorage, col, enum_from_str, enum_to_str, from_json_value, i32_to_u32, map_sqlx_error,
    to_json_value, u32_to_i32, workflows_leases,
};

pub use crate::workflows_leases::CLAIM_DUE_AUTOMATIONS_SQL;

fn row_to_rule(row: &PgRow) -> StorageResult<MailRule> {
    let id: Uuid = col(row, "id", "mail_rule")?;
    let account_id: Uuid = col(row, "account_id", "mail_rule")?;
    let match_raw: String = col(row, "match_mode", "mail_rule")?;
    let cond_val: serde_json::Value = col(row, "conditions_json", "mail_rule")?;
    let act_val: serde_json::Value = col(row, "actions_json", "mail_rule")?;

    Ok(MailRule {
        id: RuleId::from_uuid(id),
        account_id: AccountId::from_uuid(account_id),
        name: col(row, "name", "mail_rule")?,
        enabled: col(row, "enabled", "mail_rule")?,
        priority: col(row, "priority", "mail_rule")?,
        match_mode: enum_from_str(&match_raw, "mail_rule.match_mode")?,
        conditions: from_json_value(cond_val, "mail_rule.conditions")?,
        actions: from_json_value(act_val, "mail_rule.actions")?,
        stop_processing: col(row, "stop_processing", "mail_rule")?,
        offload_to_server: col(row, "offload_to_server", "mail_rule")?,
        created_at: col(row, "created_at", "mail_rule")?,
        updated_at: col(row, "updated_at", "mail_rule")?,
    })
}

fn row_to_mirror(row: &PgRow) -> StorageResult<ServerRuleMirror> {
    let rule_id: Uuid = col(row, "rule_id", "server_rule_mirror")?;
    let account_id: Uuid = col(row, "account_id", "server_rule_mirror")?;
    Ok(ServerRuleMirror {
        account_id: AccountId::from_uuid(account_id),
        rule_id: RuleId::from_uuid(rule_id),
        remote_rule_id: col(row, "remote_rule_id", "server_rule_mirror")?,
        synced_hash: col(row, "synced_hash", "server_rule_mirror")?,
        synced_at: col(row, "synced_at", "server_rule_mirror")?,
    })
}

fn row_to_auto_reply(row: &PgRow) -> StorageResult<AutoReplyConfig> {
    let account_id: Uuid = col(row, "account_id", "auto_reply")?;
    let interval_i32: i32 = col(row, "min_interval_days", "auto_reply")?;

    Ok(AutoReplyConfig {
        account_id: AccountId::from_uuid(account_id),
        enabled: col(row, "enabled", "auto_reply")?,
        subject: col(row, "subject", "auto_reply")?,
        body_text: col(row, "body_text", "auto_reply")?,
        body_html: col(row, "body_html", "auto_reply")?,
        starts_at: col(row, "starts_at", "auto_reply")?,
        ends_at: col(row, "ends_at", "auto_reply")?,
        contacts_only: col(row, "contacts_only", "auto_reply")?,
        internal_only: col(row, "internal_only", "auto_reply")?,
        min_interval_days: i32_to_u32(interval_i32, "auto_reply.min_interval_days")?,
        saved_at: col(row, "saved_at", "auto_reply")?,
    })
}

fn row_to_snooze(row: &PgRow) -> StorageResult<SnoozeRecord> {
    let account_id: Uuid = col(row, "account_id", "snooze")?;
    let thread_id: Uuid = col(row, "thread_id", "snooze")?;
    let orig_uuids: Vec<Uuid> = col(row, "original_container_ids", "snooze")?;
    let state_raw: String = col(row, "state", "snooze")?;

    Ok(SnoozeRecord {
        id: col(row, "id", "snooze")?,
        account_id: AccountId::from_uuid(account_id),
        thread_id: ThreadId::from_uuid(thread_id),
        original_container_ids: orig_uuids.into_iter().map(ContainerId::from_uuid).collect(),
        snooze_until: col(row, "snooze_until", "snooze")?,
        unsnooze_on_reply: col(row, "unsnooze_on_reply", "snooze")?,
        state: enum_from_str(&state_raw, "snooze.state")?,
        created_at: col(row, "created_at", "snooze")?,
        updated_at: col(row, "updated_at", "snooze")?,
    })
}

fn row_to_reply_reminder(row: &PgRow) -> StorageResult<ReplyReminder> {
    let account_id: Uuid = col(row, "account_id", "reply_reminder")?;
    let message_id: Uuid = col(row, "message_id", "reply_reminder")?;
    let thread_id: Uuid = col(row, "thread_id", "reply_reminder")?;
    let state_raw: String = col(row, "state", "reply_reminder")?;

    Ok(ReplyReminder {
        id: col(row, "id", "reply_reminder")?,
        account_id: AccountId::from_uuid(account_id),
        message_id: MessageId::from_uuid(message_id),
        thread_id: ThreadId::from_uuid(thread_id),
        remind_at: col(row, "remind_at", "reply_reminder")?,
        state: enum_from_str(&state_raw, "reply_reminder.state")?,
        created_at: col(row, "created_at", "reply_reminder")?,
        updated_at: col(row, "updated_at", "reply_reminder")?,
    })
}

#[async_trait]
impl WorkflowAndLeaseStore for PostgresStorage {
    async fn upsert_rule(&self, rule: &MailRule) -> StorageResult<()> {
        let match_mode = enum_to_str(&rule.match_mode, "mail_rule.match_mode")?;
        let conditions_json = to_json_value(&rule.conditions, "mail_rule.conditions")?;
        let actions_json = to_json_value(&rule.actions, "mail_rule.actions")?;

        sqlx::query(
            r"
            INSERT INTO mail_rules (
                id, account_id, name, enabled, priority, match_mode, conditions_json,
                actions_json, stop_processing, offload_to_server, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            ON CONFLICT (id) DO UPDATE
            SET account_id = EXCLUDED.account_id,
                name = EXCLUDED.name,
                enabled = EXCLUDED.enabled,
                priority = EXCLUDED.priority,
                match_mode = EXCLUDED.match_mode,
                conditions_json = EXCLUDED.conditions_json,
                actions_json = EXCLUDED.actions_json,
                stop_processing = EXCLUDED.stop_processing,
                offload_to_server = EXCLUDED.offload_to_server,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(rule.id.as_uuid())
        .bind(rule.account_id.as_uuid())
        .bind(&rule.name)
        .bind(rule.enabled)
        .bind(rule.priority)
        .bind(&match_mode)
        .bind(&conditions_json)
        .bind(&actions_json)
        .bind(rule.stop_processing)
        .bind(rule.offload_to_server)
        .bind(rule.created_at)
        .bind(rule.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "mail_rule", rule.id.to_string()))?;
        Ok(())
    }

    async fn get_rule(&self, id: RuleId) -> StorageResult<Option<MailRule>> {
        let row = sqlx::query(
            r"
            SELECT id, account_id, name, enabled, priority, match_mode, conditions_json,
                   actions_json, stop_processing, offload_to_server, created_at, updated_at
            FROM mail_rules
            WHERE id = $1
            ",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "mail_rule", id.to_string()))?;
        row.as_ref().map(row_to_rule).transpose()
    }

    async fn list_rules(&self, account_id: AccountId) -> StorageResult<Vec<MailRule>> {
        let rows = sqlx::query(
            r"
            SELECT id, account_id, name, enabled, priority, match_mode, conditions_json,
                   actions_json, stop_processing, offload_to_server, created_at, updated_at
            FROM mail_rules
            WHERE account_id = $1
            ORDER BY priority ASC, created_at ASC, id ASC
            ",
        )
        .bind(account_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "mail_rule", account_id.to_string()))?;
        rows.iter().map(row_to_rule).collect()
    }

    async fn reorder_rules(
        &self,
        account_id: AccountId,
        ordered_rule_ids: &[RuleId],
    ) -> StorageResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_error(e, "mail_rule", account_id.to_string()))?;

        for (idx, rule_id) in ordered_rule_ids.iter().enumerate() {
            let priority = i32::try_from(idx).map_err(|_| StorageError::InvalidInput {
                detail: "rule count exceeds i32 priority range".to_owned(),
            })?;
            sqlx::query(
                "UPDATE mail_rules SET priority = $3, updated_at = NOW() WHERE id = $1 AND account_id = $2",
            )
            .bind(rule_id.as_uuid())
            .bind(account_id.as_uuid())
            .bind(priority)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "mail_rule", rule_id.to_string()))?;
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "mail_rule", account_id.to_string()))?;
        Ok(())
    }

    async fn delete_rule(&self, id: RuleId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM mail_rules WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "mail_rule", id.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_server_rule_mirror(&self, mirror: &ServerRuleMirror) -> StorageResult<()> {
        sqlx::query(
            r"
            INSERT INTO server_rule_mirrors (rule_id, account_id, remote_rule_id, synced_hash, synced_at)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (rule_id) DO UPDATE
            SET account_id = EXCLUDED.account_id,
                remote_rule_id = EXCLUDED.remote_rule_id,
                synced_hash = EXCLUDED.synced_hash,
                synced_at = EXCLUDED.synced_at
            ",
        )
        .bind(mirror.rule_id.as_uuid())
        .bind(mirror.account_id.as_uuid())
        .bind(&mirror.remote_rule_id)
        .bind(&mirror.synced_hash)
        .bind(mirror.synced_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "server_rule_mirror", mirror.rule_id.to_string()))?;
        Ok(())
    }

    async fn list_server_rule_mirrors(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<ServerRuleMirror>> {
        let rows = sqlx::query(
            r"
            SELECT rule_id, account_id, remote_rule_id, synced_hash, synced_at
            FROM server_rule_mirrors
            WHERE account_id = $1
            ORDER BY synced_at DESC, rule_id ASC
            ",
        )
        .bind(account_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "server_rule_mirror", account_id.to_string()))?;
        rows.iter().map(row_to_mirror).collect()
    }

    async fn delete_server_rule_mirror(&self, rule_id: RuleId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM server_rule_mirrors WHERE rule_id = $1")
            .bind(rule_id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "server_rule_mirror", rule_id.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn get_auto_reply(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Option<AutoReplyConfig>> {
        let row = sqlx::query(
            r"
            SELECT account_id, enabled, subject, body_text, body_html, starts_at, ends_at,
                   contacts_only, internal_only, min_interval_days, saved_at
            FROM auto_replies
            WHERE account_id = $1
            ",
        )
        .bind(account_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "auto_reply", account_id.to_string()))?;
        row.as_ref().map(row_to_auto_reply).transpose()
    }

    async fn compare_and_swap_auto_reply(
        &self,
        config: &AutoReplyConfig,
        expected_saved_at: Option<DateTime<Utc>>,
    ) -> StorageResult<bool> {
        let interval = u32_to_i32(config.min_interval_days, "auto_reply.min_interval_days")?;

        if let Some(expected) = expected_saved_at {
            let res = sqlx::query(
                r"
                UPDATE auto_replies
                SET enabled = $2,
                    subject = $3,
                    body_text = $4,
                    body_html = $5,
                    starts_at = $6,
                    ends_at = $7,
                    contacts_only = $8,
                    internal_only = $9,
                    min_interval_days = $10,
                    saved_at = $11
                WHERE account_id = $1 AND saved_at = $12
                ",
            )
            .bind(config.account_id.as_uuid())
            .bind(config.enabled)
            .bind(&config.subject)
            .bind(&config.body_text)
            .bind(&config.body_html)
            .bind(config.starts_at)
            .bind(config.ends_at)
            .bind(config.contacts_only)
            .bind(config.internal_only)
            .bind(interval)
            .bind(config.saved_at)
            .bind(expected)
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "auto_reply", config.account_id.to_string()))?;
            Ok(res.rows_affected() > 0)
        } else {
            let inserted = sqlx::query(
                r"
                INSERT INTO auto_replies (
                    account_id, enabled, subject, body_text, body_html, starts_at, ends_at,
                    contacts_only, internal_only, min_interval_days, saved_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                ON CONFLICT (account_id) DO NOTHING
                RETURNING account_id
                ",
            )
            .bind(config.account_id.as_uuid())
            .bind(config.enabled)
            .bind(&config.subject)
            .bind(&config.body_text)
            .bind(&config.body_html)
            .bind(config.starts_at)
            .bind(config.ends_at)
            .bind(config.contacts_only)
            .bind(config.internal_only)
            .bind(interval)
            .bind(config.saved_at)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "auto_reply", config.account_id.to_string()))?;
            Ok(inserted.is_some())
        }
    }

    async fn upsert_snooze(&self, snooze: &SnoozeRecord) -> StorageResult<()> {
        let orig_uuids: Vec<Uuid> = snooze
            .original_container_ids
            .iter()
            .map(ContainerId::as_uuid)
            .collect();
        let state = enum_to_str(&snooze.state, "snooze.state")?;

        sqlx::query(
            r"
            INSERT INTO snoozes (
                id, account_id, thread_id, original_container_ids, snooze_until,
                unsnooze_on_reply, state, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            ON CONFLICT (id) DO UPDATE
            SET account_id = EXCLUDED.account_id,
                thread_id = EXCLUDED.thread_id,
                original_container_ids = EXCLUDED.original_container_ids,
                snooze_until = EXCLUDED.snooze_until,
                unsnooze_on_reply = EXCLUDED.unsnooze_on_reply,
                state = EXCLUDED.state,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(&snooze.id)
        .bind(snooze.account_id.as_uuid())
        .bind(snooze.thread_id.as_uuid())
        .bind(&orig_uuids)
        .bind(snooze.snooze_until)
        .bind(snooze.unsnooze_on_reply)
        .bind(&state)
        .bind(snooze.created_at)
        .bind(snooze.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "snooze", &snooze.id))?;
        Ok(())
    }

    async fn get_snooze(&self, id: &str) -> StorageResult<Option<SnoozeRecord>> {
        let row = sqlx::query(
            r"
            SELECT id, account_id, thread_id, original_container_ids, snooze_until,
                   unsnooze_on_reply, state, created_at, updated_at
            FROM snoozes
            WHERE id = $1
            ",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "snooze", id))?;
        row.as_ref().map(row_to_snooze).transpose()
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
            r"
            SELECT id, account_id, thread_id, original_container_ids, snooze_until,
                   unsnooze_on_reply, state, created_at, updated_at
            FROM snoozes
            WHERE state = 'active' AND snooze_until <= $1
            ORDER BY snooze_until ASC, id ASC
            LIMIT $2
            ",
        )
        .bind(as_of)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "snooze", "list_due"))?;
        rows.iter().map(row_to_snooze).collect()
    }

    async fn update_snooze_state(
        &self,
        id: &str,
        state: SnoozeState,
        updated_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let state_str = enum_to_str(&state, "snooze.state")?;
        let res = sqlx::query("UPDATE snoozes SET state = $2, updated_at = $3 WHERE id = $1")
            .bind(id)
            .bind(&state_str)
            .bind(updated_at)
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "snooze", id))?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_reply_reminder(&self, reminder: &ReplyReminder) -> StorageResult<()> {
        let state = enum_to_str(&reminder.state, "reply_reminder.state")?;
        sqlx::query(
            r"
            INSERT INTO reply_reminders (
                id, account_id, message_id, thread_id, remind_at, state, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            ON CONFLICT (id) DO UPDATE
            SET account_id = EXCLUDED.account_id,
                message_id = EXCLUDED.message_id,
                thread_id = EXCLUDED.thread_id,
                remind_at = EXCLUDED.remind_at,
                state = EXCLUDED.state,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(&reminder.id)
        .bind(reminder.account_id.as_uuid())
        .bind(reminder.message_id.as_uuid())
        .bind(reminder.thread_id.as_uuid())
        .bind(reminder.remind_at)
        .bind(&state)
        .bind(reminder.created_at)
        .bind(reminder.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "reply_reminder", &reminder.id))?;
        Ok(())
    }

    async fn get_reply_reminder(&self, id: &str) -> StorageResult<Option<ReplyReminder>> {
        let row = sqlx::query(
            r"
            SELECT id, account_id, message_id, thread_id, remind_at, state, created_at, updated_at
            FROM reply_reminders
            WHERE id = $1
            ",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "reply_reminder", id))?;
        row.as_ref().map(row_to_reply_reminder).transpose()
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
            r"
            SELECT id, account_id, message_id, thread_id, remind_at, state, created_at, updated_at
            FROM reply_reminders
            WHERE state = 'armed' AND remind_at <= $1
            ORDER BY remind_at ASC, id ASC
            LIMIT $2
            ",
        )
        .bind(as_of)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "reply_reminder", "list_due"))?;
        rows.iter().map(row_to_reply_reminder).collect()
    }

    async fn update_reply_reminder_state(
        &self,
        id: &str,
        state: ReplyReminderState,
        updated_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let state_str = enum_to_str(&state, "reply_reminder.state")?;
        let res =
            sqlx::query("UPDATE reply_reminders SET state = $2, updated_at = $3 WHERE id = $1")
                .bind(id)
                .bind(&state_str)
                .bind(updated_at)
                .execute(&self.pool)
                .await
                .map_err(|e| map_sqlx_error(e, "reply_reminder", id))?;
        Ok(res.rows_affected() > 0)
    }

    async fn get_sync_checkpoint(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        scope_key: &str,
    ) -> StorageResult<Option<SyncCheckpoint>> {
        workflows_leases::get_sync_checkpoint(&self.pool, account_id, domain, scope_key).await
    }

    async fn upsert_sync_checkpoint(&self, checkpoint: &SyncCheckpoint) -> StorageResult<()> {
        workflows_leases::upsert_sync_checkpoint(&self.pool, checkpoint).await
    }

    async fn delete_sync_checkpoint(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        scope_key: &str,
    ) -> StorageResult<bool> {
        workflows_leases::delete_sync_checkpoint(&self.pool, account_id, domain, scope_key).await
    }

    async fn acquire_sync_lease(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        holder_id: &str,
        now: DateTime<Utc>,
        ttl_secs: u64,
    ) -> StorageResult<Option<SyncLease>> {
        workflows_leases::acquire_sync_lease(
            &self.pool, account_id, domain, holder_id, now, ttl_secs,
        )
        .await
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
        workflows_leases::renew_sync_lease(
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
        workflows_leases::release_sync_lease(&self.pool, account_id, domain, holder_id, lease_epoch)
            .await
    }

    async fn bump_wakeup_seq(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
    ) -> StorageResult<u64> {
        workflows_leases::bump_wakeup_seq(&self.pool, account_id, domain).await
    }

    async fn ack_wakeup_seq(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        lease_epoch: u64,
        processed_seq: u64,
    ) -> StorageResult<bool> {
        workflows_leases::ack_wakeup_seq(&self.pool, account_id, domain, lease_epoch, processed_seq)
            .await
    }

    async fn enqueue_automation(&self, job: &ScheduledAutomation) -> StorageResult<()> {
        workflows_leases::enqueue_automation(&self.pool, job).await
    }

    async fn get_automation(&self, id: &str) -> StorageResult<Option<ScheduledAutomation>> {
        workflows_leases::get_automation(&self.pool, id).await
    }

    async fn claim_due_automations(
        &self,
        worker_id: &str,
        now: DateTime<Utc>,
        lease_ttl_secs: u64,
        limit: u32,
    ) -> StorageResult<Vec<ScheduledAutomation>> {
        workflows_leases::claim_due_automations(&self.pool, worker_id, now, lease_ttl_secs, limit)
            .await
    }

    async fn complete_automation(&self, id: &str, claim_token: &str) -> StorageResult<bool> {
        workflows_leases::complete_automation(&self.pool, id, claim_token).await
    }

    async fn fail_automation(
        &self,
        id: &str,
        claim_token: &str,
        error: &str,
        retry_at: Option<DateTime<Utc>>,
    ) -> StorageResult<bool> {
        workflows_leases::fail_automation(&self.pool, id, claim_token, error, retry_at).await
    }

    async fn mark_automation_maybe_sent(
        &self,
        id: &str,
        claim_token: &str,
        reason: &str,
    ) -> StorageResult<bool> {
        workflows_leases::mark_automation_maybe_sent(&self.pool, id, claim_token, reason).await
    }

    async fn cancel_automation(&self, id: &str) -> StorageResult<bool> {
        workflows_leases::cancel_automation(&self.pool, id).await
    }
}
