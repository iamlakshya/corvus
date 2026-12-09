use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, ApprovalId, ApprovalRequest, ApprovalStatus, AuditEntry, AuditId, BindingId,
    ConnectedAccount, EndpointBinding, MtaId, MtaRelay, Page, PageCursor, Principal, PrincipalId,
    Profile, ProfileId,
};
use sqlx::{QueryBuilder, Row, Sqlite};
use storage_core::{
    AccountAndPrincipalStore, AuditUndoOp, IdempotencyRecord, IdempotencyReservation,
    IdempotencyState, StorageError, StorageHealth, StorageResult,
};

use crate::codec::{
    KeysetCursor, enum_tag, fmt_opt_ts, fmt_ts, from_json, i64_to_u32, map_sqlx, parse_enum_tag,
    parse_id, parse_opt_ts, parse_ts, to_json,
};
use crate::{SCHEMA_VERSION, SqliteStorage};

#[async_trait]
impl AccountAndPrincipalStore for SqliteStorage {
    async fn health_check(&self) -> StorageResult<StorageHealth> {
        let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(StorageHealth {
            backend_name: "sqlite".to_owned(),
            healthy: true,
            schema_version: SCHEMA_VERSION,
            capabilities: self.capabilities,
            detail: Some(format!("journal_mode={mode}")),
        })
    }

    async fn upsert_profile(&self, profile: &Profile) -> StorageResult<()> {
        let account_ids_json = to_json(&profile.account_ids)?;
        let payload_json = to_json(profile)?;
        sqlx::query(
            "INSERT INTO profiles (id, name, account_ids_json, is_default, payload_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                account_ids_json = excluded.account_ids_json,
                is_default = excluded.is_default,
                payload_json = excluded.payload_json,
                updated_at = excluded.updated_at",
        )
        .bind(profile.id.to_string())
        .bind(&profile.name)
        .bind(account_ids_json)
        .bind(i32::from(profile.is_default))
        .bind(payload_json)
        .bind(fmt_ts(profile.created_at))
        .bind(fmt_ts(profile.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_profile(&self, id: ProfileId) -> StorageResult<Option<Profile>> {
        let row: Option<String> =
            sqlx::query_scalar("SELECT payload_json FROM profiles WHERE id = ?1")
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx)?;
        row.as_deref().map(from_json).transpose()
    }

    async fn list_profiles(&self) -> StorageResult<Vec<Profile>> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT payload_json FROM profiles ORDER BY is_default DESC, name ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(|r| from_json(r)).collect()
    }

    async fn delete_profile(&self, id: ProfileId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM profiles WHERE id = ?1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_account(&self, account: &ConnectedAccount) -> StorageResult<()> {
        let status = enum_tag(&account.status)?;
        let profile_ids_json = to_json(&account.profile_ids)?;
        let payload_json = to_json(account)?;
        sqlx::query(
            "INSERT INTO connected_accounts (id, primary_email, status, profile_ids_json, payload_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                primary_email = excluded.primary_email,
                status = excluded.status,
                profile_ids_json = excluded.profile_ids_json,
                payload_json = excluded.payload_json,
                updated_at = excluded.updated_at",
        )
        .bind(account.id.to_string())
        .bind(&account.primary_email)
        .bind(status)
        .bind(profile_ids_json)
        .bind(payload_json)
        .bind(fmt_ts(account.created_at))
        .bind(fmt_ts(account.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_account(&self, id: AccountId) -> StorageResult<Option<ConnectedAccount>> {
        let row: Option<String> =
            sqlx::query_scalar("SELECT payload_json FROM connected_accounts WHERE id = ?1")
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx)?;
        row.as_deref().map(from_json).transpose()
    }

    async fn list_accounts(
        &self,
        profile_id: Option<ProfileId>,
    ) -> StorageResult<Vec<ConnectedAccount>> {
        let rows: Vec<String> = if let Some(pid) = profile_id {
            sqlx::query_scalar(
                "SELECT a.payload_json
                 FROM connected_accounts a
                 WHERE EXISTS (
                     SELECT 1 FROM json_each(a.profile_ids_json) WHERE value = ?1
                 ) OR EXISTS (
                     SELECT 1 FROM profiles p, json_each(p.account_ids_json)
                     WHERE p.id = ?1 AND json_each.value = a.id
                 )
                 ORDER BY a.created_at ASC, a.id ASC",
            )
            .bind(pid.to_string())
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx)?
        } else {
            sqlx::query_scalar(
                "SELECT payload_json FROM connected_accounts ORDER BY created_at ASC, id ASC",
            )
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx)?
        };
        rows.iter().map(|r| from_json(r)).collect()
    }

    async fn delete_account(&self, id: AccountId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM connected_accounts WHERE id = ?1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_binding(&self, binding: &EndpointBinding) -> StorageResult<()> {
        let domain = enum_tag(&binding.domain)?;
        let protocol = enum_tag(&binding.protocol)?;
        let payload_json = to_json(binding)?;
        sqlx::query(
            "INSERT INTO endpoint_bindings (id, account_id, domain, protocol, payload_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                account_id = excluded.account_id,
                domain = excluded.domain,
                protocol = excluded.protocol,
                payload_json = excluded.payload_json,
                updated_at = excluded.updated_at",
        )
        .bind(binding.id.to_string())
        .bind(binding.account_id.to_string())
        .bind(domain)
        .bind(protocol)
        .bind(payload_json)
        .bind(fmt_ts(binding.created_at))
        .bind(fmt_ts(binding.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn list_bindings_for_account(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<EndpointBinding>> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT payload_json FROM endpoint_bindings WHERE account_id = ?1 ORDER BY domain ASC, id ASC",
        )
        .bind(account_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(|r| from_json(r)).collect()
    }

    async fn delete_binding(&self, id: BindingId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM endpoint_bindings WHERE id = ?1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_mta_relay(&self, relay: &MtaRelay) -> StorageResult<()> {
        let payload_json = to_json(relay)?;
        sqlx::query(
            "INSERT INTO mta_relays (id, name, enabled, payload_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                enabled = excluded.enabled,
                payload_json = excluded.payload_json,
                updated_at = excluded.updated_at",
        )
        .bind(relay.id.to_string())
        .bind(&relay.name)
        .bind(i32::from(relay.enabled))
        .bind(payload_json)
        .bind(fmt_ts(relay.created_at))
        .bind(fmt_ts(relay.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_mta_relay(&self, id: MtaId) -> StorageResult<Option<MtaRelay>> {
        let row: Option<String> =
            sqlx::query_scalar("SELECT payload_json FROM mta_relays WHERE id = ?1")
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx)?;
        row.as_deref().map(from_json).transpose()
    }

    async fn list_mta_relays(&self) -> StorageResult<Vec<MtaRelay>> {
        let rows: Vec<String> =
            sqlx::query_scalar("SELECT payload_json FROM mta_relays ORDER BY name ASC, id ASC")
                .fetch_all(&self.pool)
                .await
                .map_err(map_sqlx)?;
        rows.iter().map(|r| from_json(r)).collect()
    }

    async fn delete_mta_relay(&self, id: MtaId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM mta_relays WHERE id = ?1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_principal(&self, principal: &Principal) -> StorageResult<()> {
        let payload_json = to_json(principal)?;
        sqlx::query(
            "INSERT INTO principals (id, name, token_hash, revoked, expires_at, payload_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                token_hash = excluded.token_hash,
                revoked = excluded.revoked,
                expires_at = excluded.expires_at,
                payload_json = excluded.payload_json,
                updated_at = excluded.updated_at",
        )
        .bind(principal.id.to_string())
        .bind(&principal.name)
        .bind(&principal.token_hash)
        .bind(i32::from(principal.revoked))
        .bind(fmt_opt_ts(principal.expires_at))
        .bind(payload_json)
        .bind(fmt_ts(principal.created_at))
        .bind(fmt_ts(principal.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_principal(&self, id: PrincipalId) -> StorageResult<Option<Principal>> {
        let row =
            sqlx::query("SELECT payload_json, revoked, updated_at FROM principals WHERE id = ?1")
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx)?;
        row.as_ref().map(decode_principal_row).transpose()
    }

    async fn get_principal_by_token_hash(
        &self,
        token_hash: &str,
    ) -> StorageResult<Option<Principal>> {
        let row = sqlx::query(
            "SELECT payload_json, revoked, updated_at FROM principals WHERE token_hash = ?1",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        row.as_ref().map(decode_principal_row).transpose()
    }

    async fn list_principals(&self) -> StorageResult<Vec<Principal>> {
        let rows = sqlx::query(
            "SELECT payload_json, revoked, updated_at FROM principals ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(decode_principal_row).collect()
    }

    async fn revoke_principal(
        &self,
        id: PrincipalId,
        revoked_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let res = sqlx::query(
            "UPDATE principals SET revoked = 1, updated_at = ?2 WHERE id = ?1 AND revoked = 0",
        )
        .bind(id.to_string())
        .bind(fmt_ts(revoked_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn reserve_idempotency(
        &self,
        record: &IdempotencyRecord,
        now: DateTime<Utc>,
    ) -> StorageResult<IdempotencyReservation> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        let pid = record.principal_id.to_string();
        let now_s = fmt_ts(now);

        sqlx::query(
            "DELETE FROM idempotency_records
             WHERE principal_id = ?1 AND operation = ?2 AND idempotency_key = ?3 AND expires_at <= ?4",
        )
        .bind(&pid)
        .bind(&record.operation)
        .bind(&record.idempotency_key)
        .bind(&now_s)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        let state_tag = enum_tag(&record.state)?;
        let resp_json = record.response_json.as_ref().map(to_json).transpose()?;
        let inserted = sqlx::query(
            "INSERT OR IGNORE INTO idempotency_records
             (principal_id, operation, idempotency_key, request_payload_sha256, state, response_json, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(&pid)
        .bind(&record.operation)
        .bind(&record.idempotency_key)
        .bind(&record.request_payload_sha256)
        .bind(state_tag)
        .bind(resp_json)
        .bind(fmt_ts(record.created_at))
        .bind(fmt_ts(record.expires_at))
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        if inserted.rows_affected() == 1 {
            tx.commit().await.map_err(map_sqlx)?;
            return Ok(IdempotencyReservation::Acquired);
        }

        let row = sqlx::query(
            "SELECT principal_id, operation, idempotency_key, request_payload_sha256, state, response_json, created_at, expires_at
             FROM idempotency_records
             WHERE principal_id = ?1 AND operation = ?2 AND idempotency_key = ?3",
        )
        .bind(&pid)
        .bind(&record.operation)
        .bind(&record.idempotency_key)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)?;

        let existing = decode_idempotency_row(&row)?;
        Ok(IdempotencyReservation::Existing(existing))
    }

    async fn complete_idempotency(
        &self,
        principal_id: PrincipalId,
        operation: &str,
        idempotency_key: &str,
        response_json: &serde_json::Value,
    ) -> StorageResult<()> {
        let encoded = to_json(response_json)?;
        let res = sqlx::query(
            "UPDATE idempotency_records
             SET state = 'completed', response_json = ?4
             WHERE principal_id = ?1 AND operation = ?2 AND idempotency_key = ?3",
        )
        .bind(principal_id.to_string())
        .bind(operation)
        .bind(idempotency_key)
        .bind(encoded)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        if res.rows_affected() == 0 {
            return Err(StorageError::NotFound {
                entity: "idempotency_record",
                id: format!("{principal_id}:{operation}:{idempotency_key}"),
            });
        }
        Ok(())
    }

    async fn fail_idempotency(
        &self,
        principal_id: PrincipalId,
        operation: &str,
        idempotency_key: &str,
    ) -> StorageResult<bool> {
        let res = sqlx::query(
            "UPDATE idempotency_records
             SET state = 'failed'
             WHERE principal_id = ?1 AND operation = ?2 AND idempotency_key = ?3 AND state = 'in_progress'",
        )
        .bind(principal_id.to_string())
        .bind(operation)
        .bind(idempotency_key)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn append_audit(
        &self,
        entry: &AuditEntry,
        undo_op: Option<&AuditUndoOp>,
    ) -> StorageResult<()> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        let payload_json = to_json(entry)?;
        sqlx::query(
            "INSERT INTO audit_log
             (id, principal_id, account_id, operation, required_capability, allowed, undoable, undone_at, occurred_at, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .bind(entry.id.to_string())
        .bind(entry.principal_id.to_string())
        .bind(entry.account_id.map(|a| a.to_string()))
        .bind(&entry.operation)
        .bind(&entry.required_capability)
        .bind(i32::from(entry.allowed))
        .bind(i32::from(entry.undoable))
        .bind(fmt_opt_ts(entry.undone_at))
        .bind(fmt_ts(entry.occurred_at))
        .bind(payload_json)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        if let Some(undo) = undo_op {
            let inv_json = to_json(&undo.inverse_payload_json)?;
            sqlx::query(
                "INSERT INTO audit_undo_ops (audit_id, op_kind, inverse_payload_json, expires_at)
                 VALUES (?1, ?2, ?3, ?4)",
            )
            .bind(undo.audit_id.to_string())
            .bind(&undo.op_kind)
            .bind(inv_json)
            .bind(fmt_ts(undo.expires_at))
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        }

        tx.commit().await.map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_audit_with_undo(
        &self,
        id: AuditId,
    ) -> StorageResult<Option<(AuditEntry, Option<AuditUndoOp>)>> {
        let row = sqlx::query(
            "SELECT a.payload_json, a.undone_at, u.op_kind, u.inverse_payload_json, u.expires_at
             FROM audit_log a
             LEFT JOIN audit_undo_ops u ON u.audit_id = a.id
             WHERE a.id = ?1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;

        let Some(row) = row else {
            return Ok(None);
        };
        let payload: String = row.try_get("payload_json").map_err(map_sqlx)?;
        let undone_at: Option<String> = row.try_get("undone_at").map_err(map_sqlx)?;
        let mut entry: AuditEntry = from_json(&payload)?;
        entry.undone_at = parse_opt_ts(undone_at)?;

        let op_kind: Option<String> = row.try_get("op_kind").map_err(map_sqlx)?;
        let undo = if let Some(kind) = op_kind {
            let inv_raw: String = row.try_get("inverse_payload_json").map_err(map_sqlx)?;
            let exp_raw: String = row.try_get("expires_at").map_err(map_sqlx)?;
            Some(AuditUndoOp {
                audit_id: entry.id,
                op_kind: kind,
                inverse_payload_json: from_json(&inv_raw)?,
                expires_at: parse_ts(&exp_raw)?,
            })
        } else {
            None
        };
        Ok(Some((entry, undo)))
    }

    async fn list_audit(
        &self,
        principal_id: Option<PrincipalId>,
        account_id: Option<AccountId>,
        limit: u32,
        cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<AuditEntry>> {
        if limit == 0 {
            return Ok(Page::empty());
        }
        let decoded_cursor = cursor.map(KeysetCursor::decode).transpose()?;
        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT payload_json, undone_at, occurred_at, id FROM audit_log WHERE 1=1",
        );
        if let Some(pid) = principal_id {
            qb.push(" AND principal_id = ").push_bind(pid.to_string());
        }
        if let Some(aid) = account_id {
            qb.push(" AND account_id = ").push_bind(aid.to_string());
        }
        if let Some(cur) = decoded_cursor {
            qb.push(" AND (occurred_at < ")
                .push_bind(cur.k.clone())
                .push(" OR (occurred_at = ")
                .push_bind(cur.k)
                .push(" AND id < ")
                .push_bind(cur.id)
                .push("))");
        }
        qb.push(" ORDER BY occurred_at DESC, id DESC LIMIT ")
            .push_bind(i64::from(limit) + 1);

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        let has_more = rows.len() > limit as usize;
        let mut items = Vec::with_capacity(rows.len().min(limit as usize));
        let mut last_key = None;
        for row in rows.into_iter().take(limit as usize) {
            let payload: String = row.try_get("payload_json").map_err(map_sqlx)?;
            let undone_at: Option<String> = row.try_get("undone_at").map_err(map_sqlx)?;
            let occurred_at: String = row.try_get("occurred_at").map_err(map_sqlx)?;
            let id_str: String = row.try_get("id").map_err(map_sqlx)?;
            let mut entry: AuditEntry = from_json(&payload)?;
            entry.undone_at = parse_opt_ts(undone_at)?;
            last_key = Some((occurred_at, id_str));
            items.push(entry);
        }
        let next_cursor = if has_more {
            last_key
                .map(|(k, id)| KeysetCursor::encode(k, id))
                .transpose()?
        } else {
            None
        };
        Ok(Page::new(items, next_cursor, None))
    }

    async fn mark_audit_undone(
        &self,
        id: AuditId,
        undone_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let res = sqlx::query(
            "UPDATE audit_log SET undone_at = ?2 WHERE id = ?1 AND undoable = 1 AND undone_at IS NULL",
        )
        .bind(id.to_string())
        .bind(fmt_ts(undone_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn create_approval(&self, request: &ApprovalRequest) -> StorageResult<()> {
        let status = enum_tag(&request.status)?;
        let payload_json = to_json(request)?;
        sqlx::query(
            "INSERT INTO send_approvals
             (id, account_id, requested_by, status, reviewed_by, review_note, created_at, reviewed_at, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(request.id.to_string())
        .bind(request.account_id.to_string())
        .bind(request.requested_by.to_string())
        .bind(status)
        .bind(request.reviewed_by.map(|p| p.to_string()))
        .bind(&request.review_note)
        .bind(fmt_ts(request.created_at))
        .bind(fmt_opt_ts(request.reviewed_at))
        .bind(payload_json)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_approval(&self, id: ApprovalId) -> StorageResult<Option<ApprovalRequest>> {
        let row = sqlx::query(
            "SELECT payload_json, status, reviewed_by, review_note, reviewed_at
             FROM send_approvals WHERE id = ?1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        row.as_ref().map(decode_approval_row).transpose()
    }

    async fn list_approvals(
        &self,
        status: Option<ApprovalStatus>,
        account_id: Option<AccountId>,
        limit: u32,
        cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<ApprovalRequest>> {
        if limit == 0 {
            return Ok(Page::empty());
        }
        let decoded_cursor = cursor.map(KeysetCursor::decode).transpose()?;
        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT payload_json, status, reviewed_by, review_note, reviewed_at, created_at, id
             FROM send_approvals WHERE 1=1",
        );
        if let Some(st) = status {
            qb.push(" AND status = ").push_bind(enum_tag(&st)?);
        }
        if let Some(aid) = account_id {
            qb.push(" AND account_id = ").push_bind(aid.to_string());
        }
        if let Some(cur) = decoded_cursor {
            qb.push(" AND (created_at < ")
                .push_bind(cur.k.clone())
                .push(" OR (created_at = ")
                .push_bind(cur.k)
                .push(" AND id < ")
                .push_bind(cur.id)
                .push("))");
        }
        qb.push(" ORDER BY created_at DESC, id DESC LIMIT ")
            .push_bind(i64::from(limit) + 1);

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        let has_more = rows.len() > limit as usize;
        let mut items = Vec::with_capacity(rows.len().min(limit as usize));
        let mut last_key = None;
        for row in rows.into_iter().take(limit as usize) {
            let created_at: String = row.try_get("created_at").map_err(map_sqlx)?;
            let id_str: String = row.try_get("id").map_err(map_sqlx)?;
            items.push(decode_approval_row(&row)?);
            last_key = Some((created_at, id_str));
        }
        let next_cursor = if has_more {
            last_key
                .map(|(k, id)| KeysetCursor::encode(k, id))
                .transpose()?
        } else {
            None
        };
        Ok(Page::new(items, next_cursor, None))
    }

    async fn update_approval_status(
        &self,
        id: ApprovalId,
        expected_status: ApprovalStatus,
        new_status: ApprovalStatus,
        reviewed_by: Option<PrincipalId>,
        review_note: Option<&str>,
        reviewed_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let exp_tag = enum_tag(&expected_status)?;
        let new_tag = enum_tag(&new_status)?;
        let res = sqlx::query(
            "UPDATE send_approvals
             SET status = ?3, reviewed_by = ?4, review_note = ?5, reviewed_at = ?6
             WHERE id = ?1 AND status = ?2",
        )
        .bind(id.to_string())
        .bind(exp_tag)
        .bind(new_tag)
        .bind(reviewed_by.map(|p| p.to_string()))
        .bind(review_note)
        .bind(fmt_ts(reviewed_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn count_recent_sends(
        &self,
        principal_id: PrincipalId,
        since: DateTime<Utc>,
    ) -> StorageResult<u32> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_log
             WHERE principal_id = ?1
               AND allowed = 1
               AND occurred_at >= ?2
               AND (
                   required_capability = 'mail:send'
                   OR operation IN ('mail.send', 'mail.send_message', 'mail.send_draft', 'send', 'send_message', 'send_draft')
               )",
        )
        .bind(principal_id.to_string())
        .bind(fmt_ts(since))
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(i64_to_u32(count))
    }
}

fn decode_principal_row(row: &sqlx::sqlite::SqliteRow) -> StorageResult<Principal> {
    let payload: String = row.try_get("payload_json").map_err(map_sqlx)?;
    let revoked: i32 = row.try_get("revoked").map_err(map_sqlx)?;
    let updated_at: String = row.try_get("updated_at").map_err(map_sqlx)?;
    let mut principal: Principal = from_json(&payload)?;
    principal.revoked = revoked != 0;
    principal.updated_at = parse_ts(&updated_at)?;
    Ok(principal)
}

fn decode_idempotency_row(row: &sqlx::sqlite::SqliteRow) -> StorageResult<IdempotencyRecord> {
    let pid_str: String = row.try_get("principal_id").map_err(map_sqlx)?;
    let state_str: String = row.try_get("state").map_err(map_sqlx)?;
    let resp_raw: Option<String> = row.try_get("response_json").map_err(map_sqlx)?;
    let created_raw: String = row.try_get("created_at").map_err(map_sqlx)?;
    let expires_raw: String = row.try_get("expires_at").map_err(map_sqlx)?;
    Ok(IdempotencyRecord {
        principal_id: parse_id(&pid_str)?,
        operation: row.try_get("operation").map_err(map_sqlx)?,
        idempotency_key: row.try_get("idempotency_key").map_err(map_sqlx)?,
        request_payload_sha256: row.try_get("request_payload_sha256").map_err(map_sqlx)?,
        state: parse_enum_tag::<IdempotencyState>(&state_str)?,
        response_json: resp_raw.as_deref().map(from_json).transpose()?,
        created_at: parse_ts(&created_raw)?,
        expires_at: parse_ts(&expires_raw)?,
    })
}

fn decode_approval_row(row: &sqlx::sqlite::SqliteRow) -> StorageResult<ApprovalRequest> {
    let payload: String = row.try_get("payload_json").map_err(map_sqlx)?;
    let status_str: String = row.try_get("status").map_err(map_sqlx)?;
    let reviewed_by: Option<String> = row.try_get("reviewed_by").map_err(map_sqlx)?;
    let review_note: Option<String> = row.try_get("review_note").map_err(map_sqlx)?;
    let reviewed_at: Option<String> = row.try_get("reviewed_at").map_err(map_sqlx)?;
    let mut req: ApprovalRequest = from_json(&payload)?;
    req.status = parse_enum_tag(&status_str)?;
    req.reviewed_by = reviewed_by.as_deref().map(parse_id).transpose()?;
    req.review_note = review_note;
    req.reviewed_at = parse_opt_ts(reviewed_at)?;
    Ok(req)
}
