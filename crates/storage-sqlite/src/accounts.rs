use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, ApprovalId, ApprovalRequest, ApprovalStatus, AuditEntry, AuditId, BindingId,
    ConnectedAccount, EndpointBinding, MtaId, MtaRelay, Page, PageCursor, Principal, PrincipalId,
    Profile, ProfileId,
};
use sqlx::sqlite::SqliteRow;
use storage_core::{
    AccountAndPrincipalStore, AuditUndoOp, IdempotencyRecord, IdempotencyReservation,
    StorageHealth, StorageResult,
};

use crate::accounts_audit;
use crate::codec::{enum_tag, fmt_opt_ts, fmt_ts, from_json, map_sqlx, parse_ts, to_json};
use crate::db::{delete_by_key, fetch_json_all, fetch_json_by_key, fetch_json_opt, row_get};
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
        .bind(to_json(&profile.account_ids)?)
        .bind(i32::from(profile.is_default))
        .bind(to_json(profile)?)
        .bind(fmt_ts(profile.created_at))
        .bind(fmt_ts(profile.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_profile(&self, id: ProfileId) -> StorageResult<Option<Profile>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM profiles WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn list_profiles(&self) -> StorageResult<Vec<Profile>> {
        fetch_json_all(
            &self.pool,
            "SELECT payload_json FROM profiles ORDER BY is_default DESC, name ASC, id ASC",
        )
        .await
    }

    async fn delete_profile(&self, id: ProfileId) -> StorageResult<bool> {
        delete_by_key(
            &self.pool,
            "DELETE FROM profiles WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn upsert_account(&self, account: &ConnectedAccount) -> StorageResult<()> {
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
        .bind(enum_tag(&account.status)?)
        .bind(to_json(&account.profile_ids)?)
        .bind(to_json(account)?)
        .bind(fmt_ts(account.created_at))
        .bind(fmt_ts(account.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_account(&self, id: AccountId) -> StorageResult<Option<ConnectedAccount>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM connected_accounts WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn list_accounts(
        &self,
        profile_id: Option<ProfileId>,
    ) -> StorageResult<Vec<ConnectedAccount>> {
        if let Some(pid) = profile_id {
            fetch_json_by_key(
                &self.pool,
                "SELECT a.payload_json
                 FROM connected_accounts a
                 WHERE EXISTS (
                     SELECT 1 FROM json_each(a.profile_ids_json) WHERE value = ?1
                 ) OR EXISTS (
                     SELECT 1 FROM profiles p, json_each(p.account_ids_json)
                     WHERE p.id = ?1 AND json_each.value = a.id
                 )
                 ORDER BY a.created_at ASC, a.id ASC",
                &pid.to_string(),
            )
            .await
        } else {
            fetch_json_all(
                &self.pool,
                "SELECT payload_json FROM connected_accounts ORDER BY created_at ASC, id ASC",
            )
            .await
        }
    }

    async fn delete_account(&self, id: AccountId) -> StorageResult<bool> {
        delete_by_key(
            &self.pool,
            "DELETE FROM connected_accounts WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn upsert_binding(&self, binding: &EndpointBinding) -> StorageResult<()> {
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
        .bind(enum_tag(&binding.domain)?)
        .bind(enum_tag(&binding.protocol)?)
        .bind(to_json(binding)?)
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
        fetch_json_by_key(
            &self.pool,
            "SELECT payload_json FROM endpoint_bindings WHERE account_id = ?1 ORDER BY domain ASC, id ASC",
            &account_id.to_string(),
        )
        .await
    }

    async fn delete_binding(&self, id: BindingId) -> StorageResult<bool> {
        delete_by_key(
            &self.pool,
            "DELETE FROM endpoint_bindings WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn upsert_mta_relay(&self, relay: &MtaRelay) -> StorageResult<()> {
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
        .bind(to_json(relay)?)
        .bind(fmt_ts(relay.created_at))
        .bind(fmt_ts(relay.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_mta_relay(&self, id: MtaId) -> StorageResult<Option<MtaRelay>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM mta_relays WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn list_mta_relays(&self) -> StorageResult<Vec<MtaRelay>> {
        fetch_json_all(
            &self.pool,
            "SELECT payload_json FROM mta_relays ORDER BY name ASC, id ASC",
        )
        .await
    }

    async fn delete_mta_relay(&self, id: MtaId) -> StorageResult<bool> {
        delete_by_key(
            &self.pool,
            "DELETE FROM mta_relays WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn upsert_principal(&self, principal: &Principal) -> StorageResult<()> {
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
        .bind(to_json(principal)?)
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
        accounts_audit::reserve_idempotency(&self.pool, record, now).await
    }

    async fn complete_idempotency(
        &self,
        principal_id: PrincipalId,
        operation: &str,
        idempotency_key: &str,
        response_json: &serde_json::Value,
    ) -> StorageResult<()> {
        accounts_audit::complete_idempotency(
            &self.pool,
            principal_id,
            operation,
            idempotency_key,
            response_json,
        )
        .await
    }

    async fn fail_idempotency(
        &self,
        principal_id: PrincipalId,
        operation: &str,
        idempotency_key: &str,
    ) -> StorageResult<bool> {
        accounts_audit::fail_idempotency(&self.pool, principal_id, operation, idempotency_key).await
    }

    async fn append_audit(
        &self,
        entry: &AuditEntry,
        undo_op: Option<&AuditUndoOp>,
    ) -> StorageResult<()> {
        accounts_audit::append_audit(&self.pool, entry, undo_op).await
    }

    async fn get_audit_with_undo(
        &self,
        id: AuditId,
    ) -> StorageResult<Option<(AuditEntry, Option<AuditUndoOp>)>> {
        accounts_audit::get_audit_with_undo(&self.pool, id).await
    }

    async fn list_audit(
        &self,
        principal_id: Option<PrincipalId>,
        account_id: Option<AccountId>,
        limit: u32,
        cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<AuditEntry>> {
        accounts_audit::list_audit(&self.pool, principal_id, account_id, limit, cursor).await
    }

    async fn mark_audit_undone(
        &self,
        id: AuditId,
        undone_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        accounts_audit::mark_audit_undone(&self.pool, id, undone_at).await
    }

    async fn create_approval(&self, request: &ApprovalRequest) -> StorageResult<()> {
        accounts_audit::create_approval(&self.pool, request).await
    }

    async fn get_approval(&self, id: ApprovalId) -> StorageResult<Option<ApprovalRequest>> {
        accounts_audit::get_approval(&self.pool, id).await
    }

    async fn list_approvals(
        &self,
        status: Option<ApprovalStatus>,
        account_id: Option<AccountId>,
        limit: u32,
        cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<ApprovalRequest>> {
        accounts_audit::list_approvals(&self.pool, status, account_id, limit, cursor).await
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
        accounts_audit::update_approval_status(
            &self.pool,
            id,
            expected_status,
            new_status,
            reviewed_by,
            review_note,
            reviewed_at,
        )
        .await
    }

    async fn count_recent_sends(
        &self,
        principal_id: PrincipalId,
        since: DateTime<Utc>,
    ) -> StorageResult<u32> {
        accounts_audit::count_recent_sends(&self.pool, principal_id, since).await
    }
}

fn decode_principal_row(row: &SqliteRow) -> StorageResult<Principal> {
    let payload: String = row_get(row, "payload_json")?;
    let revoked: i32 = row_get(row, "revoked")?;
    let updated_at: String = row_get(row, "updated_at")?;
    let mut principal: Principal = from_json(&payload)?;
    principal.revoked = revoked != 0;
    principal.updated_at = parse_ts(&updated_at)?;
    Ok(principal)
}
