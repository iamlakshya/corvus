#![forbid(unsafe_code)]

//! PostgreSQL implementation of [`storage_core::AccountAndPrincipalStore`] (health,
//! profiles, connected accounts, bindings, MTA relays, and principals; idempotency,
//! audit, and approvals delegate to [`crate::accounts_audit`]).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, ApprovalId, ApprovalRequest, ApprovalStatus, AuditEntry, AuditId, BindingId,
    ConnectedAccount, EndpointBinding, MtaId, MtaRelay, Page, PageCursor, PermissionSet, Principal,
    PrincipalId, Profile, ProfileId,
};
use sqlx::postgres::PgRow;
use storage_core::{
    AccountAndPrincipalStore, AuditUndoOp, IdempotencyRecord, IdempotencyReservation, StorageError,
    StorageHealth, StorageResult,
};
use uuid::Uuid;

use crate::accounts_audit;
use crate::{
    PostgresStorage, SCHEMA_VERSION, col, enum_from_str, enum_to_str, from_json_value, i32_to_u16,
    map_sqlx_error, to_json_value,
};

fn row_to_profile(row: &PgRow) -> StorageResult<Profile> {
    let id: Uuid = col(row, "id", "profile")?;
    let account_uuids: Vec<Uuid> = col(row, "account_ids", "profile")?;
    Ok(Profile {
        id: ProfileId::from_uuid(id),
        name: col(row, "name", "profile")?,
        color: col(row, "color", "profile")?,
        account_ids: account_uuids
            .into_iter()
            .map(AccountId::from_uuid)
            .collect(),
        is_default: col(row, "is_default", "profile")?,
        created_at: col(row, "created_at", "profile")?,
        updated_at: col(row, "updated_at", "profile")?,
    })
}

fn row_to_account(row: &PgRow) -> StorageResult<ConnectedAccount> {
    let id: Uuid = col(row, "id", "connected_account")?;
    let status_raw: String = col(row, "status", "connected_account")?;
    let policy_val: serde_json::Value = col(row, "policy_json", "connected_account")?;
    let ceiling_str: String = col(row, "grant_ceiling_bits", "connected_account")?;
    let ceiling_bits: u128 = ceiling_str
        .parse()
        .map_err(|err| StorageError::Serialization {
            detail: format!("invalid grant_ceiling_bits '{ceiling_str}': {err}"),
        })?;
    let profile_uuids: Vec<Uuid> = col(row, "profile_ids", "connected_account")?;

    Ok(ConnectedAccount {
        id: AccountId::from_uuid(id),
        display_name: col(row, "display_name", "connected_account")?,
        primary_email: col(row, "primary_email", "connected_account")?,
        provider_hint: col(row, "provider_hint", "connected_account")?,
        status: enum_from_str(&status_raw, "connected_account.status")?,
        policy: from_json_value(policy_val, "connected_account.policy")?,
        grant_ceiling: PermissionSet::from_bits_truncate(ceiling_bits),
        profile_ids: profile_uuids
            .into_iter()
            .map(ProfileId::from_uuid)
            .collect(),
        created_at: col(row, "created_at", "connected_account")?,
        updated_at: col(row, "updated_at", "connected_account")?,
    })
}

fn row_to_binding(row: &PgRow) -> StorageResult<EndpointBinding> {
    let id: Uuid = col(row, "id", "endpoint_binding")?;
    let account_id: Uuid = col(row, "account_id", "endpoint_binding")?;
    let domain_raw: String = col(row, "domain", "endpoint_binding")?;
    let protocol_raw: String = col(row, "protocol", "endpoint_binding")?;
    let port_opt: Option<i32> = col(row, "port", "endpoint_binding")?;

    Ok(EndpointBinding {
        id: BindingId::from_uuid(id),
        account_id: AccountId::from_uuid(account_id),
        domain: enum_from_str(&domain_raw, "endpoint_binding.domain")?,
        protocol: enum_from_str(&protocol_raw, "endpoint_binding.protocol")?,
        endpoint_url: col(row, "endpoint_url", "endpoint_binding")?,
        port: port_opt
            .map(|p| i32_to_u16(p, "endpoint_binding.port"))
            .transpose()?,
        use_tls: col(row, "use_tls", "endpoint_binding")?,
        credential_ref: col(row, "credential_ref", "endpoint_binding")?,
        proxy_id: col(row, "proxy_id", "endpoint_binding")?,
        quirk_profile: col(row, "quirk_profile", "endpoint_binding")?,
        enabled: col(row, "enabled", "endpoint_binding")?,
        created_at: col(row, "created_at", "endpoint_binding")?,
        updated_at: col(row, "updated_at", "endpoint_binding")?,
    })
}

fn row_to_mta_relay(row: &PgRow) -> StorageResult<MtaRelay> {
    let id: Uuid = col(row, "id", "mta_relay")?;
    let port_i32: i32 = col(row, "port", "mta_relay")?;
    let default_from_val: serde_json::Value = col(row, "default_from_json", "mta_relay")?;

    Ok(MtaRelay {
        id: MtaId::from_uuid(id),
        name: col(row, "name", "mta_relay")?,
        host: col(row, "host", "mta_relay")?,
        port: i32_to_u16(port_i32, "mta_relay.port")?,
        use_tls: col(row, "use_tls", "mta_relay")?,
        starttls: col(row, "starttls", "mta_relay")?,
        username: col(row, "username", "mta_relay")?,
        credential_ref: col(row, "credential_ref", "mta_relay")?,
        default_from: from_json_value(default_from_val, "mta_relay.default_from")?,
        allowed_from_domains: col(row, "allowed_from_domains", "mta_relay")?,
        enabled: col(row, "enabled", "mta_relay")?,
        created_at: col(row, "created_at", "mta_relay")?,
        updated_at: col(row, "updated_at", "mta_relay")?,
    })
}

fn row_to_principal(row: &PgRow) -> StorageResult<Principal> {
    let id: Uuid = col(row, "id", "principal")?;
    let actor_raw: String = col(row, "actor_kind", "principal")?;
    let send_raw: String = col(row, "send_mode", "principal")?;
    let e2ee_raw: String = col(row, "e2ee_policy", "principal")?;
    let framing_raw: String = col(row, "content_framing", "principal")?;
    let policy_val: serde_json::Value = col(row, "policy_json", "principal")?;
    let scope_val: serde_json::Value = col(row, "scope_json", "principal")?;
    let guardrails_val: serde_json::Value = col(row, "guardrails_json", "principal")?;

    Ok(Principal {
        id: PrincipalId::from_uuid(id),
        name: col(row, "name", "principal")?,
        actor_kind: enum_from_str(&actor_raw, "principal.actor_kind")?,
        policy: from_json_value(policy_val, "principal.policy")?,
        scope: from_json_value(scope_val, "principal.scope")?,
        send_mode: enum_from_str(&send_raw, "principal.send_mode")?,
        e2ee_policy: enum_from_str(&e2ee_raw, "principal.e2ee_policy")?,
        content_framing: enum_from_str(&framing_raw, "principal.content_framing")?,
        guardrails: from_json_value(guardrails_val, "principal.guardrails")?,
        token_hash: col(row, "token_hash", "principal")?,
        revoked: col(row, "revoked", "principal")?,
        expires_at: col(row, "expires_at", "principal")?,
        created_at: col(row, "created_at", "principal")?,
        updated_at: col(row, "updated_at", "principal")?,
    })
}

#[async_trait]
impl AccountAndPrincipalStore for PostgresStorage {
    async fn health_check(&self) -> StorageResult<StorageHealth> {
        let ping_res = sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(&self.pool)
            .await;

        match ping_res {
            Ok(_) => {
                let applied_version = sqlx::query_scalar::<_, Option<i64>>(
                    "SELECT MAX(version) FROM _sqlx_migrations WHERE success = TRUE",
                )
                .fetch_one(&self.pool)
                .await
                .ok()
                .flatten()
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(SCHEMA_VERSION);

                Ok(StorageHealth {
                    backend_name: "postgres".to_owned(),
                    healthy: true,
                    schema_version: applied_version,
                    capabilities: self.capabilities(),
                    detail: Some(format!(
                        "pgvector={}, halfvec={}, pg_trgm={}",
                        self.extensions.has_pgvector,
                        self.extensions.has_halfvec,
                        self.extensions.has_pg_trgm
                    )),
                })
            }
            Err(err) => Ok(StorageHealth {
                backend_name: "postgres".to_owned(),
                healthy: false,
                schema_version: 0,
                capabilities: self.capabilities(),
                detail: Some(err.to_string()),
            }),
        }
    }

    async fn upsert_profile(&self, profile: &Profile) -> StorageResult<()> {
        let account_uuids: Vec<Uuid> = profile.account_ids.iter().map(AccountId::as_uuid).collect();
        sqlx::query(
            r"
            INSERT INTO profiles (id, name, color, account_ids, is_default, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (id) DO UPDATE
            SET name = EXCLUDED.name,
                color = EXCLUDED.color,
                account_ids = EXCLUDED.account_ids,
                is_default = EXCLUDED.is_default,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(profile.id.as_uuid())
        .bind(&profile.name)
        .bind(&profile.color)
        .bind(&account_uuids)
        .bind(profile.is_default)
        .bind(profile.created_at)
        .bind(profile.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "profile", profile.id.to_string()))?;
        Ok(())
    }

    async fn get_profile(&self, id: ProfileId) -> StorageResult<Option<Profile>> {
        let row = sqlx::query(
            "SELECT id, name, color, account_ids, is_default, created_at, updated_at FROM profiles WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "profile", id.to_string()))?;
        row.as_ref().map(row_to_profile).transpose()
    }

    async fn list_profiles(&self) -> StorageResult<Vec<Profile>> {
        let rows = sqlx::query(
            "SELECT id, name, color, account_ids, is_default, created_at, updated_at FROM profiles ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "profile", "list"))?;
        rows.iter().map(row_to_profile).collect()
    }

    async fn delete_profile(&self, id: ProfileId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM profiles WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "profile", id.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_account(&self, account: &ConnectedAccount) -> StorageResult<()> {
        let status = enum_to_str(&account.status, "connected_account.status")?;
        let policy_json = to_json_value(&account.policy, "connected_account.policy")?;
        let ceiling_bits = account.grant_ceiling.bits().to_string();
        let profile_uuids: Vec<Uuid> = account.profile_ids.iter().map(ProfileId::as_uuid).collect();

        sqlx::query(
            r"
            INSERT INTO connected_accounts (
                id, display_name, primary_email, provider_hint, status,
                policy_json, grant_ceiling_bits, profile_ids, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            ON CONFLICT (id) DO UPDATE
            SET display_name = EXCLUDED.display_name,
                primary_email = EXCLUDED.primary_email,
                provider_hint = EXCLUDED.provider_hint,
                status = EXCLUDED.status,
                policy_json = EXCLUDED.policy_json,
                grant_ceiling_bits = EXCLUDED.grant_ceiling_bits,
                profile_ids = EXCLUDED.profile_ids,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(account.id.as_uuid())
        .bind(&account.display_name)
        .bind(&account.primary_email)
        .bind(&account.provider_hint)
        .bind(&status)
        .bind(&policy_json)
        .bind(&ceiling_bits)
        .bind(&profile_uuids)
        .bind(account.created_at)
        .bind(account.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "connected_account", account.id.to_string()))?;
        Ok(())
    }

    async fn get_account(&self, id: AccountId) -> StorageResult<Option<ConnectedAccount>> {
        let row = sqlx::query(
            r"
            SELECT id, display_name, primary_email, provider_hint, status,
                   policy_json, grant_ceiling_bits, profile_ids, created_at, updated_at
            FROM connected_accounts
            WHERE id = $1
            ",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "connected_account", id.to_string()))?;
        row.as_ref().map(row_to_account).transpose()
    }

    async fn list_accounts(
        &self,
        profile_id: Option<ProfileId>,
    ) -> StorageResult<Vec<ConnectedAccount>> {
        let rows = if let Some(pid) = profile_id {
            sqlx::query(
                r"
                SELECT id, display_name, primary_email, provider_hint, status,
                       policy_json, grant_ceiling_bits, profile_ids, created_at, updated_at
                FROM connected_accounts
                WHERE $1 = ANY(profile_ids)
                ORDER BY created_at ASC, id ASC
                ",
            )
            .bind(pid.as_uuid())
            .fetch_all(&self.pool)
            .await
        } else {
            sqlx::query(
                r"
                SELECT id, display_name, primary_email, provider_hint, status,
                       policy_json, grant_ceiling_bits, profile_ids, created_at, updated_at
                FROM connected_accounts
                ORDER BY created_at ASC, id ASC
                ",
            )
            .fetch_all(&self.pool)
            .await
        }
        .map_err(|e| map_sqlx_error(e, "connected_account", "list"))?;

        rows.iter().map(row_to_account).collect()
    }

    async fn delete_account(&self, id: AccountId) -> StorageResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_error(e, "connected_account", id.to_string()))?;
        sqlx::query("DELETE FROM endpoint_bindings WHERE account_id = $1")
            .bind(id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "endpoint_binding", id.to_string()))?;
        let res = sqlx::query("DELETE FROM connected_accounts WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "connected_account", id.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "connected_account", id.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_binding(&self, binding: &EndpointBinding) -> StorageResult<()> {
        let domain = enum_to_str(&binding.domain, "endpoint_binding.domain")?;
        let protocol = enum_to_str(&binding.protocol, "endpoint_binding.protocol")?;
        let port = binding.port.map(i32::from);

        sqlx::query(
            r"
            INSERT INTO endpoint_bindings (
                id, account_id, domain, protocol, endpoint_url, port, use_tls,
                credential_ref, proxy_id, quirk_profile, enabled, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            ON CONFLICT (id) DO UPDATE
            SET account_id = EXCLUDED.account_id,
                domain = EXCLUDED.domain,
                protocol = EXCLUDED.protocol,
                endpoint_url = EXCLUDED.endpoint_url,
                port = EXCLUDED.port,
                use_tls = EXCLUDED.use_tls,
                credential_ref = EXCLUDED.credential_ref,
                proxy_id = EXCLUDED.proxy_id,
                quirk_profile = EXCLUDED.quirk_profile,
                enabled = EXCLUDED.enabled,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(binding.id.as_uuid())
        .bind(binding.account_id.as_uuid())
        .bind(&domain)
        .bind(&protocol)
        .bind(&binding.endpoint_url)
        .bind(port)
        .bind(binding.use_tls)
        .bind(&binding.credential_ref)
        .bind(&binding.proxy_id)
        .bind(&binding.quirk_profile)
        .bind(binding.enabled)
        .bind(binding.created_at)
        .bind(binding.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "endpoint_binding", binding.id.to_string()))?;
        Ok(())
    }

    async fn list_bindings_for_account(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<EndpointBinding>> {
        let rows = sqlx::query(
            r"
            SELECT id, account_id, domain, protocol, endpoint_url, port, use_tls,
                   credential_ref, proxy_id, quirk_profile, enabled, created_at, updated_at
            FROM endpoint_bindings
            WHERE account_id = $1
            ORDER BY created_at ASC, id ASC
            ",
        )
        .bind(account_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "endpoint_binding", account_id.to_string()))?;
        rows.iter().map(row_to_binding).collect()
    }

    async fn delete_binding(&self, id: BindingId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM endpoint_bindings WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "endpoint_binding", id.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_mta_relay(&self, relay: &MtaRelay) -> StorageResult<()> {
        let default_from_json = to_json_value(&relay.default_from, "mta_relay.default_from")?;
        sqlx::query(
            r"
            INSERT INTO mta_relays (
                id, name, host, port, use_tls, starttls, username, credential_ref,
                default_from_json, allowed_from_domains, enabled, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            ON CONFLICT (id) DO UPDATE
            SET name = EXCLUDED.name,
                host = EXCLUDED.host,
                port = EXCLUDED.port,
                use_tls = EXCLUDED.use_tls,
                starttls = EXCLUDED.starttls,
                username = EXCLUDED.username,
                credential_ref = EXCLUDED.credential_ref,
                default_from_json = EXCLUDED.default_from_json,
                allowed_from_domains = EXCLUDED.allowed_from_domains,
                enabled = EXCLUDED.enabled,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(relay.id.as_uuid())
        .bind(&relay.name)
        .bind(&relay.host)
        .bind(i32::from(relay.port))
        .bind(relay.use_tls)
        .bind(relay.starttls)
        .bind(&relay.username)
        .bind(&relay.credential_ref)
        .bind(&default_from_json)
        .bind(&relay.allowed_from_domains)
        .bind(relay.enabled)
        .bind(relay.created_at)
        .bind(relay.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "mta_relay", relay.id.to_string()))?;
        Ok(())
    }

    async fn get_mta_relay(&self, id: MtaId) -> StorageResult<Option<MtaRelay>> {
        let row = sqlx::query(
            r"
            SELECT id, name, host, port, use_tls, starttls, username, credential_ref,
                   default_from_json, allowed_from_domains, enabled, created_at, updated_at
            FROM mta_relays
            WHERE id = $1
            ",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "mta_relay", id.to_string()))?;
        row.as_ref().map(row_to_mta_relay).transpose()
    }

    async fn list_mta_relays(&self) -> StorageResult<Vec<MtaRelay>> {
        let rows = sqlx::query(
            r"
            SELECT id, name, host, port, use_tls, starttls, username, credential_ref,
                   default_from_json, allowed_from_domains, enabled, created_at, updated_at
            FROM mta_relays
            ORDER BY created_at ASC, id ASC
            ",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "mta_relay", "list"))?;
        rows.iter().map(row_to_mta_relay).collect()
    }

    async fn delete_mta_relay(&self, id: MtaId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM mta_relays WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "mta_relay", id.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_principal(&self, principal: &Principal) -> StorageResult<()> {
        let actor_kind = enum_to_str(&principal.actor_kind, "principal.actor_kind")?;
        let send_mode = enum_to_str(&principal.send_mode, "principal.send_mode")?;
        let e2ee_policy = enum_to_str(&principal.e2ee_policy, "principal.e2ee_policy")?;
        let content_framing = enum_to_str(&principal.content_framing, "principal.content_framing")?;
        let policy_json = to_json_value(&principal.policy, "principal.policy")?;
        let scope_json = to_json_value(&principal.scope, "principal.scope")?;
        let guardrails_json = to_json_value(&principal.guardrails, "principal.guardrails")?;

        sqlx::query(
            r"
            INSERT INTO principals (
                id, name, actor_kind, policy_json, scope_json, send_mode,
                e2ee_policy, content_framing, guardrails_json, token_hash,
                revoked, expires_at, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
            ON CONFLICT (id) DO UPDATE
            SET name = EXCLUDED.name,
                actor_kind = EXCLUDED.actor_kind,
                policy_json = EXCLUDED.policy_json,
                scope_json = EXCLUDED.scope_json,
                send_mode = EXCLUDED.send_mode,
                e2ee_policy = EXCLUDED.e2ee_policy,
                content_framing = EXCLUDED.content_framing,
                guardrails_json = EXCLUDED.guardrails_json,
                token_hash = EXCLUDED.token_hash,
                revoked = EXCLUDED.revoked,
                expires_at = EXCLUDED.expires_at,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(principal.id.as_uuid())
        .bind(&principal.name)
        .bind(&actor_kind)
        .bind(&policy_json)
        .bind(&scope_json)
        .bind(&send_mode)
        .bind(&e2ee_policy)
        .bind(&content_framing)
        .bind(&guardrails_json)
        .bind(&principal.token_hash)
        .bind(principal.revoked)
        .bind(principal.expires_at)
        .bind(principal.created_at)
        .bind(principal.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "principal", principal.id.to_string()))?;
        Ok(())
    }

    async fn get_principal(&self, id: PrincipalId) -> StorageResult<Option<Principal>> {
        let row = sqlx::query(
            r"
            SELECT id, name, actor_kind, policy_json, scope_json, send_mode,
                   e2ee_policy, content_framing, guardrails_json, token_hash,
                   revoked, expires_at, created_at, updated_at
            FROM principals
            WHERE id = $1
            ",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "principal", id.to_string()))?;
        row.as_ref().map(row_to_principal).transpose()
    }

    async fn get_principal_by_token_hash(
        &self,
        token_hash: &str,
    ) -> StorageResult<Option<Principal>> {
        let row = sqlx::query(
            r"
            SELECT id, name, actor_kind, policy_json, scope_json, send_mode,
                   e2ee_policy, content_framing, guardrails_json, token_hash,
                   revoked, expires_at, created_at, updated_at
            FROM principals
            WHERE token_hash = $1
            ",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "principal", "token_hash"))?;
        row.as_ref().map(row_to_principal).transpose()
    }

    async fn list_principals(&self) -> StorageResult<Vec<Principal>> {
        let rows = sqlx::query(
            r"
            SELECT id, name, actor_kind, policy_json, scope_json, send_mode,
                   e2ee_policy, content_framing, guardrails_json, token_hash,
                   revoked, expires_at, created_at, updated_at
            FROM principals
            ORDER BY created_at ASC, id ASC
            ",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "principal", "list"))?;
        rows.iter().map(row_to_principal).collect()
    }

    async fn revoke_principal(
        &self,
        id: PrincipalId,
        revoked_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let res = sqlx::query(
            "UPDATE principals SET revoked = TRUE, updated_at = $2 WHERE id = $1 AND revoked = FALSE",
        )
        .bind(id.as_uuid())
        .bind(revoked_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "principal", id.to_string()))?;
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
