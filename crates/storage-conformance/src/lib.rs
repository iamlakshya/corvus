#![forbid(unsafe_code)]

//! Backend-agnostic storage conformance suite for
//! Corvus [`storage_core::StorageBundle`] adapters (`storage-sqlite`, `storage-postgres`).
//!
//! Every storage adapter MUST pass [`run_full_conformance_suite`] cleanly to prove
//! identical behavioral semantics across accounts, mail, hybrid RRF search, PIM/files,
//! fenced leases/automations, monotonic event outbox/webhooks, secret vault, CAS,
//! and Corvus Agent Mail.

use std::fmt::Debug;

use chrono::{DateTime, TimeZone, Utc};
use core_model::{
    AccountId, AccountStatus, ConnectedAccount, PermissionSet, PolicyLayer, ProfileId,
};
use storage_core::StorageBundle;

pub mod accounts_suite;
pub mod agent_mail_suite;
pub mod cas_vault_suite;
pub mod mail_suite;
pub mod pim_files_suite;
pub mod search_suite;
pub mod workflows_outbox_suite;

/// Executes every `storage-core` conformance sub-suite against `bundle`.
pub async fn run_full_conformance_suite(bundle: &StorageBundle) {
    accounts_suite::run_accounts_suite(bundle).await;
    mail_suite::run_mail_suite(bundle).await;
    search_suite::run_search_suite(bundle).await;
    pim_files_suite::run_pim_files_suite(bundle).await;
    workflows_outbox_suite::run_workflows_outbox_suite(bundle).await;
    cas_vault_suite::run_cas_vault_suite(bundle).await;
    agent_mail_suite::run_agent_mail_suite(bundle).await;
}

pub(crate) fn must<T, E: Debug>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(val) => val,
        Err(err) => panic!("storage conformance failure ({ctx}): {err:?}"),
    }
}

pub(crate) fn must_some<T>(opt: Option<T>, ctx: &str) -> T {
    match opt {
        Some(val) => val,
        None => panic!("storage conformance failure ({ctx}): expected Some, got None"),
    }
}

pub(crate) fn ts(secs: i64) -> DateTime<Utc> {
    match Utc.timestamp_opt(secs, 0).single() {
        Some(dt) => dt,
        None => panic!("invalid test timestamp seconds: {secs}"),
    }
}

pub(crate) async fn seed_account(
    bundle: &StorageBundle,
    email: &str,
    profile_ids: Vec<ProfileId>,
) -> ConnectedAccount {
    let now = ts(1_735_000_000);
    let account = ConnectedAccount {
        id: AccountId::new_v7(),
        display_name: format!("Account {email}"),
        primary_email: email.to_owned(),
        provider_hint: Some("jmap".to_owned()),
        status: AccountStatus::Active,
        policy: PolicyLayer::default(),
        grant_ceiling: PermissionSet::all(),
        profile_ids,
        created_at: now,
        updated_at: now,
    };
    must(
        bundle.accounts.upsert_account(&account).await,
        "seed_account upsert_account",
    );
    account
}
