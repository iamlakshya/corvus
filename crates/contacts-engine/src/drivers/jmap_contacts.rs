//! JMAP Contacts RFC 9610 + JSContact RFC 9553 [`ContactsDriver`] implementation.
//!
//! Supports:
//! - RFC 8620 session discovery (`/.well-known/jmap` or explicit session URL) with
//!   `urn:ietf:params:jmap:contacts` capability inspection.
//! - `AddressBook/get` address-book discovery.
//! - `ContactCard/changes` (with `cannotCalculateChanges` full-sync fallback) + `ContactCard/get`.
//! - `ContactCard/set` (`create`, `update` with `ifInState` precondition CAS, `destroy`).
//! - Full bidirectional RFC 9553 JSContact (`JsContactCard`) <-> [`SavedContact`] mapping.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_model::{AccountId, AddressBook, AddressBookId, SavedContact};
use engine::{
    ContactsCapabilities, ContactsDriver, DriverCtx, DriverError, DriverResult, SyncBatch,
};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

pub use crate::drivers::jscontact::{
    JsAddress, JsContactCard, JsEmail, JsLink, JsName, JsNameComponent, JsNickname, JsNote,
    JsOnlineService, JsOrganization, JsPhone, JsTitle, jscontact_to_saved_contact,
    saved_contact_to_jscontact,
};

use crate::drivers::{
    ContactsAuth, ContactsHttpTransport, RuntimeNetContactsTransport, ensure_same_origin,
    map_http_status, send_authenticated, validate_http_url,
};

pub const CAPABILITY_CORE: &str = "urn:ietf:params:jmap:core";
pub const CAPABILITY_CONTACTS: &str = "urn:ietf:params:jmap:contacts";

/// Configuration for [`JmapContactsDriver`].
#[derive(Debug, Clone)]
pub struct JmapContactsConfig {
    pub session_url: String,
    pub auth: ContactsAuth,
    pub account_id: Option<String>,
}

impl JmapContactsConfig {
    #[must_use]
    pub fn bearer(session_url: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            session_url: session_url.into(),
            auth: ContactsAuth::Bearer(token.into()),
            account_id: None,
        }
    }

    #[must_use]
    pub fn with_account_id(mut self, account_id: impl Into<String>) -> Self {
        self.account_id = Some(account_id.into());
        self
    }
}

/// Discovered JMAP session metadata relevant to RFC 9610 Contacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapContactsSession {
    pub api_url: String,
    #[serde(default)]
    pub primary_accounts: BTreeMap<String, String>,
    #[serde(default)]
    pub capabilities: BTreeMap<String, Value>,
}

impl JmapContactsSession {
    pub fn resolve_contacts_account(&self, override_id: Option<&str>) -> DriverResult<String> {
        if let Some(id) = override_id {
            return Ok(id.to_owned());
        }
        self.primary_accounts
            .get(CAPABILITY_CONTACTS)
            .cloned()
            .ok_or_else(|| DriverError::NotSupported {
                detail: format!(
                    "JMAP server does not advertise primary account for {CAPABILITY_CONTACTS}"
                ),
            })
    }
}

/// RFC 9610 `AddressBook` wire object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapAddressBook {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub is_subscribed: bool,
}

/// Detailed result of [`JmapContactsDriver::sync_contact_cards`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JmapContactsSyncResult {
    pub batch: SyncBatch,
    pub upserted: Vec<SavedContact>,
    pub destroyed_ids: Vec<String>,
    pub state: String,
}

/// RFC 9610 JMAP Contacts [`ContactsDriver`].
#[derive(Clone)]
pub struct JmapContactsDriver {
    session_url: Url,
    endpoint_key: String,
    auth: ContactsAuth,
    account_override: Option<String>,
    cached_session: Arc<RwLock<Option<JmapContactsSession>>>,
    transport: Arc<dyn ContactsHttpTransport>,
}

impl std::fmt::Debug for JmapContactsDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JmapContactsDriver")
            .field("session_url", &self.session_url.as_str())
            .field("auth", &self.auth)
            .finish()
    }
}

impl JmapContactsDriver {
    pub fn new(config: JmapContactsConfig) -> DriverResult<Self> {
        Self::with_transport(config, Arc::new(RuntimeNetContactsTransport))
    }

    pub fn with_transport(
        config: JmapContactsConfig,
        transport: Arc<dyn ContactsHttpTransport>,
    ) -> DriverResult<Self> {
        let mut session_url =
            Url::parse(&config.session_url).map_err(|err| DriverError::InvalidInput {
                detail: format!("invalid JMAP session_url: {err}"),
            })?;
        validate_http_url(&session_url)?;
        if session_url.path() == "/" || session_url.path().is_empty() {
            session_url.set_path("/.well-known/jmap");
        }
        let endpoint_key = format!(
            "jmap-contacts:{}",
            session_url.origin().ascii_serialization()
        );
        Ok(Self {
            session_url,
            endpoint_key,
            auth: config.auth,
            account_override: config.account_id,
            cached_session: Arc::new(RwLock::new(None)),
            transport,
        })
    }

    /// Discovers (or returns cached) JMAP session.
    pub async fn discover_session(&self, ctx: &DriverCtx) -> DriverResult<JmapContactsSession> {
        if let Ok(guard) = self.cached_session.read()
            && let Some(sess) = guard.as_ref()
        {
            return Ok(sess.clone());
        }
        let resp = send_authenticated(
            self.transport.as_ref(),
            &self.auth,
            &self.endpoint_key,
            ctx,
            Method::GET,
            &self.session_url,
            &[("Accept", "application/json")],
            None,
        )
        .await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.bytes().await.map_err(|err| DriverError::Transport {
            detail: format!("failed reading JMAP session body: {err}"),
        })?;
        if !status.is_success() {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            return Err(map_http_status(
                status,
                &headers,
                text,
                "jmap_session",
                "discover",
            ));
        }
        let session: JmapContactsSession =
            serde_json::from_slice(&bytes).map_err(|err| DriverError::InvalidInput {
                detail: format!("invalid JMAP session JSON: {err}"),
            })?;
        let api_url = Url::parse(&session.api_url).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid JMAP apiUrl: {err}"),
        })?;
        ensure_same_origin(&self.session_url, &api_url)?;

        if let Ok(mut guard) = self.cached_session.write() {
            *guard = Some(session.clone());
        }
        Ok(session)
    }

    /// Calls `AddressBook/get` to retrieve all JMAP address books.
    pub async fn get_address_books(&self, ctx: &DriverCtx) -> DriverResult<Vec<JmapAddressBook>> {
        let (api_url, acc_id) = self.api_and_account(ctx).await?;
        let calls = vec![json!([
            "AddressBook/get",
            { "accountId": acc_id, "ids": null },
            "ab0"
        ])];
        let resp = self.jmap_call(ctx, &api_url, calls).await?;
        let args = extract_method_args(&resp, "AddressBook/get", "ab0")?;
        let list = args
            .get("list")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        serde_json::from_value(list).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid AddressBook/get list JSON: {err}"),
        })
    }

    /// Executes `ContactCard/changes` (or full `ContactCard/get` on initial sync /
    /// `cannotCalculateChanges`) and maps returned JSContact RFC 9553 cards into [`SavedContact`].
    pub async fn sync_contact_cards(
        &self,
        ctx: &DriverCtx,
        since_state: Option<&str>,
    ) -> DriverResult<JmapContactsSyncResult> {
        let (api_url, acc_id) = self.api_and_account(ctx).await?;
        let now = Utc::now();
        let book_id = AddressBookId::new_v7();

        if let Some(state) = since_state {
            let calls = vec![json!([
                "ContactCard/changes",
                { "accountId": acc_id, "sinceState": state },
                "ch0"
            ])];
            let resp = self.jmap_call(ctx, &api_url, calls).await?;
            if let Some(err_type) = find_jmap_error_type(&resp, "ch0") {
                if err_type == "cannotCalculateChanges" {
                    return self
                        .full_contact_card_get(ctx, &api_url, &acc_id, book_id, now)
                        .await;
                }
                return Err(map_jmap_method_error(&err_type));
            }
            let args = extract_method_args(&resp, "ContactCard/changes", "ch0")?;
            let new_state = args
                .get("newState")
                .and_then(Value::as_str)
                .unwrap_or(state)
                .to_owned();
            let has_more = args
                .get("hasMoreChanges")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut fetch_ids: Vec<String> = extract_string_array(args, "created");
            fetch_ids.extend(extract_string_array(args, "updated"));
            let destroyed_ids = extract_string_array(args, "destroyed");

            let upserted = if fetch_ids.is_empty() {
                Vec::new()
            } else {
                let get_calls = vec![json!([
                    "ContactCard/get",
                    { "accountId": acc_id, "ids": fetch_ids },
                    "cg0"
                ])];
                let get_resp = self.jmap_call(ctx, &api_url, get_calls).await?;
                let get_args = extract_method_args(&get_resp, "ContactCard/get", "cg0")?;
                decode_card_list(get_args, ctx.account_id, book_id, now, &new_state)?
            };

            let batch = SyncBatch {
                next_checkpoint: Some(new_state.clone()),
                has_more,
                upserted_count: upserted.len(),
                deleted_count: destroyed_ids.len(),
            };
            return Ok(JmapContactsSyncResult {
                batch,
                upserted,
                destroyed_ids,
                state: new_state,
            });
        }

        self.full_contact_card_get(ctx, &api_url, &acc_id, book_id, now)
            .await
    }

    /// Creates or updates a contact via `ContactCard/set`, enforcing `ifInState` CAS when
    /// `if_in_state` is supplied (`stateMismatch` -> `DriverError::PreconditionFailed`).
    pub async fn set_contact_card(
        &self,
        ctx: &DriverCtx,
        book_remote_id: &str,
        contact: &SavedContact,
        existing_jmap_id: Option<&str>,
        if_in_state: Option<&str>,
    ) -> DriverResult<(String, Option<String>)> {
        let (api_url, acc_id) = self.api_and_account(ctx).await?;
        let card = saved_contact_to_jscontact(contact, Some(book_remote_id));
        let card_val = serde_json::to_value(&card).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed serializing JSContact Card: {err}"),
        })?;

        let mut set_args = serde_json::Map::new();
        set_args.insert("accountId".to_owned(), Value::String(acc_id));
        if let Some(state) = if_in_state {
            set_args.insert("ifInState".to_owned(), Value::String(state.to_owned()));
        }

        let is_update = existing_jmap_id.is_some();
        if let Some(id) = existing_jmap_id {
            let mut update_map = serde_json::Map::new();
            update_map.insert(id.to_owned(), card_val);
            set_args.insert("update".to_owned(), Value::Object(update_map));
        } else {
            let mut create_map = serde_json::Map::new();
            create_map.insert("c0".to_owned(), card_val);
            set_args.insert("create".to_owned(), Value::Object(create_map));
        }

        let calls = vec![json!(["ContactCard/set", Value::Object(set_args), "cs0"])];
        let resp = self.jmap_call(ctx, &api_url, calls).await?;
        if let Some(err_type) = find_jmap_error_type(&resp, "cs0") {
            return Err(map_jmap_method_error(&err_type));
        }
        let args = extract_method_args(&resp, "ContactCard/set", "cs0")?;
        let new_state = args
            .get("newState")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        if is_update {
            let id = existing_jmap_id.unwrap_or_default();
            if let Some(not_updated) = args
                .get("notUpdated")
                .and_then(Value::as_object)
                .and_then(|m| m.get(id))
            {
                let err_t = not_updated
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("invalidArguments");
                return Err(map_jmap_method_error(err_t));
            }
            Ok((id.to_owned(), new_state))
        } else {
            if let Some(not_created) = args
                .get("notCreated")
                .and_then(Value::as_object)
                .and_then(|m| m.get("c0"))
            {
                let err_t = not_created
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("invalidArguments");
                return Err(map_jmap_method_error(err_t));
            }
            let created_id = args
                .get("created")
                .and_then(|c| c.get("c0"))
                .and_then(|o| o.get("id"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| DriverError::InvalidInput {
                    detail: "JMAP ContactCard/set response missing created.c0.id".to_owned(),
                })?;
            Ok((created_id, new_state))
        }
    }

    /// Destroys a contact card via `ContactCard/set { destroy }`.
    pub async fn destroy_contact_card(&self, ctx: &DriverCtx, card_id: &str) -> DriverResult<()> {
        let (api_url, acc_id) = self.api_and_account(ctx).await?;
        let calls = vec![json!([
            "ContactCard/set",
            { "accountId": acc_id, "destroy": [card_id] },
            "cd0"
        ])];
        let resp = self.jmap_call(ctx, &api_url, calls).await?;
        if let Some(err_type) = find_jmap_error_type(&resp, "cd0") {
            return Err(map_jmap_method_error(&err_type));
        }
        let args = extract_method_args(&resp, "ContactCard/set", "cd0")?;
        if let Some(not_destroyed) = args
            .get("notDestroyed")
            .and_then(Value::as_object)
            .and_then(|m| m.get(card_id))
        {
            let err_t = not_destroyed
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("notFound");
            return Err(map_jmap_method_error(err_t));
        }
        Ok(())
    }

    async fn full_contact_card_get(
        &self,
        ctx: &DriverCtx,
        api_url: &Url,
        acc_id: &str,
        book_id: AddressBookId,
        now: DateTime<Utc>,
    ) -> DriverResult<JmapContactsSyncResult> {
        let calls = vec![json!([
            "ContactCard/get",
            { "accountId": acc_id, "ids": null },
            "cg0"
        ])];
        let resp = self.jmap_call(ctx, api_url, calls).await?;
        let args = extract_method_args(&resp, "ContactCard/get", "cg0")?;
        let state = args
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let upserted = decode_card_list(args, ctx.account_id, book_id, now, &state)?;
        let batch = SyncBatch {
            next_checkpoint: (!state.is_empty()).then(|| state.clone()),
            has_more: false,
            upserted_count: upserted.len(),
            deleted_count: 0,
        };
        Ok(JmapContactsSyncResult {
            batch,
            upserted,
            destroyed_ids: Vec::new(),
            state,
        })
    }

    async fn api_and_account(&self, ctx: &DriverCtx) -> DriverResult<(Url, String)> {
        let session = self.discover_session(ctx).await?;
        let acc_id = session.resolve_contacts_account(self.account_override.as_deref())?;
        let api_url = Url::parse(&session.api_url).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid JMAP apiUrl: {err}"),
        })?;
        Ok((api_url, acc_id))
    }

    async fn jmap_call(
        &self,
        ctx: &DriverCtx,
        api_url: &Url,
        method_calls: Vec<Value>,
    ) -> DriverResult<Value> {
        let payload = json!({
            "using": [CAPABILITY_CORE, CAPABILITY_CONTACTS],
            "methodCalls": method_calls,
        });
        let body = serde_json::to_vec(&payload).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed serializing JMAP request: {err}"),
        })?;
        let resp = send_authenticated(
            self.transport.as_ref(),
            &self.auth,
            &self.endpoint_key,
            ctx,
            Method::POST,
            api_url,
            &[("Content-Type", "application/json")],
            Some(Bytes::from(body)),
        )
        .await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.bytes().await.map_err(|err| DriverError::Transport {
            detail: format!("failed reading JMAP response body: {err}"),
        })?;
        if !status.is_success() {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            return Err(map_http_status(
                status,
                &headers,
                text,
                "jmap_contacts",
                "api",
            ));
        }
        serde_json::from_slice(&bytes).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid JMAP response JSON: {err}"),
        })
    }
}

#[async_trait]
impl ContactsDriver for JmapContactsDriver {
    fn capabilities(&self) -> ContactsCapabilities {
        ContactsCapabilities {
            supports_sync_token: true,
            supports_groups: true,
            supports_photos: true,
            supports_etag_cas: true,
        }
    }

    async fn sync_address_books(&self, ctx: &DriverCtx) -> DriverResult<Vec<AddressBook>> {
        let books = self.get_address_books(ctx).await?;
        let now = Utc::now();
        Ok(books
            .into_iter()
            .enumerate()
            .map(|(i, b)| AddressBook {
                id: AddressBookId::new_v7(),
                account_id: ctx.account_id,
                name: b.name,
                description: b.description.or(Some(b.id)),
                read_only: false,
                is_primary: b.is_default || i == 0,
                sync_enabled: b.is_subscribed,
                created_at: now,
                updated_at: now,
            })
            .collect())
    }

    async fn sync_contacts(
        &self,
        ctx: &DriverCtx,
        _book_remote_id: &str,
        checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch> {
        let detailed = self.sync_contact_cards(ctx, checkpoint).await?;
        Ok(detailed.batch)
    }

    async fn upsert_contact(
        &self,
        ctx: &DriverCtx,
        book_remote_id: &str,
        contact: &SavedContact,
    ) -> DriverResult<(String, Option<String>)> {
        let existing_id = contact.etag.as_ref().map(|_| contact.uid.as_str());
        self.set_contact_card(
            ctx,
            book_remote_id,
            contact,
            existing_id,
            contact.etag.as_deref(),
        )
        .await
    }

    async fn delete_contact(
        &self,
        ctx: &DriverCtx,
        _book_remote_id: &str,
        contact_remote_id: &str,
    ) -> DriverResult<()> {
        self.destroy_contact_card(ctx, contact_remote_id).await
    }
}

fn decode_card_list(
    args: &Value,
    account_id: AccountId,
    book_id: AddressBookId,
    now: DateTime<Utc>,
    state: &str,
) -> DriverResult<Vec<SavedContact>> {
    let list_val = args
        .get("list")
        .cloned()
        .unwrap_or_else(|| Value::Array(Vec::new()));
    let cards: Vec<JsContactCard> =
        serde_json::from_value(list_val).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid JSContact Card list JSON: {err}"),
        })?;
    let etag = (!state.is_empty()).then(|| state.to_owned());
    Ok(cards
        .iter()
        .map(|c| jscontact_to_saved_contact(c, account_id, book_id, etag.clone(), now))
        .collect())
}

fn extract_method_args<'a>(
    resp: &'a Value,
    expected_method: &str,
    call_id: &str,
) -> DriverResult<&'a Value> {
    let responses = resp
        .get("methodResponses")
        .and_then(Value::as_array)
        .ok_or_else(|| DriverError::InvalidInput {
            detail: "JMAP response missing methodResponses array".to_owned(),
        })?;
    for entry in responses {
        if let Some(arr) = entry.as_array()
            && arr.len() >= 3
            && arr[2].as_str() == Some(call_id)
        {
            if arr[0].as_str() == Some("error") {
                let err_t = arr[1]
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("serverFail");
                return Err(map_jmap_method_error(err_t));
            }
            if arr[0].as_str() == Some(expected_method) {
                return Ok(&arr[1]);
            }
        }
    }
    Err(DriverError::InvalidInput {
        detail: format!("JMAP response missing '{expected_method}' for call '{call_id}'"),
    })
}

fn find_jmap_error_type(resp: &Value, call_id: &str) -> Option<String> {
    let responses = resp.get("methodResponses")?.as_array()?;
    for entry in responses {
        let arr = entry.as_array()?;
        if arr.len() >= 3 && arr[2].as_str() == Some(call_id) && arr[0].as_str() == Some("error") {
            return arr[1]
                .get("type")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
        }
    }
    None
}

fn extract_string_array(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn map_jmap_method_error(err_type: &str) -> DriverError {
    match err_type {
        "notFound" | "accountNotFound" => DriverError::NotFound {
            resource: "contact",
            id: err_type.to_owned(),
        },
        "stateMismatch" => DriverError::PreconditionFailed {
            detail: "JMAP ContactCard/set stateMismatch".to_owned(),
        },
        "alreadyExists" => DriverError::Conflict {
            detail: "JMAP ContactCard alreadyExists".to_owned(),
        },
        "forbidden" | "accountReadOnly" => DriverError::AuthRequired {
            detail: format!("JMAP error: {err_type}"),
        },
        "rateLimit" => DriverError::RateLimited {
            detail: "JMAP rateLimit".to_owned(),
            retry_after_secs: None,
        },
        "unknownMethod" | "unknownCapability" => DriverError::NotSupported {
            detail: format!("JMAP unsupported: {err_type}"),
        },
        other => DriverError::InvalidInput {
            detail: format!("JMAP method error: {other}"),
        },
    }
}
