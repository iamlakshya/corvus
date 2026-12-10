//! Google People API v1 [`ContactsDriver`] implementation.
//!
//! Supports:
//! - `GET /v1/people/me/connections` with `requestSyncToken=true`, `syncToken`,
//!   `pageToken` pagination, and transparent `410 Gone` (`EXPIRED_SYNC_TOKEN`) recovery.
//! - `GET /v1/contactGroups` -> [`AddressBook`] projection.
//! - `GET /v1/otherContacts` read support.
//! - `POST /v1/people:createContact`.
//! - `PATCH /v1/{resourceName}:updateContact` carrying `etag` and a surgical
//!   `updatePersonFields` field mask (surfacing etag mismatches as `PreconditionFailed`).
//! - `DELETE /v1/{resourceName}:deleteContact`.

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use core_model::{AddressBook, AddressBookId, ContactValueKind, SavedContact};
use engine::{
    ContactsCapabilities, ContactsDriver, DriverCtx, DriverError, DriverResult, SyncBatch,
};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::drivers::google_people_model::{
    ConnectionsResponse, ContactGroupsResponse, GooglePerson, OtherContactsResponse,
    person_to_saved_contact, saved_contact_to_person,
};

use crate::drivers::{
    ContactsAuth, ContactsHttpTransport, MAX_API_RESPONSE_BYTES, RuntimeNetContactsTransport,
    append_path_segments, ensure_same_origin, map_http_status, read_bounded_bytes,
    sanitize_error_detail, send_authenticated, validate_http_url, validate_path_segment,
};

const DEFAULT_PEOPLE_BASE_URL: &str = "https://people.googleapis.com";
const DEFAULT_PERSON_FIELDS: &str = "names,nicknames,emailAddresses,phoneNumbers,addresses,urls,organizations,biographies,memberships,photos,metadata";
const DEFAULT_OTHER_CONTACTS_MASK: &str = "names,emailAddresses,phoneNumbers";

/// Configuration for [`GooglePeopleDriver`].
#[derive(Debug, Clone)]
pub struct GooglePeopleConfig {
    pub base_url: String,
    pub auth: ContactsAuth,
    pub page_size: u32,
    pub max_pages: usize,
}

impl GooglePeopleConfig {
    #[must_use]
    pub fn bearer(token: impl Into<String>) -> Self {
        Self {
            base_url: DEFAULT_PEOPLE_BASE_URL.to_owned(),
            auth: ContactsAuth::Bearer(token.into()),
            page_size: 200,
            max_pages: 500,
        }
    }

    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }
}

/// Google People contact group summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoogleContactGroup {
    pub resource_name: String,
    pub name: String,
    pub formatted_name: Option<String>,
    pub group_type: Option<String>,
    pub member_count: u64,
}

/// Detailed result of [`GooglePeopleDriver::sync_connections_detailed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GooglePeopleSyncResult {
    pub batch: SyncBatch,
    pub upserted: Vec<SavedContact>,
    pub deleted_resource_names: Vec<String>,
    pub recovered_from_410: bool,
}

/// Google People API v1 [`ContactsDriver`].
#[derive(Clone)]
pub struct GooglePeopleDriver {
    base_url: Url,
    endpoint_key: String,
    auth: ContactsAuth,
    page_size: u32,
    max_pages: usize,
    transport: Arc<dyn ContactsHttpTransport>,
}

impl std::fmt::Debug for GooglePeopleDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GooglePeopleDriver")
            .field("base_url", &self.base_url.as_str())
            .field("auth", &self.auth)
            .finish()
    }
}

impl GooglePeopleDriver {
    pub fn new(config: GooglePeopleConfig) -> DriverResult<Self> {
        Self::with_transport(config, Arc::new(RuntimeNetContactsTransport))
    }

    pub fn with_transport(
        config: GooglePeopleConfig,
        transport: Arc<dyn ContactsHttpTransport>,
    ) -> DriverResult<Self> {
        let base_url = Url::parse(&config.base_url).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid Google People base_url: {err}"),
        })?;
        validate_http_url(&base_url)?;
        let endpoint_key = format!("google-people:{}", base_url.origin().ascii_serialization());
        Ok(Self {
            base_url,
            endpoint_key,
            auth: config.auth,
            page_size: config.page_size.clamp(1, 1000),
            max_pages: config.max_pages.max(1),
            transport,
        })
    }

    /// Lists Google contact groups (`GET /v1/contactGroups`).
    pub async fn list_contact_groups(
        &self,
        ctx: &DriverCtx,
    ) -> DriverResult<Vec<GoogleContactGroup>> {
        let url = self.build_url("/v1/contactGroups", &[("pageSize", "200")])?;
        let resp_bytes = self
            .execute_json(ctx, Method::GET, &url, None, "contact_group", "list")
            .await?;
        let parsed: ContactGroupsResponse =
            serde_json::from_slice(&resp_bytes).map_err(|err| DriverError::InvalidInput {
                detail: format!("invalid contactGroups JSON: {err}"),
            })?;
        Ok(parsed
            .contact_groups
            .into_iter()
            .map(|g| GoogleContactGroup {
                resource_name: g.resource_name,
                name: g.name.unwrap_or_default(),
                formatted_name: g.formatted_name,
                group_type: g.group_type,
                member_count: g.member_count.unwrap_or(0),
            })
            .collect())
    }

    /// Reads Google `otherContacts` (`GET /v1/otherContacts`).
    pub async fn list_other_contacts(&self, ctx: &DriverCtx) -> DriverResult<Vec<SavedContact>> {
        let url = self.build_url(
            "/v1/otherContacts",
            &[
                ("readMask", DEFAULT_OTHER_CONTACTS_MASK),
                ("pageSize", &self.page_size.to_string()),
            ],
        )?;
        let resp_bytes = self
            .execute_json(ctx, Method::GET, &url, None, "other_contacts", "list")
            .await?;
        let parsed: OtherContactsResponse =
            serde_json::from_slice(&resp_bytes).map_err(|err| DriverError::InvalidInput {
                detail: format!("invalid otherContacts JSON: {err}"),
            })?;
        let now = Utc::now();
        let book_id = AddressBookId::new_v7();
        Ok(parsed
            .other_contacts
            .into_iter()
            .map(|p| person_to_saved_contact(&p, ctx.account_id, book_id, now))
            .collect())
    }

    /// Synchronizes `people/me/connections` with `syncToken` incremental sync and automatic
    /// `410 Gone` (`EXPIRED_SYNC_TOKEN`) full-sync recovery.
    pub async fn sync_connections_detailed(
        &self,
        ctx: &DriverCtx,
        sync_token: Option<&str>,
    ) -> DriverResult<GooglePeopleSyncResult> {
        match self.fetch_connections_pages(ctx, sync_token).await {
            Ok((upserted, deleted, next_sync_token)) => Ok(GooglePeopleSyncResult {
                batch: SyncBatch {
                    next_checkpoint: next_sync_token,
                    has_more: false,
                    upserted_count: upserted.len(),
                    deleted_count: deleted.len(),
                },
                upserted,
                deleted_resource_names: deleted,
                recovered_from_410: false,
            }),
            Err(ConnectionsFetchErr::ExpiredSyncToken) if sync_token.is_some() => {
                let (upserted, deleted, next_sync_token) = self
                    .fetch_connections_pages(ctx, None)
                    .await
                    .map_err(ConnectionsFetchErr::into_driver_error)?;
                Ok(GooglePeopleSyncResult {
                    batch: SyncBatch {
                        next_checkpoint: next_sync_token,
                        has_more: false,
                        upserted_count: upserted.len(),
                        deleted_count: deleted.len(),
                    },
                    upserted,
                    deleted_resource_names: deleted,
                    recovered_from_410: true,
                })
            }
            Err(err) => Err(err.into_driver_error()),
        }
    }

    /// Creates a Google contact (`POST /v1/people:createContact`).
    pub async fn create_contact(
        &self,
        ctx: &DriverCtx,
        contact: &SavedContact,
    ) -> DriverResult<(String, Option<String>)> {
        let url = self.build_url(
            "/v1/people:createContact",
            &[("personFields", DEFAULT_PERSON_FIELDS)],
        )?;
        let person = saved_contact_to_person(contact);
        let body = serde_json::to_vec(&person).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed serializing Google Person: {err}"),
        })?;
        let resp = self
            .execute_json(
                ctx,
                Method::POST,
                &url,
                Some(Bytes::from(body)),
                "contact",
                "create",
            )
            .await?;
        let created: GooglePerson =
            serde_json::from_slice(&resp).map_err(|err| DriverError::InvalidInput {
                detail: format!("invalid createContact response JSON: {err}"),
            })?;
        Ok((created.resource_name, created.etag))
    }

    /// Updates a Google contact (`PATCH /v1/{resourceName}:updateContact`) using `etag`
    /// and a surgical `updatePersonFields` field mask.
    pub async fn update_contact(
        &self,
        ctx: &DriverCtx,
        resource_name: &str,
        contact: &SavedContact,
        update_fields: &[&str],
    ) -> DriverResult<(String, Option<String>)> {
        let (clean_res, suffix) = validate_google_resource_name(resource_name)?;
        let mask = if update_fields.is_empty() {
            compute_surgical_update_mask(contact).join(",")
        } else {
            update_fields.join(",")
        };
        let action_segment = format!("{suffix}:updateContact");
        let url = self.build_segment_url(
            &["v1", "people", &action_segment],
            &[
                ("updatePersonFields", &mask),
                ("personFields", DEFAULT_PERSON_FIELDS),
            ],
        )?;
        let mut person = saved_contact_to_person(contact);
        person.resource_name = clean_res.clone();
        person.etag = contact.etag.clone();
        let body = serde_json::to_vec(&person).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed serializing Google Person update: {err}"),
        })?;

        let resp = send_authenticated(
            self.transport.as_ref(),
            &self.auth,
            &self.endpoint_key,
            ctx,
            Method::PATCH,
            &url,
            &[("Content-Type", "application/json")],
            Some(Bytes::from(body)),
        )
        .await?;

        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes =
            read_bounded_bytes(resp, MAX_API_RESPONSE_BYTES, "Google updateContact").await?;

        if !status.is_success() {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            if status == StatusCode::PRECONDITION_FAILED
                || (status == StatusCode::BAD_REQUEST
                    && (text.contains("etag") || text.contains("FAILED_PRECONDITION")))
            {
                return Err(DriverError::PreconditionFailed {
                    detail: sanitize_error_detail(&text),
                });
            }
            return Err(map_http_status(
                status, &headers, text, "contact", &clean_res,
            ));
        }

        let updated: GooglePerson =
            serde_json::from_slice(&bytes).map_err(|err| DriverError::InvalidInput {
                detail: format!("invalid updateContact response JSON: {err}"),
            })?;
        Ok((updated.resource_name, updated.etag))
    }

    /// Deletes a Google contact (`DELETE /v1/{resourceName}:deleteContact`).
    pub async fn delete_google_contact(
        &self,
        ctx: &DriverCtx,
        resource_name: &str,
    ) -> DriverResult<()> {
        let (clean_res, suffix) = validate_google_resource_name(resource_name)?;
        let action_segment = format!("{suffix}:deleteContact");
        let url = self.build_segment_url(&["v1", "people", &action_segment], &[])?;
        let _ = self
            .execute_json(ctx, Method::DELETE, &url, None, "contact", &clean_res)
            .await?;
        Ok(())
    }

    async fn fetch_connections_pages(
        &self,
        ctx: &DriverCtx,
        sync_token: Option<&str>,
    ) -> Result<(Vec<SavedContact>, Vec<String>, Option<String>), ConnectionsFetchErr> {
        let mut upserted = Vec::new();
        let mut deleted = Vec::new();
        let mut page_token: Option<String> = None;
        let mut seen_tokens: HashSet<String> = HashSet::new();
        let mut next_sync_token: Option<String> = None;
        let now = Utc::now();
        let book_id = AddressBookId::new_v7();

        let mut completed = false;
        for _ in 0..self.max_pages {
            let page_size_s = self.page_size.to_string();
            let mut params: Vec<(&str, &str)> = vec![
                ("personFields", DEFAULT_PERSON_FIELDS),
                ("pageSize", &page_size_s),
                ("requestSyncToken", "true"),
            ];
            if let Some(st) = sync_token {
                params.push(("syncToken", st));
            }
            if let Some(pt) = page_token.as_deref() {
                params.push(("pageToken", pt));
            }

            let url = self
                .build_url("/v1/people/me/connections", &params)
                .map_err(ConnectionsFetchErr::Driver)?;

            let resp = send_authenticated(
                self.transport.as_ref(),
                &self.auth,
                &self.endpoint_key,
                ctx,
                Method::GET,
                &url,
                &[],
                None,
            )
            .await
            .map_err(ConnectionsFetchErr::Driver)?;

            let status = resp.status();
            let headers = resp.headers().clone();
            let bytes = read_bounded_bytes(resp, MAX_API_RESPONSE_BYTES, "Google connections")
                .await
                .map_err(ConnectionsFetchErr::Driver)?;

            if status == StatusCode::GONE {
                return Err(ConnectionsFetchErr::ExpiredSyncToken);
            }
            if !status.is_success() {
                let text = String::from_utf8_lossy(&bytes).into_owned();
                if status == StatusCode::BAD_REQUEST && text.contains("EXPIRED_SYNC_TOKEN") {
                    return Err(ConnectionsFetchErr::ExpiredSyncToken);
                }
                return Err(ConnectionsFetchErr::Driver(map_http_status(
                    status,
                    &headers,
                    text,
                    "connections",
                    "me",
                )));
            }

            let page: ConnectionsResponse = serde_json::from_slice(&bytes).map_err(|err| {
                ConnectionsFetchErr::Driver(DriverError::InvalidInput {
                    detail: format!("invalid connections JSON: {err}"),
                })
            })?;

            for person in page.connections {
                if person.metadata.as_ref().is_some_and(|m| m.deleted) {
                    deleted.push(person.resource_name);
                } else {
                    upserted.push(person_to_saved_contact(
                        &person,
                        ctx.account_id,
                        book_id,
                        now,
                    ));
                }
            }

            if let Some(st) = page.next_sync_token {
                next_sync_token = Some(st);
            }

            match page.next_page_token {
                Some(next_pt) if !next_pt.is_empty() => {
                    if !seen_tokens.insert(next_pt.clone()) {
                        return Err(ConnectionsFetchErr::Driver(DriverError::InvalidInput {
                            detail: "Google People pagination loop detected".to_owned(),
                        }));
                    }
                    page_token = Some(next_pt);
                }
                _ => {
                    completed = true;
                    break;
                }
            }
        }

        if !completed {
            return Err(ConnectionsFetchErr::Driver(DriverError::InvalidInput {
                detail: format!(
                    "Google People connections sync exceeded max_pages limit ({})",
                    self.max_pages
                ),
            }));
        }

        Ok((upserted, deleted, next_sync_token))
    }

    async fn execute_json(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
        body: Option<Bytes>,
        resource: &'static str,
        id: &str,
    ) -> DriverResult<Bytes> {
        let headers = if body.is_some() {
            vec![("Content-Type", "application/json")]
        } else {
            Vec::new()
        };
        let resp = send_authenticated(
            self.transport.as_ref(),
            &self.auth,
            &self.endpoint_key,
            ctx,
            method,
            url,
            &headers,
            body,
        )
        .await?;
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let bytes = read_bounded_bytes(resp, MAX_API_RESPONSE_BYTES, "Google People").await?;
        if !status.is_success() {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            return Err(map_http_status(status, &resp_headers, text, resource, id));
        }
        Ok(bytes)
    }

    fn build_url(&self, path: &str, query: &[(&str, &str)]) -> DriverResult<Url> {
        let mut url = self
            .base_url
            .join(path)
            .map_err(|err| DriverError::InvalidInput {
                detail: format!("failed building Google People URL '{path}': {err}"),
            })?;
        ensure_same_origin(&self.base_url, &url)?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    fn build_segment_url(&self, segments: &[&str], query: &[(&str, &str)]) -> DriverResult<Url> {
        let mut url = append_path_segments(&self.base_url, segments)?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }
}

#[async_trait]
impl ContactsDriver for GooglePeopleDriver {
    fn capabilities(&self) -> ContactsCapabilities {
        ContactsCapabilities {
            supports_sync_token: true,
            supports_groups: true,
            supports_photos: true,
            supports_etag_cas: true,
        }
    }

    async fn sync_address_books(&self, ctx: &DriverCtx) -> DriverResult<Vec<AddressBook>> {
        let groups = self.list_contact_groups(ctx).await?;
        let now = Utc::now();
        let mut books = vec![AddressBook {
            id: AddressBookId::new_v7(),
            account_id: ctx.account_id,
            name: "Google Contacts".to_owned(),
            description: Some("people/me/connections".to_owned()),
            read_only: false,
            is_primary: true,
            sync_enabled: true,
            created_at: now,
            updated_at: now,
        }];
        for g in groups {
            books.push(AddressBook {
                id: AddressBookId::new_v7(),
                account_id: ctx.account_id,
                name: g.formatted_name.unwrap_or(g.name),
                description: Some(g.resource_name),
                read_only: g.group_type.as_deref() == Some("SYSTEM_CONTACT_GROUP"),
                is_primary: false,
                sync_enabled: true,
                created_at: now,
                updated_at: now,
            });
        }
        Ok(books)
    }

    async fn sync_contacts(
        &self,
        ctx: &DriverCtx,
        _book_remote_id: &str,
        checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch> {
        let detailed = self.sync_connections_detailed(ctx, checkpoint).await?;
        Ok(detailed.batch)
    }

    async fn upsert_contact(
        &self,
        ctx: &DriverCtx,
        _book_remote_id: &str,
        contact: &SavedContact,
    ) -> DriverResult<(String, Option<String>)> {
        if contact.uid.starts_with("people/") && contact.etag.is_some() {
            self.update_contact(ctx, &contact.uid, contact, &[]).await
        } else {
            self.create_contact(ctx, contact).await
        }
    }

    async fn delete_contact(
        &self,
        ctx: &DriverCtx,
        _book_remote_id: &str,
        contact_remote_id: &str,
    ) -> DriverResult<()> {
        self.delete_google_contact(ctx, contact_remote_id).await
    }
}

enum ConnectionsFetchErr {
    ExpiredSyncToken,
    Driver(DriverError),
}

impl ConnectionsFetchErr {
    fn into_driver_error(self) -> DriverError {
        match self {
            Self::ExpiredSyncToken => DriverError::PreconditionFailed {
                detail: "Google People syncToken expired (410 Gone)".to_owned(),
            },
            Self::Driver(e) => e,
        }
    }
}

fn validate_google_resource_name(raw: &str) -> DriverResult<(String, String)> {
    let trimmed = raw.trim().trim_start_matches('/');
    let Some(suffix) = trimmed.strip_prefix("people/") else {
        return Err(DriverError::InvalidInput {
            detail: format!("invalid Google People resourceName '{raw}' (expected 'people/...')"),
        });
    };
    let clean_suffix = validate_path_segment(suffix, "google_resource_name")?;
    if clean_suffix.contains(':') {
        return Err(DriverError::InvalidInput {
            detail: format!("unsafe Google People resourceName '{raw}'"),
        });
    }
    Ok((format!("people/{clean_suffix}"), clean_suffix))
}

fn compute_surgical_update_mask(contact: &SavedContact) -> Vec<&'static str> {
    let mut fields = vec!["names"];
    if contact.nickname.is_some() {
        fields.push("nicknames");
    }
    if contact.organization.is_some() || contact.title.is_some() {
        fields.push("organizations");
    }
    if contact.notes.is_some() {
        fields.push("biographies");
    }
    if contact
        .values
        .iter()
        .any(|v| v.kind == ContactValueKind::Email)
    {
        fields.push("emailAddresses");
    }
    if contact
        .values
        .iter()
        .any(|v| v.kind == ContactValueKind::Phone)
    {
        fields.push("phoneNumbers");
    }
    if contact
        .values
        .iter()
        .any(|v| v.kind == ContactValueKind::Address)
    {
        fields.push("addresses");
    }
    if contact
        .values
        .iter()
        .any(|v| v.kind == ContactValueKind::Url)
    {
        fields.push("urls");
    }
    fields
}
