//! Microsoft Graph Contacts [`ContactsDriver`] implementation.
//!
//! Supports:
//! - `GET /v1.0/me/contactFolders` (plus primary `/me/contacts` default folder).
//! - `GET /v1.0/me/contacts/delta` (and `/me/contactFolders/{id}/contacts/delta`)
//!   following same-origin `@odata.nextLink` pagination, persisting `@odata.deltaLink`,
//!   handling `@removed` tombstones, and recovering automatically on `410 Gone` /
//!   `syncStateNotFound`.
//! - `POST` / `PATCH` (with `If-Match` ETag CAS) / `DELETE`.
//! - `GET` & `PUT /v1.0/me/contacts/{id}/photo/$value` (auto-shrunk `<= 1600px`
//!   EXIF-stripped JPEG via `mime_context::shrink_contact_photo`).

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use core_model::{AddressBook, AddressBookId, SavedContact};
use engine::{
    ContactsCapabilities, ContactsDriver, DriverCtx, DriverError, DriverResult, SyncBatch,
};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::drivers::graph_contacts_model::{
    GraphContactDeltaPage, GraphContactWire, GraphFolderPage, graph_to_saved_contact,
    saved_contact_to_graph,
};

use crate::drivers::{
    ContactsAuth, ContactsHttpTransport, MAX_API_RESPONSE_BYTES, MAX_PHOTO_RESPONSE_BYTES,
    RuntimeNetContactsTransport, append_path_segments, ensure_same_origin, map_http_status,
    read_bounded_bytes, read_bounded_text, send_authenticated, validate_http_url,
    validate_path_segment,
};

const DEFAULT_GRAPH_BASE_URL: &str = "https://graph.microsoft.com/v1.0";

/// Configuration for [`GraphContactsDriver`].
#[derive(Debug, Clone)]
pub struct GraphContactsConfig {
    pub base_url: String,
    pub auth: ContactsAuth,
    pub max_pages: usize,
}

impl GraphContactsConfig {
    #[must_use]
    pub fn bearer(token: impl Into<String>) -> Self {
        Self {
            base_url: DEFAULT_GRAPH_BASE_URL.to_owned(),
            auth: ContactsAuth::Bearer(token.into()),
            max_pages: 500,
        }
    }

    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }
}

/// Microsoft Graph contact folder descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphContactFolder {
    pub id: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_folder_id: Option<String>,
}

/// Detailed result of [`GraphContactsDriver::sync_contacts_delta`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphContactsSyncResult {
    pub batch: SyncBatch,
    pub upserted: Vec<SavedContact>,
    pub deleted_ids: Vec<String>,
    pub recovered_from_410: bool,
}

/// Microsoft Graph Contacts [`ContactsDriver`].
#[derive(Clone)]
pub struct GraphContactsDriver {
    base_url: Url,
    endpoint_key: String,
    auth: ContactsAuth,
    max_pages: usize,
    transport: Arc<dyn ContactsHttpTransport>,
}

impl std::fmt::Debug for GraphContactsDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GraphContactsDriver")
            .field("base_url", &self.base_url.as_str())
            .field("auth", &self.auth)
            .finish()
    }
}

impl GraphContactsDriver {
    pub fn new(config: GraphContactsConfig) -> DriverResult<Self> {
        Self::with_transport(config, Arc::new(RuntimeNetContactsTransport))
    }

    pub fn with_transport(
        config: GraphContactsConfig,
        transport: Arc<dyn ContactsHttpTransport>,
    ) -> DriverResult<Self> {
        let trimmed = config.base_url.trim_end_matches('/');
        let base_url =
            Url::parse(&format!("{trimmed}/")).map_err(|err| DriverError::InvalidInput {
                detail: format!("invalid Graph Contacts base_url: {err}"),
            })?;
        validate_http_url(&base_url)?;
        let endpoint_key = format!("graph-contacts:{}", base_url.origin().ascii_serialization());
        Ok(Self {
            base_url,
            endpoint_key,
            auth: config.auth,
            max_pages: config.max_pages.max(1),
            transport,
        })
    }

    /// Lists Microsoft Graph contact folders (`GET /me/contactFolders`).
    pub async fn list_contact_folders(
        &self,
        ctx: &DriverCtx,
    ) -> DriverResult<Vec<GraphContactFolder>> {
        let mut url = self.endpoint_segments(&["me", "contactFolders"])?;
        let mut folders = Vec::new();
        let mut seen_urls = HashSet::from([url.as_str().to_owned()]);
        let mut completed = false;

        for _ in 0..self.max_pages {
            let bytes = self
                .execute_json(ctx, Method::GET, &url, None, &[], "contact_folder", "list")
                .await?;
            let page: GraphFolderPage =
                serde_json::from_slice(&bytes).map_err(|err| DriverError::InvalidInput {
                    detail: format!("invalid Graph contactFolders JSON: {err}"),
                })?;
            for f in page.value {
                folders.push(GraphContactFolder {
                    id: f.id,
                    display_name: f.display_name,
                    parent_folder_id: f.parent_folder_id,
                });
            }
            match page.next_link {
                Some(next) if !next.is_empty() => {
                    let parsed = Url::parse(&next).map_err(|err| DriverError::InvalidInput {
                        detail: format!("invalid Graph @odata.nextLink: {err}"),
                    })?;
                    ensure_same_origin(&self.base_url, &parsed)?;
                    if !seen_urls.insert(parsed.as_str().to_owned()) {
                        return Err(DriverError::InvalidInput {
                            detail: "Graph contactFolders pagination cycle detected".to_owned(),
                        });
                    }
                    url = parsed;
                }
                _ => {
                    completed = true;
                    break;
                }
            }
        }
        if !completed {
            return Err(DriverError::InvalidInput {
                detail: format!(
                    "Graph contactFolders exceeded max_pages limit ({})",
                    self.max_pages
                ),
            });
        }
        Ok(folders)
    }

    /// Runs delta sync against `/me/contacts/delta` (or `/me/contactFolders/{folder_id}/contacts/delta`),
    /// following same-origin `@odata.nextLink`, collecting `@removed` tombstones, returning
    /// `@odata.deltaLink`, and recovering automatically from `410 Gone` / `syncStateNotFound`.
    pub async fn sync_contacts_delta(
        &self,
        ctx: &DriverCtx,
        folder_id: Option<&str>,
        delta_link: Option<&str>,
    ) -> DriverResult<GraphContactsSyncResult> {
        let fresh_url = match folder_id.filter(|f| !f.is_empty() && *f != "default") {
            Some(fid) => {
                let clean = validate_path_segment(fid, "contact_folder")?;
                self.endpoint_segments(&["me", "contactFolders", &clean, "contacts", "delta"])?
            }
            None => self.endpoint_segments(&["me", "contacts", "delta"])?,
        };

        let start_url = match delta_link {
            Some(link) => {
                let parsed = Url::parse(link).map_err(|err| DriverError::InvalidInput {
                    detail: format!("invalid Graph deltaLink checkpoint: {err}"),
                })?;
                ensure_same_origin(&self.base_url, &parsed)?;
                parsed
            }
            None => fresh_url.clone(),
        };

        match self.fetch_delta_pages(ctx, start_url).await {
            Ok((upserted, deleted_ids, next_delta)) => Ok(GraphContactsSyncResult {
                batch: SyncBatch {
                    next_checkpoint: next_delta,
                    has_more: false,
                    upserted_count: upserted.len(),
                    deleted_count: deleted_ids.len(),
                },
                upserted,
                deleted_ids,
                recovered_from_410: false,
            }),
            Err(DeltaFetchErr::Expired) if delta_link.is_some() => {
                let (upserted, deleted_ids, next_delta) = self
                    .fetch_delta_pages(ctx, fresh_url)
                    .await
                    .map_err(DeltaFetchErr::into_driver_error)?;
                Ok(GraphContactsSyncResult {
                    batch: SyncBatch {
                        next_checkpoint: next_delta,
                        has_more: false,
                        upserted_count: upserted.len(),
                        deleted_count: deleted_ids.len(),
                    },
                    upserted,
                    deleted_ids,
                    recovered_from_410: true,
                })
            }
            Err(err) => Err(err.into_driver_error()),
        }
    }

    /// Creates a new Microsoft Graph contact (`POST /me/contacts` or folder contacts).
    pub async fn create_contact(
        &self,
        ctx: &DriverCtx,
        folder_id: Option<&str>,
        contact: &SavedContact,
    ) -> DriverResult<(String, Option<String>)> {
        let url = match folder_id.filter(|f| !f.is_empty() && *f != "default") {
            Some(fid) => {
                let clean = validate_path_segment(fid, "contact_folder")?;
                self.endpoint_segments(&["me", "contactFolders", &clean, "contacts"])?
            }
            None => self.endpoint_segments(&["me", "contacts"])?,
        };
        let wire = saved_contact_to_graph(contact);
        let body = serde_json::to_vec(&wire).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed serializing Graph contact: {err}"),
        })?;
        let resp = self
            .execute_json(
                ctx,
                Method::POST,
                &url,
                Some(Bytes::from(body)),
                &[],
                "contact",
                "create",
            )
            .await?;
        let created: GraphContactWire =
            serde_json::from_slice(&resp).map_err(|err| DriverError::InvalidInput {
                detail: format!("invalid Graph create contact JSON: {err}"),
            })?;
        Ok((created.id, created.etag.or(created.change_key)))
    }

    /// Updates a Microsoft Graph contact (`PATCH /me/contacts/{id}`), optionally enforcing
    /// `If-Match: <etag>` CAS.
    pub async fn update_contact(
        &self,
        ctx: &DriverCtx,
        contact_id: &str,
        contact: &SavedContact,
    ) -> DriverResult<(String, Option<String>)> {
        let clean_id = validate_path_segment(contact_id, "contact")?;
        let url = self.endpoint_segments(&["me", "contacts", &clean_id])?;
        let wire = saved_contact_to_graph(contact);
        let body = serde_json::to_vec(&wire).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed serializing Graph contact PATCH: {err}"),
        })?;
        let mut extra_headers = Vec::new();
        if let Some(etag) = contact.etag.as_deref() {
            extra_headers.push(("If-Match", etag));
        }
        let resp = self
            .execute_json(
                ctx,
                Method::PATCH,
                &url,
                Some(Bytes::from(body)),
                &extra_headers,
                "contact",
                &clean_id,
            )
            .await?;
        let updated: GraphContactWire =
            serde_json::from_slice(&resp).map_err(|err| DriverError::InvalidInput {
                detail: format!("invalid Graph PATCH contact JSON: {err}"),
            })?;
        Ok((updated.id, updated.etag.or(updated.change_key)))
    }

    /// Deletes a Microsoft Graph contact (`DELETE /me/contacts/{id}`).
    pub async fn delete_graph_contact(
        &self,
        ctx: &DriverCtx,
        contact_id: &str,
    ) -> DriverResult<()> {
        let clean_id = validate_path_segment(contact_id, "contact")?;
        let url = self.endpoint_segments(&["me", "contacts", &clean_id])?;
        let _ = self
            .execute_json(ctx, Method::DELETE, &url, None, &[], "contact", &clean_id)
            .await?;
        Ok(())
    }

    /// Downloads a Graph contact photo (`GET /me/contacts/{id}/photo/$value`), returning `None` on `404`.
    pub async fn get_contact_photo(
        &self,
        ctx: &DriverCtx,
        contact_id: &str,
    ) -> DriverResult<Option<Bytes>> {
        let clean_id = validate_path_segment(contact_id, "contact")?;
        let url = self.endpoint_segments(&["me", "contacts", &clean_id, "photo", "$value"])?;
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
        .await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let bytes =
            read_bounded_bytes(resp, MAX_PHOTO_RESPONSE_BYTES, "Graph photo/$value").await?;
        if !status.is_success() {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            return Err(map_http_status(
                status,
                &headers,
                text,
                "contact_photo",
                &clean_id,
            ));
        }
        Ok(Some(bytes))
    }

    /// Uploads a Graph contact photo (`PUT /me/contacts/{id}/photo/$value`), shrinking to
    /// `<= 1600px` EXIF-stripped JPEG via `mime_context::shrink_contact_photo` first.
    pub async fn upload_contact_photo(
        &self,
        ctx: &DriverCtx,
        contact_id: &str,
        raw_photo: &[u8],
    ) -> DriverResult<()> {
        let clean_id = validate_path_segment(contact_id, "contact")?;
        let shrunk = mime_context::shrink_contact_photo(raw_photo).map_err(|err| {
            DriverError::InvalidInput {
                detail: format!("invalid contact photo: {err}"),
            }
        })?;
        let url = self.endpoint_segments(&["me", "contacts", &clean_id, "photo", "$value"])?;
        let resp = send_authenticated(
            self.transport.as_ref(),
            &self.auth,
            &self.endpoint_key,
            ctx,
            Method::PUT,
            &url,
            &[("Content-Type", "image/jpeg")],
            Some(Bytes::from(shrunk.bytes)),
        )
        .await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = read_bounded_text(resp, MAX_API_RESPONSE_BYTES, "Graph photo upload")
            .await
            .unwrap_or_default();
        if !status.is_success() {
            return Err(map_http_status(
                status,
                &headers,
                body,
                "contact_photo",
                &clean_id,
            ));
        }
        Ok(())
    }

    async fn fetch_delta_pages(
        &self,
        ctx: &DriverCtx,
        mut url: Url,
    ) -> Result<(Vec<SavedContact>, Vec<String>, Option<String>), DeltaFetchErr> {
        let mut upserted = Vec::new();
        let mut deleted_ids = Vec::new();
        let mut seen_urls = HashSet::from([url.as_str().to_owned()]);
        let mut delta_link_out: Option<String> = None;
        let mut completed = false;
        let now = Utc::now();
        let book_id = AddressBookId::new_v7();

        for _ in 0..self.max_pages {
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
            .map_err(DeltaFetchErr::Driver)?;

            let status = resp.status();
            let headers = resp.headers().clone();
            let bytes = read_bounded_bytes(resp, MAX_API_RESPONSE_BYTES, "Graph delta")
                .await
                .map_err(DeltaFetchErr::Driver)?;

            if status == StatusCode::GONE {
                return Err(DeltaFetchErr::Expired);
            }
            if !status.is_success() {
                let text = String::from_utf8_lossy(&bytes).into_owned();
                if text.contains("syncStateNotFound") || text.contains("SyncStateInvalid") {
                    return Err(DeltaFetchErr::Expired);
                }
                return Err(DeltaFetchErr::Driver(map_http_status(
                    status,
                    &headers,
                    text,
                    "contacts_delta",
                    url.path(),
                )));
            }

            let page: GraphContactDeltaPage = serde_json::from_slice(&bytes).map_err(|err| {
                DeltaFetchErr::Driver(DriverError::InvalidInput {
                    detail: format!("invalid Graph contacts delta JSON: {err}"),
                })
            })?;

            for item in page.value {
                if item.removed.is_some() {
                    deleted_ids.push(item.id);
                } else {
                    upserted.push(graph_to_saved_contact(&item, ctx.account_id, book_id, now));
                }
            }

            if let Some(dl) = page.delta_link {
                let parsed_dl = Url::parse(&dl).map_err(|err| {
                    DeltaFetchErr::Driver(DriverError::InvalidInput {
                        detail: format!("invalid Graph @odata.deltaLink: {err}"),
                    })
                })?;
                ensure_same_origin(&self.base_url, &parsed_dl).map_err(DeltaFetchErr::Driver)?;
                delta_link_out = Some(dl);
                completed = true;
                break;
            }

            match page.next_link {
                Some(nl) if !nl.is_empty() => {
                    let parsed_nl = Url::parse(&nl).map_err(|err| {
                        DeltaFetchErr::Driver(DriverError::InvalidInput {
                            detail: format!("invalid Graph @odata.nextLink: {err}"),
                        })
                    })?;
                    ensure_same_origin(&self.base_url, &parsed_nl)
                        .map_err(DeltaFetchErr::Driver)?;
                    if !seen_urls.insert(parsed_nl.as_str().to_owned()) {
                        return Err(DeltaFetchErr::Driver(DriverError::InvalidInput {
                            detail: "Graph contacts delta pagination cycle detected".to_owned(),
                        }));
                    }
                    url = parsed_nl;
                }
                _ => {
                    completed = true;
                    break;
                }
            }
        }

        if !completed {
            return Err(DeltaFetchErr::Driver(DriverError::InvalidInput {
                detail: format!(
                    "Graph contacts delta sync exceeded max_pages limit ({})",
                    self.max_pages
                ),
            }));
        }

        Ok((upserted, deleted_ids, delta_link_out))
    }

    async fn execute_json(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
        body: Option<Bytes>,
        extra_headers: &[(&str, &str)],
        resource: &'static str,
        id: &str,
    ) -> DriverResult<Bytes> {
        let mut headers = extra_headers.to_vec();
        if body.is_some() {
            headers.push(("Content-Type", "application/json"));
        }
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
        let bytes = read_bounded_bytes(resp, MAX_API_RESPONSE_BYTES, "Graph Contacts").await?;
        if !status.is_success() {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            return Err(map_http_status(status, &resp_headers, text, resource, id));
        }
        Ok(bytes)
    }

    fn endpoint_segments(&self, segments: &[&str]) -> DriverResult<Url> {
        append_path_segments(&self.base_url, segments)
    }
}

#[async_trait]
impl ContactsDriver for GraphContactsDriver {
    fn capabilities(&self) -> ContactsCapabilities {
        ContactsCapabilities {
            supports_sync_token: true,
            supports_groups: true,
            supports_photos: true,
            supports_etag_cas: true,
        }
    }

    async fn sync_address_books(&self, ctx: &DriverCtx) -> DriverResult<Vec<AddressBook>> {
        let folders = self.list_contact_folders(ctx).await?;
        let now = Utc::now();
        let mut books = vec![AddressBook {
            id: AddressBookId::new_v7(),
            account_id: ctx.account_id,
            name: "Contacts".to_owned(),
            description: Some("default".to_owned()),
            read_only: false,
            is_primary: true,
            sync_enabled: true,
            created_at: now,
            updated_at: now,
        }];
        for f in folders {
            books.push(AddressBook {
                id: AddressBookId::new_v7(),
                account_id: ctx.account_id,
                name: f.display_name,
                description: Some(f.id),
                read_only: false,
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
        book_remote_id: &str,
        checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch> {
        let folder =
            (!book_remote_id.is_empty() && book_remote_id != "default").then_some(book_remote_id);
        let detailed = self.sync_contacts_delta(ctx, folder, checkpoint).await?;
        Ok(detailed.batch)
    }

    async fn upsert_contact(
        &self,
        ctx: &DriverCtx,
        book_remote_id: &str,
        contact: &SavedContact,
    ) -> DriverResult<(String, Option<String>)> {
        if contact.etag.is_some() && !contact.uid.is_empty() {
            self.update_contact(ctx, &contact.uid, contact).await
        } else {
            let folder = (!book_remote_id.is_empty() && book_remote_id != "default")
                .then_some(book_remote_id);
            self.create_contact(ctx, folder, contact).await
        }
    }

    async fn delete_contact(
        &self,
        ctx: &DriverCtx,
        _book_remote_id: &str,
        contact_remote_id: &str,
    ) -> DriverResult<()> {
        self.delete_graph_contact(ctx, contact_remote_id).await
    }
}

enum DeltaFetchErr {
    Expired,
    Driver(DriverError),
}

impl DeltaFetchErr {
    fn into_driver_error(self) -> DriverError {
        match self {
            Self::Expired => DriverError::PreconditionFailed {
                detail: "Graph contacts deltaLink expired (410 Gone)".to_owned(),
            },
            Self::Driver(e) => e,
        }
    }
}
