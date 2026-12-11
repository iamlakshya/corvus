//! CardDAV RFC 6352 + WebDAV Sync RFC 6578 [`ContactsDriver`] implementation.
//!
//! Features:
//! - `PROPFIND` `current-user-principal` & `card:addressbook-home-set` discovery.
//! - `PROPFIND` (Depth: 1) address-book enumeration (`displayname`, `sync-token`, `getctag`).
//! - `REPORT` `DAV:sync-collection` incremental delta sync (with `403`/`412` expired
//!   sync-token recovery) and `REPORT` `card:addressbook-multiget` batch vCard fetch.
//! - `PUT` with `If-Match: <etag>` (returning structured `CardDavPutOutcome::Conflict`
//!   or `DriverError::PreconditionFailed` on HTTP `412 Precondition Failed`) and `DELETE`.
//! - Namespace-prefix-agnostic streaming XML parsing via `quick-xml` backed by `runtime-net`.

use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use core_model::{AddressBook, AddressBookId, SavedContact, escape_xml_text};
use engine::{
    ContactsCapabilities, ContactsDriver, DriverCtx, DriverError, DriverResult, SyncBatch,
};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::drivers::carddav_xml::{
    DavResponse, extract_etag, parse_multistatus_xml, parse_top_level_sync_token,
};

use crate::drivers::{
    AuthHttpRequest, ContactsAuth, ContactsHttpTransport, MAX_API_RESPONSE_BYTES,
    RuntimeNetContactsTransport, append_path_segments, ensure_same_origin, map_http_status,
    read_bounded_text, send_authenticated, validate_href_no_traversal, validate_http_url,
    validate_path_segment,
};
use crate::vcard::{VcardDocument, VcardVersion};
use crate::vcard_patch::patch_vcard;

/// Configuration for [`CardDavDriver`].
#[derive(Debug, Clone)]
pub struct CardDavConfig {
    /// CardDAV server root, principal URL, or direct address-book home-set URL.
    pub base_url: String,
    /// Authentication strategy (`Basic`, `Bearer`, or OAuth `TokenBroker`).
    pub auth: ContactsAuth,
    /// Maximum hrefs fetched per `REPORT addressbook-multiget` request.
    pub multiget_batch_size: usize,
    /// Default vCard version used when synthesizing brand-new cards.
    pub default_vcard_version: VcardVersion,
}

impl CardDavConfig {
    #[must_use]
    pub fn basic(
        base_url: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            auth: ContactsAuth::Basic {
                username: username.into(),
                password: password.into(),
            },
            multiget_batch_size: 100,
            default_vcard_version: VcardVersion::V3_0,
        }
    }

    #[must_use]
    pub fn bearer(base_url: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            auth: ContactsAuth::Bearer(token.into()),
            multiget_batch_size: 100,
            default_vcard_version: VcardVersion::V3_0,
        }
    }
}

/// Discovered CardDAV address book collection metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredAddressBook {
    pub href: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ctag: Option<String>,
    pub read_only: bool,
}

/// Single CardDAV contact payload fetched via `addressbook-multiget` or `GET`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardDavSyncItem {
    pub href: String,
    pub etag: Option<String>,
    pub raw_vcard: String,
    pub contact: SavedContact,
}

/// Full structured output of [`CardDavDriver::sync_collection_detailed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardDavSyncResult {
    pub batch: SyncBatch,
    pub upserted: Vec<CardDavSyncItem>,
    pub deleted_hrefs: Vec<String>,
}

/// Structured outcome of [`CardDavDriver::put_vcard_with_etag`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardDavPutOutcome {
    Updated {
        href: String,
        etag: Option<String>,
    },
    /// Upstream returned HTTP `412 Precondition Failed`; optional latest remote state
    /// is fetched when available so callers can run three-way merge immediately.
    Conflict {
        href: String,
        remote_etag: Option<String>,
        remote_vcard: Option<String>,
    },
}

/// RFC 6352 / RFC 6578 CardDAV [`ContactsDriver`].
#[derive(Clone)]
pub struct CardDavDriver {
    base_url: Url,
    endpoint_key: String,
    auth: ContactsAuth,
    multiget_batch_size: usize,
    default_vcard_version: VcardVersion,
    transport: Arc<dyn ContactsHttpTransport>,
}

impl std::fmt::Debug for CardDavDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CardDavDriver")
            .field("base_url", &self.base_url.as_str())
            .field("auth", &self.auth)
            .finish()
    }
}

impl CardDavDriver {
    /// Creates a production [`CardDavDriver`] enforcing `runtime-net` SSRF protection.
    pub fn new(config: CardDavConfig) -> DriverResult<Self> {
        Self::with_transport(config, Arc::new(RuntimeNetContactsTransport))
    }

    /// Creates a [`CardDavDriver`] with a custom [`ContactsHttpTransport`].
    pub fn with_transport(
        config: CardDavConfig,
        transport: Arc<dyn ContactsHttpTransport>,
    ) -> DriverResult<Self> {
        let base_url = Url::parse(&config.base_url).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid CardDAV base_url: {err}"),
        })?;
        validate_http_url(&base_url)?;
        let endpoint_key = format!("carddav:{}", base_url.origin().ascii_serialization());
        Ok(Self {
            base_url,
            endpoint_key,
            auth: config.auth,
            multiget_batch_size: config.multiget_batch_size.clamp(1, 500),
            default_vcard_version: config.default_vcard_version,
            transport,
        })
    }

    /// Discovers `current-user-principal` -> `card:addressbook-home-set` -> address book collections.
    pub async fn discover_address_books(
        &self,
        ctx: &DriverCtx,
    ) -> DriverResult<Vec<DiscoveredAddressBook>> {
        let principal_body = r#"<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
  <D:prop>
    <D:current-user-principal/>
    <C:addressbook-home-set/>
  </D:prop>
</D:propfind>"#;
        let xml = self
            .dav_request(ctx, "PROPFIND", &self.base_url, Some("0"), principal_body)
            .await?;
        let responses = parse_multistatus_xml(&xml)?;

        let mut home_href = responses
            .iter()
            .find_map(|r| r.addressbook_home_set.clone());

        if home_href.is_none()
            && let Some(principal_href) = responses
                .iter()
                .find_map(|r| r.current_user_principal.clone())
        {
            let principal_url = self.resolve_href(&principal_href)?;
            let home_body = r#"<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
  <D:prop>
    <C:addressbook-home-set/>
  </D:prop>
</D:propfind>"#;
            let home_xml = self
                .dav_request(ctx, "PROPFIND", &principal_url, Some("0"), home_body)
                .await?;
            let home_resps = parse_multistatus_xml(&home_xml)?;
            home_href = home_resps
                .iter()
                .find_map(|r| r.addressbook_home_set.clone());
        }

        let home_url = match home_href {
            Some(href) => self.resolve_href(&href)?,
            None => self.base_url.clone(),
        };

        let list_body = r#"<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav" xmlns:CS="http://calendarserver.org/ns/">
  <D:prop>
    <D:resourcetype/>
    <D:displayname/>
    <C:addressbook-description/>
    <D:sync-token/>
    <CS:getctag/>
  </D:prop>
</D:propfind>"#;
        let list_xml = self
            .dav_request(ctx, "PROPFIND", &home_url, Some("1"), list_body)
            .await?;
        let book_resps = parse_multistatus_xml(&list_xml)?;

        let mut books = Vec::new();
        for resp in book_resps {
            if !resp.is_addressbook {
                continue;
            }
            let display_name = resp
                .display_name
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| resp.href.clone());
            books.push(DiscoveredAddressBook {
                href: resp.href,
                display_name,
                description: resp.description,
                sync_token: resp.sync_token,
                ctag: resp.ctag,
                read_only: false,
            });
        }
        Ok(books)
    }

    /// Runs RFC 6578 `REPORT sync-collection` + RFC 6352 `REPORT addressbook-multiget`
    /// returning decoded contacts, deleted hrefs, and the updated `sync-token`.
    pub async fn sync_collection_detailed(
        &self,
        ctx: &DriverCtx,
        book_href: &str,
        sync_token: Option<&str>,
    ) -> DriverResult<CardDavSyncResult> {
        let book_url = self.resolve_href(book_href)?;
        let (sync_resps, next_token) = match self
            .execute_sync_collection(ctx, &book_url, sync_token)
            .await
        {
            Ok(res) => res,
            Err(SyncCollectionErr::ExpiredToken) if sync_token.is_some() => {
                // RFC 6578: expired/invalid sync-token (403/412) -> transparent full resync.
                self.execute_sync_collection(ctx, &book_url, None)
                    .await
                    .map_err(SyncCollectionErr::into_driver_error)?
            }
            Err(err) => return Err(err.into_driver_error()),
        };

        let mut changed_hrefs: Vec<String> = Vec::new();
        let mut deleted_hrefs: Vec<String> = Vec::new();

        for item in sync_resps {
            if item.is_deleted() {
                deleted_hrefs.push(item.href);
            } else if !item.is_addressbook && !item.href.ends_with('/') {
                changed_hrefs.push(item.href);
            }
        }

        let upserted = if changed_hrefs.is_empty() {
            Vec::new()
        } else {
            self.multiget(ctx, &book_url, &changed_hrefs).await?
        };

        let batch = SyncBatch {
            next_checkpoint: next_token,
            has_more: false,
            upserted_count: upserted.len(),
            deleted_count: deleted_hrefs.len(),
        };

        Ok(CardDavSyncResult {
            batch,
            upserted,
            deleted_hrefs,
        })
    }

    /// Executes `REPORT card:addressbook-multiget` in bounded chunks and decodes each vCard.
    pub async fn multiget(
        &self,
        ctx: &DriverCtx,
        book_url: &Url,
        hrefs: &[String],
    ) -> DriverResult<Vec<CardDavSyncItem>> {
        let mut out = Vec::new();
        let now = Utc::now();
        let book_id = AddressBookId::new_v7();

        for chunk in hrefs.chunks(self.multiget_batch_size) {
            let mut body = String::from(
                r#"<?xml version="1.0" encoding="utf-8"?>
<C:addressbook-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
  <D:prop>
    <D:getetag/>
    <C:address-data/>
  </D:prop>
"#,
            );
            for href in chunk {
                body.push_str("  <D:href>");
                body.push_str(&escape_xml_text(href));
                body.push_str("</D:href>\n");
            }
            body.push_str("</C:addressbook-multiget>");

            let xml = self
                .dav_request(ctx, "REPORT", book_url, Some("1"), &body)
                .await?;
            let items = parse_multistatus_xml(&xml)?;
            for item in items {
                if let Some(raw_vcard) = item.address_data
                    && let Ok(doc) = VcardDocument::parse_single(&raw_vcard)
                    && let Ok(mut parsed) = doc.to_saved_contact(ctx.account_id, book_id, now)
                {
                    parsed.contact.etag = item.etag.clone();
                    out.push(CardDavSyncItem {
                        href: item.href,
                        etag: item.etag,
                        raw_vcard,
                        contact: parsed.contact,
                    });
                }
            }
        }
        Ok(out)
    }

    /// Fetches a single vCard resource (`GET`) returning `(raw_vcard, etag)`.
    pub async fn get_vcard(
        &self,
        ctx: &DriverCtx,
        card_href: &str,
    ) -> DriverResult<(String, Option<String>)> {
        let url = self.resolve_href(card_href)?;
        let resp = send_authenticated(
            self.transport.as_ref(),
            &self.auth,
            &self.endpoint_key,
            ctx,
            AuthHttpRequest {
                method: Method::GET,
                url: &url,
                headers: &[("Accept", "text/vcard")],
                body: None,
            },
        )
        .await?;

        let status = resp.status();
        let headers = resp.headers().clone();
        let etag = extract_etag(&headers);
        let body = read_bounded_text(resp, MAX_API_RESPONSE_BYTES, "CardDAV GET").await?;
        if !status.is_success() {
            return Err(map_http_status(
                status, &headers, body, "contact", card_href,
            ));
        }
        Ok((body, etag))
    }

    /// Uploads a vCard via `PUT` enforcing `If-Match: <etag>` (or `If-None-Match: *` for create).
    ///
    /// Returns [`CardDavPutOutcome::Conflict`] on `412 Precondition Failed` (attempting to fetch
    /// the latest remote vCard & ETag so three-way merge can execute immediately).
    pub async fn put_vcard_with_etag(
        &self,
        ctx: &DriverCtx,
        card_href: &str,
        vcard_payload: &str,
        expected_etag: Option<&str>,
    ) -> DriverResult<CardDavPutOutcome> {
        let url = self.resolve_href(card_href)?;
        let mut headers: Vec<(&str, &str)> = vec![("Content-Type", "text/vcard; charset=utf-8")];
        if let Some(etag) = expected_etag {
            headers.push(("If-Match", etag));
        } else {
            headers.push(("If-None-Match", "*"));
        }

        let resp = send_authenticated(
            self.transport.as_ref(),
            &self.auth,
            &self.endpoint_key,
            ctx,
            AuthHttpRequest {
                method: Method::PUT,
                url: &url,
                headers: &headers,
                body: Some(Bytes::copy_from_slice(vcard_payload.as_bytes())),
            },
        )
        .await?;

        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let new_etag = extract_etag(&resp_headers);
        let body = read_bounded_text(resp, MAX_API_RESPONSE_BYTES, "CardDAV PUT")
            .await
            .unwrap_or_default();

        if status == StatusCode::PRECONDITION_FAILED {
            let (remote_vcard, remote_etag) = match self.get_vcard(ctx, card_href).await {
                Ok((vc, et)) => (Some(vc), et),
                Err(_) => (None, new_etag),
            };
            return Ok(CardDavPutOutcome::Conflict {
                href: card_href.to_owned(),
                remote_etag,
                remote_vcard,
            });
        }

        if !status.is_success() {
            return Err(map_http_status(
                status,
                &resp_headers,
                body,
                "contact",
                card_href,
            ));
        }

        Ok(CardDavPutOutcome::Updated {
            href: card_href.to_owned(),
            etag: new_etag,
        })
    }

    /// Deletes a CardDAV contact resource via `DELETE`.
    pub async fn delete_vcard(
        &self,
        ctx: &DriverCtx,
        card_href: &str,
        expected_etag: Option<&str>,
    ) -> DriverResult<()> {
        let url = self.resolve_href(card_href)?;
        let mut headers = Vec::new();
        if let Some(etag) = expected_etag {
            headers.push(("If-Match", etag));
        }
        let resp = send_authenticated(
            self.transport.as_ref(),
            &self.auth,
            &self.endpoint_key,
            ctx,
            AuthHttpRequest {
                method: Method::DELETE,
                url: &url,
                headers: &headers,
                body: None,
            },
        )
        .await?;

        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let body = read_bounded_text(resp, MAX_API_RESPONSE_BYTES, "CardDAV DELETE")
            .await
            .unwrap_or_default();
        if !status.is_success() {
            return Err(map_http_status(
                status,
                &resp_headers,
                body,
                "contact",
                card_href,
            ));
        }
        Ok(())
    }

    async fn execute_sync_collection(
        &self,
        ctx: &DriverCtx,
        book_url: &Url,
        sync_token: Option<&str>,
    ) -> Result<(Vec<DavResponse>, Option<String>), SyncCollectionErr> {
        let token_xml = sync_token.map(escape_xml_text).unwrap_or_default();
        let body = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<D:sync-collection xmlns:D="DAV:">
  <D:sync-token>{token_xml}</D:sync-token>
  <D:sync-level>1</D:sync-level>
  <D:prop>
    <D:getetag/>
  </D:prop>
</D:sync-collection>"#
        );
        let (status, resp_headers, xml) = self
            .dav_request_raw(ctx, "REPORT", book_url, Some("1"), &body)
            .await
            .map_err(SyncCollectionErr::Driver)?;
        if !status.is_success() {
            if matches!(
                status,
                StatusCode::PRECONDITION_FAILED | StatusCode::FORBIDDEN
            ) && sync_token.is_some()
            {
                return Err(SyncCollectionErr::ExpiredToken);
            }
            return Err(SyncCollectionErr::Driver(map_http_status(
                status,
                &resp_headers,
                xml,
                "address_book",
                book_url.path(),
            )));
        }
        let next_token = parse_top_level_sync_token(&xml);
        let items = parse_multistatus_xml(&xml).map_err(SyncCollectionErr::Driver)?;
        Ok((items, next_token))
    }

    async fn dav_request(
        &self,
        ctx: &DriverCtx,
        method_str: &str,
        url: &Url,
        depth: Option<&str>,
        xml_body: &str,
    ) -> DriverResult<String> {
        let (status, resp_headers, text) = self
            .dav_request_raw(ctx, method_str, url, depth, xml_body)
            .await?;
        if !status.is_success() {
            return Err(map_http_status(
                status,
                &resp_headers,
                text,
                "address_book",
                url.path(),
            ));
        }
        Ok(text)
    }

    async fn dav_request_raw(
        &self,
        ctx: &DriverCtx,
        method_str: &str,
        url: &Url,
        depth: Option<&str>,
        xml_body: &str,
    ) -> DriverResult<(StatusCode, reqwest::header::HeaderMap, String)> {
        let method =
            Method::from_bytes(method_str.as_bytes()).map_err(|err| DriverError::InvalidInput {
                detail: format!("invalid WebDAV HTTP method '{method_str}': {err}"),
            })?;
        let mut headers = vec![("Content-Type", "application/xml; charset=utf-8")];
        if let Some(d) = depth {
            headers.push(("Depth", d));
        }
        let resp = send_authenticated(
            self.transport.as_ref(),
            &self.auth,
            &self.endpoint_key,
            ctx,
            AuthHttpRequest {
                method,
                url,
                headers: &headers,
                body: Some(Bytes::copy_from_slice(xml_body.as_bytes())),
            },
        )
        .await?;

        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let text = read_bounded_text(resp, MAX_API_RESPONSE_BYTES, "CardDAV XML").await?;
        Ok((status, resp_headers, text))
    }

    fn resolve_href(&self, href: &str) -> DriverResult<Url> {
        validate_href_no_traversal(href, "CardDAV")?;
        let joined = self
            .base_url
            .join(href.trim())
            .map_err(|err| DriverError::InvalidInput {
                detail: format!("invalid CardDAV href '{href}': {err}"),
            })?;
        ensure_same_origin(&self.base_url, &joined)?;
        Ok(joined)
    }
}

#[async_trait]
impl ContactsDriver for CardDavDriver {
    fn capabilities(&self) -> ContactsCapabilities {
        ContactsCapabilities {
            supports_sync_token: true,
            supports_groups: true,
            supports_photos: true,
            supports_etag_cas: true,
        }
    }

    async fn sync_address_books(&self, ctx: &DriverCtx) -> DriverResult<Vec<AddressBook>> {
        let discovered = self.discover_address_books(ctx).await?;
        let now = Utc::now();
        Ok(discovered
            .into_iter()
            .enumerate()
            .map(|(i, book)| AddressBook {
                id: AddressBookId::new_v7(),
                account_id: ctx.account_id,
                name: book.display_name,
                description: book.description,
                read_only: book.read_only,
                is_primary: i == 0,
                sync_enabled: true,
                created_at: now,
                updated_at: now,
            })
            .collect())
    }

    async fn sync_contacts(
        &self,
        ctx: &DriverCtx,
        book_remote_id: &str,
        checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch> {
        let detailed = self
            .sync_collection_detailed(ctx, book_remote_id, checkpoint)
            .await?;
        Ok(detailed.batch)
    }

    async fn upsert_contact(
        &self,
        ctx: &DriverCtx,
        book_remote_id: &str,
        contact: &SavedContact,
    ) -> DriverResult<(String, Option<String>)> {
        let book_url = self.resolve_href(book_remote_id)?;
        let validated_uid = validate_path_segment(&contact.uid, "contact_uid")?;
        if validated_uid.starts_with('.') {
            return Err(DriverError::InvalidInput {
                detail: format!("CardDAV contact UID must not start with '.': '{validated_uid}'"),
            });
        }
        let filename = format!("{validated_uid}.vcf");
        let card_url = append_path_segments(&book_url, &[&filename])?;
        let card_href = card_url.path().to_owned();

        // When updating an existing card (ETag present), surgically patch the current remote
        // vCard so untouched `X-*` / `ITEMn.X-ABLabel` lines survive byte-for-byte.
        let payload = if contact.etag.is_some()
            && let Ok((remote_raw, _)) = self.get_vcard(ctx, &card_href).await
            && let Ok(doc) = VcardDocument::parse_single(&remote_raw)
            && let Ok(patched) = patch_vcard(&doc, contact, None)
        {
            patched.vcard
        } else {
            VcardDocument::from_saved_contact(contact, None, self.default_vcard_version)
        };

        match self
            .put_vcard_with_etag(ctx, &card_href, &payload, contact.etag.as_deref())
            .await?
        {
            CardDavPutOutcome::Updated { href, etag } => Ok((href, etag)),
            CardDavPutOutcome::Conflict {
                href, remote_etag, ..
            } => Err(DriverError::PreconditionFailed {
                detail: format!(
                    "CardDAV ETag 412 conflict on '{href}' (remote_etag={remote_etag:?})"
                ),
            }),
        }
    }

    async fn delete_contact(
        &self,
        ctx: &DriverCtx,
        book_remote_id: &str,
        contact_remote_id: &str,
    ) -> DriverResult<()> {
        let card_href = if contact_remote_id.starts_with('/')
            || contact_remote_id.starts_with("http://")
            || contact_remote_id.starts_with("https://")
        {
            // `delete_vcard` validates traversal + same-origin via `resolve_href`.
            contact_remote_id.to_owned()
        } else {
            let book_url = self.resolve_href(book_remote_id)?;
            let seg = validate_path_segment(contact_remote_id, "contact_remote_id")?;
            append_path_segments(&book_url, &[&seg])?.path().to_owned()
        };
        self.delete_vcard(ctx, &card_href, None).await
    }
}

enum SyncCollectionErr {
    ExpiredToken,
    Driver(DriverError),
}

impl SyncCollectionErr {
    fn into_driver_error(self) -> DriverError {
        match self {
            Self::ExpiredToken => DriverError::PreconditionFailed {
                detail: "CardDAV sync-token expired or invalid".to_owned(),
            },
            Self::Driver(e) => e,
        }
    }
}
