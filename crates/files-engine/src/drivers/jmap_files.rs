//! JMAP `FileNode` (`urn:ietf:params:jmap:filenode` / `urn:ietf:params:jmap:blob`)
//! [`engine::FilesDriver`] and [`crate::drivers::ExtendedFilesDriver`] implementation.
//!
//! Supports `FileNode/changes` (with `cannotCalculateChanges` fallback), `FileNode/get`,
//! `FileNode/query`, `FileNode/set` (folder/file creation, move, rename, `blobId`-dedup copy,
//! destroy), blob upload via RFC 8620 `uploadUrl`, streaming download via `downloadUrl`,
//! and `VerifiedOutbound`-guarded share links when supported.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use core_model::{AccountId, FileNode, FileNodeKind, FileSpaceId};
use drivers_jmap::{
    CAPABILITY_BLOB, CAPABILITY_CORE, Invocation, JmapAuth, JmapClient, JmapHttpTransport,
    JmapSession, RuntimeNetTransport, SetError,
};
use engine::{DriverCtx, DriverError, DriverResult};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::path::{derive_node_id, derive_space_id, normalize_relative_path};

/// JMAP FileNode draft/extension capability URN (`draft-ietf-jmap-filenode`).
pub const CAPABILITY_FILENODE: &str = "urn:ietf:params:jmap:filenode";

/// Optional JMAP Files external share-link capability URN.
pub const CAPABILITY_FILENODE_SHARE: &str = "urn:ietf:params:jmap:filenode:share";

/// Default upload stream cap for JMAP `FileNode` uploads (128 MiB).
pub const DEFAULT_JMAP_MAX_UPLOAD_BYTES: u64 = 128 * 1024 * 1024;

/// Configuration for [`JmapFilesDriver`].
#[derive(Debug, Clone)]
pub struct JmapFilesConfig {
    /// JMAP server origin (`/.well-known/jmap`) or explicit session URL.
    pub session_url: String,
    /// Authentication strategy (`Bearer`, `Basic`, or `runtime-net` OAuth `TokenBroker`).
    pub auth: JmapAuth,
    /// Optional explicit JMAP `accountId` override.
    pub account_id: Option<String>,
    /// Human-readable name for the mounted JMAP file space.
    pub space_name: String,
    /// Optional trusted extra endpoint hosts (e.g. `*.fastmailusercontent.com`).
    pub allowed_endpoint_hosts: Vec<String>,
    /// Maximum buffered upload size cap.
    pub max_upload_bytes: u64,
}

impl JmapFilesConfig {
    #[must_use]
    pub fn bearer(session_url: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            session_url: session_url.into(),
            auth: JmapAuth::Bearer(token.into()),
            account_id: None,
            space_name: "JMAP Files".to_owned(),
            allowed_endpoint_hosts: Vec::new(),
            max_upload_bytes: DEFAULT_JMAP_MAX_UPLOAD_BYTES,
        }
    }

    #[must_use]
    pub fn with_account_id(mut self, account_id: impl Into<String>) -> Self {
        self.account_id = Some(account_id.into());
        self
    }

    #[must_use]
    pub fn with_space_name(mut self, name: impl Into<String>) -> Self {
        self.space_name = name.into();
        self
    }

    #[must_use]
    pub fn with_allowed_endpoint_host(mut self, host: impl Into<String>) -> Self {
        self.allowed_endpoint_hosts.push(host.into());
        self
    }
}

/// Wire representation of a JMAP `FileNode` object (`urn:ietf:params:jmap:filenode`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapFileNode {
    pub id: String,
    #[serde(default)]
    pub parent_id: Option<String>,
    #[serde(default)]
    pub blob_id: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    pub name: String,
    #[serde(rename = "type", default)]
    pub mime_type: Option<String>,
    #[serde(default)]
    pub created: Option<DateTime<Utc>>,
    #[serde(default)]
    pub modified: Option<DateTime<Utc>>,
    #[serde(default)]
    pub accessed: Option<DateTime<Utc>>,
    #[serde(default)]
    pub executable: bool,
    #[serde(default)]
    pub etag: Option<String>,
}

impl JmapFileNode {
    #[must_use]
    pub const fn is_directory(&self) -> bool {
        self.blob_id.is_none()
    }
}

/// Filter parameters for `FileNode/query`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapFileNodeQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blob_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// Incremental delta result returned by [`JmapFilesDriver::sync_changes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JmapFileNodeChanges {
    pub old_state: Option<String>,
    pub new_state: String,
    pub has_more_changes: bool,
    pub full_resync: bool,
    pub upserted: Vec<JmapFileNode>,
    pub destroyed: Vec<String>,
}

/// JMAP `FileNode` driver implementing [`engine::FilesDriver`] and [`crate::drivers::ExtendedFilesDriver`].
#[derive(Debug, Clone)]
pub struct JmapFilesDriver {
    pub(crate) client: Arc<JmapClient>,
    pub(crate) space_name: String,
    pub(crate) max_upload_bytes: u64,
}

impl JmapFilesDriver {
    /// Creates a production [`JmapFilesDriver`] backed by `runtime-net`'s SSRF-safe transport.
    pub fn new(config: JmapFilesConfig) -> DriverResult<Self> {
        Self::with_transport(config, Arc::new(RuntimeNetTransport))
    }

    /// Creates a [`JmapFilesDriver`] with an explicit [`JmapHttpTransport`].
    pub fn with_transport(
        config: JmapFilesConfig,
        transport: Arc<dyn JmapHttpTransport>,
    ) -> DriverResult<Self> {
        let mut client = JmapClient::with_transport(
            &config.session_url,
            config.auth,
            config.account_id,
            transport,
        )?;
        if !config.allowed_endpoint_hosts.is_empty() {
            client = client.with_allowed_endpoint_hosts(config.allowed_endpoint_hosts);
        }
        Ok(Self {
            client: Arc::new(client),
            space_name: config.space_name,
            max_upload_bytes: config.max_upload_bytes,
        })
    }

    /// Borrows the underlying [`JmapClient`].
    #[must_use]
    pub fn client(&self) -> &Arc<JmapClient> {
        &self.client
    }

    /// Deterministically derives the [`FileSpaceId`] for a JMAP `account_id`.
    #[must_use]
    pub fn space_id(&self, account_id: AccountId, jmap_account_id: &str) -> FileSpaceId {
        derive_space_id(
            account_id,
            "jmap_filenode",
            &format!("{}:{}", self.client.session_url(), jmap_account_id),
        )
    }

    pub(crate) async fn resolve_filenode_session(
        &self,
        ctx: &DriverCtx,
    ) -> DriverResult<(JmapSession, String)> {
        let session = self.client.session(ctx).await?;
        let jmap_account_id = resolve_filenode_account(&session, self.client.account_override())?;
        Ok((session, jmap_account_id))
    }

    pub(crate) fn using_caps(
        session: &JmapSession,
        jmap_account_id: &str,
        include_share: bool,
    ) -> Vec<String> {
        let mut caps = vec![CAPABILITY_CORE.to_owned(), CAPABILITY_FILENODE.to_owned()];
        if session.account_has_capability(jmap_account_id, CAPABILITY_BLOB) {
            caps.push(CAPABILITY_BLOB.to_owned());
        }
        if include_share
            && session.account_has_capability(jmap_account_id, CAPABILITY_FILENODE_SHARE)
        {
            caps.push(CAPABILITY_FILENODE_SHARE.to_owned());
        }
        caps
    }

    /// Executes `FileNode/changes` (or full `FileNode/query` + `FileNode/get` fallback when
    /// `since_state` is `None` or the server returns `cannotCalculateChanges`).
    pub async fn sync_changes(
        &self,
        ctx: &DriverCtx,
        since_state: Option<&str>,
        max_changes: Option<u32>,
    ) -> DriverResult<JmapFileNodeChanges> {
        let (session, jmap_acc) = self.resolve_filenode_session(ctx).await?;
        let using = Self::using_caps(&session, &jmap_acc, false);

        if let Some(state) = since_state.filter(|s| !s.is_empty()) {
            let mut args = json!({
                "accountId": jmap_acc,
                "sinceState": state,
            });
            if let Some(max) = max_changes {
                args["maxChanges"] = json!(max);
            }
            let resp = self
                .client
                .call_batch(
                    ctx,
                    using.clone(),
                    vec![Invocation::new("FileNode/changes", args, "c0")],
                )
                .await?;
            match resp.take_method_response::<FileNodeChangesResp>("FileNode/changes", "c0") {
                Ok(parsed) => {
                    let mut fetch_ids = parsed.created;
                    for upd in parsed.updated {
                        if !fetch_ids.contains(&upd) {
                            fetch_ids.push(upd);
                        }
                    }
                    let upserted = if fetch_ids.is_empty() {
                        Vec::new()
                    } else {
                        self.get_nodes_chunked(ctx, &session, &jmap_acc, &fetch_ids)
                            .await?
                            .0
                    };
                    return Ok(JmapFileNodeChanges {
                        old_state: Some(parsed.old_state),
                        new_state: parsed.new_state,
                        has_more_changes: parsed.has_more_changes,
                        full_resync: false,
                        upserted,
                        destroyed: parsed.destroyed,
                    });
                }
                Err(DriverError::CursorExpired { .. }) => {
                    // Fall through to full resync below.
                }
                Err(DriverError::InvalidInput { ref detail })
                | Err(DriverError::Conflict { ref detail })
                | Err(DriverError::Transient { ref detail })
                    if detail.contains("cannotCalculateChanges") =>
                {
                    // Fall through to full resync below.
                }
                Err(err) => return Err(err),
            }
        }

        let ids = self.query_nodes(ctx, &JmapFileNodeQuery::default()).await?;
        let (nodes, new_state) = self
            .get_nodes_chunked(ctx, &session, &jmap_acc, &ids)
            .await?;
        Ok(JmapFileNodeChanges {
            old_state: since_state.map(ToOwned::to_owned),
            new_state,
            has_more_changes: false,
            full_resync: true,
            upserted: nodes,
            destroyed: Vec::new(),
        })
    }

    /// Executes `FileNode/query` returning matching remote `FileNode` IDs.
    pub async fn query_nodes(
        &self,
        ctx: &DriverCtx,
        filter: &JmapFileNodeQuery,
    ) -> DriverResult<Vec<String>> {
        let (session, jmap_acc) = self.resolve_filenode_session(ctx).await?;
        let using = Self::using_caps(&session, &jmap_acc, false);

        let mut filter_obj = serde_json::Map::new();
        if let Some(ref pid) = filter.parent_id {
            filter_obj.insert("parentId".to_owned(), json!(pid));
        }
        if let Some(ref name) = filter.name {
            filter_obj.insert("name".to_owned(), json!(name));
        }
        if let Some(ref mime) = filter.mime_type {
            filter_obj.insert("type".to_owned(), json!(mime));
        }
        if let Some(ref blob) = filter.blob_id {
            filter_obj.insert("blobId".to_owned(), json!(blob));
        }

        let mut args = json!({
            "accountId": jmap_acc,
        });
        if !filter_obj.is_empty() {
            args["filter"] = Value::Object(filter_obj);
        }
        if let Some(limit) = filter.limit {
            args["limit"] = json!(limit);
        }

        let resp = self
            .client
            .call_batch(
                ctx,
                using,
                vec![Invocation::new("FileNode/query", args, "q0")],
            )
            .await?;
        let parsed: FileNodeQueryResp = resp.take_method_response("FileNode/query", "q0")?;
        Ok(parsed.ids)
    }

    /// Executes `FileNode/get` for specific remote IDs (or all nodes when `ids` is `None`).
    pub async fn get_nodes(
        &self,
        ctx: &DriverCtx,
        ids: Option<&[String]>,
    ) -> DriverResult<(Vec<JmapFileNode>, String)> {
        let (session, jmap_acc) = self.resolve_filenode_session(ctx).await?;
        match ids {
            Some(list) => self.get_nodes_chunked(ctx, &session, &jmap_acc, list).await,
            None => {
                let using = Self::using_caps(&session, &jmap_acc, false);
                let resp = self
                    .client
                    .call_batch(
                        ctx,
                        using,
                        vec![Invocation::new(
                            "FileNode/get",
                            json!({ "accountId": jmap_acc }),
                            "g0",
                        )],
                    )
                    .await?;
                let parsed: FileNodeGetResp = resp.take_method_response("FileNode/get", "g0")?;
                Ok((parsed.list, parsed.state))
            }
        }
    }

    async fn get_nodes_chunked(
        &self,
        ctx: &DriverCtx,
        session: &JmapSession,
        jmap_acc: &str,
        ids: &[String],
    ) -> DriverResult<(Vec<JmapFileNode>, String)> {
        if ids.is_empty() {
            return Ok((Vec::new(), String::new()));
        }
        let chunk_size = session.max_objects_in_get().max(1);
        let using = Self::using_caps(session, jmap_acc, false);
        let mut out = Vec::with_capacity(ids.len());
        let mut last_state = String::new();

        for (idx, chunk) in ids.chunks(chunk_size).enumerate() {
            let call_id = format!("g{idx}");
            let resp = self
                .client
                .call_batch(
                    ctx,
                    using.clone(),
                    vec![Invocation::new(
                        "FileNode/get",
                        json!({ "accountId": jmap_acc, "ids": chunk }),
                        &call_id,
                    )],
                )
                .await?;
            let parsed: FileNodeGetResp = resp.take_method_response("FileNode/get", &call_id)?;
            last_state = parsed.state;
            out.extend(parsed.list);
        }
        Ok((out, last_state))
    }

    pub(crate) async fn load_tree_index(
        &self,
        ctx: &DriverCtx,
    ) -> DriverResult<(
        JmapSession,
        String,
        Vec<JmapFileNode>,
        HashMap<String, String>,
    )> {
        let (session, jmap_acc) = self.resolve_filenode_session(ctx).await?;
        let (nodes, _) = self.get_nodes(ctx, None).await?;
        let path_by_id = compute_node_paths(&nodes);
        Ok((session, jmap_acc, nodes, path_by_id))
    }

    pub(crate) async fn find_node_by_path(
        &self,
        ctx: &DriverCtx,
        canonical_path: &str,
    ) -> DriverResult<(JmapSession, String, Option<JmapFileNode>)> {
        let norm = normalize_relative_path(canonical_path)?;
        let (session, jmap_acc, nodes, path_by_id) = self.load_tree_index(ctx).await?;
        let found = nodes
            .into_iter()
            .find(|n| path_by_id.get(&n.id).is_some_and(|p| p == &norm));
        Ok((session, jmap_acc, found))
    }

    pub(crate) fn resolve_parent_id(
        nodes: &[JmapFileNode],
        path_by_id: &HashMap<String, String>,
        parent_path: &str,
    ) -> DriverResult<Option<String>> {
        if parent_path == "/" {
            // If the server models a synthetic root node with `parentId: None` and name `""` or `"/"`,
            // prefer it; otherwise `parentId: None` represents top-level items.
            let root_id = nodes
                .iter()
                .find(|n| n.parent_id.is_none() && (n.name.is_empty() || n.name == "/"))
                .map(|n| n.id.clone());
            return Ok(root_id);
        }
        nodes
            .iter()
            .find(|n| n.is_directory() && path_by_id.get(&n.id).is_some_and(|p| p == parent_path))
            .map(|n| Some(n.id.clone()))
            .ok_or_else(|| DriverError::NotFound {
                resource: "file_directory",
                id: parent_path.to_owned(),
            })
    }

    pub(crate) fn to_core_node(
        &self,
        account_id: AccountId,
        jmap_acc: &str,
        node: &JmapFileNode,
        full_path: &str,
        blob_sha256: Option<String>,
    ) -> FileNode {
        let space_id = self.space_id(account_id, jmap_acc);
        let id = derive_node_id(account_id, space_id, &node.id);
        let parent_id = node
            .parent_id
            .as_deref()
            .map(|pid| derive_node_id(account_id, space_id, pid));
        let now = Utc::now();
        FileNode {
            id,
            space_id,
            account_id,
            parent_id,
            name: node.name.clone(),
            full_path: full_path.to_owned(),
            kind: if node.is_directory() {
                FileNodeKind::Directory
            } else {
                FileNodeKind::File
            },
            mime_type: node.mime_type.clone(),
            size_bytes: node.size.unwrap_or(0),
            blob_sha256,
            etag: node.etag.clone().or_else(|| node.blob_id.clone()),
            locked_by: None,
            lock_expires_at: None,
            modified_at: node.modified.unwrap_or(now),
            created_at: node.created.unwrap_or(now),
        }
    }

    pub(crate) async fn filenode_set(
        &self,
        ctx: &DriverCtx,
        session: &JmapSession,
        jmap_acc: &str,
        create: Option<Value>,
        update: Option<Value>,
        destroy: Option<Vec<String>>,
    ) -> DriverResult<FileNodeSetResp> {
        let using = Self::using_caps(session, jmap_acc, false);
        let mut args = json!({ "accountId": jmap_acc });
        if let Some(c) = create {
            args["create"] = c;
        }
        if let Some(u) = update {
            args["update"] = u;
        }
        if let Some(d) = destroy {
            args["destroy"] = json!(d);
        }

        // Non-idempotent FileNode/set MUST use zero-retry submission semantics so any
        // mid-wire drop, timeout, or 5xx maps strictly to AmbiguousSend -> Uncertain WAL.
        let resp = self
            .client
            .call_batch_submission(
                ctx,
                using,
                vec![Invocation::new("FileNode/set", args, "s0")],
            )
            .await?;
        let parsed: FileNodeSetResp = resp.take_method_response("FileNode/set", "s0")?;
        check_set_errors(&parsed)?;
        Ok(parsed)
    }
}

fn resolve_filenode_account(
    session: &JmapSession,
    override_account_id: Option<&str>,
) -> DriverResult<String> {
    if let Some(explicit) = override_account_id
        && !explicit.is_empty()
    {
        if session.accounts.contains_key(explicit) {
            return Ok(explicit.to_owned());
        }
        return Err(DriverError::NotFound {
            resource: "jmap_account",
            id: explicit.to_owned(),
        });
    }
    if let Some(primary) = session.primary_accounts.get(CAPABILITY_FILENODE) {
        return Ok(primary.clone());
    }
    session
        .accounts
        .iter()
        .find(|(_, info)| info.account_capabilities.contains_key(CAPABILITY_FILENODE))
        .map(|(id, _)| id.clone())
        .ok_or_else(|| DriverError::NotSupported {
            detail: "JMAP session does not advertise a FileNode-capable account".to_owned(),
        })
}

fn compute_node_paths(nodes: &[JmapFileNode]) -> HashMap<String, String> {
    let by_id: HashMap<&str, &JmapFileNode> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut paths = HashMap::with_capacity(nodes.len());

    for node in nodes {
        let mut segments: Vec<&str> = Vec::new();
        let mut visited: HashSet<&str> = HashSet::new();
        let mut cur = Some(node);
        let mut depth = 0usize;
        let mut valid = true;
        while let Some(item) = cur {
            depth += 1;
            if depth > 64 || !visited.insert(item.id.as_str()) {
                valid = false;
                break;
            }
            if !item.name.is_empty() && item.name != "/" {
                if !is_safe_jmap_segment(&item.name) {
                    valid = false;
                    break;
                }
                segments.push(item.name.as_str());
            }
            cur = item
                .parent_id
                .as_deref()
                .and_then(|pid| by_id.get(pid).copied());
        }
        if !valid {
            continue;
        }
        segments.reverse();
        let full_path = if segments.is_empty() {
            "/".to_owned()
        } else {
            let candidate = format!("/{}", segments.join("/"));
            if normalize_relative_path(&candidate).is_err() {
                continue;
            }
            candidate
        };
        paths.insert(node.id.clone(), full_path);
    }
    paths
}

fn is_safe_jmap_segment(name: &str) -> bool {
    if name == "." || name == ".." {
        return false;
    }
    !name
        .bytes()
        .any(|b| b == 0 || b < 0x20 || b == 0x7f || b == b'/' || b == b'\\')
}

pub(crate) fn check_set_errors(resp: &FileNodeSetResp) -> DriverResult<()> {
    if let Some((id, err)) = resp.not_created.iter().next() {
        return Err(map_filenode_set_error("create", id, err));
    }
    if let Some((id, err)) = resp.not_updated.iter().next() {
        return Err(map_filenode_set_error("update", id, err));
    }
    if let Some((id, err)) = resp.not_destroyed.iter().next() {
        return Err(map_filenode_set_error("destroy", id, err));
    }
    Ok(())
}

fn map_filenode_set_error(op: &str, id: &str, err: &SetError) -> DriverError {
    let desc = err
        .description
        .as_deref()
        .unwrap_or(err.error_type.as_str());
    match err.error_type.as_str() {
        "notFound" => DriverError::NotFound {
            resource: "file_node",
            id: id.to_owned(),
        },
        "forbidden" | "accountReadOnly" => DriverError::AuthRequired {
            detail: format!("FileNode/set {op} '{id}' forbidden: {desc}"),
        },
        "alreadyExists" | "nodeHasChildren" | "stateMismatch" => DriverError::Conflict {
            detail: format!(
                "FileNode/set {op} '{id}' conflict ({}): {desc}",
                err.error_type
            ),
        },
        "overQuota" | "tooLarge" | "invalidProperties" | "blobNotFound" => {
            DriverError::InvalidInput {
                detail: format!(
                    "FileNode/set {op} '{id}' rejected ({}): {desc}",
                    err.error_type
                ),
            }
        }
        other => DriverError::Transient {
            detail: format!("FileNode/set {op} '{id}' failed ({other}): {desc}"),
        },
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileNodeChangesResp {
    old_state: String,
    new_state: String,
    #[serde(default)]
    has_more_changes: bool,
    #[serde(default)]
    created: Vec<String>,
    #[serde(default)]
    updated: Vec<String>,
    #[serde(default)]
    destroyed: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileNodeQueryResp {
    #[serde(default)]
    ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileNodeGetResp {
    #[serde(default)]
    state: String,
    #[serde(default)]
    list: Vec<JmapFileNode>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FileNodeSetResp {
    #[serde(default)]
    pub(crate) created: BTreeMap<String, Value>,
    #[serde(default)]
    pub(crate) updated: BTreeMap<String, Value>,
    #[serde(default)]
    not_created: BTreeMap<String, SetError>,
    #[serde(default)]
    not_updated: BTreeMap<String, SetError>,
    #[serde(default)]
    not_destroyed: BTreeMap<String, SetError>,
}
