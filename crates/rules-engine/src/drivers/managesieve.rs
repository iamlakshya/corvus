//! RFC 5804 ManageSieve client and [`engine::ServerRulesDriver`] implementation.
//!
//! Features:
//! - Async TCP/TLS transport over `runtime-net` with **CVE-2021-3618 pre-STARTTLS
//!   buffer injection guard** (`runtime_net::ensure_pre_tls_buffer_empty` + `upgrade_starttls`)
//! - `AUTHENTICATE "PLAIN"` and `AUTHENTICATE "XOAUTH2"`
//! - Full raw Sieve script management (`LISTSCRIPTS`, `GETSCRIPT`, `PUTSCRIPT`,
//!   `SETACTIVE`, `DELETESCRIPT`, `HAVESPACE`, `CHECKSCRIPT`)
//! - Longest-prefix canonical `MailRule` offload + RFC 5230 `vacation` synthesis

use std::pin::Pin;
use std::task::{Context, Poll};

use async_trait::async_trait;
use chrono::Utc;
use core_model::{AutoReplyConfig, MailRule};
use engine::{DriverCtx, DriverError, DriverResult, ServerRulesCapabilities, ServerRulesDriver};
use runtime_net::{ensure_pre_tls_buffer_empty, server_name_from_str, upgrade_starttls};
use serde::{Deserialize, Serialize};
use storage_core::ServerRuleMirror;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::compiler::{
    CompiledServerRules, OffloadNameMap, OffloadTarget, SieveExtensionProfile,
    compile_longest_prefix,
};
use crate::drivers::managesieve_proto::{
    MAX_LITERAL_BYTES, ResponseStatus, encode_sasl_plain, encode_sasl_xoauth2, parse_capabilities,
    parse_quoted_tokens, quote_ms_string, read_response,
};
use crate::drivers::managesieve_vacation::{parse_vacation_metadata, synthesize_vacation_sieve};
use crate::transport::{
    check_cancelled, extract_sieve_rule_mirrors, map_net_error, redact_secrets, sha256_hex,
};

/// Default managed script name uploaded by [`ManageSieveDriver::sync_server_rules`].
pub const DEFAULT_MANAGED_SCRIPT_NAME: &str = "corvus-managed";
/// Default script name used for RFC 5230 vacation auto-reply synthesis.
pub const DEFAULT_VACATION_SCRIPT_NAME: &str = "corvus-vacation";

/// TLS negotiation mode for ManageSieve connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ManageSieveTlsMode {
    /// Connect cleartext on port 4190 and upgrade via RFC 5804 `STARTTLS` (enforcing CVE-2021-3618 guard).
    #[default]
    StartTls,
    /// Connect directly over implicit TLS.
    ImplicitTls,
    /// Cleartext connection (for controlled loopback mock-server testing only).
    Plaintext,
}

/// Authentication credentials for RFC 5804 `AUTHENTICATE`.
#[derive(Clone)]
pub enum ManageSieveAuth {
    Plain {
        username: String,
        password: String,
    },
    XOAuth2 {
        username: String,
        access_token: String,
    },
}

impl std::fmt::Debug for ManageSieveAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Plain { username, .. } => f
                .debug_struct("ManageSieveAuth::Plain")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
            Self::XOAuth2 { username, .. } => f
                .debug_struct("ManageSieveAuth::XOAuth2")
                .field("username", username)
                .field("access_token", &"<redacted>")
                .finish(),
        }
    }
}

/// Transport strategy for ManageSieve connections.
#[derive(Clone, Default)]
pub enum ManageSieveTransport {
    /// Production default: SSRF-validated TCP/TLS through `ctx.runtime`.
    #[default]
    RuntimeSsrf,
    /// Direct TCP + optional custom `TlsConnector` (for loopback mock-server tests).
    DirectTcp { tls_connector: Option<TlsConnector> },
}

impl std::fmt::Debug for ManageSieveTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RuntimeSsrf => f.write_str("ManageSieveTransport::RuntimeSsrf"),
            Self::DirectTcp { .. } => f.write_str("ManageSieveTransport::DirectTcp"),
        }
    }
}

/// Capabilities advertised by a ManageSieve server in its greeting / post-STARTTLS banner.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManageSieveCapabilities {
    pub implementation: Option<String>,
    pub sasl_mechanisms: Vec<String>,
    pub sieve_extensions: Vec<String>,
    pub starttls: bool,
    pub version: Option<String>,
    pub max_redirects: Option<u32>,
}

/// Entry returned by `LISTSCRIPTS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SieveScriptInfo {
    pub name: String,
    pub active: bool,
}

/// Result returned by `CHECKSCRIPT`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SieveValidationResult {
    pub valid: bool,
    pub warnings_or_errors: Vec<String>,
}

/// Configuration for [`ManageSieveDriver`].
#[derive(Debug, Clone)]
pub struct ManageSieveConfig {
    pub host: String,
    pub port: u16,
    pub tls_mode: ManageSieveTlsMode,
    pub auth: ManageSieveAuth,
    pub managed_script_name: String,
    pub vacation_script_name: String,
    pub name_map: OffloadNameMap,
    pub transport: ManageSieveTransport,
}

impl ManageSieveConfig {
    #[must_use]
    pub fn new(host: impl Into<String>, port: u16, auth: ManageSieveAuth) -> Self {
        Self {
            host: host.into(),
            port,
            tls_mode: ManageSieveTlsMode::StartTls,
            auth,
            managed_script_name: DEFAULT_MANAGED_SCRIPT_NAME.to_owned(),
            vacation_script_name: DEFAULT_VACATION_SCRIPT_NAME.to_owned(),
            name_map: OffloadNameMap::default(),
            transport: ManageSieveTransport::RuntimeSsrf,
        }
    }
}

enum ManageSieveStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for ManageSieveStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ManageSieveStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

struct Session {
    reader: BufReader<ManageSieveStream>,
    capabilities: ManageSieveCapabilities,
}

impl Session {
    async fn send_raw(&mut self, bytes: &[u8]) -> DriverResult<()> {
        self.reader
            .get_mut()
            .write_all(bytes)
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("ManageSieve write error: {err}"),
            })?;
        self.reader
            .get_mut()
            .flush()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("ManageSieve flush error: {err}"),
            })
    }

    async fn logout(mut self) {
        let _ = self.send_raw(b"LOGOUT\r\n").await;
        let _ = read_response(&mut self.reader).await;
    }
}

/// Async RFC 5804 ManageSieve driver implementing [`ServerRulesDriver`] and raw Sieve CRUD.
#[derive(Debug, Clone)]
pub struct ManageSieveDriver {
    config: ManageSieveConfig,
}

impl ManageSieveDriver {
    #[must_use]
    pub const fn new(config: ManageSieveConfig) -> Self {
        Self { config }
    }

    /// Connects, optionally upgrades via STARTTLS (with CVE-2021-3618 guard),
    /// authenticates, and returns an active session.
    async fn connect_and_auth(&self, ctx: &DriverCtx) -> DriverResult<Session> {
        check_cancelled(ctx)?;
        if self.config.host.trim().is_empty()
            || self
                .config
                .host
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(DriverError::InvalidInput {
                detail: "ManageSieve host is empty or contains invalid characters".to_owned(),
            });
        }

        let (mut reader, mut caps) = match self.config.tls_mode {
            ManageSieveTlsMode::ImplicitTls => {
                let tls = self.open_implicit_tls(ctx).await?;
                let mut reader = BufReader::new(ManageSieveStream::Tls(Box::new(tls)));
                let greeting = read_response(&mut reader).await?;
                ensure_ok(&greeting, "greeting")?;
                let caps = parse_capabilities(&greeting.data_lines);
                (reader, caps)
            }
            ManageSieveTlsMode::Plaintext => {
                let tcp = self.open_tcp(ctx).await?;
                let mut reader = BufReader::new(ManageSieveStream::Plain(tcp));
                let greeting = read_response(&mut reader).await?;
                ensure_ok(&greeting, "greeting")?;
                let caps = parse_capabilities(&greeting.data_lines);
                (reader, caps)
            }
            ManageSieveTlsMode::StartTls => {
                let tcp = self.open_tcp(ctx).await?;
                let mut plain_reader = BufReader::new(tcp);
                let greeting = read_response(&mut plain_reader).await?;
                ensure_ok(&greeting, "greeting")?;
                let pre_caps = parse_capabilities(&greeting.data_lines);
                if !pre_caps.starttls {
                    return Err(DriverError::Transport {
                        detail: "ManageSieve server does not advertise STARTTLS".to_owned(),
                    });
                }

                plain_reader
                    .get_mut()
                    .write_all(b"STARTTLS\r\n")
                    .await
                    .map_err(|err| DriverError::Transport {
                        detail: format!("ManageSieve STARTTLS write error: {err}"),
                    })?;
                plain_reader
                    .get_mut()
                    .flush()
                    .await
                    .map_err(|err| DriverError::Transport {
                        detail: format!("ManageSieve STARTTLS flush error: {err}"),
                    })?;

                let ack = read_response(&mut plain_reader).await?;
                ensure_ok(&ack, "STARTTLS")?;

                // CVE-2021-3618 pre-STARTTLS buffer injection guard:
                // Fail closed immediately if ANY unread plaintext bytes remain in BufReader.
                let trailing = plain_reader.buffer().to_vec();
                ensure_pre_tls_buffer_empty(&trailing).map_err(map_net_error)?;
                let tcp = plain_reader.into_inner();

                let tls = self.upgrade_to_tls(ctx, tcp, &trailing).await?;
                let mut tls_reader = BufReader::new(ManageSieveStream::Tls(Box::new(tls)));

                // RFC 5804 §1.7: server sends fresh capabilities after TLS negotiation.
                let post_banner = read_response(&mut tls_reader).await?;
                ensure_ok(&post_banner, "post-STARTTLS capabilities")?;
                let post_caps = parse_capabilities(&post_banner.data_lines);
                (tls_reader, post_caps)
            }
        };

        // Authenticate via PLAIN or XOAUTH2.
        let auth_cmd = match &self.config.auth {
            ManageSieveAuth::Plain { username, password } => {
                let encoded = encode_sasl_plain(username, password)?;
                format!("AUTHENTICATE \"PLAIN\" \"{encoded}\"\r\n")
            }
            ManageSieveAuth::XOAuth2 {
                username,
                access_token,
            } => {
                let encoded = encode_sasl_xoauth2(username, access_token)?;
                format!("AUTHENTICATE \"XOAUTH2\" \"{encoded}\"\r\n")
            }
        };

        reader
            .get_mut()
            .write_all(auth_cmd.as_bytes())
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("ManageSieve AUTHENTICATE write error: {err}"),
            })?;
        reader
            .get_mut()
            .flush()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("ManageSieve AUTHENTICATE flush error: {err}"),
            })?;

        let auth_resp = read_response(&mut reader).await?;
        if auth_resp.status != ResponseStatus::Ok {
            return Err(DriverError::AuthRequired {
                detail: format!(
                    "ManageSieve AUTHENTICATE failed: {}",
                    redact_secrets(&auth_resp.message)
                ),
            });
        }
        if !auth_resp.data_lines.is_empty() {
            let refreshed = parse_capabilities(&auth_resp.data_lines);
            if !refreshed.sieve_extensions.is_empty() {
                caps = refreshed;
            }
        }

        Ok(Session {
            reader,
            capabilities: caps,
        })
    }

    async fn open_tcp(&self, ctx: &DriverCtx) -> DriverResult<TcpStream> {
        match &self.config.transport {
            ManageSieveTransport::RuntimeSsrf => ctx
                .runtime
                .connect_tcp(&self.config.host, self.config.port)
                .await
                .map_err(map_net_error),
            ManageSieveTransport::DirectTcp { .. } => {
                TcpStream::connect((self.config.host.as_str(), self.config.port))
                    .await
                    .map_err(|err| DriverError::Transport {
                        detail: format!("ManageSieve TCP connect failed: {err}"),
                    })
            }
        }
    }

    async fn open_implicit_tls(&self, ctx: &DriverCtx) -> DriverResult<TlsStream<TcpStream>> {
        match &self.config.transport {
            ManageSieveTransport::RuntimeSsrf => ctx
                .runtime
                .connect_tls(&self.config.host, self.config.port)
                .await
                .map_err(map_net_error),
            ManageSieveTransport::DirectTcp { tls_connector } => {
                let tcp = self.open_tcp(ctx).await?;
                let connector = tls_connector
                    .as_ref()
                    .unwrap_or_else(|| ctx.runtime.tls_connector());
                let server_name = server_name_from_str(&self.config.host).map_err(map_net_error)?;
                connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|err| DriverError::Transport {
                        detail: format!("ManageSieve TLS handshake failed: {err}"),
                    })
            }
        }
    }

    async fn upgrade_to_tls(
        &self,
        ctx: &DriverCtx,
        tcp: TcpStream,
        trailing: &[u8],
    ) -> DriverResult<TlsStream<TcpStream>> {
        match &self.config.transport {
            ManageSieveTransport::RuntimeSsrf => ctx
                .runtime
                .upgrade_stream_starttls(tcp, trailing, &self.config.host)
                .await
                .map_err(map_net_error),
            ManageSieveTransport::DirectTcp { tls_connector } => {
                let connector = tls_connector
                    .as_ref()
                    .unwrap_or_else(|| ctx.runtime.tls_connector());
                let server_name = server_name_from_str(&self.config.host).map_err(map_net_error)?;
                upgrade_starttls(tcp, trailing, connector, server_name)
                    .await
                    .map_err(map_net_error)
            }
        }
    }

    /// Queries server capabilities after connecting and authenticating.
    pub async fn server_capabilities(
        &self,
        ctx: &DriverCtx,
    ) -> DriverResult<ManageSieveCapabilities> {
        let session = self.connect_and_auth(ctx).await?;
        let caps = session.capabilities.clone();
        session.logout().await;
        Ok(caps)
    }

    /// Lists all Sieve scripts via RFC 5804 `LISTSCRIPTS`.
    pub async fn list_scripts(&self, ctx: &DriverCtx) -> DriverResult<Vec<SieveScriptInfo>> {
        let mut session = self.connect_and_auth(ctx).await?;
        let res = exec_list_scripts(&mut session).await;
        session.logout().await;
        res
    }

    /// Fetches a raw Sieve script body via RFC 5804 `GETSCRIPT`.
    pub async fn get_script(&self, ctx: &DriverCtx, name: &str) -> DriverResult<String> {
        let mut session = self.connect_and_auth(ctx).await?;
        let res = exec_get_script(&mut session, name).await;
        session.logout().await;
        res
    }

    /// Uploads a raw Sieve script via RFC 5804 `PUTSCRIPT`.
    pub async fn put_script(&self, ctx: &DriverCtx, name: &str, script: &str) -> DriverResult<()> {
        let mut session = self.connect_and_auth(ctx).await?;
        let res = exec_put_script(&mut session, name, script).await;
        session.logout().await;
        res
    }

    /// Activates `name` (or deactivates all scripts when `None`) via RFC 5804 `SETACTIVE`.
    pub async fn set_active(&self, ctx: &DriverCtx, name: Option<&str>) -> DriverResult<()> {
        let mut session = self.connect_and_auth(ctx).await?;
        let res = exec_set_active(&mut session, name).await;
        session.logout().await;
        res
    }

    /// Deletes a script via RFC 5804 `DELETESCRIPT`.
    pub async fn delete_script(&self, ctx: &DriverCtx, name: &str) -> DriverResult<()> {
        let mut session = self.connect_and_auth(ctx).await?;
        let res = exec_delete_script(&mut session, name).await;
        session.logout().await;
        res
    }

    /// Checks available quota for `name` of `size_bytes` via RFC 5804 `HAVESPACE`.
    pub async fn have_space(
        &self,
        ctx: &DriverCtx,
        name: &str,
        size_bytes: usize,
    ) -> DriverResult<bool> {
        let mut session = self.connect_and_auth(ctx).await?;
        let res = exec_have_space(&mut session, name, size_bytes).await;
        session.logout().await;
        res
    }

    /// Validates a Sieve script on the server via RFC 5804 `CHECKSCRIPT`.
    pub async fn check_script(
        &self,
        ctx: &DriverCtx,
        script: &str,
    ) -> DriverResult<SieveValidationResult> {
        let mut session = self.connect_and_auth(ctx).await?;
        let res = exec_check_script(&mut session, script).await;
        session.logout().await;
        res
    }
}

#[async_trait]
impl ServerRulesDriver for ManageSieveDriver {
    fn capabilities(&self) -> ServerRulesCapabilities {
        ServerRulesCapabilities {
            supports_rule_offload: true,
            supports_raw_sieve: true,
            supports_auto_reply: true,
        }
    }

    async fn list_server_rules(&self, ctx: &DriverCtx) -> DriverResult<Vec<ServerRuleMirror>> {
        let mut session = self.connect_and_auth(ctx).await?;
        let scripts = exec_list_scripts(&mut session).await?;
        let target_name = self.config.managed_script_name.clone();
        let has_managed = scripts.iter().any(|s| s.name == target_name);
        if !has_managed {
            session.logout().await;
            return Ok(Vec::new());
        }
        let body = exec_get_script(&mut session, &target_name).await?;
        session.logout().await;

        Ok(extract_sieve_rule_mirrors(
            ctx.account_id,
            &target_name,
            &body,
        ))
    }

    async fn sync_server_rules(
        &self,
        ctx: &DriverCtx,
        rules: &[MailRule],
    ) -> DriverResult<Vec<ServerRuleMirror>> {
        let mut session = self.connect_and_auth(ctx).await?;
        let profile = if session.capabilities.sieve_extensions.is_empty() {
            SieveExtensionProfile::default()
        } else {
            SieveExtensionProfile::from_advertised(&session.capabilities.sieve_extensions)
        };

        let partition = compile_longest_prefix(
            rules,
            self.capabilities(),
            &OffloadTarget::Sieve(profile),
            &self.config.name_map,
        )
        .map_err(|err| DriverError::InvalidInput {
            detail: err.to_string(),
        })?;

        let script_name = self.config.managed_script_name.clone();
        let CompiledServerRules::Sieve(compiled) = partition.compiled else {
            let scripts = exec_list_scripts(&mut session).await?;
            if scripts.iter().any(|s| s.name == script_name && s.active) {
                exec_set_active(&mut session, None).await?;
            }
            session.logout().await;
            return Ok(Vec::new());
        };

        let has_space = exec_have_space(&mut session, &script_name, compiled.script.len()).await?;
        if !has_space {
            session.logout().await;
            return Err(DriverError::InvalidInput {
                detail: format!(
                    "ManageSieve server reports insufficient space for script '{script_name}'"
                ),
            });
        }

        let check = exec_check_script(&mut session, &compiled.script).await?;
        if !check.valid {
            session.logout().await;
            return Err(DriverError::InvalidInput {
                detail: format!(
                    "ManageSieve CHECKSCRIPT rejected compiled script: {}",
                    check.warnings_or_errors.join("; ")
                ),
            });
        }

        exec_put_script(&mut session, &script_name, &compiled.script).await?;
        exec_set_active(&mut session, Some(&script_name)).await?;
        session.logout().await;

        let hash = sha256_hex(compiled.script.as_bytes());
        let now = Utc::now();
        Ok(compiled
            .rule_ids
            .into_iter()
            .map(|rule_id| ServerRuleMirror {
                account_id: ctx.account_id,
                rule_id,
                remote_rule_id: format!("{script_name}:{rule_id}"),
                synced_hash: hash.clone(),
                synced_at: now,
            })
            .collect())
    }

    async fn get_auto_reply(&self, ctx: &DriverCtx) -> DriverResult<Option<AutoReplyConfig>> {
        let mut session = self.connect_and_auth(ctx).await?;
        let scripts = exec_list_scripts(&mut session).await?;
        let name = self.config.vacation_script_name.clone();
        let Some(info) = scripts.into_iter().find(|s| s.name == name) else {
            session.logout().await;
            return Ok(None);
        };
        let body = exec_get_script(&mut session, &name).await?;
        session.logout().await;

        Ok(parse_vacation_metadata(&body, ctx.account_id, info.active))
    }

    async fn set_auto_reply(&self, ctx: &DriverCtx, config: &AutoReplyConfig) -> DriverResult<()> {
        let mut session = self.connect_and_auth(ctx).await?;
        let name = self.config.vacation_script_name.clone();
        if !config.enabled {
            let scripts = exec_list_scripts(&mut session).await?;
            if scripts.iter().any(|s| s.name == name && s.active) {
                exec_set_active(&mut session, None).await?;
            }
            match exec_delete_script(&mut session, &name).await {
                Ok(()) | Err(DriverError::NotFound { .. }) => {}
                Err(err) => {
                    session.logout().await;
                    return Err(err);
                }
            }
            session.logout().await;
            return Ok(());
        }

        let script =
            synthesize_vacation_sieve(config).map_err(|err| DriverError::InvalidInput {
                detail: err.to_string(),
            })?;
        exec_put_script(&mut session, &name, &script).await?;
        exec_set_active(&mut session, Some(&name)).await?;
        session.logout().await;
        Ok(())
    }
}

async fn exec_list_scripts(session: &mut Session) -> DriverResult<Vec<SieveScriptInfo>> {
    session.send_raw(b"LISTSCRIPTS\r\n").await?;
    let resp = read_response(&mut session.reader).await?;
    ensure_ok(&resp, "LISTSCRIPTS")?;
    let mut out = Vec::new();
    for line in &resp.data_lines {
        let toks = parse_quoted_tokens(line);
        if let Some(name) = toks.first() {
            let active = toks
                .get(1)
                .is_some_and(|t| t.eq_ignore_ascii_case("ACTIVE"));
            out.push(SieveScriptInfo {
                name: name.clone(),
                active,
            });
        }
    }
    Ok(out)
}

async fn exec_get_script(session: &mut Session, name: &str) -> DriverResult<String> {
    let q = quote_ms_string(name)?;
    session
        .send_raw(format!("GETSCRIPT {q}\r\n").as_bytes())
        .await?;
    let resp = read_response(&mut session.reader).await?;
    if resp.status == ResponseStatus::No
        && resp
            .code
            .as_deref()
            .is_some_and(|c| c.eq_ignore_ascii_case("NONEXISTENT"))
    {
        return Err(DriverError::NotFound {
            resource: "sieve_script",
            id: name.to_owned(),
        });
    }
    ensure_ok(&resp, "GETSCRIPT")?;
    Ok(resp.data_lines.join("\n"))
}

async fn exec_put_script(session: &mut Session, name: &str, script: &str) -> DriverResult<()> {
    if script.as_bytes().contains(&0) {
        return Err(DriverError::InvalidInput {
            detail: "Sieve script contains forbidden NUL byte".to_owned(),
        });
    }
    if script.len() > MAX_LITERAL_BYTES {
        return Err(DriverError::InvalidInput {
            detail: format!("Sieve script exceeds {MAX_LITERAL_BYTES} byte limit"),
        });
    }
    let q = quote_ms_string(name)?;
    let cmd = format!("PUTSCRIPT {q} {{{}+}}\r\n{script}\r\n", script.len());
    session.send_raw(cmd.as_bytes()).await?;
    let resp = read_response(&mut session.reader).await?;
    ensure_ok(&resp, "PUTSCRIPT")
}

async fn exec_set_active(session: &mut Session, name: Option<&str>) -> DriverResult<()> {
    let q = match name {
        Some(n) => quote_ms_string(n)?,
        None => "\"\"".to_owned(),
    };
    session
        .send_raw(format!("SETACTIVE {q}\r\n").as_bytes())
        .await?;
    let resp = read_response(&mut session.reader).await?;
    ensure_ok(&resp, "SETACTIVE")
}

async fn exec_delete_script(session: &mut Session, name: &str) -> DriverResult<()> {
    let q = quote_ms_string(name)?;
    session
        .send_raw(format!("DELETESCRIPT {q}\r\n").as_bytes())
        .await?;
    let resp = read_response(&mut session.reader).await?;
    if resp.status == ResponseStatus::No
        && resp
            .code
            .as_deref()
            .is_some_and(|c| c.eq_ignore_ascii_case("NONEXISTENT"))
    {
        return Err(DriverError::NotFound {
            resource: "sieve_script",
            id: name.to_owned(),
        });
    }
    ensure_ok(&resp, "DELETESCRIPT")
}

async fn exec_have_space(
    session: &mut Session,
    name: &str,
    size_bytes: usize,
) -> DriverResult<bool> {
    let q = quote_ms_string(name)?;
    session
        .send_raw(format!("HAVESPACE {q} {size_bytes}\r\n").as_bytes())
        .await?;
    let resp = read_response(&mut session.reader).await?;
    match resp.status {
        ResponseStatus::Ok => Ok(true),
        ResponseStatus::No => Ok(false),
        ResponseStatus::Bye => Err(DriverError::Transport {
            detail: format!("ManageSieve BYE during HAVESPACE: {}", resp.message),
        }),
    }
}

async fn exec_check_script(
    session: &mut Session,
    script: &str,
) -> DriverResult<SieveValidationResult> {
    if script.as_bytes().contains(&0) {
        return Err(DriverError::InvalidInput {
            detail: "Sieve script contains forbidden NUL byte".to_owned(),
        });
    }
    if script.len() > MAX_LITERAL_BYTES {
        return Err(DriverError::InvalidInput {
            detail: format!("Sieve script exceeds {MAX_LITERAL_BYTES} byte limit"),
        });
    }
    let cmd = format!("CHECKSCRIPT {{{}+}}\r\n{script}\r\n", script.len());
    session.send_raw(cmd.as_bytes()).await?;
    let resp = read_response(&mut session.reader).await?;
    match resp.status {
        ResponseStatus::Ok => Ok(SieveValidationResult {
            valid: true,
            warnings_or_errors: resp
                .message
                .is_empty()
                .then(Vec::new)
                .unwrap_or_else(|| vec![resp.message]),
        }),
        ResponseStatus::No => Ok(SieveValidationResult {
            valid: false,
            warnings_or_errors: vec![resp.message],
        }),
        ResponseStatus::Bye => Err(DriverError::Transport {
            detail: format!("ManageSieve BYE during CHECKSCRIPT: {}", resp.message),
        }),
    }
}

fn ensure_ok(
    resp: &crate::drivers::managesieve_proto::ManageSieveResponse,
    op: &str,
) -> DriverResult<()> {
    match resp.status {
        ResponseStatus::Ok => Ok(()),
        ResponseStatus::No => Err(DriverError::InvalidInput {
            detail: format!("ManageSieve {op} rejected: {}", resp.message),
        }),
        ResponseStatus::Bye => Err(DriverError::Transport {
            detail: format!("ManageSieve {op} closed with BYE: {}", resp.message),
        }),
    }
}
