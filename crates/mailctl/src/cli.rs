//! `clap 4.5` command-line interface specification for `mailctl`.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

use crate::agent_cli::{
    AgentCommand, AgentHookArgs, AgentReconcileArgs, AgentRuntimeArg, PluginCommand,
};
use crate::format::OutputFormat;

/// Corvus operator & automation CLI (`mailctl`).
#[derive(Parser)]
#[command(
    name = "mailctl",
    version,
    about = "Corvus operator & automation CLI for headless mail, policy, approvals, webhooks, and events."
)]
pub struct Cli {
    /// Base URL of the `corvusd` HTTP API (falls back to `CORVUS_URL`, saved credentials, then `http://127.0.0.1:8080`).
    #[arg(long, global = true)]
    pub url: Option<String>,

    /// Bearer token (`cvk_...`). Prefer `--token-file` or `CORVUS_TOKEN` env var in shared hosts.
    #[arg(long, global = true)]
    pub token: Option<String>,

    /// Path to a file containing the Bearer token (prevents leaking secrets in `ps` output).
    #[arg(long, global = true)]
    pub token_file: Option<PathBuf>,

    /// Optional explicit credentials file path (defaults to `~/.config/corvus/credentials.json`).
    #[arg(long, global = true)]
    pub credentials_file: Option<PathBuf>,

    /// Output format (`json`, `table`, `yaml`).
    #[arg(long, short = 'o', global = true, value_enum, default_value_t = OutputFormat::Json)]
    pub output: OutputFormat,

    /// Pure-Rust `--jq` expression filtering/projecting the JSON output before rendering.
    #[arg(long, global = true)]
    pub jq: Option<String>,

    /// Wrap untrusted peer Agent Mail fields in CSPRNG prompt-injection delimiters (auto-enabled when `CORVUS_AGENT_SPOTLIGHT=1` or `CORVUS_AGENT_RUNTIME` is set).
    #[arg(long, global = true, conflicts_with = "no_spotlight")]
    pub spotlight: bool,

    /// Disable CSPRNG prompt-injection spotlighting even when running inside an agent runtime.
    #[arg(long, global = true, conflicts_with = "spotlight")]
    pub no_spotlight: bool,

    #[command(subcommand)]
    pub command: Command,
}

impl std::fmt::Debug for Cli {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cli")
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("token_file", &self.token_file)
            .field("credentials_file", &self.credentials_file)
            .field("output", &self.output)
            .field("jq", &self.jq)
            .field("spotlight", &self.spotlight)
            .field("no_spotlight", &self.no_spotlight)
            .field("command", &self.command)
            .finish()
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Authenticate via 3-path OAuth PKCE helper, store Bearer token, or inspect caller identity.
    Auth {
        #[command(subcommand)]
        action: AuthCommand,
    },
    /// Probe daemon liveness, readiness, and (when authenticated) caller capabilities.
    #[command(visible_alias = "health")]
    Status,
    /// Inspect or live-reconfigure the L1 instance policy.
    Policy {
        #[command(subcommand)]
        action: PolicyCommand,
    },
    /// Manage connected accounts.
    Accounts {
        #[command(subcommand)]
        action: AccountsCommand,
    },
    /// Configure Google OAuth 2.0 and Gmail REST API v1 accounts and Pub/Sub watches.
    Gmail {
        #[command(subcommand)]
        action: GmailCommand,
    },
    /// List, read, compose, triage, and undo mail operations.
    Mail {
        #[command(subcommand)]
        action: MailCommand,
    },
    /// Inspect and review headless outbound send approvals.
    Approvals {
        #[command(subcommand)]
        action: ApprovalsCommand,
    },
    /// Manage Standard Webhooks v1 subscriptions and secret rotation.
    Webhooks {
        #[command(subcommand)]
        action: WebhooksCommand,
    },
    /// Tail real-time Server-Sent Events (`GET /v1/events/stream`).
    Events {
        #[command(subcommand)]
        action: EventsCommand,
    },
    /// Manage opt-in Agent Mail mailboxes, messages, deliveries, and channels.
    Agent {
        #[command(subcommand)]
        action: AgentCommand,
    },
    /// Cross-runtime lifecycle hook router invoked by Antigravity, Claude Code, and Codex CLI.
    #[command(name = "agent-hook")]
    AgentHook(AgentHookArgs),
    /// Reconcile local agent session bindings and archive mailboxes whose sessions were deleted.
    #[command(name = "agent-reconcile")]
    AgentReconcile(AgentReconcileArgs),
    /// Install Corvus Agent Mail plugins for Antigravity, Claude Code, and Codex CLI.
    Plugin {
        #[command(subcommand)]
        action: PluginCommand,
    },
    /// Opt-in legacy stdio-to-Streamable-HTTP MCP bridge (`POST <server_url>/mcp`) using saved Corvus credentials.
    Mcp {
        /// Optional coding-agent runtime invoking this bridge (`agy`, `claude`, or `codex`).
        #[arg(long, value_enum)]
        runtime: Option<AgentRuntimeArg>,
    },
    /// Generate dynamic shell completion scripts (`bash`, `zsh`, `fish`, `powershell`, `elvish`).
    Completion {
        #[arg(value_enum)]
        shell: Shell,
    },
}

/// 3-path OAuth flow mode supported by `mailctl auth login`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OAuthMode {
    Loopback,
    Manual,
    Headless,
}

#[derive(Subcommand)]
pub enum AuthCommand {
    /// Run a 3-path PKCE OAuth helper (`loopback`, `manual`, or `headless`).
    Login {
        #[arg(long, value_enum, default_value_t = OAuthMode::Manual)]
        mode: OAuthMode,
        #[arg(long)]
        auth_endpoint: String,
        #[arg(long)]
        client_id: String,
        #[arg(long, default_value = "http://127.0.0.1/callback")]
        redirect_uri: String,
        #[arg(long = "scope")]
        scopes: Vec<String>,
        /// Optional pasted redirect URL (for `--mode manual` verification).
        #[arg(long)]
        callback_url: Option<String>,
        /// Expected CSRF state when validating `--callback-url` in a second invocation.
        #[arg(long)]
        expected_state: Option<String>,
        /// Timeout in seconds when waiting for `--mode loopback` browser callback.
        #[arg(long, default_value_t = 120)]
        timeout_secs: u64,
    },
    /// Persist a Corvus Bearer token (`cvk_...`) and server URL to local credentials (`0600`).
    SetToken {
        /// Optional raw token (or read from `--token-file` / `CORVUS_TOKEN`).
        #[arg(long)]
        bearer_token: Option<String>,
    },
    /// Display caller principal identity and effective capabilities (`GET /v1/capabilities`).
    Whoami,
}

impl std::fmt::Debug for AuthCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Login {
                mode,
                auth_endpoint,
                client_id,
                redirect_uri,
                scopes,
                callback_url,
                expected_state,
                timeout_secs,
            } => f
                .debug_struct("Login")
                .field("mode", mode)
                .field("auth_endpoint", auth_endpoint)
                .field("client_id", client_id)
                .field("redirect_uri", redirect_uri)
                .field("scopes", scopes)
                .field("callback_url", &callback_url.as_ref().map(|_| "[REDACTED]"))
                .field("expected_state", expected_state)
                .field("timeout_secs", timeout_secs)
                .finish(),
            Self::SetToken { bearer_token } => f
                .debug_struct("SetToken")
                .field("bearer_token", &bearer_token.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::Whoami => f.write_str("Whoami"),
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Fetch current L1 instance policy (`GET /v1/policy`).
    Get,
    /// Live-reconfigure L1 instance policy (`PUT /v1/policy`).
    Set {
        /// Preset (`full`, `standard`, `triage_and_draft`, `triage_only`, `read_only`, `custom`).
        #[arg(long)]
        preset: String,
        #[arg(long = "allow-extra")]
        allow_extra: Vec<String>,
        #[arg(long = "forbid")]
        forbid: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum AccountsCommand {
    List {
        #[arg(long)]
        profile_id: Option<String>,
    },
    Get {
        id: String,
    },
    Create {
        #[arg(long)]
        display_name: String,
        #[arg(long)]
        email: String,
        #[arg(long)]
        provider_hint: Option<String>,
        #[arg(long)]
        preset: Option<String>,
    },
    Delete {
        id: String,
    },
    /// Trigger an immediate mail delta sync (`POST /v1/accounts/{id}/sync`).
    Sync {
        id: String,
    },
}

#[derive(Subcommand)]
pub enum GmailCommand {
    /// Generate a Google OAuth 2.0 PKCE `S256` authorization URL requesting offline Gmail access.
    AuthUrl {
        #[arg(long)]
        client_id: String,
        #[arg(long, default_value = "http://127.0.0.1:8787/callback")]
        redirect_uri: String,
        #[arg(long = "scope")]
        scopes: Vec<String>,
        #[arg(long)]
        login_hint: Option<String>,
    },
    /// Connect an account to Gmail REST API v1 via OAuth `auth_code` exchange or `refresh_token`.
    Connect {
        /// Corvus account ID (`acc_...`).
        account_id: String,
        #[arg(long)]
        client_id: String,
        /// Google OAuth client secret (prefer `--client-secret-file` on shared hosts).
        #[arg(long)]
        client_secret: Option<String>,
        /// Path to a file containing the Google OAuth client secret.
        #[arg(long)]
        client_secret_file: Option<PathBuf>,
        /// One-time authorization code returned by Google's consent redirect.
        #[arg(long)]
        auth_code: Option<String>,
        /// Redirect URI used when generating the authorization URL (required with `--auth-code`).
        #[arg(long)]
        redirect_uri: Option<String>,
        /// PKCE `S256` code verifier returned by `mailctl gmail auth-url`.
        #[arg(long)]
        code_verifier: Option<String>,
        /// Existing Google OAuth refresh token (prefer `--refresh-token-file` on shared hosts).
        #[arg(long)]
        refresh_token: Option<String>,
        /// Path to a file containing the Google OAuth refresh token.
        #[arg(long)]
        refresh_token_file: Option<PathBuf>,
        #[arg(long = "scope")]
        scopes: Vec<String>,
        #[arg(long, default_value = "me")]
        user_id: String,
        /// Skip initial `GET /users/{userId}/profile` verification call.
        #[arg(long)]
        no_verify: bool,
        /// Skip initial mail delta sync during connect.
        #[arg(long)]
        no_sync: bool,
    },
    /// Disconnect Gmail REST API v1 from an account and remove its sealed binding.
    Disconnect {
        /// Corvus account ID (`acc_...`).
        account_id: String,
        /// Also send a best-effort token revocation request to Google.
        #[arg(long)]
        revoke_remote: bool,
    },
    /// Register or renew a Gmail `users.watch` Google Cloud Pub/Sub channel.
    Watch {
        /// Corvus account ID (`acc_...`).
        account_id: String,
        /// Full Pub/Sub topic name (`projects/<project>/topics/<topic>`).
        #[arg(long = "topic")]
        topic_name: String,
        #[arg(long = "label")]
        label_ids: Vec<String>,
        #[arg(long)]
        label_filter_behavior: Option<String>,
    },
}

impl std::fmt::Debug for GmailCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AuthUrl {
                client_id,
                redirect_uri,
                scopes,
                login_hint,
            } => f
                .debug_struct("AuthUrl")
                .field("client_id", client_id)
                .field("redirect_uri", redirect_uri)
                .field("scopes", scopes)
                .field("login_hint", login_hint)
                .finish(),
            Self::Connect {
                account_id,
                client_id,
                client_secret,
                client_secret_file,
                auth_code,
                redirect_uri,
                code_verifier,
                refresh_token,
                refresh_token_file,
                scopes,
                user_id,
                no_verify,
                no_sync,
            } => f
                .debug_struct("Connect")
                .field("account_id", account_id)
                .field("client_id", client_id)
                .field(
                    "client_secret",
                    &client_secret.as_ref().map(|_| "[REDACTED]"),
                )
                .field("client_secret_file", client_secret_file)
                .field("auth_code", &auth_code.as_ref().map(|_| "[REDACTED]"))
                .field("redirect_uri", redirect_uri)
                .field(
                    "code_verifier",
                    &code_verifier.as_ref().map(|_| "[REDACTED]"),
                )
                .field(
                    "refresh_token",
                    &refresh_token.as_ref().map(|_| "[REDACTED]"),
                )
                .field("refresh_token_file", refresh_token_file)
                .field("scopes", scopes)
                .field("user_id", user_id)
                .field("no_verify", no_verify)
                .field("no_sync", no_sync)
                .finish(),
            Self::Disconnect {
                account_id,
                revoke_remote,
            } => f
                .debug_struct("Disconnect")
                .field("account_id", account_id)
                .field("revoke_remote", revoke_remote)
                .finish(),
            Self::Watch {
                account_id,
                topic_name,
                label_ids,
                label_filter_behavior,
            } => f
                .debug_struct("Watch")
                .field("account_id", account_id)
                .field("topic_name", topic_name)
                .field("label_ids", label_ids)
                .field("label_filter_behavior", label_filter_behavior)
                .finish(),
        }
    }
}

/// Triage actions supported by `mailctl mail triage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TriageAction {
    Read,
    Unread,
    Star,
    Unstar,
    Archive,
    Trash,
    Spam,
    Purge,
}

#[derive(Debug, Subcommand)]
pub enum MailCommand {
    /// List messages (or `--threads` for thread summaries).
    List {
        #[arg(long, short = 'a')]
        account: String,
        #[arg(long)]
        container: Option<String>,
        #[arg(long)]
        threads: bool,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Read a single message (`GET /v1/accounts/{acc}/messages/{id}`).
    Read {
        #[arg(long, short = 'a')]
        account: String,
        message_id: String,
    },
    /// Fetch deduplicated `ThreadContext` turns (`GET /v1/accounts/{acc}/threads/{id}/context`).
    Context {
        #[arg(long, short = 'a')]
        account: String,
        thread_id: String,
    },
    /// Compose and send an outbound email (`POST /v1/accounts/{acc}/messages/send`).
    Send(SendArgs),
    /// Reply to an existing message (`POST /v1/accounts/{acc}/messages/{id}/reply`).
    Reply {
        #[arg(long, short = 'a')]
        account: String,
        message_id: String,
        #[arg(long)]
        body: String,
        #[arg(long)]
        reply_all: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Create, list, update, delete, or send drafts.
    Draft {
        #[command(subcommand)]
        action: DraftCommand,
    },
    /// Execute a triage mutation on a message.
    Triage {
        #[arg(long, short = 'a')]
        account: String,
        message_id: String,
        #[arg(long, value_enum)]
        action: TriageAction,
    },
    /// Reverse a 7-day undoable audit entry (`POST /v1/audit/{id}/undo`).
    Undo { audit_id: String },
}

#[derive(Debug, Args)]
pub struct SendArgs {
    #[arg(long, short = 'a')]
    pub account: String,
    #[arg(long = "to", required = true)]
    pub to: Vec<String>,
    #[arg(long = "cc")]
    pub cc: Vec<String>,
    #[arg(long)]
    pub subject: String,
    #[arg(long)]
    pub body: String,
    #[arg(long)]
    pub idempotency_key: Option<String>,
    #[arg(long)]
    pub undo_send_secs: Option<u32>,
}

#[derive(Debug, Subcommand)]
pub enum DraftCommand {
    List {
        #[arg(long, short = 'a')]
        account: String,
    },
    Create {
        #[arg(long, short = 'a')]
        account: String,
        #[arg(long = "to")]
        to: Vec<String>,
        #[arg(long, default_value = "")]
        subject: String,
        #[arg(long, default_value = "")]
        body: String,
    },
    Update {
        #[arg(long, short = 'a')]
        account: String,
        draft_id: String,
        #[arg(long)]
        subject: Option<String>,
        #[arg(long)]
        body: Option<String>,
    },
    Delete {
        #[arg(long, short = 'a')]
        account: String,
        draft_id: String,
    },
    Send {
        #[arg(long, short = 'a')]
        account: String,
        draft_id: String,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ApprovalsCommand {
    List {
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        account: Option<String>,
    },
    Approve {
        id: String,
        #[arg(long)]
        note: Option<String>,
    },
    Reject {
        id: String,
        #[arg(long)]
        note: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum WebhooksCommand {
    List,
    Create {
        /// Destination HTTPS URL that receives webhook POST deliveries.
        #[arg(long = "target-url", visible_alias = "endpoint")]
        target_url: String,
        #[arg(long = "event")]
        events: Vec<String>,
        #[arg(long = "account")]
        accounts: Vec<String>,
        #[arg(long, default_value = "thin")]
        mode: String,
        #[arg(long)]
        filter: Option<String>,
    },
    Delete {
        id: String,
    },
    RotateSecret {
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum EventsCommand {
    /// Tail live SSE events from `GET /v1/events/stream`.
    Watch {
        #[arg(long)]
        after_seq: Option<u64>,
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        event_types: Option<String>,
        /// Stop after receiving N events (useful for scripts and automated tests).
        #[arg(long)]
        max_events: Option<usize>,
    },
}
