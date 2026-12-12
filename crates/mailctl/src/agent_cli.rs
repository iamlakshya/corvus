//! `clap 4.5` CLI definitions for Corvus Agent Mail (`mailctl agent`, `mailctl agent-hook`,
//! `mailctl agent-reconcile`, and `mailctl plugin`).

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};

/// Supported coding-agent runtime identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AgentRuntimeArg {
    /// Antigravity (`agy`).
    Agy,
    /// Anthropic Claude Code CLI (`claude`).
    Claude,
    /// OpenAI Codex CLI (`codex`).
    Codex,
    /// Remote A2A bridge (`a2a_remote`).
    #[value(name = "a2a_remote", alias = "a2a-remote")]
    A2aRemote,
    /// Custom or generic runtime (`custom`).
    Custom,
}

impl AgentRuntimeArg {
    /// Returns the canonical snake_case wire string accepted by `corvusd`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agy => "agy",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::A2aRemote => "a2a_remote",
            Self::Custom => "custom",
        }
    }
}

/// Lifecycle hook event names emitted by Antigravity, Claude Code, and Codex CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AgentHookEvent {
    #[value(
        name = "SessionStart",
        alias = "session-start",
        alias = "session_start"
    )]
    SessionStart,
    #[value(
        name = "PreInvocation",
        alias = "pre-invocation",
        alias = "pre_invocation"
    )]
    PreInvocation,
    #[value(
        name = "UserPromptSubmit",
        alias = "user-prompt-submit",
        alias = "user_prompt_submit"
    )]
    UserPromptSubmit,
    #[value(name = "PreToolUse", alias = "pre-tool-use", alias = "pre_tool_use")]
    PreToolUse,
    #[value(name = "PostToolUse", alias = "post-tool-use", alias = "post_tool_use")]
    PostToolUse,
    #[value(name = "Stop", alias = "stop")]
    Stop,
    #[value(name = "SessionEnd", alias = "session-end", alias = "session_end")]
    SessionEnd,
}

impl AgentHookEvent {
    /// Returns the canonical PascalCase hook event name used in runtime JSON contracts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionStart => "SessionStart",
            Self::PreInvocation => "PreInvocation",
            Self::UserPromptSubmit => "UserPromptSubmit",
            Self::PreToolUse => "PreToolUse",
            Self::PostToolUse => "PostToolUse",
            Self::Stop => "Stop",
            Self::SessionEnd => "SessionEnd",
        }
    }
}

/// Arguments for `mailctl agent-hook`.
#[derive(Debug, Args)]
pub struct AgentHookArgs {
    /// Coding-agent runtime invoking this hook (`agy`, `claude`, or `codex`).
    #[arg(long, value_enum)]
    pub runtime: AgentRuntimeArg,
    /// Lifecycle hook event name.
    #[arg(long, value_enum)]
    pub event: AgentHookEvent,
    /// Optional explicit path to the local session binding store (`agent-sessions.json`).
    #[arg(long)]
    pub sessions_file: Option<PathBuf>,
}

/// Arguments for `mailctl agent-reconcile`.
#[derive(Debug, Args)]
pub struct AgentReconcileArgs {
    /// Optional explicit path to the local session binding store (`agent-sessions.json`).
    #[arg(long)]
    pub sessions_file: Option<PathBuf>,
    /// Optional override for the Antigravity data directory (defaults to `~/.gemini/antigravity-cli`).
    #[arg(long, hide = true)]
    pub agy_home: Option<PathBuf>,
    /// Optional override for the Codex CLI data directory (defaults to `$CODEX_HOME` or `~/.codex`).
    #[arg(long, hide = true)]
    pub codex_home: Option<PathBuf>,
}

/// Subcommands under `mailctl agent`.
#[derive(Debug, Subcommand)]
pub enum AgentCommand {
    /// Enable (or reactivate) an opt-in Agent Mail mailbox and persist its local session binding.
    Enable(Box<AgentEnableArgs>),
    /// Inspect an agent mailbox and unread/ack summary (`GET /v1/agent-mail/mailboxes/{id}/status`).
    Status {
        /// Optional agent mailbox ID (`amx_...`); defaults to the active session mailbox.
        mailbox_id: Option<String>,
    },
    /// Resume a dormant or active mailbox and fetch its unread digest (`POST /v1/agent-mail/mailboxes/{id}/resume`).
    Resume {
        /// Optional agent mailbox ID (`amx_...`); defaults to the active session mailbox.
        mailbox_id: Option<String>,
    },
    /// Transition an active mailbox to dormant (`POST /v1/agent-mail/mailboxes/{id}/deactivate`).
    Deactivate {
        /// Optional agent mailbox ID (`amx_...`); defaults to the active session mailbox.
        mailbox_id: Option<String>,
    },
    /// Permanently archive a mailbox and remove its local binding (`POST /v1/agent-mail/mailboxes/{id}/archive`).
    Archive {
        /// Optional agent mailbox ID (`amx_...`); defaults to the active session mailbox.
        mailbox_id: Option<String>,
    },
    /// Send a liveness heartbeat (`POST /v1/agent-mail/mailboxes/{id}/heartbeat`).
    Heartbeat {
        /// Optional agent mailbox ID (`amx_...`); defaults to the active session mailbox.
        mailbox_id: Option<String>,
        /// Optional updated git branch name.
        #[arg(long)]
        git_branch: Option<String>,
    },
    /// Discover peer agent mailboxes (`GET /v1/agent-mail/mailboxes`).
    Peers {
        #[arg(long)]
        swarm_id: Option<String>,
        #[arg(long)]
        status: Option<String>,
        #[arg(long, value_enum)]
        runtime: Option<AgentRuntimeArg>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        capability: Option<String>,
        #[arg(long)]
        include_archived: bool,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Send a direct or channel agent message (`POST /v1/agent-mail/messages`).
    Send(Box<AgentSendArgs>),
    /// Poll an agent mailbox inbox (`GET /v1/agent-mail/mailboxes/{id}/inbox`).
    Inbox {
        /// Optional agent mailbox ID (`amx_...`); defaults to the active session mailbox.
        mailbox_id: Option<String>,
        #[arg(long)]
        unread_only: bool,
        #[arg(long)]
        requires_ack_only: bool,
        #[arg(long)]
        min_priority: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
        /// Do not transition queued deliveries to delivered during polling.
        #[arg(long)]
        no_mark_delivered: bool,
    },
    /// Read ordered messages and delivery receipts for a thread (`GET /v1/agent-mail/threads/{id}`).
    Thread {
        /// Agent thread ID (`ath_...`).
        thread_id: String,
        #[arg(long)]
        mailbox_id: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Acknowledge a delivery receipt (`POST /v1/agent-mail/deliveries/{id}/ack`).
    Ack {
        /// Agent delivery ID (`adl_...`).
        delivery_id: String,
    },
    /// Negatively acknowledge a delivery receipt (`POST /v1/agent-mail/deliveries/{id}/nack`).
    Nack {
        /// Agent delivery ID (`adl_...`).
        delivery_id: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Mark a delivery receipt as read (`POST /v1/agent-mail/deliveries/{id}/read`).
    Read {
        /// Agent delivery ID (`adl_...`).
        delivery_id: String,
    },
    /// Create, list, join, or leave named Agent Mail channels.
    Channel {
        #[command(subcommand)]
        action: AgentChannelCommand,
    },
    /// Tail live Agent Mail SSE events (`GET /v1/agent-mail/events/stream`).
    Watch {
        /// Optional agent mailbox ID filter (`amx_...`).
        #[arg(long)]
        mailbox_id: Option<String>,
        /// Optional swarm ID filter.
        #[arg(long)]
        swarm_id: Option<String>,
        /// Optional starting sequence cursor (also sent as `Last-Event-ID`).
        #[arg(long)]
        after_seq: Option<u64>,
        /// Stop after receiving N events (useful for scripts and automated tests).
        #[arg(long)]
        max_events: Option<usize>,
    },
    /// Discover remote Google A2A v1.0 agents and send outbound A2A task messages.
    A2a {
        #[command(subcommand)]
        action: AgentA2aCommand,
    },
}

/// Arguments for `mailctl agent enable`.
#[derive(Debug, Args)]
pub struct AgentEnableArgs {
    /// Coding-agent runtime (defaults to `CORVUS_AGENT_RUNTIME`, or `custom`).
    #[arg(long, value_enum)]
    pub runtime: Option<AgentRuntimeArg>,
    /// Runtime session ID (defaults to `CORVUS_AGENT_SESSION_ID`).
    #[arg(long)]
    pub session_id: Option<String>,
    #[arg(long)]
    pub handle: String,
    #[arg(long)]
    pub display_name: Option<String>,
    #[arg(long)]
    pub role: Option<String>,
    #[arg(long = "capability")]
    pub capabilities: Vec<String>,
    #[arg(long = "tag")]
    pub tags: Vec<String>,
    #[arg(long)]
    pub swarm_id: Option<String>,
    #[arg(long)]
    pub parent_mailbox_id: Option<String>,
    #[arg(long)]
    pub workspace_root: Option<String>,
    #[arg(long)]
    pub git_repo: Option<String>,
    #[arg(long)]
    pub git_branch: Option<String>,
    #[arg(long)]
    pub machine_id: Option<String>,
    #[arg(long)]
    pub transcript_path: Option<String>,
    #[arg(long)]
    pub heartbeat_ttl_secs: Option<u64>,
}

/// Arguments for `mailctl agent send`.
#[derive(Debug, Args)]
pub struct AgentSendArgs {
    /// Optional sender mailbox ID (`amx_...`); defaults to the active session mailbox.
    #[arg(long)]
    pub from: Option<String>,
    /// Direct recipient selector (`@handle`, `amx_...`, `role:<role>`, or `cap:<cap>`).
    #[arg(long = "to")]
    pub to: Vec<String>,
    /// CC recipient selector.
    #[arg(long = "cc")]
    pub cc: Vec<String>,
    /// Target channel selector (`#slug`, `slug`, or `ach_...`).
    #[arg(long)]
    pub channel: Option<String>,
    #[arg(long)]
    pub subject: Option<String>,
    #[arg(long, conflicts_with = "text_file")]
    pub text: Option<String>,
    /// Read message text body from a UTF-8 file path (or `-` to read from stdin).
    #[arg(long, conflicts_with = "text")]
    pub text_file: Option<PathBuf>,
    /// Attach a structured `code_ref` part (`<path>`, `<path>:<line>`, or `<path>:<start>-<end>`). Repeatable.
    #[arg(long = "code-ref")]
    pub code_refs: Vec<String>,
    /// Optional raw JSON string attached as a structured `data` message part.
    #[arg(long)]
    pub data_json: Option<String>,
    #[arg(long)]
    pub kind: Option<String>,
    #[arg(long)]
    pub priority: Option<String>,
    #[arg(long)]
    pub requires_ack: bool,
    /// Relative message expiration TTL in seconds.
    #[arg(long)]
    pub ttl_secs: Option<u64>,
    /// Optional relative acknowledgement deadline in seconds.
    #[arg(long)]
    pub ack_deadline_secs: Option<u64>,
    #[arg(long)]
    pub in_reply_to: Option<String>,
    #[arg(long)]
    pub thread_id: Option<String>,
    #[arg(long)]
    pub task_id: Option<String>,
    #[arg(long)]
    pub correlation_id: Option<String>,
    #[arg(long)]
    pub idempotency_key: Option<String>,
}

/// Subcommands under `mailctl agent channel`.
#[derive(Debug, Subcommand)]
pub enum AgentChannelCommand {
    /// Create a named group channel (`POST /v1/agent-mail/channels`).
    Create {
        #[arg(long)]
        slug: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        swarm_id: Option<String>,
        #[arg(long = "member")]
        member_mailbox_ids: Vec<String>,
    },
    /// List agent channels (`GET /v1/agent-mail/channels`).
    List {
        #[arg(long)]
        swarm_id: Option<String>,
    },
    /// Add an owned mailbox to a channel (`POST /v1/agent-mail/channels/{id}/members`).
    Join {
        /// Channel selector (`ach_...`, `#slug`, or `slug`).
        channel_id: String,
        /// Optional agent mailbox ID (`amx_...`); defaults to the active session mailbox.
        #[arg(long)]
        mailbox_id: Option<String>,
    },
    /// Remove an owned mailbox from a channel (`DELETE /v1/agent-mail/channels/{id}/members/{mailbox_id}`).
    Leave {
        /// Channel selector (`ach_...`, `#slug`, or `slug`).
        channel_id: String,
        /// Optional agent mailbox ID (`amx_...`); defaults to the active session mailbox.
        #[arg(long)]
        mailbox_id: Option<String>,
    },
}

/// Subcommands under `mailctl agent a2a`.
#[derive(Debug, Subcommand)]
pub enum AgentA2aCommand {
    /// Discover a remote Google A2A v1.0 Agent Card (`POST /v1/agent-mail/a2a/discover`).
    Discover {
        /// Target remote A2A agent base URL or Agent Card URL.
        agent_url: String,
        /// Optional path to a file containing a Bearer token for authenticating to the remote agent.
        #[arg(long)]
        bearer_token_file: Option<PathBuf>,
    },
    /// Send an outbound A2A v1.0 task message via Corvus (`POST /v1/agent-mail/a2a/send`).
    Send(Box<AgentA2aSendArgs>),
}

/// Arguments for `mailctl agent a2a send`.
#[derive(Debug, Args)]
pub struct AgentA2aSendArgs {
    /// Target remote A2A agent URL.
    pub agent_url: String,
    /// Optional sender agent mailbox ID (`amx_...`).
    #[arg(long)]
    pub sender_mailbox_id: Option<String>,
    /// Optional text content sent as an A2A text part.
    #[arg(long)]
    pub text: Option<String>,
    /// Optional raw JSON string sent as an A2A structured data part.
    #[arg(long)]
    pub data_json: Option<String>,
    /// Optional A2A conversation `context_id`.
    #[arg(long)]
    pub context_id: Option<String>,
    /// Optional A2A `task_id` to continue an existing task.
    #[arg(long)]
    pub task_id: Option<String>,
    /// Optional path to a file containing a Bearer token for authenticating to the remote agent.
    #[arg(long)]
    pub bearer_token_file: Option<PathBuf>,
}

/// Target coding-agent runtime(s) for `mailctl plugin install`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PluginTarget {
    Agy,
    Claude,
    Codex,
    All,
}

/// Installation scope for `mailctl plugin install`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PluginScope {
    User,
    Project,
}

impl PluginScope {
    /// Returns the canonical lowercase scope name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Project => "project",
        }
    }
}

/// Subcommands under `mailctl plugin`.
#[derive(Debug, Subcommand)]
pub enum PluginCommand {
    /// Install zero-MCP Corvus Agent Mail plugins (CLI skill + native lifecycle hooks; opt-in `--with-legacy-mcp`).
    Install {
        /// Target runtime (`agy`, `claude`, `codex`, or `all`).
        #[arg(value_enum)]
        target: PluginTarget,
        /// Installation scope (`user` or `project`).
        #[arg(long, value_enum, default_value_t = PluginScope::User)]
        scope: PluginScope,
        /// Optional explicit target directory (overrides default user/project plugin locations).
        #[arg(long)]
        target_dir: Option<PathBuf>,
        /// Optional Corvus server URL recorded in the installation report.
        #[arg(long)]
        server_url: Option<String>,
        /// Opt in to writing legacy `mcp_config.json` / `.mcp.json` (`mailctl mcp` bridge) and MCP tool hooks.
        #[arg(long)]
        with_legacy_mcp: bool,
    },
}
