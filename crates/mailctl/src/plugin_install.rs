//! Cross-runtime plugin installer (`mailctl plugin install <agy|claude|codex|all>`).
//!
//! Writes spec-compliant **zero-MCP** plugin manifests, native lifecycle hook configurations
//! (with passive unread turn-context injection), and the progressive-disclosure
//! `corvus-agent-mail` CLI skill for Antigravity, Claude Code, and OpenAI Codex CLI.
//!
//! Legacy MCP configuration (`mcp_config.json` / `.mcp.json` via the authenticated
//! `mailctl mcp` stdio bridge plus `PreToolUse`/`PostToolUse` tool hooks) is strictly
//! opt-in via `--with-legacy-mcp`.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::CliError;
use crate::agent_cli::{PluginCommand, PluginScope, PluginTarget};
use crate::connection::normalize_http_base_url;

const PLUGIN_NAME: &str = "corvus-agent-mail";
const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
const PLUGIN_REPO_URL: &str = "https://github.com/iamlakshya/corvus";

const LEGACY_MCP_EVENTS: &[(&str, &str)] = &[
    ("PreToolUse", ".*agent_(mailbox|mail|channel)_.*"),
    ("PostToolUse", ".*agent_mailbox_(enable|archive)"),
];

/// Canonical `SKILL.md` shared verbatim across Antigravity, Claude Code, and Codex CLI plugins.
pub const SHARED_SKILL_MD: &str =
    include_str!("../../../plugins/agy-corvus-agent-mail/skills/corvus-agent-mail/SKILL.md");

/// Handles `mailctl plugin <subcommand>`.
pub(crate) fn handle_plugin(
    action: PluginCommand,
    default_server_url: &str,
) -> Result<Value, CliError> {
    match action {
        PluginCommand::Install {
            target,
            scope,
            target_dir,
            server_url,
            with_legacy_mcp,
        } => {
            let raw_url = server_url.as_deref().unwrap_or(default_server_url);
            let normalized_url = normalize_http_base_url(raw_url)?;

            let runtimes: &[SingleRuntime] = match target {
                PluginTarget::Agy => &[SingleRuntime::Agy],
                PluginTarget::Claude => &[SingleRuntime::Claude],
                PluginTarget::Codex => &[SingleRuntime::Codex],
                PluginTarget::All => &[
                    SingleRuntime::Agy,
                    SingleRuntime::Claude,
                    SingleRuntime::Codex,
                ],
            };

            let mut installed = Vec::with_capacity(runtimes.len());
            for &rt in runtimes {
                let plugin_dir = resolve_plugin_dir(rt, scope, target_dir.as_deref(), target)?;
                installed.push(install_single_runtime(rt, &plugin_dir, with_legacy_mcp)?);
            }

            let mut report = Map::new();
            report.insert("scope".to_owned(), json!(scope.as_str()));
            report.insert("server_url".to_owned(), json!(normalized_url));
            if with_legacy_mcp {
                report.insert("mcp_url".to_owned(), json!(format!("{normalized_url}/mcp")));
            }
            report.insert("with_legacy_mcp".to_owned(), json!(with_legacy_mcp));
            report.insert("installed".to_owned(), json!(installed));
            Ok(Value::Object(report))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SingleRuntime {
    Agy,
    Claude,
    Codex,
}

impl SingleRuntime {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Agy => "agy",
            Self::Claude => "claude",
            Self::Codex => "codex",
        }
    }
}

fn resolve_plugin_dir(
    rt: SingleRuntime,
    scope: PluginScope,
    target_dir: Option<&Path>,
    requested_target: PluginTarget,
) -> Result<PathBuf, CliError> {
    if let Some(dir) = target_dir {
        return Ok(if requested_target == PluginTarget::All {
            dir.join(rt.as_str())
        } else {
            dir.to_path_buf()
        });
    }

    match scope {
        PluginScope::User => {
            let home = std::env::var("HOME").map(PathBuf::from).map_err(|_| {
                CliError::Usage(
                    "HOME environment variable is not set; pass --target-dir".to_owned(),
                )
            })?;
            Ok(match rt {
                SingleRuntime::Agy => home
                    .join(".gemini")
                    .join("config")
                    .join("plugins")
                    .join(PLUGIN_NAME),
                SingleRuntime::Claude => home.join(".claude").join("plugins").join(PLUGIN_NAME),
                SingleRuntime::Codex => home.join(".codex").join("plugins").join(PLUGIN_NAME),
            })
        }
        PluginScope::Project => {
            let cwd = std::env::current_dir()?;
            Ok(match rt {
                SingleRuntime::Agy => cwd.join(".agents").join("plugins").join(PLUGIN_NAME),
                SingleRuntime::Claude => cwd.join(".claude").join("plugins").join(PLUGIN_NAME),
                SingleRuntime::Codex => cwd.join(".codex").join("plugins").join(PLUGIN_NAME),
            })
        }
    }
}

fn install_single_runtime(
    rt: SingleRuntime,
    plugin_dir: &Path,
    with_legacy_mcp: bool,
) -> Result<Value, CliError> {
    let mut files: Vec<String> = Vec::new();

    match rt {
        SingleRuntime::Agy => {
            let manifest = json!({
                "name": PLUGIN_NAME,
                "description": "Opt-in zero-MCP Corvus Agent Mail CLI skill and native lifecycle hooks for Antigravity.",
                "author": {
                    "name": "Corvus",
                    "url": PLUGIN_REPO_URL
                },
                "homepage": PLUGIN_REPO_URL,
                "repository": {
                    "type": "git",
                    "url": PLUGIN_REPO_URL
                },
                "disabled": false
            });
            files.push(write_json_file(&plugin_dir.join("plugin.json"), &manifest)?);
            files.push(write_json_file(
                &plugin_dir.join("hooks.json"),
                &build_agy_hooks_json(with_legacy_mcp),
            )?);
        }
        SingleRuntime::Claude => {
            let manifest = json!({
                "name": PLUGIN_NAME,
                "displayName": "Corvus Agent Mail",
                "version": PLUGIN_VERSION,
                "description": "Opt-in zero-MCP Corvus Agent Mail CLI skill and native lifecycle hooks for Claude Code.",
                "author": { "name": "Corvus" },
                "homepage": PLUGIN_REPO_URL,
                "repository": PLUGIN_REPO_URL,
                "license": "MIT OR Apache-2.0"
            });
            files.push(write_json_file(
                &plugin_dir.join(".claude-plugin").join("plugin.json"),
                &manifest,
            )?);
            files.push(write_json_file(
                &plugin_dir.join("hooks").join("hooks.json"),
                &build_snake_case_hooks_json("claude", with_legacy_mcp),
            )?);
        }
        SingleRuntime::Codex => {
            let manifest = json!({
                "$schema": "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",
                "name": PLUGIN_NAME,
                "version": PLUGIN_VERSION,
                "description": "Opt-in zero-MCP Corvus Agent Mail CLI skill and native lifecycle hooks for Codex CLI.",
                "extensions": {
                    "com.openai": {
                        "hooks": "./hooks/hooks.json",
                        "interface": {
                            "displayName": "Corvus Agent Mail",
                            "category": "Productivity"
                        }
                    }
                }
            });
            files.push(write_json_file(
                &plugin_dir.join(".codex-plugin").join("plugin.json"),
                &manifest,
            )?);
            files.push(write_json_file(
                &plugin_dir.join("hooks").join("hooks.json"),
                &build_snake_case_hooks_json("codex", with_legacy_mcp),
            )?);
        }
    }

    if with_legacy_mcp {
        let mcp_file = match rt {
            SingleRuntime::Agy => "mcp_config.json",
            SingleRuntime::Claude | SingleRuntime::Codex => ".mcp.json",
        };
        files.push(write_json_file(
            &plugin_dir.join(mcp_file),
            &build_stdio_bridge_mcp_json(rt.as_str()),
        )?);
    }

    let skill_path = plugin_dir.join("skills").join(PLUGIN_NAME).join("SKILL.md");
    files.push(write_text_file(&skill_path, SHARED_SKILL_MD)?);

    let activation = match rt {
        SingleRuntime::Agy => format!(
            "Antigravity auto-discovers plugins in ~/.gemini/config/plugins/ and .agents/plugins/. Run `agy plugin validate \"{}\"` or `agy plugin enable {PLUGIN_NAME}` if disabled.",
            plugin_dir.display()
        ),
        SingleRuntime::Claude => format!(
            "Load directly with `claude --plugin-dir \"{}\"` or install via `claude plugin install` and run `/reload-plugins`.",
            plugin_dir.display()
        ),
        SingleRuntime::Codex => format!(
            "Register `{}` via a Codex marketplace (or plugin directory) and run `/hooks` inside Codex CLI once to approve/trust the plugin lifecycle hooks.",
            plugin_dir.display()
        ),
    };

    Ok(json!({
        "runtime": rt.as_str(),
        "plugin_dir": plugin_dir.display().to_string(),
        "with_legacy_mcp": with_legacy_mcp,
        "files": files,
        "activation": activation,
    }))
}

fn build_stdio_bridge_mcp_json(runtime: &str) -> Value {
    json!({
        "mcpServers": {
            PLUGIN_NAME: {
                "command": "mailctl",
                "args": ["mcp", "--runtime", runtime]
            }
        }
    })
}

fn cmd_hook(runtime: &str, event: &str) -> Value {
    json!({
        "type": "command",
        "command": format!("mailctl agent-hook --runtime {runtime} --event {event}"),
        "timeout": 10
    })
}

fn matcher_hook_entry(runtime: &str, event: &str, matcher: Option<&str>) -> Value {
    let mut item = Map::new();
    if let Some(m) = matcher {
        item.insert("matcher".to_owned(), json!(m));
    }
    item.insert("hooks".to_owned(), json!([cmd_hook(runtime, event)]));
    json!([Value::Object(item)])
}

/// AGY native plugins require `hooks.json` at plugin root, keyed by named hook.
fn build_agy_hooks_json(with_legacy_mcp: bool) -> Value {
    let mut entry = Map::new();
    entry.insert("enabled".to_owned(), Value::Bool(true));
    for event in ["SessionStart", "PreInvocation"] {
        entry.insert(event.to_owned(), json!([cmd_hook("agy", event)]));
    }
    if with_legacy_mcp {
        for &(event, matcher) in LEGACY_MCP_EVENTS {
            entry.insert(
                event.to_owned(),
                matcher_hook_entry("agy", event, Some(matcher)),
            );
        }
    }
    entry.insert("Stop".to_owned(), json!([cmd_hook("agy", "Stop")]));

    let mut root = Map::new();
    root.insert(PLUGIN_NAME.to_owned(), Value::Object(entry));
    Value::Object(root)
}

fn build_snake_case_hooks_json(runtime: &str, with_legacy_mcp: bool) -> Value {
    let mut hooks = Map::new();
    for &(event, matcher) in &[
        ("SessionStart", Some("startup|resume|clear|compact|fork")),
        ("UserPromptSubmit", None),
    ] {
        hooks.insert(
            event.to_owned(),
            matcher_hook_entry(runtime, event, matcher),
        );
    }
    if with_legacy_mcp {
        for &(event, matcher) in LEGACY_MCP_EVENTS {
            hooks.insert(
                event.to_owned(),
                matcher_hook_entry(runtime, event, Some(matcher)),
            );
        }
    }
    for event in ["Stop", "SessionEnd"] {
        hooks.insert(event.to_owned(), matcher_hook_entry(runtime, event, None));
    }
    json!({ "hooks": Value::Object(hooks) })
}

fn write_json_file(path: &Path, value: &Value) -> Result<String, CliError> {
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    write_text_file(path, &text)
}

fn write_text_file(path: &Path, content: &str) -> Result<String, CliError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, content)?;
    Ok(path.display().to_string())
}
