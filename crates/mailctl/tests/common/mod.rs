//! Shared [`TestEnv`] harness and mock HTTP server re-exports for `mailctl` integration tests.

#![allow(dead_code, unused_imports, clippy::unwrap_used, clippy::expect_used)]

mod mock_server;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::Parser;
use mailctl::{
    AgentHookEvent, AgentRuntimeArg, BoundSession, Cli, CliError, ConnectionOptions, EXIT_OK,
    HookContext, load_session_store, run_agent_hook_with_input, run_cli, save_session_store,
    session_binding_key,
};
use serde_json::Value;

pub use mock_server::{MockAgentState, start_agent_mock_server};

/// Isolated temporary config/session workspace + helper methods for invoking `mailctl` CLI and hooks.
pub struct TestEnv {
    pub tmp: tempfile::TempDir,
    pub base_url: Option<String>,
    pub token: Option<String>,
    pub creds: PathBuf,
    pub sessions: PathBuf,
}

impl TestEnv {
    pub fn new(base_url: impl Into<String>, token: Option<&str>) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let creds = tmp.path().join("creds.json");
        let sessions = tmp.path().join("agent-sessions.json");
        Self {
            tmp,
            base_url: Some(base_url.into()),
            token: token.map(str::to_owned),
            creds,
            sessions,
        }
    }

    pub fn offline() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let creds = tmp.path().join("creds.json");
        let sessions = tmp.path().join("agent-sessions.json");
        Self {
            tmp,
            base_url: None,
            token: None,
            creds,
            sessions,
        }
    }

    pub fn hook_ctx(&self) -> HookContext<'_> {
        HookContext {
            sessions_path: &self.sessions,
            conn: ConnectionOptions {
                creds_path: &self.creds,
                url: self.base_url.as_deref(),
                token: self.token.as_deref(),
                token_file: None,
            },
        }
    }

    pub fn hook_ctx_without_url(&self) -> HookContext<'_> {
        HookContext {
            sessions_path: &self.sessions,
            conn: ConnectionOptions {
                creds_path: &self.creds,
                url: None,
                token: self.token.as_deref(),
                token_file: None,
            },
        }
    }

    pub fn base_cli_args(&self) -> Vec<String> {
        let mut argv = vec!["mailctl".to_owned()];
        if let Some(url) = &self.base_url {
            argv.push("--url".to_owned());
            argv.push(url.clone());
        }
        if let Some(tok) = &self.token {
            argv.push("--token".to_owned());
            argv.push(tok.clone());
        }
        argv.push("--credentials-file".to_owned());
        argv.push(self.creds.to_str().unwrap().to_owned());
        argv
    }

    pub async fn run_cli_bytes(&self, args: &[&str]) -> Result<Vec<u8>, CliError> {
        let mut argv = self.base_cli_args();
        argv.extend(args.iter().map(|s| (*s).to_owned()));
        let cli = Cli::try_parse_from(argv).unwrap();
        let mut out = Vec::new();
        let code = run_cli(cli, &mut out).await?;
        assert_eq!(code, EXIT_OK);
        Ok(out)
    }

    pub async fn run_cli_json(&self, args: &[&str]) -> Value {
        let bytes = self.run_cli_bytes(args).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    pub async fn run_cli_err(&self, args: &[&str]) -> CliError {
        self.run_cli_bytes(args).await.unwrap_err()
    }

    pub async fn run_hook_raw(
        &self,
        runtime: AgentRuntimeArg,
        event: AgentHookEvent,
        raw_stdin: &[u8],
    ) -> Value {
        let mut out = Vec::new();
        let code = run_agent_hook_with_input(runtime, event, raw_stdin, &self.hook_ctx(), &mut out)
            .await
            .unwrap();
        assert_eq!(code, EXIT_OK);
        serde_json::from_slice(&out).unwrap()
    }

    pub async fn run_hook_json(
        &self,
        runtime: AgentRuntimeArg,
        event: AgentHookEvent,
        payload: &Value,
    ) -> Value {
        let stdin = serde_json::to_vec(payload).unwrap();
        self.run_hook_raw(runtime, event, &stdin).await
    }

    pub async fn run_hook_json_bound_url(
        &self,
        runtime: AgentRuntimeArg,
        event: AgentHookEvent,
        payload: &Value,
    ) -> Value {
        let stdin = serde_json::to_vec(payload).unwrap();
        let mut out = Vec::new();
        let code = run_agent_hook_with_input(
            runtime,
            event,
            &stdin,
            &self.hook_ctx_without_url(),
            &mut out,
        )
        .await
        .unwrap();
        assert_eq!(code, EXIT_OK);
        serde_json::from_slice(&out).unwrap()
    }

    pub fn save_sessions(&self, entries: impl IntoIterator<Item = BoundSession>) {
        let mut store = BTreeMap::new();
        for entry in entries {
            let key = session_binding_key(&entry.runtime, &entry.session_id);
            store.insert(key, entry);
        }
        save_session_store(&self.sessions, &store).unwrap();
    }

    pub fn load_sessions(&self) -> BTreeMap<String, BoundSession> {
        load_session_store(&self.sessions).unwrap()
    }
}

pub fn make_bound(
    runtime: &str,
    session_id: &str,
    mailbox_id: &str,
    handle: &str,
    server_url: &str,
) -> BoundSession {
    BoundSession {
        runtime: runtime.to_owned(),
        session_id: session_id.to_owned(),
        mailbox_id: mailbox_id.to_owned(),
        handle: handle.to_owned(),
        transcript_path: None,
        cwd: None,
        server_url: Some(server_url.to_owned()),
        notified_delivery_ids: Vec::new(),
    }
}

pub fn make_bound_with_transcript(
    runtime: &str,
    session_id: &str,
    mailbox_id: &str,
    handle: &str,
    server_url: &str,
    transcript: &Path,
) -> BoundSession {
    let mut sess = make_bound(runtime, session_id, mailbox_id, handle, server_url);
    sess.transcript_path = Some(transcript.display().to_string());
    sess
}
