//! RFC 5230 Sieve `vacation` script synthesis and metadata parsing.

use std::fmt::Write as _;

use chrono::{DateTime, Utc};
use core_model::{AccountId, AutoReplyConfig};

use crate::compiler::{CompilerError, escape_sieve_string};

/// Synthesizes an RFC 5230 `vacation` Sieve script from [`AutoReplyConfig`].
pub fn synthesize_vacation_sieve(config: &AutoReplyConfig) -> Result<String, CompilerError> {
    if config.body_text.as_bytes().contains(&0) {
        return Err(CompilerError::ForbiddenControlChar);
    }

    let mut requires = vec!["\"vacation\""];
    if config.starts_at.is_some() || config.ends_at.is_some() {
        requires.push("\"date\"");
        requires.push("\"relational\"");
    }

    let meta_json = serde_json::to_string(config)
        .unwrap_or_default()
        .replace(['\r', '\n', '\0'], " ");
    let escaped_subj = escape_sieve_string(&config.subject)?;
    let days = config.min_interval_days.max(1);

    let mut script = String::new();
    let _ = writeln!(script, "# corvus-vacation-meta: {meta_json}");
    let _ = writeln!(script, "require [{}];\n", requires.join(", "));

    let mut date_conds = Vec::new();
    if let Some(start) = config.starts_at {
        date_conds.push(format!(
            "currentdate :value \"ge\" \"iso8601\" \"{}\"",
            start.to_rfc3339()
        ));
    }
    if let Some(end) = config.ends_at {
        date_conds.push(format!(
            "currentdate :value \"le\" \"iso8601\" \"{}\"",
            end.to_rfc3339()
        ));
    }

    let indent = if date_conds.is_empty() {
        ""
    } else {
        let cond = if date_conds.len() == 1 {
            date_conds[0].clone()
        } else {
            format!("allof ({})", date_conds.join(", "))
        };
        let _ = writeln!(script, "if {cond} {{");
        "    "
    };

    let _ = writeln!(script, "{indent}vacation");
    let _ = writeln!(script, "{indent}    :days {days}");
    let _ = writeln!(script, "{indent}    :subject {escaped_subj}");
    let _ = writeln!(script, "{indent}    text:");
    // Normalize CRLF and bare CR to LF so attacker-controlled bare '\r' can never
    // smuggle an unstuffed '.' terminator to break out of the RFC 5228 `text:` block.
    let normalized_body = config.body_text.replace("\r\n", "\n").replace('\r', "\n");
    if !normalized_body.is_empty() {
        for line in normalized_body.split('\n') {
            if line.starts_with('.') {
                let _ = writeln!(script, ".{line}");
            } else {
                let _ = writeln!(script, "{line}");
            }
        }
    }
    script.push_str(".\n;\n");
    if !date_conds.is_empty() {
        script.push_str("}\n");
    }
    Ok(script)
}

/// Extracts [`AutoReplyConfig`] from a Corvus-synthesized RFC 5230 vacation Sieve script.
#[must_use]
pub fn parse_vacation_metadata(
    script: &str,
    account_id: AccountId,
    active: bool,
) -> Option<AutoReplyConfig> {
    for line in script.lines() {
        if let Some(json_str) = line.strip_prefix("# corvus-vacation-meta: ")
            && let Ok(mut cfg) = serde_json::from_str::<AutoReplyConfig>(json_str.trim())
        {
            cfg.account_id = account_id;
            cfg.enabled = active && cfg.enabled;
            return Some(cfg);
        }
    }
    if script.contains("vacation") {
        let now: DateTime<Utc> = Utc::now();
        return Some(AutoReplyConfig {
            account_id,
            enabled: active,
            subject: "Out of Office".to_owned(),
            body_text: String::new(),
            body_html: None,
            starts_at: None,
            ends_at: None,
            contacts_only: false,
            internal_only: false,
            min_interval_days: 1,
            saved_at: now,
        });
    }
    None
}
