//! Pure-Rust bounded-depth RFC 5228 Sieve subset AST & local evaluator.
//!
//! Enforces strict script size (`256 KiB`), token count (`8,192`), and AST nesting
//! depth (`32`) ceilings with zero panics and zero `.unwrap()`/`.expect()`.

mod parser;

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::sorter::SortMessageContext;

pub use parser::parse_sieve;

/// Maximum permitted Sieve script length in bytes (256 KiB).
pub const MAX_SIEVE_SCRIPT_BYTES: usize = 256 * 1024;
/// Maximum permitted token count in a single Sieve script.
pub const MAX_SIEVE_TOKENS: usize = 8_192;
/// Maximum permitted AST nesting depth (nested `if`/`allof`/`anyof`/`not`).
pub const MAX_SIEVE_AST_DEPTH: usize = 32;

/// Errors raised while lexing, parsing, or evaluating a Sieve script.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SieveError {
    #[error("Sieve script exceeds maximum byte length ({max})")]
    ScriptTooLarge { max: usize },

    #[error("Sieve script exceeds maximum token count ({max})")]
    TooManyTokens { max: usize },

    #[error("Sieve AST exceeds maximum nesting depth ({max})")]
    MaxDepthExceeded { max: usize },

    #[error("Sieve syntax error at byte {pos}: {detail}")]
    Syntax { pos: usize, detail: String },
}

/// Parsed RFC 5228 Sieve program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SieveProgram {
    pub required_extensions: Vec<String>,
    pub commands: Vec<SieveCommand>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SieveCommand {
    If {
        branches: Vec<(SieveTest, Vec<SieveCommand>)>,
        else_branch: Option<Vec<SieveCommand>>,
    },
    FileInto {
        mailbox: String,
        copy: bool,
    },
    AddFlag(Vec<String>),
    SetFlag(Vec<String>),
    RemoveFlag(Vec<String>),
    Discard,
    Keep,
    Stop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchType {
    Is,
    Contains,
    Matches,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressPart {
    All,
    LocalPart,
    Domain,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SieveTest {
    True,
    False,
    Not(Box<SieveTest>),
    AllOf(Vec<SieveTest>),
    AnyOf(Vec<SieveTest>),
    Exists(Vec<String>),
    Size {
        over: bool,
        bytes: u64,
    },
    Header {
        match_type: MatchType,
        case_sensitive: bool,
        headers: Vec<String>,
        keys: Vec<String>,
    },
    Address {
        part: AddressPart,
        match_type: MatchType,
        case_sensitive: bool,
        headers: Vec<String>,
        keys: Vec<String>,
    },
}

/// Recorded `fileinto` action produced by local Sieve evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SieveFileInto {
    pub mailbox: String,
    pub copy: bool,
}

/// Concrete action trace entry produced during local Sieve execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SieveExecutedAction {
    FileInto { mailbox: String, copy: bool },
    AddFlag(Vec<String>),
    SetFlag(Vec<String>),
    RemoveFlag(Vec<String>),
    Discard,
    Keep,
    Stop,
}

/// Result of executing a [`SieveProgram`] against a [`SortMessageContext`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SieveEvalOutcome {
    pub implicit_keep: bool,
    pub explicit_keep: bool,
    pub discarded: bool,
    pub stopped: bool,
    pub fileinto_targets: Vec<SieveFileInto>,
    pub flags: BTreeSet<String>,
    pub actions_executed: Vec<SieveExecutedAction>,
}

impl Default for SieveEvalOutcome {
    fn default() -> Self {
        Self {
            implicit_keep: true,
            explicit_keep: false,
            discarded: false,
            stopped: false,
            fileinto_targets: Vec::new(),
            flags: BTreeSet::new(),
            actions_executed: Vec::new(),
        }
    }
}

/// Parses and evaluates an RFC 5228 Sieve script locally against `ctx`.
pub fn evaluate_sieve_script(
    script: &str,
    ctx: &SortMessageContext<'_>,
) -> Result<SieveEvalOutcome, SieveError> {
    let program = parse_sieve(script)?;
    Ok(evaluate_sieve_program(&program, ctx))
}

/// Evaluates a previously parsed [`SieveProgram`] locally against `ctx`.
#[must_use]
pub fn evaluate_sieve_program(
    program: &SieveProgram,
    ctx: &SortMessageContext<'_>,
) -> SieveEvalOutcome {
    let mut outcome = SieveEvalOutcome::default();
    eval_block(&program.commands, ctx, &mut outcome);
    outcome
}

fn eval_block(cmds: &[SieveCommand], ctx: &SortMessageContext<'_>, outcome: &mut SieveEvalOutcome) {
    for cmd in cmds {
        if outcome.stopped {
            break;
        }
        match cmd {
            SieveCommand::If {
                branches,
                else_branch,
            } => {
                let mut matched = false;
                for (test, body) in branches {
                    if eval_test(test, ctx) {
                        eval_block(body, ctx, outcome);
                        matched = true;
                        break;
                    }
                }
                if !matched && let Some(else_cmds) = else_branch {
                    eval_block(else_cmds, ctx, outcome);
                }
            }
            SieveCommand::FileInto { mailbox, copy } => {
                if !copy {
                    outcome.implicit_keep = false;
                }
                outcome.fileinto_targets.push(SieveFileInto {
                    mailbox: mailbox.clone(),
                    copy: *copy,
                });
                outcome
                    .actions_executed
                    .push(SieveExecutedAction::FileInto {
                        mailbox: mailbox.clone(),
                        copy: *copy,
                    });
            }
            SieveCommand::AddFlag(flags) => {
                for f in flags {
                    for part in f.split_whitespace() {
                        outcome.flags.insert(part.to_owned());
                    }
                }
                outcome
                    .actions_executed
                    .push(SieveExecutedAction::AddFlag(flags.clone()));
            }
            SieveCommand::SetFlag(flags) => {
                outcome.flags.clear();
                for f in flags {
                    for part in f.split_whitespace() {
                        outcome.flags.insert(part.to_owned());
                    }
                }
                outcome
                    .actions_executed
                    .push(SieveExecutedAction::SetFlag(flags.clone()));
            }
            SieveCommand::RemoveFlag(flags) => {
                for f in flags {
                    for part in f.split_whitespace() {
                        outcome.flags.remove(part);
                    }
                }
                outcome
                    .actions_executed
                    .push(SieveExecutedAction::RemoveFlag(flags.clone()));
            }
            SieveCommand::Discard => {
                outcome.implicit_keep = false;
                outcome.discarded = true;
                outcome.actions_executed.push(SieveExecutedAction::Discard);
            }
            SieveCommand::Keep => {
                outcome.explicit_keep = true;
                outcome.implicit_keep = true;
                outcome.actions_executed.push(SieveExecutedAction::Keep);
            }
            SieveCommand::Stop => {
                outcome.stopped = true;
                outcome.actions_executed.push(SieveExecutedAction::Stop);
            }
        }
    }
}

fn eval_test(test: &SieveTest, ctx: &SortMessageContext<'_>) -> bool {
    match test {
        SieveTest::True => true,
        SieveTest::False => false,
        SieveTest::Not(inner) => !eval_test(inner, ctx),
        SieveTest::AllOf(tests) => tests.iter().all(|t| eval_test(t, ctx)),
        SieveTest::AnyOf(tests) => tests.iter().any(|t| eval_test(t, ctx)),
        SieveTest::Exists(headers) => headers.iter().all(|h| !collect_header(ctx, h).is_empty()),
        SieveTest::Size { over, bytes } => {
            if *over {
                ctx.message.size_bytes > *bytes
            } else {
                ctx.message.size_bytes < *bytes
            }
        }
        SieveTest::Header {
            match_type,
            case_sensitive,
            headers,
            keys,
        } => headers.iter().any(|hdr| {
            let values = collect_header(ctx, hdr);
            values.iter().any(|val| {
                keys.iter()
                    .any(|key| match_sieve_value(val, key, *match_type, *case_sensitive))
            })
        }),
        SieveTest::Address {
            part,
            match_type,
            case_sensitive,
            headers,
            keys,
        } => headers.iter().any(|hdr| {
            let addrs = collect_addresses(ctx, hdr);
            addrs.iter().any(|addr| {
                let target = extract_address_part(addr, *part);
                keys.iter()
                    .any(|key| match_sieve_value(target, key, *match_type, *case_sensitive))
            })
        }),
    }
}

fn collect_header(ctx: &SortMessageContext<'_>, header_name: &str) -> Vec<String> {
    let mut vals: Vec<String> = ctx.header_values(header_name).to_vec();
    match header_name.to_ascii_lowercase().as_str() {
        "subject" => {
            if let Some(subj) = &ctx.message.subject
                && !vals.iter().any(|v| v == subj)
            {
                vals.push(subj.clone());
            }
        }
        "from" => {
            for a in &ctx.message.from {
                vals.push(a.address.clone());
            }
        }
        "to" => {
            for a in &ctx.message.to {
                vals.push(a.address.clone());
            }
        }
        "cc" => {
            for a in &ctx.message.cc {
                vals.push(a.address.clone());
            }
        }
        "list-id" => {
            if let Some(list) = &ctx.message.signals.list
                && let Some(id) = &list.list_id
                && !vals.iter().any(|v| v == id)
            {
                vals.push(id.clone());
            }
        }
        _ => {}
    }
    vals
}

fn collect_addresses(ctx: &SortMessageContext<'_>, header_name: &str) -> Vec<String> {
    match header_name.to_ascii_lowercase().as_str() {
        "from" => ctx.message.from.iter().map(|a| a.address.clone()).collect(),
        "to" => ctx.message.to.iter().map(|a| a.address.clone()).collect(),
        "cc" => ctx.message.cc.iter().map(|a| a.address.clone()).collect(),
        "bcc" => ctx.message.bcc.iter().map(|a| a.address.clone()).collect(),
        "reply-to" => ctx
            .message
            .reply_to
            .iter()
            .map(|a| a.address.clone())
            .collect(),
        "sender" => ctx
            .message
            .sender
            .iter()
            .map(|a| a.address.clone())
            .collect(),
        _ => ctx.header_values(header_name).to_vec(),
    }
}

fn extract_address_part(address: &str, part: AddressPart) -> &str {
    let trimmed = address.trim();
    let bare = if let Some((_, after_open)) = trimmed.split_once('<')
        && let Some((inside, _)) = after_open.split_once('>')
    {
        inside.trim()
    } else {
        trimmed.trim_start_matches('<').trim_end_matches('>')
    };
    match part {
        AddressPart::All => bare,
        AddressPart::LocalPart => bare.split_once('@').map_or(bare, |(l, _)| l),
        AddressPart::Domain => bare.split_once('@').map_or("", |(_, d)| d),
    }
}

fn match_sieve_value(
    haystack: &str,
    key: &str,
    match_type: MatchType,
    case_sensitive: bool,
) -> bool {
    match match_type {
        MatchType::Is => {
            if case_sensitive {
                haystack == key
            } else {
                haystack.eq_ignore_ascii_case(key)
            }
        }
        MatchType::Contains => {
            if case_sensitive {
                haystack.contains(key)
            } else {
                haystack
                    .to_ascii_lowercase()
                    .contains(&key.to_ascii_lowercase())
            }
        }
        MatchType::Matches => {
            if case_sensitive {
                sieve_glob_match(haystack, key)
            } else {
                sieve_glob_match(&haystack.to_ascii_lowercase(), &key.to_ascii_lowercase())
            }
        }
    }
}

fn sieve_glob_match(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() {
            if p[pi] == '\\' && pi + 1 < p.len() {
                if t[ti] == p[pi + 1] {
                    ti += 1;
                    pi += 2;
                    continue;
                }
            } else if p[pi] == '*' {
                star_pi = Some(pi);
                pi += 1;
                star_ti = ti;
                continue;
            } else if p[pi] == '?' || p[pi] == t[ti] {
                ti += 1;
                pi += 1;
                continue;
            }
        }
        if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
