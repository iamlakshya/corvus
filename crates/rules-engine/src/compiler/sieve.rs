//! Injection-safe RFC 5228 Sieve compiler (`require [...]` + escaping).

use std::collections::BTreeSet;
use std::fmt::Write as _;

use core_model::{
    Keyword, MailRule, RuleAction, RuleCondition, RuleField, RuleId, RuleMatchMode, RuleOp,
    canonicalize_actions,
};
use serde::{Deserialize, Serialize};

use crate::compiler::{CompilerError, OffloadNameMap, SieveExtensionProfile};

/// Compiled RFC 5228 Sieve script along with its sorted `require` extension list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledSieveScript {
    pub required_extensions: Vec<String>,
    pub script: String,
    pub rule_ids: Vec<RuleId>,
}

/// Injection-safe RFC 5228 quoted-string escaper.
///
/// Rejects NUL/CR/LF control characters and escapes `\` and `"` inside quotes.
pub fn escape_sieve_string(raw: &str) -> Result<String, CompilerError> {
    if raw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(CompilerError::ForbiddenControlChar);
    }
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

/// Validates an RFC 5322 header field name (`ftext`: printable US-ASCII 33..=126 excluding `:`)
/// to eliminate Sieve syntax injection via untrusted header names.
pub fn validate_sieve_header_name(name: &str) -> Result<&str, CompilerError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| (33..=126).contains(&b) && b != b':' && b != b'"' && b != b'\\')
    {
        return Err(CompilerError::InvalidHeaderName {
            name: name.to_owned(),
        });
    }
    Ok(trimmed)
}

/// Compiles a slice of supported [`MailRule`]s into an RFC 5228 Sieve script.
pub fn compile_sieve_script(
    rules: &[MailRule],
    profile: &SieveExtensionProfile,
    names: &OffloadNameMap,
) -> Result<CompiledSieveScript, CompilerError> {
    let mut required = BTreeSet::<String>::new();
    let mut body = String::new();
    let mut rule_ids = Vec::with_capacity(rules.len());

    for rule in rules {
        rule_ids.push(rule.id);
        let actions =
            canonicalize_actions(&rule.actions).map_err(|err| CompilerError::InvalidActions {
                rule_id: rule.id,
                detail: err.to_string(),
            })?;

        let safe_comment = rule.name.replace(['\r', '\n', '\0'], " ");
        let _ = writeln!(body, "# corvus-rule-id: {} ({})", rule.id, safe_comment);

        let test_expr = compile_sieve_rule_test(rule, &mut required)?;
        let _ = writeln!(body, "if {test_expr} {{");

        let mut emitted_stop = false;
        for action in &actions {
            emit_sieve_action(action, names, &mut required, &mut body, &mut emitted_stop)?;
        }
        if rule.stop_processing && !emitted_stop {
            body.push_str("    stop;\n");
        }
        body.push_str("}\n\n");
    }

    if profile.include
        && let Some(user_script) = &profile.chain_user_script
    {
        required.insert("include".to_owned());
        let escaped = escape_sieve_string(user_script)?;
        let _ = writeln!(body, "include :personal :optional {escaped};");
    }

    let req_vec: Vec<String> = required.into_iter().collect();
    let mut script = String::new();
    script.push_str("# Managed by Corvus rules-engine\n");
    if !req_vec.is_empty() {
        let quoted: Vec<String> = req_vec.iter().map(|ext| format!("\"{ext}\"")).collect();
        let _ = writeln!(script, "require [{}];\n", quoted.join(", "));
    }
    script.push_str(&body);

    Ok(CompiledSieveScript {
        required_extensions: req_vec,
        script,
        rule_ids,
    })
}

fn escape_sieve_glob_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | '*' | '?' => {
                out.push('\\');
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    out
}

fn compile_sieve_rule_test(
    rule: &MailRule,
    required: &mut BTreeSet<String>,
) -> Result<String, CompilerError> {
    if rule.conditions.is_empty() {
        return Ok("true".to_owned());
    }
    let mut parts = Vec::with_capacity(rule.conditions.len());
    for cond in &rule.conditions {
        parts.push(compile_sieve_condition(cond, required)?);
    }
    if parts.len() == 1 {
        return Ok(parts.remove(0));
    }
    let combinator = match rule.match_mode {
        RuleMatchMode::All => "allof",
        RuleMatchMode::Any => "anyof",
    };
    Ok(format!("{combinator} ({})", parts.join(", ")))
}

fn compile_sieve_condition(
    cond: &RuleCondition,
    required: &mut BTreeSet<String>,
) -> Result<String, CompilerError> {
    let comp = if cond.case_sensitive {
        " :comparator \"i;octet\""
    } else {
        ""
    };

    match &cond.field {
        RuleField::From | RuleField::To | RuleField::Cc => {
            let hdr = match cond.field {
                RuleField::From => "From",
                RuleField::To => "To",
                _ => "Cc",
            };
            compile_sieve_match("address", hdr, cond, comp, required)
        }
        RuleField::Subject => compile_sieve_match("header", "Subject", cond, comp, required),
        RuleField::ListId => compile_sieve_match("header", "List-Id", cond, comp, required),
        RuleField::Header(name) => {
            let validated = validate_sieve_header_name(name)?;
            if matches!(cond.op, RuleOp::Exists) {
                let q = escape_sieve_string(validated)?;
                return Ok(format!("exists {q}"));
            }
            compile_sieve_match("header", validated, cond, comp, required)
        }
        RuleField::SizeBytes => {
            let n: u64 =
                cond.value
                    .trim()
                    .parse()
                    .map_err(|_| CompilerError::UnsupportedCondition {
                        detail: format!("invalid Sieve size threshold '{}'", cond.value),
                    })?;
            match cond.op {
                RuleOp::GreaterThan => Ok(format!("size :over {n}")),
                RuleOp::LessThan => Ok(format!("size :under {n}")),
                other => Err(CompilerError::UnsupportedCondition {
                    detail: format!("Sieve size test does not support {other:?}"),
                }),
            }
        }
        RuleField::Body => {
            required.insert("body".to_owned());
            let (negate, match_type, value) = sieve_match_parts(cond, required)?;
            let escaped = escape_sieve_string(&value)?;
            let expr = format!("body :text {match_type}{comp} {escaped}");
            Ok(if negate { format!("not {expr}") } else { expr })
        }
        RuleField::HasAttachment | RuleField::AuthVerdict | RuleField::Category => {
            Err(CompilerError::UnsupportedCondition {
                detail: format!("Sieve lacks native {:?} predicate", cond.field),
            })
        }
    }
}

fn compile_sieve_match(
    test_kind: &str,
    header_name: &str,
    cond: &RuleCondition,
    comp: &str,
    required: &mut BTreeSet<String>,
) -> Result<String, CompilerError> {
    let hdr_q = escape_sieve_string(header_name)?;
    if matches!(cond.op, RuleOp::Exists) {
        return Ok(format!("exists {hdr_q}"));
    }
    let (negate, match_type, value) = sieve_match_parts(cond, required)?;
    let val_q = escape_sieve_string(&value)?;
    let expr = format!("{test_kind} {match_type}{comp} {hdr_q} {val_q}");
    Ok(if negate { format!("not {expr}") } else { expr })
}

fn sieve_match_parts(
    cond: &RuleCondition,
    required: &mut BTreeSet<String>,
) -> Result<(bool, &'static str, String), CompilerError> {
    match cond.op {
        RuleOp::Contains => Ok((false, ":contains", cond.value.clone())),
        RuleOp::NotContains => Ok((true, ":contains", cond.value.clone())),
        RuleOp::Equals => Ok((false, ":is", cond.value.clone())),
        RuleOp::NotEquals => Ok((true, ":is", cond.value.clone())),
        RuleOp::StartsWith => Ok((
            false,
            ":matches",
            format!("{}*", escape_sieve_glob_literal(&cond.value)),
        )),
        RuleOp::EndsWith => Ok((
            false,
            ":matches",
            format!("*{}", escape_sieve_glob_literal(&cond.value)),
        )),
        RuleOp::MatchesRegex => {
            required.insert("regex".to_owned());
            Ok((false, ":regex", cond.value.clone()))
        }
        other => Err(CompilerError::UnsupportedCondition {
            detail: format!("Sieve match test does not support {other:?}"),
        }),
    }
}

fn emit_sieve_action(
    action: &RuleAction,
    names: &OffloadNameMap,
    required: &mut BTreeSet<String>,
    body: &mut String,
    emitted_stop: &mut bool,
) -> Result<(), CompilerError> {
    match action {
        RuleAction::MarkRead => {
            required.insert("imap4flags".to_owned());
            body.push_str("    addflag \"\\\\Seen\";\n");
        }
        RuleAction::MarkUnread => {
            required.insert("imap4flags".to_owned());
            body.push_str("    removeflag \"\\\\Seen\";\n");
        }
        RuleAction::Star => {
            required.insert("imap4flags".to_owned());
            body.push_str("    addflag \"\\\\Flagged\";\n");
        }
        RuleAction::AddKeyword(kw) => {
            required.insert("imap4flags".to_owned());
            let flag = escape_sieve_string(keyword_to_imap_flag(kw))?;
            let _ = writeln!(body, "    addflag {flag};");
        }
        RuleAction::RemoveKeyword(kw) => {
            required.insert("imap4flags".to_owned());
            let flag = escape_sieve_string(keyword_to_imap_flag(kw))?;
            let _ = writeln!(body, "    removeflag {flag};");
        }
        RuleAction::SetImportance(true) => {
            required.insert("imap4flags".to_owned());
            body.push_str("    addflag \"$Important\";\n");
        }
        RuleAction::SetImportance(false) => {
            required.insert("imap4flags".to_owned());
            body.push_str("    removeflag \"$Important\";\n");
        }
        RuleAction::AddLabel(label) => {
            required.insert("imap4flags".to_owned());
            let name = escape_sieve_string(&names.label_name(*label))?;
            let _ = writeln!(body, "    addflag {name};");
        }
        RuleAction::RemoveLabel(label) => {
            required.insert("imap4flags".to_owned());
            let name = escape_sieve_string(&names.label_name(*label))?;
            let _ = writeln!(body, "    removeflag {name};");
        }
        RuleAction::CopyToContainer(cid) => {
            required.insert("fileinto".to_owned());
            required.insert("copy".to_owned());
            let folder = escape_sieve_string(&names.container_name(*cid))?;
            let _ = writeln!(body, "    fileinto :copy {folder};");
        }
        RuleAction::MoveToContainer(cid) => {
            required.insert("fileinto".to_owned());
            let folder = escape_sieve_string(&names.container_name(*cid))?;
            let _ = writeln!(body, "    fileinto {folder};");
            body.push_str("    stop;\n");
            *emitted_stop = true;
        }
        RuleAction::Archive => {
            required.insert("fileinto".to_owned());
            body.push_str("    fileinto \"Archive\";\n    stop;\n");
            *emitted_stop = true;
        }
        RuleAction::Trash => {
            required.insert("fileinto".to_owned());
            body.push_str("    fileinto \"Trash\";\n    stop;\n");
            *emitted_stop = true;
        }
        RuleAction::MarkSpam => {
            required.insert("fileinto".to_owned());
            body.push_str("    fileinto \"Junk\";\n    stop;\n");
            *emitted_stop = true;
        }
        RuleAction::Discard => {
            body.push_str("    discard;\n    stop;\n");
            *emitted_stop = true;
        }
        RuleAction::StopProcessing => {
            if !*emitted_stop {
                body.push_str("    stop;\n");
                *emitted_stop = true;
            }
        }
    }
    Ok(())
}

fn keyword_to_imap_flag(kw: &Keyword) -> &str {
    match kw {
        Keyword::Seen => "\\Seen",
        Keyword::Flagged => "\\Flagged",
        Keyword::Answered => "\\Answered",
        Keyword::Draft => "\\Draft",
        Keyword::Forwarded => "$Forwarded",
        Keyword::Junk => "$Junk",
        Keyword::Custom(tag) => tag.as_str(),
    }
}
