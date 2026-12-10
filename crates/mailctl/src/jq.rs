//! Lightweight, zero-extra-dependency pure-Rust `--jq <expr>` filter engine for `mailctl`.
//!
//! Supports identity (`.`), nested field traversal (`.a.b`), array iteration (`.[]`, `.items[]`),
//! numeric indexing (`[0]`), pipe chaining (`|`), `length`, `keys`, `select(...)` predicates
//! (`==`, `!=`, `contains(...)`), object projections (`{id: .id, subject: .subject}`), and
//! array construction (`[...]`), with strict recursion-depth and output-cardinality bounds.

use serde_json::{Map, Value};
use thiserror::Error;

/// Maximum accepted `--jq` expression byte length.
const MAX_JQ_EXPR_LEN: usize = 4096;

/// Maximum nested recursion depth for sub-expressions (`[...]`, `{...}`, `select(...)`).
const MAX_JQ_DEPTH: usize = 64;

/// Maximum intermediate JSON values materialized by a single pipeline stage.
const MAX_JQ_VALUES: usize = 100_000;

/// Errors returned when parsing or evaluating a `--jq` filter expression.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JqError {
    #[error("invalid --jq expression: {0}")]
    Syntax(String),
    #[error("--jq expression exceeded safety limit: {0}")]
    LimitExceeded(String),
}

/// Evaluates a `--jq` expression against `input`, returning zero or more projected JSON values.
pub fn eval_jq(expr: &str, input: &Value) -> Result<Vec<Value>, JqError> {
    if expr.len() > MAX_JQ_EXPR_LEN {
        return Err(JqError::LimitExceeded(format!(
            "expression exceeds maximum length of {MAX_JQ_EXPR_LEN} bytes"
        )));
    }
    eval_jq_depth(expr, input, 0)
}

fn eval_jq_depth(expr: &str, input: &Value, depth: usize) -> Result<Vec<Value>, JqError> {
    if depth > MAX_JQ_DEPTH {
        return Err(JqError::LimitExceeded(format!(
            "nesting depth exceeds maximum of {MAX_JQ_DEPTH}"
        )));
    }
    let trimmed = expr.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Ok(vec![input.clone()]);
    }

    let stages = split_top_level(trimmed, '|')?;
    let mut current = vec![input.clone()];
    for stage in stages {
        let stage = stage.trim();
        if stage.is_empty() {
            return Err(JqError::Syntax("empty pipeline stage".to_owned()));
        }
        let mut next = Vec::new();
        for val in &current {
            let produced = eval_stage(stage, val, depth)?;
            if next.len().saturating_add(produced.len()) > MAX_JQ_VALUES {
                return Err(JqError::LimitExceeded(format!(
                    "result cardinality exceeds maximum of {MAX_JQ_VALUES} values"
                )));
            }
            next.extend(produced);
        }
        current = next;
    }
    Ok(current)
}

fn eval_stage(stage: &str, val: &Value, depth: usize) -> Result<Vec<Value>, JqError> {
    if stage == "." {
        return Ok(vec![val.clone()]);
    }
    if stage == "length" {
        let len = match val {
            Value::Null => 0,
            Value::Array(a) => a.len(),
            Value::Object(o) => o.len(),
            Value::String(s) => s.chars().count(),
            _ => {
                return Err(JqError::Syntax(
                    "length requires array, object, or string".to_owned(),
                ));
            }
        };
        return Ok(vec![Value::from(len)]);
    }
    if stage == "keys" {
        let keys: Vec<Value> = match val {
            Value::Object(map) => map.keys().cloned().map(Value::String).collect(),
            Value::Array(arr) => (0..arr.len()).map(Value::from).collect(),
            _ => return Err(JqError::Syntax("keys requires object or array".to_owned())),
        };
        return Ok(vec![Value::Array(keys)]);
    }
    if let Some(rest) = stage.strip_prefix("select")
        && let Some(inner) = strip_balanced_delimiters(rest, '(', ')')
    {
        return if eval_predicate(inner.trim(), val, depth + 1)? {
            Ok(vec![val.clone()])
        } else {
            Ok(Vec::new())
        };
    }
    if let Some(inner) = strip_balanced_delimiters(stage, '{', '}') {
        return eval_object_projection(inner, val, depth + 1).map(|v| vec![v]);
    }
    if let Some(inner) = strip_balanced_delimiters(stage, '[', ']') {
        let items = eval_jq_depth(inner, val, depth + 1)?;
        return Ok(vec![Value::Array(items)]);
    }
    if stage.starts_with('.') {
        return eval_path(stage, val);
    }

    Err(JqError::Syntax(format!("unsupported jq stage '{stage}'")))
}

fn eval_object_projection(inner: &str, val: &Value, depth: usize) -> Result<Value, JqError> {
    if depth > MAX_JQ_DEPTH {
        return Err(JqError::LimitExceeded(format!(
            "nesting depth exceeds maximum of {MAX_JQ_DEPTH}"
        )));
    }
    let entries = split_top_level(inner, ',')?;
    let mut map = Map::new();
    for entry in entries {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        if let Some((k_raw, v_expr)) = entry.split_once(':') {
            let key = strip_quotes(k_raw.trim()).to_owned();
            let projected = eval_jq_depth(v_expr.trim(), val, depth + 1)?;
            let value = projected.into_iter().next().unwrap_or(Value::Null);
            map.insert(key, value);
        } else {
            // Shorthand `{id, subject}` -> `{id: .id, subject: .subject}`
            let key = strip_quotes(entry).to_owned();
            let value = val.get(&key).cloned().unwrap_or(Value::Null);
            map.insert(key, value);
        }
    }
    Ok(Value::Object(map))
}

fn eval_predicate(pred: &str, val: &Value, depth: usize) -> Result<bool, JqError> {
    if depth > MAX_JQ_DEPTH {
        return Err(JqError::LimitExceeded(format!(
            "nesting depth exceeds maximum of {MAX_JQ_DEPTH}"
        )));
    }
    if let Some((lhs, rhs)) = pred.split_once("==") {
        let left = eval_jq_depth(lhs.trim(), val, depth + 1)?
            .into_iter()
            .next()
            .unwrap_or(Value::Null);
        let right = parse_literal(rhs.trim())?;
        return Ok(left == right);
    }
    if let Some((lhs, rhs)) = pred.split_once("!=") {
        let left = eval_jq_depth(lhs.trim(), val, depth + 1)?
            .into_iter()
            .next()
            .unwrap_or(Value::Null);
        let right = parse_literal(rhs.trim())?;
        return Ok(left != right);
    }
    if let Some((lhs, rhs_part)) = pred.split_once("| contains(")
        && let Some(needle_raw) = rhs_part.strip_suffix(')')
    {
        let left = eval_jq_depth(lhs.trim(), val, depth + 1)?
            .into_iter()
            .next()
            .unwrap_or(Value::Null);
        let needle = strip_quotes(needle_raw.trim());
        return Ok(left.as_str().is_some_and(|s| s.contains(needle)));
    }
    if let Some(needle_raw) = pred
        .strip_prefix("contains")
        .and_then(|rest| strip_balanced_delimiters(rest, '(', ')'))
    {
        let needle = strip_quotes(needle_raw.trim());
        return Ok(val.as_str().is_some_and(|s| s.contains(needle)));
    }

    // Truthiness check (`select(.unread)`).
    let res = eval_jq_depth(pred, val, depth + 1)?
        .into_iter()
        .next()
        .unwrap_or(Value::Null);
    Ok(!matches!(res, Value::Null | Value::Bool(false)))
}

fn parse_literal(raw: &str) -> Result<Value, JqError> {
    if raw == "true" {
        return Ok(Value::Bool(true));
    }
    if raw == "false" {
        return Ok(Value::Bool(false));
    }
    if raw == "null" {
        return Ok(Value::Null);
    }
    if let Some(s) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Ok(Value::String(s.to_owned()));
    }
    if let Some(s) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Ok(Value::String(s.to_owned()));
    }
    if let Ok(n) = raw.parse::<i64>() {
        return Ok(Value::from(n));
    }
    if let Ok(f) = raw.parse::<f64>()
        && let Some(num) = serde_json::Number::from_f64(f)
    {
        return Ok(Value::Number(num));
    }
    Err(JqError::Syntax(format!("invalid literal '{raw}'")))
}

fn eval_path(path: &str, root: &Value) -> Result<Vec<Value>, JqError> {
    let mut values = vec![root.clone()];
    let mut chars = path.chars().peekable();
    if chars.peek() == Some(&'.') {
        chars.next();
    }

    while let Some(&ch) = chars.peek() {
        match ch {
            '.' => {
                chars.next();
            }
            '[' => {
                chars.next();
                let mut inner = String::new();
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == ']' {
                        closed = true;
                        break;
                    }
                    inner.push(c);
                }
                if !closed {
                    return Err(JqError::Syntax("unclosed '[' in path".to_owned()));
                }
                let inner_trim = inner.trim();
                let mut next_vals = Vec::new();
                if inner_trim.is_empty() {
                    for v in values {
                        match v {
                            Value::Array(items) => {
                                if next_vals.len().saturating_add(items.len()) > MAX_JQ_VALUES {
                                    return Err(JqError::LimitExceeded(format!(
                                        "result cardinality exceeds maximum of {MAX_JQ_VALUES} values"
                                    )));
                                }
                                next_vals.extend(items);
                            }
                            Value::Object(map) => {
                                if next_vals.len().saturating_add(map.len()) > MAX_JQ_VALUES {
                                    return Err(JqError::LimitExceeded(format!(
                                        "result cardinality exceeds maximum of {MAX_JQ_VALUES} values"
                                    )));
                                }
                                next_vals.extend(map.into_values());
                            }
                            _ => {}
                        }
                    }
                } else if let Ok(idx) = inner_trim.parse::<usize>() {
                    for v in values {
                        let picked = v
                            .as_array()
                            .and_then(|a| a.get(idx))
                            .cloned()
                            .unwrap_or(Value::Null);
                        next_vals.push(picked);
                    }
                } else {
                    let key = strip_quotes(inner_trim);
                    for v in values {
                        next_vals.push(v.get(key).cloned().unwrap_or(Value::Null));
                    }
                }
                values = next_vals;
            }
            '?' => {
                chars.next();
            }
            _ => {
                let mut ident = String::new();
                while let Some(&c) = chars.peek() {
                    if c == '.' || c == '[' || c == '?' {
                        break;
                    }
                    ident.push(c);
                    chars.next();
                }
                let key = ident.trim();
                if key.is_empty() {
                    return Err(JqError::Syntax("empty field name in path".to_owned()));
                }
                values = values
                    .into_iter()
                    .map(|v| v.get(key).cloned().unwrap_or(Value::Null))
                    .collect();
            }
        }
    }

    Ok(values)
}

/// Returns the interior slice iff `input` starts with `open`, ends with `close`, and that
/// opening delimiter closes ONLY at the final character (respecting quoted strings).
fn strip_balanced_delimiters(input: &str, open: char, close: char) -> Option<&str> {
    if !input.starts_with(open) || !input.ends_with(close) {
        return None;
    }
    let mut depth = 0usize;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    let last_idx = input.len() - close.len_utf8();

    for (idx, ch) in input.char_indices() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => in_quote = Some(ch),
            c if c == open => depth += 1,
            c if c == close => {
                depth = depth.checked_sub(1)?;
                if depth == 0 && idx != last_idx {
                    return None;
                }
            }
            _ => {}
        }
    }

    (depth == 0 && in_quote.is_none()).then(|| &input[open.len_utf8()..last_idx])
}

fn split_top_level(input: &str, delim: char) -> Result<Vec<&str>, JqError> {
    let mut parts = Vec::new();
    let mut depth_paren = 0usize;
    let mut depth_bracket = 0usize;
    let mut depth_brace = 0usize;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    let mut start = 0usize;

    for (idx, ch) in input.char_indices() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => in_quote = Some(ch),
            '(' => depth_paren += 1,
            ')' => {
                depth_paren = depth_paren
                    .checked_sub(1)
                    .ok_or_else(|| JqError::Syntax("unmatched ')'".to_owned()))?;
            }
            '[' => depth_bracket += 1,
            ']' => {
                depth_bracket = depth_bracket
                    .checked_sub(1)
                    .ok_or_else(|| JqError::Syntax("unmatched ']'".to_owned()))?;
            }
            '{' => depth_brace += 1,
            '}' => {
                depth_brace = depth_brace
                    .checked_sub(1)
                    .ok_or_else(|| JqError::Syntax("unmatched '}'".to_owned()))?;
            }
            c if c == delim && depth_paren == 0 && depth_bracket == 0 && depth_brace == 0 => {
                parts.push(&input[start..idx]);
                start = idx + ch.len_utf8();
            }
            _ => {}
        }
    }

    if in_quote.is_some() || depth_paren != 0 || depth_bracket != 0 || depth_brace != 0 {
        return Err(JqError::Syntax("unclosed delimiter or string".to_owned()));
    }
    parts.push(&input[start..]);
    Ok(parts)
}

fn strip_quotes(raw: &str) -> &str {
    raw.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(raw)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn evaluates_paths_pipes_select_and_object_projection() {
        let data = json!({
            "items": [
                {"id": "msg_1", "subject": "Invoice", "unread": true},
                {"id": "msg_2", "subject": "Hello", "unread": false}
            ]
        });

        assert_eq!(eval_jq(".items | length", &data).unwrap(), vec![json!(2)]);
        assert_eq!(
            eval_jq(".items[0].subject", &data).unwrap(),
            vec![json!("Invoice")]
        );
        assert_eq!(
            eval_jq(
                ".items[] | select(.unread == true) | {id: .id, subject: .subject}",
                &data
            )
            .unwrap(),
            vec![json!({"id": "msg_1", "subject": "Invoice"})]
        );
        assert_eq!(
            eval_jq("[.items[].id]", &data).unwrap(),
            vec![json!(["msg_1", "msg_2"])]
        );
        // Piped array constructor followed by another stage works cleanly.
        assert_eq!(
            eval_jq("[.items[].id] | length", &data).unwrap(),
            vec![json!(2)]
        );
    }

    #[test]
    fn rejects_deep_nesting_and_malformed_expressions_without_panicking() {
        let data = json!({"a": 1});
        let deep_brackets = format!("{}.{}", "[".repeat(120), "]".repeat(120));
        let err = eval_jq(&deep_brackets, &data).unwrap_err();
        assert!(matches!(err, JqError::LimitExceeded(_)));

        let deep_select = format!("{}true{}", "select(".repeat(120), ")".repeat(120));
        let err = eval_jq(&deep_select, &data).unwrap_err();
        assert!(matches!(err, JqError::LimitExceeded(_)));

        let oversized = ".".repeat(MAX_JQ_EXPR_LEN + 10);
        assert!(matches!(
            eval_jq(&oversized, &data),
            Err(JqError::LimitExceeded(_))
        ));
        assert!(eval_jq("[.a] + [.a]", &data).is_err());
        assert!(eval_jq(".items[unclosed", &data).is_err());
    }
}
