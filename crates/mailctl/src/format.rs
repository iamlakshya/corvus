//! Output formatters for `mailctl`: pretty JSON, clean pure-Rust YAML, and aligned ASCII tables.

use std::fmt::Write as _;

use clap::ValueEnum;
use serde_json::Value;

/// Supported CLI output formats (`--output json|table|yaml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum OutputFormat {
    #[default]
    Json,
    Table,
    Yaml,
}

/// Renders one or more JSON values (from optional `--jq` projection) into the selected format.
pub fn render_values(values: &[Value], format: OutputFormat) -> Result<String, serde_json::Error> {
    if values.len() == 1 {
        return render_value(&values[0], format);
    }
    let mut out = String::new();
    for (idx, val) in values.iter().enumerate() {
        if idx > 0 && format == OutputFormat::Yaml {
            out.push_str("---\n");
        }
        out.push_str(&render_value(val, format)?);
    }
    Ok(out)
}

/// Renders a single [`Value`] as pretty JSON, YAML, or an ASCII table.
pub fn render_value(value: &Value, format: OutputFormat) -> Result<String, serde_json::Error> {
    match format {
        OutputFormat::Json => {
            let mut s = serde_json::to_string_pretty(value)?;
            s.push('\n');
            Ok(s)
        }
        OutputFormat::Yaml => {
            let mut out = String::new();
            write_yaml(&mut out, value, 0);
            if !out.ends_with('\n') {
                out.push('\n');
            }
            Ok(out)
        }
        OutputFormat::Table => Ok(render_table(value)),
    }
}

fn write_yaml(out: &mut String, val: &Value, indent: usize) {
    let pad = " ".repeat(indent);
    match val {
        Value::Null => out.push_str("null\n"),
        Value::Bool(b) => {
            let _ = writeln!(out, "{b}");
        }
        Value::Number(n) => {
            let _ = writeln!(out, "{n}");
        }
        Value::String(s) => {
            if needs_yaml_quotes(s) {
                let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
                let _ = writeln!(out, "\"{escaped}\"");
            } else {
                let _ = writeln!(out, "{s}");
            }
        }
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]\n");
                return;
            }
            for item in items {
                match item {
                    Value::Object(_) | Value::Array(_) => {
                        let _ = writeln!(out, "{pad}-");
                        write_yaml(out, item, indent + 2);
                    }
                    _ => {
                        let _ = write!(out, "{pad}- ");
                        write_yaml(out, item, indent + 2);
                    }
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}\n");
                return;
            }
            for (k, v) in map {
                match v {
                    Value::Object(m) if !m.is_empty() => {
                        let _ = writeln!(out, "{pad}{k}:");
                        write_yaml(out, v, indent + 2);
                    }
                    Value::Array(a) if !a.is_empty() => {
                        let _ = writeln!(out, "{pad}{k}:");
                        write_yaml(out, v, indent + 2);
                    }
                    _ => {
                        let _ = write!(out, "{pad}{k}: ");
                        write_yaml(out, v, indent + 2);
                    }
                }
            }
        }
    }
}

fn needs_yaml_quotes(s: &str) -> bool {
    s.is_empty()
        || matches!(s, "true" | "false" | "null" | "~")
        || s.contains([':', '\n', '#', '"', '\'', '{', '}', '[', ']'])
        || s.starts_with([' ', '-', '?'])
        || s.ends_with(' ')
}

fn render_table(value: &Value) -> String {
    match value {
        Value::Array(items) => render_array_table(items),
        Value::Object(map) => {
            // Unwrap paginated responses `{ "items": [...] }` cleanly for tabular views.
            if let Some(Value::Array(items)) = map.get("items") {
                return render_array_table(items);
            }
            let rows: Vec<Vec<String>> = map
                .iter()
                .map(|(k, v)| vec![k.clone(), summarize_cell(v)])
                .collect();
            format_grid(&["KEY".to_owned(), "VALUE".to_owned()], &rows)
        }
        other => format!("{}\n", summarize_cell(other)),
    }
}

fn render_array_table(items: &[Value]) -> String {
    if items.is_empty() {
        return "(empty)\n".to_owned();
    }
    let Some(first_obj) = items.first().and_then(Value::as_object) else {
        let rows: Vec<Vec<String>> = items.iter().map(|v| vec![summarize_cell(v)]).collect();
        return format_grid(&["VALUE".to_owned()], &rows);
    };
    let headers: Vec<String> = first_obj.keys().take(6).cloned().collect();
    let rows: Vec<Vec<String>> = items
        .iter()
        .map(|item| {
            headers
                .iter()
                .map(|h| item.get(h).map_or_else(String::new, summarize_cell))
                .collect()
        })
        .collect();
    let upper_headers: Vec<String> = headers.iter().map(|h| h.to_ascii_uppercase()).collect();
    format_grid(&upper_headers, &rows)
}

fn summarize_cell(val: &Value) -> String {
    match val {
        Value::Null => "-".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => truncate_cell(s, 64),
        Value::Array(a) => format!("[{} items]", a.len()),
        Value::Object(m) => format!("{{{} keys}}", m.len()),
    }
}

fn truncate_cell(s: &str, max_chars: usize) -> String {
    let single = s.replace(['\r', '\n'], " ");
    let mut chars = single.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{prefix}...")
    } else {
        prefix
    }
}

fn format_grid(headers: &[String], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(String::len).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                *w = (*w).max(cell.len());
            }
        }
    }

    let mut out = String::new();
    write_row(&mut out, headers, &widths);
    let sep: Vec<String> = widths.iter().map(|&w| "-".repeat(w)).collect();
    write_row(&mut out, &sep, &widths);
    for row in rows {
        write_row(&mut out, row, &widths);
    }
    out
}

fn write_row(out: &mut String, cols: &[String], widths: &[usize]) {
    for (i, col) in cols.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        let w = widths.get(i).copied().unwrap_or(0);
        let _ = write!(out, "{col:<w$}");
    }
    out.push('\n');
}
