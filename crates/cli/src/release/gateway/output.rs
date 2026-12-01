use super::{Failure, Phase};
use alibi_core::utils::javascript::trim;
use serde_json::{Map, Value};

pub(super) fn decode(
    phase: Phase,
    ids: &[&str],
    raw: &Value,
) -> Result<Map<String, Value>, Failure> {
    let content = member(raw, "content")?;
    let parts = content
        .as_array()
        .ok_or_else(|| Failure::type_error("content.filter is not a function".into()))?;
    let text = parts
        .iter()
        .filter(|part| part.get("type").and_then(Value::as_str) == Some("text"))
        .filter_map(|part| part.get("text").and_then(Value::as_str))
        .collect::<String>();
    let usage = member(raw, "usage")?;
    let input = member(usage, "inputTokens")?;
    let output = member(usage, "outputTokens")?;
    let usage = input
        .get("total")
        .and_then(Value::as_f64)
        .zip(output.get("total").and_then(Value::as_f64))
        .map_or_else(
            || "unknown".to_owned(),
            |(input, output)| (input + output).to_string(),
        );
    let reason = member(raw, "finishReason")?
        .get("unified")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let invalid = |detail: &str| {
        format!(
            "AI generation {} did not match its schema ({}, {usage} tokens, finish reason: {reason}): {detail}",
            phase.name(),
            phase.model(),
        )
    };
    let mut value: Value =
        serde_json::from_str(&text).map_err(|_| invalid("output was not valid JSON"))?;
    let mut issues = Issues::default();
    if let Some(root) = issues.object(Some(&mut value), "") {
        let field = phase.field();
        if matches!(phase, Phase::Changeset) {
            if let Some(Value::String(description)) = root.get_mut(field) {
                *description = trim(description).to_owned();
                for code in crate::release::changeset::description_issues(description) {
                    issues.push(field, code);
                }
            } else {
                issues.push(field, "invalid_type");
            }
        } else if let Some(rows) = issues.object(root.get_mut(field), field) {
            for id in ids {
                let path = format!("{field}.{id}");
                if let Some(row) = issues.object(rows.get_mut(*id), &path) {
                    validate_row(&mut issues, phase, row, &path);
                }
            }
            issues.check_keys(rows, ids, field);
        }
        issues.check_keys(root, &[field], "");
    }
    if issues.count > 0 {
        return Err(invalid(&issues.description()).into());
    }
    let Value::Object(mut root) = value else {
        unreachable!("output was validated")
    };
    if matches!(phase, Phase::Changeset) {
        println!("AI generation: {} ({usage} tokens)", phase.model());
        return Ok(root);
    }
    let Some(Value::Object(rows)) = root.remove(phase.field()) else {
        unreachable!("output was validated")
    };
    println!("AI generation: {} ({usage} tokens)", phase.model());
    Ok(rows)
}

fn member<'a>(parent: &'a Value, key: &str) -> Result<&'a Value, Failure> {
    parent
        .get(key)
        .filter(|value| !value.is_null())
        .ok_or_else(|| {
            let received = if parent.get(key).is_some() {
                "null"
            } else {
                "undefined"
            };
            let property = match key {
                "usage" => "inputTokens",
                "content" => "filter",
                "finishReason" => "unified",
                _ => "total",
            };
            Failure::type_error(format!(
                "Cannot read properties of {received} (reading '{property}')"
            ))
        })
}

fn validate_row(issues: &mut Issues, phase: Phase, row: &mut Map<String, Value>, path: &str) {
    if phase.is_review() {
        if !row.get("approved").is_some_and(Value::is_boolean) {
            issues.push(&format!("{path}.approved"), "invalid_type");
        }
        let issue = match row.get_mut("feedback") {
            Some(Value::Null) => None,
            Some(Value::String(text)) => {
                *text = trim(text).to_owned();
                match text.chars().count() {
                    0 => Some("too_small"),
                    1..=500 => None,
                    _ => Some("too_big"),
                }
            }
            _ => Some("invalid_type"),
        };
        if let Some(issue) = issue {
            issues.push(&format!("{path}.feedback"), issue);
        }
        issues.check_keys(row, &["approved", "feedback"], path);
    } else {
        if !row.get("title").is_some_and(Value::is_string) {
            issues.push(&format!("{path}.title"), "invalid_type");
        }
        if !matches!(row.get("migration"), Some(Value::Null | Value::String(_))) {
            issues.push(&format!("{path}.migration"), "invalid_type");
        }
        issues.check_keys(row, &["title", "migration"], path);
    }
}

#[derive(Default)]
struct Issues {
    described: Vec<String>,
    count: usize,
}

impl Issues {
    const MAX_REPORTED: usize = 10;

    fn object<'a>(
        &mut self,
        value: Option<&'a mut Value>,
        path: &str,
    ) -> Option<&'a mut Map<String, Value>> {
        let object = value.and_then(Value::as_object_mut);
        if object.is_none() {
            self.push(path, "invalid_type");
        }
        object
    }

    fn check_keys(&mut self, value: &Map<String, Value>, keys: &[&str], path: &str) {
        if value.keys().any(|key| !keys.contains(&key.as_str())) {
            self.push(path, "unrecognized_keys");
        }
    }

    fn push(&mut self, path: &str, code: &str) {
        self.count += 1;
        if self.described.len() < Self::MAX_REPORTED {
            let path = if path.is_empty() { "(root)" } else { path };
            self.described.push(format!("{path}: {code}"));
        }
    }

    fn description(mut self) -> String {
        if self.count > self.described.len() {
            self.described
                .push(format!("{} more", self.count - self.described.len()));
        }
        self.described.join("; ")
    }
}
