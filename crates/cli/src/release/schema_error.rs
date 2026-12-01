use serde_json::{Map, Value};

pub(super) fn invalid_type(expected: &str, value: Option<&Value>) -> String {
    let received = match value {
        None => "undefined",
        Some(Value::Null) => "null",
        Some(Value::Bool(_)) => "boolean",
        Some(Value::Number(_)) => "number",
        Some(Value::String(_)) => "string",
        Some(Value::Array(_)) => "array",
        Some(Value::Object(_)) => "object",
    };
    format!("Invalid input: expected {expected}, received {received}")
}

#[derive(Default)]
pub(super) struct Path {
    depth: usize,
    display: String,
}

impl Path {
    pub(super) fn field(&self, name: &str) -> Self {
        let display = if name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
        {
            let separator = if self.depth == 0 { "" } else { "." };
            format!("{}{separator}{name}", self.display)
        } else {
            format!("{}[{}]", self.display, Value::String(name.into()))
        };
        Self {
            depth: self.depth + 1,
            display,
        }
    }

    pub(super) fn index(&self, index: usize) -> Self {
        Self {
            depth: self.depth + 1,
            display: format!("{}[{index}]", self.display),
        }
    }
}

#[derive(Default)]
pub(super) struct Issues(Vec<(usize, String)>);

impl Issues {
    pub(super) fn push(&mut self, path: &Path, message: impl AsRef<str>) {
        let message = message.as_ref();
        let line = if path.depth == 0 {
            format!("✖ {message}")
        } else {
            format!("✖ {message}\n  → at {}", path.display)
        };
        self.0.push((path.depth, line));
    }

    pub(super) fn object<'a>(
        &mut self,
        path: &Path,
        value: Option<&'a Value>,
        fields: &[&str],
    ) -> Option<&'a Map<String, Value>> {
        let Some(object) = value.and_then(Value::as_object) else {
            self.push(path, invalid_type("object", value));
            return None;
        };
        let names = object_keys(object)
            .into_iter()
            .filter(|name| !fields.contains(name))
            .map(|name| format!("\"{name}\""))
            .collect::<Vec<_>>();
        if !names.is_empty() {
            let label = if names.len() == 1 { "key" } else { "keys" };
            self.push(path, format!("Unrecognized {label}: {}", names.join(", ")));
        }
        Some(object)
    }

    pub(super) fn string<'a>(&mut self, path: &Path, value: Option<&'a Value>) -> Option<&'a str> {
        let text = value.and_then(Value::as_str);
        if text.is_none() {
            self.push(path, invalid_type("string", value));
        }
        text
    }

    pub(super) fn finish(mut self) -> Result<(), String> {
        if self.0.is_empty() {
            return Ok(());
        }
        self.0.sort_by_key(|(depth, _)| *depth);
        let lines: Vec<_> = self.0.into_iter().map(|(_, line)| line).collect();
        Err(lines.join("\n"))
    }
}

pub(super) fn object_keys(object: &Map<String, Value>) -> Vec<&str> {
    let mut keys: Vec<_> = object.keys().map(String::as_str).collect();
    keys.sort_by_cached_key(|key| alibi_core::utils::json::array_index(key).unwrap_or(u32::MAX));
    keys
}
