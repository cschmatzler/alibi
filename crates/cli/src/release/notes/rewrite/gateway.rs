use serde_json::{Map, Value, json};
use std::time::Duration;

const DEFAULT_URL: &str = "https://ai-gateway.vercel.sh/v4/ai";
const MAX_TOKENS: u32 = 32_000;
const DEADLINE: Duration = Duration::from_secs(120);
const USER_AGENT: &str = concat!("alibi/", env!("CARGO_PKG_VERSION"));

#[derive(Clone, Copy)]
pub(super) enum Phase {
    Write,
    Review,
    Repair,
    ReviewRepair,
}

impl Phase {
    fn name(self) -> &'static str {
        match self {
            Self::Write => "release_note_rewrites",
            Self::Review => "release_note_reviews",
            Self::Repair => "release_note_repairs",
            Self::ReviewRepair => "release_note_repair_reviews",
        }
    }

    fn instructions(self) -> String {
        let step = match self {
            Self::Write => include_str!("prompts/rewrite.prompt.md"),
            Self::Repair => include_str!("prompts/repair.prompt.md"),
            Self::Review | Self::ReviewRepair => include_str!("prompts/review.prompt.md"),
        };
        format!("{step}\n{}", include_str!("prompts/entry.prompt.md"))
    }

    fn description(self) -> &'static str {
        match self {
            Self::Write => "User-focused release-note titles and migration instructions",
            Self::Repair => "Release-note rewrites corrected from reviewer feedback",
            Self::Review | Self::ReviewRepair => "Factual and actionable release-note review",
        }
    }

    fn is_review(self) -> bool {
        matches!(self, Self::Review | Self::ReviewRepair)
    }

    fn model(self) -> &'static str {
        if self.is_review() {
            "openai/gpt-6.1-sol"
        } else {
            "anthropic/claude-sonnet-5.5"
        }
    }

    fn field(self) -> &'static str {
        if self.is_review() {
            "reviews"
        } else {
            "rewrites"
        }
    }
}

pub(super) struct Gateway {
    client: reqwest::Client,
    endpoint: String,
    key: String,
    auth_method: &'static str,
}

impl Gateway {
    pub(super) fn from_environment() -> Result<Self, String> {
        let (key, auth_method) = crate::release::environment("AI_GATEWAY_API_KEY")
            .map(|key| (key, "api-key"))
            .or_else(|| crate::release::environment("VERCEL_OIDC_TOKEN").map(|key| (key, "oidc")))
            .ok_or_else(|| {
                "AI Gateway credentials are required. Set AI_GATEWAY_API_KEY or VERCEL_OIDC_TOKEN."
                    .to_owned()
            })?;
        let base = crate::release::environment("AI_GATEWAY_BASE_URL")
            .unwrap_or_else(|| DEFAULT_URL.into());
        let endpoint = format!("{}/language-model", base.trim_end_matches('/'));
        let client = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .build()
            .map_err(|error| error.to_string())?;
        Ok(Self {
            client,
            endpoint,
            key,
            auth_method,
        })
    }

    pub(super) async fn generate(
        &self,
        phase: Phase,
        prompt: String,
        ids: &[&str],
    ) -> Result<Map<String, Value>, String> {
        let body = json!({
            "maxOutputTokens": MAX_TOKENS,
            "temperature": 0,
            "toolChoice": { "type": "auto" },
            "responseFormat": {
                "type": "json", "schema": schema(phase, ids),
                "name": phase.name(), "description": phase.description(),
            },
            "prompt": [
                { "role": "system", "content": phase.instructions() },
                { "role": "user", "content": [{ "type": "text", "text": prompt }] },
            ],
            "headers": { "user-agent": USER_AGENT },
        });
        let raw = tokio::time::timeout(DEADLINE, self.request(phase, &body))
            .await
            .map_err(|_| format!("AI generation {} timed out", phase.name()))??;
        decode_output(phase, ids, &raw)
    }

    async fn request(&self, phase: Phase, body: &Value) -> Result<Value, String> {
        let mut retries = 0;
        loop {
            let response = self
                .client
                .post(&self.endpoint)
                .bearer_auth(&self.key)
                .header("ai-gateway-protocol-version", "0.0.1")
                .header("ai-gateway-auth-method", self.auth_method)
                .header("ai-language-model-specification-version", "4")
                .header("ai-language-model-id", phase.model())
                .header("ai-language-model-streaming", "false")
                .json(body)
                .send()
                .await
                .map_err(|error| format!("AI generation {} failed: {error}", phase.name()))?;
            let status = response.status();
            if status.is_success() {
                return response.json().await.map_err(|error| error.to_string());
            }
            if retries < 2 && (status.is_server_error() || matches!(status.as_u16(), 408 | 429)) {
                let delay = response
                    .headers()
                    .get("retry-after")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.parse::<u64>().ok())
                    .map_or_else(|| Duration::from_secs(2 << retries), Duration::from_secs);
                tokio::time::sleep(delay).await;
                retries += 1;
                continue;
            }
            let payload: Value = response.json().await.unwrap_or_default();
            let message = payload.pointer("/error/message").and_then(Value::as_str);
            return Err(
                message.map_or_else(|| format!("AI Gateway returned {status}"), str::to_owned)
            );
        }
    }
}

fn strict_object(properties: Map<String, Value>) -> Map<String, Value> {
    let keys = properties.keys().cloned().map(Value::String).collect();
    Map::from_iter([
        ("type".into(), "object".into()),
        ("properties".into(), Value::Object(properties)),
        ("required".into(), Value::Array(keys)),
        ("additionalProperties".into(), false.into()),
    ])
}

fn schema(phase: Phase, ids: &[&str]) -> Value {
    let fields = if phase.is_review() {
        Map::from_iter([
            (
                "approved".into(),
                json!({"type":"boolean","description":"Whether the rewrite is ready to publish"}),
            ),
            (
                "feedback".into(),
                json!({ "description": "A specific correction for rejected copy, otherwise null", "anyOf":[{ "type":"string","minLength":1,"maxLength":500 },{"type":"null"}] }),
            ),
        ])
    } else {
        Map::from_iter([
            (
                "title".into(),
                json!({"type":"string","description":"A single-line, user-focused release-note title of at most 300 characters"}),
            ),
            (
                "migration".into(),
                json!({"description":"A single-line action users must take, of at most 500 characters, otherwise null","type":["string","null"]}),
            ),
        ])
    };
    let entry = Value::Object(strict_object(fields));
    let keyed = strict_object(
        ids.iter()
            .map(|id| ((*id).to_owned(), entry.clone()))
            .collect(),
    );
    let mut output = Map::from_iter([(
        "$schema".into(),
        "http://json-schema.org/draft-07/schema#".into(),
    )]);
    output.extend(strict_object(Map::from_iter([(
        phase.field().into(),
        Value::Object(keyed),
    )])));
    Value::Object(output)
}

fn decode_output(phase: Phase, ids: &[&str], raw: &Value) -> Result<Map<String, Value>, String> {
    let text = raw
        .get("content")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|part| part.get("type").and_then(Value::as_str) == Some("text"))
        .filter_map(|part| part.get("text").and_then(Value::as_str))
        .collect::<String>();
    if text.is_empty() {
        return Err(format!(
            "AI generation {} returned no structured output",
            phase.name()
        ));
    }
    let tokens = |path| raw.pointer(path).and_then(Value::as_u64);
    let usage = tokens("/usage/inputTokens/total")
        .zip(tokens("/usage/outputTokens/total"))
        .and_then(|(input, output)| input.checked_add(output))
        .map_or_else(|| "unknown".to_owned(), |usage| usage.to_string());
    let reason = raw
        .pointer("/finishReason/unified")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let invalid = |detail| {
        format!(
            "AI generation {} did not match its schema ({}, {usage} tokens, finish reason: {reason}): {detail}",
            phase.name(),
            phase.model()
        )
    };
    let mut output: Map<String, Value> = serde_json::from_str(&text).map_err(|error| {
        invalid(if error.is_data() {
            "schema validation failed"
        } else {
            "output was not valid JSON"
        })
    })?;
    if output.len() != 1 {
        return Err(invalid("schema validation failed"));
    }
    let Some(Value::Object(mut rows)) = output.remove(phase.field()) else {
        return Err(invalid("schema validation failed"));
    };
    if rows.len() != ids.len()
        || ids
            .iter()
            .any(|id| !rows.get(*id).is_some_and(|row| valid_row(phase, row)))
    {
        return Err(invalid("schema validation failed"));
    }
    if phase.is_review() {
        for fields in rows.values_mut().filter_map(Value::as_object_mut) {
            if let Some(Value::String(feedback)) = fields.get_mut("feedback") {
                *feedback = super::super::markdown::trim(feedback).to_owned();
            }
        }
    }
    println!("AI generation: {} ({usage} tokens)", phase.model());
    Ok(rows)
}

fn valid_row(phase: Phase, value: &Value) -> bool {
    let Some(row) = value.as_object() else {
        return false;
    };
    if row.len() != 2 {
        return false;
    }
    if phase.is_review() {
        row.get("approved").is_some_and(Value::is_boolean)
            && match row.get("feedback") {
                Some(Value::Null) => true,
                Some(Value::String(text)) => {
                    (1..=500).contains(&super::super::markdown::trim(text).chars().count())
                }
                _ => false,
            }
    } else {
        row.get("title").is_some_and(Value::is_string)
            && matches!(row.get("migration"), Some(Value::Null | Value::String(_)))
    }
}
