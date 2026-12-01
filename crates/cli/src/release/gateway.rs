mod failure;
mod oidc;
mod output;

pub(super) use failure::Failure;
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
    Changeset,
}

impl Phase {
    fn name(self) -> &'static str {
        match self {
            Self::Write => "release_note_rewrites",
            Self::Review => "release_note_reviews",
            Self::Repair => "release_note_repairs",
            Self::ReviewRepair => "release_note_repair_reviews",
            Self::Changeset => "changeset_description",
        }
    }

    fn instructions(self) -> String {
        let step = match self {
            Self::Changeset => return include_str!("gateway/prompts/changeset.prompt.md").into(),
            Self::Write => include_str!("gateway/prompts/rewrite.prompt.md"),
            Self::Repair => include_str!("gateway/prompts/repair.prompt.md"),
            Self::Review | Self::ReviewRepair => {
                include_str!("gateway/prompts/review.prompt.md")
            }
        };
        format!(
            "{step}\n{}",
            include_str!("gateway/prompts/entry.prompt.md")
        )
    }

    fn description(self) -> &'static str {
        match self {
            Self::Changeset => "A user-focused changeset description",
            Self::Write => "User-focused release-note titles and migration instructions",
            Self::Repair => "Release-note rewrites corrected from reviewer feedback",
            Self::Review | Self::ReviewRepair => "Factual and actionable release-note review",
        }
    }

    fn is_review(self) -> bool {
        matches!(self, Self::Review | Self::ReviewRepair)
    }

    fn model(self) -> &'static str {
        match self {
            Self::Changeset => "anthropic/claude-haiku-5.5",
            Self::Review | Self::ReviewRepair => "openai/gpt-6.1-sol",
            Self::Repair | Self::Write => "anthropic/claude-sonnet-5.5",
        }
    }

    fn field(self) -> &'static str {
        match self {
            Self::Changeset => "description",
            Self::Review | Self::ReviewRepair => "reviews",
            Self::Repair | Self::Write => "rewrites",
        }
    }

    fn max_tokens(self) -> u32 {
        match self {
            Self::Changeset => 1_200,
            _ => MAX_TOKENS,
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
    pub(super) async fn from_environment() -> Result<Self, Failure> {
        let base = crate::release::environment("AI_GATEWAY_BASE_URL")
            .unwrap_or_else(|| DEFAULT_URL.into());
        let endpoint = format!("{}/language-model", base.trim_end_matches('/'));
        let client = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .build()
            .map_err(|error| error.to_string())?;
        let (key, auth_method) =
            if let Some(key) = crate::release::environment("AI_GATEWAY_API_KEY") {
                (key, "api-key")
            } else {
                let credential_client = reqwest::Client::builder()
                    .user_agent(USER_AGENT)
                    .redirect(reqwest::redirect::Policy::custom(|redirect| {
                        if redirect.previous().len() >= 10 {
                            redirect.error("Vercel authentication redirect limit exceeded")
                        } else if redirect
                            .previous()
                            .first()
                            .is_some_and(|origin| origin.origin() != redirect.url().origin())
                        {
                            redirect.stop()
                        } else {
                            redirect.follow()
                        }
                    }))
                    .build()
                    .map_err(|error| error.to_string())?;
                let key = tokio::time::timeout(DEADLINE, oidc::token(&credential_client))
                    .await
                    .ok()
                    .flatten()
                    .ok_or_else(Failure::unauthenticated)?;
                (key, "oidc")
            };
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
    ) -> Result<Map<String, Value>, Failure> {
        let body = json!({
            "maxOutputTokens": phase.max_tokens(),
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
        output::decode(phase, ids, &raw)
    }

    pub(super) async fn changeset(&self, prompt: String) -> Result<String, Failure> {
        let mut result = self.generate(Phase::Changeset, prompt, &[]).await?;
        let Some(Value::String(description)) = result.remove(Phase::Changeset.field()) else {
            return Err(Failure::from(
                "Missing generated changeset description".to_owned(),
            ));
        };
        Ok(description)
    }

    async fn request(&self, phase: Phase, body: &Value) -> Result<Value, Failure> {
        for attempt in 1..=3 {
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
                .await;
            let (failure, headers) = match response {
                Ok(response) => {
                    let status = response.status();
                    let headers = response.headers().clone();
                    let payload = response.json().await;
                    if status.is_success()
                        && let Ok(payload) = payload
                    {
                        return Ok(payload);
                    }
                    (Failure::http(status, &payload.unwrap_or_default()), headers)
                }
                Err(_) => (
                    Failure::invalid_response(true),
                    reqwest::header::HeaderMap::new(),
                ),
            };
            let Some(delay) = failure.retry_delay(attempt, &headers) else {
                return Err(failure.final_attempt(attempt));
            };
            tokio::time::sleep(delay).await;
        }
        unreachable!("the final attempt returns a result")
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
    if matches!(phase, Phase::Changeset) {
        return json!({
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "properties": { "description": {
                "type": "string", "minLength": 1, "maxLength": 2000,
                "description": "A user-focused changeset description of at most 200 words",
            } },
            "required": ["description"], "additionalProperties": false,
        });
    }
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
