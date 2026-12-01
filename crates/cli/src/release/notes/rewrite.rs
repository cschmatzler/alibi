mod context;

use super::approve_rewrite;
use super::input::{Rewrite, Rewrites};
use crate::release::gateway::{Failure, Gateway, Phase};
use context::{Context, Entry};
use indexmap::IndexMap;
use serde::Serialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

const DEFAULT_FALLBACK: &str = "The rewrite was not approved by review.";
const INVALID_COPY_FALLBACK: &str = "The rewrite did not pass deterministic copy validation.";

type Batch<'a> = IndexMap<&'a str, &'a Entry>;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Fallback<'a> {
    title: &'a str,
    pr_number: Option<u64>,
    reason: String,
}

pub(in crate::release) fn run(context_path: &Path, output: &Path) -> Result<(), String> {
    let workspace = std::env::var_os("GITHUB_WORKSPACE")
        .filter(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from("."), PathBuf::from);
    let context = context::read(&workspace.join(context_path), context_path)?;
    let batches = context::batches(&context)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    let (rewrites, fallbacks) = runtime
        .block_on(async { rewrite(&context, batches, &Gateway::from_environment()?).await })?;
    if !fallbacks.is_empty() {
        let count = fallbacks.len();
        let suffix = if count == 1 { "entry" } else { "entries" };
        eprintln!("Using deterministic copy for {count} release-note {suffix}");
    }
    let contents = serde_json::to_string_pretty(&Rewrites { rewrites }).map_err(encode_error)?;
    std::fs::write(workspace.join(output), contents).map_err(|error| error.to_string())?;
    println!("Wrote AI release-note rewrites to {}", output.display());
    let fallbacks = serde_json::to_string(&fallbacks).map_err(encode_error)?;
    crate::release::history::set_output(&workspace, "fallbacks", &fallbacks)
}

#[derive(Default)]
struct Decisions<'a> {
    accepted: IndexMap<&'a str, Rewrite>,
    fallbacks: IndexMap<&'a str, String>,
}

async fn rewrite<'a>(
    context: &'a Context,
    batches: Vec<Batch<'a>>,
    gateway: &Gateway,
) -> Result<(Vec<Rewrite>, Vec<Fallback<'a>>), String> {
    let mut decisions = Decisions::default();
    for batch in batches {
        let ids: Vec<_> = batch.keys().copied().collect();
        let prompt = serde_json::to_string_pretty(&batch).map_err(encode_error)?;
        let initial_rewrites = generate_rewrites(gateway, Phase::Write, prompt, &ids).await?;
        let reviews = review(gateway, Phase::Review, &batch, &initial_rewrites, &ids).await?;
        let feedback = decisions.apply(&batch, initial_rewrites, &reviews)?;
        if !feedback.is_empty() {
            let ids: Vec<_> = feedback.keys().copied().collect();
            if let Err(error) = repair(gateway, &batch, &feedback, &mut decisions).await {
                eprintln!(
                    "AI release-note repair failed; using deterministic copy for {}: {error}",
                    ids.join(", ")
                );
            }
        }
    }
    let mut rewrites = Vec::new();
    let mut fallbacks = Vec::new();
    for (id, entry) in context {
        if let Some(rewrite) = decisions.accepted.shift_remove(id.as_str()) {
            rewrites.push(rewrite);
        } else {
            fallbacks.push(Fallback {
                title: &entry.title,
                pr_number: entry.pr_number,
                reason: decisions
                    .fallbacks
                    .shift_remove(id.as_str())
                    .unwrap_or_else(|| DEFAULT_FALLBACK.into()),
            });
        }
    }
    Ok((rewrites, fallbacks))
}

/// The feedback for rewrites which should go through the repair pass.
struct Repair {
    rewrite: Rewrite,
    message: String,
}

impl<'a> Decisions<'a> {
    fn apply(
        &mut self,
        batch: &Batch<'a>,
        rewrites: Vec<Rewrite>,
        reviews: &serde_json::Map<String, Value>,
    ) -> Result<IndexMap<&'a str, Repair>, String> {
        let mut feedback = IndexMap::new();
        for (id, mut rewrite) in batch.keys().copied().zip(rewrites) {
            let entry = batch
                .get(id)
                .ok_or_else(|| format!("Release rewrite context {id} is missing"))?;
            let review = reviews
                .get(id)
                .ok_or_else(|| format!("AI result for {id} is missing"))?;
            let approved = review.get("approved").and_then(Value::as_bool) == Some(true);
            let reviewer = review.get("feedback").and_then(Value::as_str);
            match approve_rewrite(
                &rewrite,
                entry.change_type,
                entry.changeset_description.as_deref(),
            ) {
                Ok(copy) if approved && reviewer.is_none() => {
                    rewrite.title = copy.title;
                    rewrite.migration = copy.migration;
                    _ = self.accepted.insert(id, rewrite);
                    _ = self.fallbacks.shift_remove(id);
                }
                copy => {
                    let validation = copy.err();
                    if let Some(error) = &validation {
                        eprintln!("{error}");
                    }
                    if let Some(message) = reviewer.or(validation.as_deref()) {
                        _ = feedback.insert(
                            id,
                            Repair {
                                rewrite,
                                message: message.to_owned(),
                            },
                        );
                    }
                    let reason = reviewer.unwrap_or(if validation.is_some() {
                        INVALID_COPY_FALLBACK
                    } else {
                        DEFAULT_FALLBACK
                    });
                    _ = self.fallbacks.insert(id, reason.to_owned());
                }
            }
        }
        Ok(feedback)
    }
}

async fn repair<'a>(
    gateway: &Gateway,
    batch: &Batch<'a>,
    feedback: &IndexMap<&'a str, Repair>,
    decisions: &mut Decisions<'a>,
) -> Result<(), Failure> {
    let ids: Vec<_> = feedback.keys().copied().collect();
    let repair_context: Batch<'a> = ids
        .iter()
        .map(|&id| {
            let entry = batch
                .get(id)
                .copied()
                .ok_or_else(|| format!("Release rewrite context {id} is missing"))?;
            Ok((id, entry))
        })
        .collect::<Result<_, String>>()?;
    let rejected: Vec<_> = feedback.values().map(|entry| &entry.rewrite).collect();
    let messages: IndexMap<_, _> = feedback
        .iter()
        .map(|(&id, entry)| (id, entry.message.as_str()))
        .collect();
    let prompt = serde_json::to_string_pretty(&json!({
        "context": repair_context, "rewrites": rejected, "feedback": messages,
    }))
    .map_err(encode_error)?;
    let repaired = generate_rewrites(gateway, Phase::Repair, prompt, &ids).await?;
    let review = review(
        gateway,
        Phase::ReviewRepair,
        &repair_context,
        &repaired,
        &ids,
    )
    .await?;
    _ = decisions.apply(&repair_context, repaired, &review)?;
    Ok(())
}

async fn review(
    gateway: &Gateway,
    phase: Phase,
    batch: &Batch<'_>,
    rewrites: &[Rewrite],
    ids: &[&str],
) -> Result<serde_json::Map<String, Value>, Failure> {
    let prompt = serde_json::to_string_pretty(&json!({ "context": batch, "rewrites": rewrites }))
        .map_err(encode_error)?;
    gateway.generate(phase, prompt, ids).await
}

async fn generate_rewrites(
    gateway: &Gateway,
    phase: Phase,
    prompt: String,
    ids: &[&str],
) -> Result<Vec<Rewrite>, Failure> {
    let mut rows = gateway.generate(phase, prompt, ids).await?;
    ids.iter()
        .map(|&id| {
            let Some(Value::Object(mut entry)) = rows.remove(id) else {
                return Err(format!("AI result for {id} is missing").into());
            };
            _ = entry.insert("id".into(), id.into());
            Ok(serde_json::from_value(Value::Object(entry)).map_err(encode_error)?)
        })
        .collect()
}

fn encode_error(error: serde_json::Error) -> String {
    error.to_string()
}
