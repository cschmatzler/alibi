use alibi::plugins::test_utils::adapter::{
    AdapterFixtureModel as Model, AdapterFixtureRow, InsertedAdapterFixtures,
    generate_adapter_fixture, insert_adapter_fixtures,
};
use alibi::store::memory::MemoryAdapter;
use alibi::utils::json::JsValue;
use alibi::{AuthError, AuthResult};
use axum::Json;
use chrono::Utc;
use serde_json::{Map, Value, json};
use std::future::ready;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(super) async fn probe() -> AuthResult<Json<Value>> {
    let sequence = AtomicUsize::new(0);
    let id_projections = Mutex::new(Vec::new());
    let generate = |model| {
        let count = sequence.fetch_add(1, Ordering::Relaxed) + 1;
        let options = Some(Value::String(format!("RAW-{count}")));
        ready(generate_adapter_fixture(model, options, |id| {
            id.as_str().map(|id| {
                id_projections
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(id.to_owned());
                format!("OUT-{id}")
            })
        }))
    };
    let started = Utc::now().timestamp_millis();
    let mut generated = Map::new();
    for model in [
        Model::User,
        Model::Session,
        Model::Verification,
        Model::Account,
    ] {
        let row = generate(model).await;
        let finished = Utc::now().timestamp_millis();
        _ = generated.insert(
            name(model).into(),
            observe(row, started, finished, false)?.into(),
        );
    }
    let next = generate(Model::User).await;
    if next.get("name").and_then(Value::as_str) != Some("user-OUT-RAW-5") {
        return Err(AuthError::internal(
            "Fixture user did not use the transformed ID",
        ));
    }

    let memory = MemoryAdapter::default();
    let order = Mutex::new(Vec::new());
    let create = |model, mut row: AdapterFixtureRow| {
        ready((|| {
            let id = row.get("id").and_then(Value::as_str).unwrap_or_default();
            order
                .lock()
                .map_err(|_| AuthError::internal("Fixture creation log poisoned"))?
                .push(json!([name(model), id, sequence.load(Ordering::Relaxed)]));
            if model == Model::User {
                _ = row.insert("id".into(), format!("saved-{id}").into());
            }
            let row = row
                .into_iter()
                .map(|(key, value)| (key.into(), value.into()))
                .collect();
            let inserted = memory.create(name(model), row)?;
            serde_json::from_value(serde_json::to_value(JsValue::Object(inserted))?)
                .map_err(AuthError::from)
        })())
    };
    let started = Utc::now().timestamp_millis();
    let session = insert_adapter_fixtures(Model::Session, 1, generate, create).await?;
    let accounts = insert_adapter_fixtures(Model::Account, 2, generate, create).await?;
    let zero = insert_adapter_fixtures(Model::User, 0, generate, create).await?;
    let finished = Utc::now().timestamp_millis();
    let observe_group = |rows: Vec<AdapterFixtureRow>| {
        rows.into_iter()
            .map(|row| observe(row, started, finished, true))
            .collect::<AuthResult<Vec<_>>>()
    };
    let InsertedAdapterFixtures::Single(session) = session else {
        return Err(AuthError::internal("Expected a single fixture tuple"));
    };
    let InsertedAdapterFixtures::Many(accounts) = accounts else {
        return Err(AuthError::internal("Expected multiple fixture tuples"));
    };
    let order = order
        .into_inner()
        .map_err(|_| AuthError::internal("Fixture creation log poisoned"))?;
    Ok(Json(json!({
        "generated": generated,
        "idProjections": id_projections.into_inner().map_err(|_| AuthError::internal("Fixture transform log poisoned"))?,
        "inserted": {
            "session": observe_group(session)?,
            "accounts": accounts.into_iter().map(observe_group).collect::<AuthResult<Vec<_>>>()?,
            "zero": zero,
            "creationOrder": order,
        },
    })))
}

fn name(model: Model) -> &'static str {
    match model {
        Model::User => "user",
        Model::Session => "session",
        Model::Verification => "verification",
        Model::Account => "account",
    }
}

fn observe(
    mut row: AdapterFixtureRow,
    started: i64,
    finished: i64,
    inserted: bool,
) -> AuthResult<AdapterFixtureRow> {
    const YEAR_MS: i64 = 365 * 24 * 60 * 60 * 1000;
    for (field, value) in &mut row {
        if field.ends_with("At") {
            let time = value
                .as_str()
                .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok());
            let minimum = if field == "createdAt" {
                started - YEAR_MS
            } else {
                started
            };
            if !time.is_some_and(|time| (minimum..=finished).contains(&time.timestamp_millis())) {
                return Err(AuthError::internal(format!(
                    "Fixture {field} was outside its generation window"
                )));
            }
            *value = Value::Bool(true);
        } else if (field == "userId" && !inserted)
            || matches!(
                field.as_str(),
                "token"
                    | "identifier"
                    | "value"
                    | "accountId"
                    | "accessToken"
                    | "refreshToken"
                    | "idToken"
            )
        {
            let random = value.as_str().and_then(|value| {
                if field == "identifier" {
                    value.strip_prefix("test:")
                } else {
                    Some(value)
                }
            });
            if !random.is_some_and(|random| {
                random.len() == 32 && random.bytes().all(|byte| byte.is_ascii_alphanumeric())
            }) {
                return Err(AuthError::internal(format!(
                    "Fixture {field} was not a random identifier"
                )));
            }
            *value = Value::Bool(true);
        }
    }
    Ok(row)
}
