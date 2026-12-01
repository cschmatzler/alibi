use alibi::store::memory::{
    MemoryAdapter, MemoryConnector, MemoryJoin, MemoryJoinRelation, MemoryMatchMode,
    MemoryOperator, MemoryPredicate, MemoryQuery, MemorySort, MemorySortDirection,
};
use alibi::utils::json::{JsDateReference, JsObject, JsString, JsValue};
use alibi::{AuthError, AuthResult};
use axum::{Json, Router, extract::State, routing::post};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::Arc,
};
use tokio::{process::Command as ChildCommand, sync::Mutex};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", content = "value", rename_all = "camelCase")]
enum Wire {
    Undefined,
    Null,
    Boolean(bool),
    Number(String),
    String(Vec<u16>),
    Date { millis: i64, id: u64 },
    Array(Vec<Wire>),
    Object(Vec<(Vec<u16>, Wire)>),
}

impl Wire {
    fn decode(self, dates: &mut HashMap<u64, JsDateReference>) -> Result<JsValue> {
        Ok(match self {
            Self::Undefined => JsValue::Undefined,
            Self::Null => JsValue::Null,
            Self::Boolean(value) => JsValue::Bool(value),
            Self::Number(value) => JsValue::Number(value.parse()?),
            Self::String(value) => JsValue::String(JsString::from_code_units(value)),
            Self::Date { millis, id } => {
                let value =
                    chrono::DateTime::from_timestamp_millis(millis).ok_or("invalid date")?;
                JsValue::DateReference(
                    dates
                        .entry(id)
                        .or_insert_with(|| JsDateReference::new(value))
                        .clone(),
                )
            }
            Self::Array(values) => JsValue::Array(
                values
                    .into_iter()
                    .map(|value| value.decode(dates))
                    .collect::<Result<_>>()?,
            ),
            Self::Object(values) => JsValue::Object(
                values
                    .into_iter()
                    .map(|(key, value)| Ok((JsString::from_code_units(key), value.decode(dates)?)))
                    .collect::<Result<_>>()?,
            ),
        })
    }

    fn encode(input: JsValue, dates: &HashMap<u64, JsDateReference>) -> Self {
        match input {
            JsValue::Undefined => Self::Undefined,
            JsValue::Null => Self::Null,
            JsValue::Bool(value) => Self::Boolean(value),
            JsValue::Number(value) => Self::Number(value.to_string()),
            JsValue::String(value) => Self::String(value.code_units().to_vec()),
            JsValue::Date(value) => Self::Date {
                millis: value.timestamp_millis(),
                id: 0,
            },
            JsValue::DateReference(reference) => Self::Date {
                millis: reference.value().timestamp_millis(),
                id: dates
                    .iter()
                    .find_map(|(&id, known)| reference.same_reference(known).then_some(id))
                    .unwrap_or_default(),
            },
            JsValue::Array(values) => Self::Array(
                values
                    .into_iter()
                    .map(|value| Self::encode(value, dates))
                    .collect(),
            ),
            JsValue::Object(values) => Self::Object(
                values
                    .into_iter()
                    .map(|(key, value)| (key.code_units().to_vec(), Self::encode(value, dates)))
                    .collect(),
            ),
        }
    }
}

#[derive(Deserialize)]
struct Command {
    method: String,
    serial: bool,
    input: Wire,
}

fn text(input: &JsValue, key: &str) -> Result<String> {
    Ok(input
        .get(key)
        .and_then(JsValue::as_js_string)
        .ok_or_else(|| format!("missing string {key}"))?
        .to_utf8()?)
}
fn object(input: &JsValue, key: &str) -> JsObject {
    input
        .get(key)
        .and_then(JsValue::as_object)
        .cloned()
        .unwrap_or_default()
}
fn field(input: &JsValue, key: &str) -> Result<JsString> {
    input
        .get(key)
        .and_then(JsValue::as_js_string)
        .cloned()
        .ok_or_else(|| format!("missing field {key}").into())
}
fn value(input: Option<JsObject>) -> JsValue {
    input.map_or(JsValue::Null, JsValue::Object)
}
fn integer(input: usize) -> JsValue {
    JsValue::Number(input as f64)
}
fn rows(input: Vec<JsObject>) -> JsValue {
    JsValue::Array(input.into_iter().map(JsValue::Object).collect())
}

fn predicates(input: &JsValue) -> Result<Vec<MemoryPredicate>> {
    input
        .get("where")
        .and_then(JsValue::as_array)
        .into_iter()
        .flatten()
        .map(|part| {
            let operator = match part
                .get("operator")
                .and_then(JsValue::as_str)
                .unwrap_or("eq")
            {
                "eq" => MemoryOperator::Equal,
                "ne" => MemoryOperator::NotEqual,
                "in" => MemoryOperator::In,
                "not_in" => MemoryOperator::NotIn,
                "contains" => MemoryOperator::Contains,
                "starts_with" => MemoryOperator::StartsWith,
                "ends_with" => MemoryOperator::EndsWith,
                "lt" => MemoryOperator::LessThan,
                "lte" => MemoryOperator::LessThanOrEqual,
                "gt" => MemoryOperator::GreaterThan,
                "gte" => MemoryOperator::GreaterThanOrEqual,
                op => return Err(format!("unknown predicate {op}").into()),
            };
            let connector = if part.get("connector").and_then(JsValue::as_str) == Some("OR") {
                MemoryConnector::Or
            } else {
                MemoryConnector::And
            };
            let mode = if part.get("mode").and_then(JsValue::as_str) == Some("insensitive") {
                MemoryMatchMode::Insensitive
            } else {
                MemoryMatchMode::Sensitive
            };
            Ok(MemoryPredicate {
                field: field(part, "field")?,
                value: part.get("value").cloned().unwrap_or(JsValue::Undefined),
                operator,
                connector,
                mode,
            })
        })
        .collect()
}

fn read(
    adapter: &MemoryAdapter,
    method: &str,
    model: &str,
    filter: &[MemoryPredicate],
    input: &JsValue,
) -> Result<JsValue> {
    let select = input
        .get("select")
        .and_then(JsValue::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(JsValue::as_js_string)
                .cloned()
                .collect::<Vec<_>>()
        });
    let joins = input
        .get("join")
        .and_then(JsValue::as_object)
        .into_iter()
        .flatten()
        .map(|(name, spec)| {
            let name = name.to_utf8()?;
            let pair = spec.get("on").ok_or("missing join fields")?;
            let relation = if text(spec, "relation")? == "one-to-one" {
                MemoryJoinRelation::One
            } else {
                MemoryJoinRelation::Many {
                    limit: spec.get("limit").and_then(JsValue::as_f64),
                }
            };
            Ok((name, field(pair, "from")?, field(pair, "to")?, relation))
        })
        .collect::<Result<Vec<_>>>()?;
    let joins: Vec<_> = joins
        .iter()
        .map(|(name, from, to, relation)| MemoryJoin {
            model: name,
            output: name,
            from,
            to,
            relation: *relation,
        })
        .collect();
    if method == "findOne" {
        return Ok(value(adapter.find_one(
            model,
            filter,
            select.as_deref(),
            &joins,
        )?));
    }
    let sort = input
        .get("sortBy")
        .and_then(JsValue::as_object)
        .and_then(|row| {
            row.get("field")
                .and_then(JsValue::as_js_string)
                .map(|field| {
                    let direction =
                        if row.get("direction").and_then(JsValue::as_str) == Some("desc") {
                            MemorySortDirection::Descending
                        } else {
                            MemorySortDirection::Ascending
                        };
                    MemorySort { field, direction }
                })
        });
    let query = MemoryQuery {
        filter,
        select: select.as_deref(),
        sort,
        joins: &joins,
        offset: input.get("offset").and_then(JsValue::as_f64),
        limit: input.get("limit").and_then(JsValue::as_f64),
    };
    Ok(rows(adapter.find_many(model, query)?))
}

fn apply(
    adapter: &MemoryAdapter,
    models: &mut HashSet<String>,
    command: Command,
    dates: &mut HashMap<u64, JsDateReference>,
) -> Result<JsValue> {
    let input = command.input.decode(dates)?;
    if command.method == "ensure" {
        for model in input
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(JsValue::as_str)
        {
            if models.insert(model.into()) {
                _ = adapter.create(model, JsObject::new())?;
                _ = adapter.delete_many(model, &[])?;
            }
        }
        return Ok(JsValue::Undefined);
    }
    let model = text(&input, "model")?;
    let filter = predicates(&input)?;
    let adapter = if command.serial {
        adapter.clone().with_serial_ids()
    } else {
        adapter.clone()
    };
    Ok(match command.method.as_str() {
        "create" => {
            let row = adapter.create(&model, object(&input, "data"))?;
            _ = models.insert(model);
            JsValue::Object(row)
        }
        "count" => integer(adapter.count(&model, &filter)?),
        "findOne" | "findMany" => read(&adapter, &command.method, &model, &filter, &input)?,
        "update" => value(adapter.update(&model, &filter, &object(&input, "update"))?),
        "updateMany" => integer(adapter.update_many(&model, &filter, &object(&input, "update"))?),
        "delete" => {
            adapter.delete(&model, &filter)?;
            JsValue::Undefined
        }
        "deleteMany" => integer(adapter.delete_many(&model, &filter)?),
        "consumeOne" => value(adapter.consume_one(&model, &filter)?),
        "incrementOne" => {
            let increments: Vec<_> = object(&input, "increment")
                .into_iter()
                .filter_map(|(key, value)| value.as_f64().map(|number| (key, number)))
                .collect();
            value(adapter.increment_one(&model, &filter, &increments, &object(&input, "set"))?)
        }
        method => return Err(format!("unknown adapter method {method}").into()),
    })
}

#[derive(Default)]
struct NativeMemory {
    adapter: MemoryAdapter,
    models: HashSet<String>,
    dates: HashMap<u64, JsDateReference>,
}

async fn command(
    State(state): State<Arc<Mutex<NativeMemory>>>,
    Json(input): Json<Command>,
) -> Json<std::result::Result<Wire, String>> {
    let mut state = state.lock().await;
    let NativeMemory {
        adapter,
        models,
        dates,
    } = &mut *state;
    Json(
        apply(adapter, models, input, dates)
            .map(|value| Wire::encode(value, dates))
            .map_err(|error| error.to_string()),
    )
}

pub(super) async fn probe() -> AuthResult<Json<Value>> {
    let directory =
        std::env::temp_dir().join(format!("alibi-native-adapter-{}", uuid::Uuid::new_v4()));
    tokio::fs::create_dir(&directory).await.map_err(io_error)?;
    let result = observe(directory.join("observations.json")).await;
    _ = tokio::fs::remove_dir_all(directory).await;
    result.map(Json)
}

async fn observe(receipt: PathBuf) -> AuthResult<Value> {
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(io_error)?;
    let endpoint = format!("http://{}/adapter", socket.local_addr().map_err(io_error)?);
    let router = Router::new()
        .route("/adapter", post(command))
        .with_state(Arc::new(Mutex::new(NativeMemory::default())));
    let server = tokio::spawn(async move { axum::serve(socket, router).await });
    let output = ChildCommand::new("nub")
        .args([
            "exec",
            "vitest",
            "run",
            "fixtures/adapter-bundled-memory-probe.test.mjs",
        ])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../reference-server"))
        .env("ALIBI_MEMORY_NATIVE_PROBE_URL", endpoint)
        .env("ALIBI_ADAPTER_FIXTURE_RECEIPT", &receipt)
        .kill_on_drop(true)
        .output()
        .await;
    server.abort();
    let output = output.map_err(io_error)?;
    if !output.status.success() {
        return Err(AuthError::internal(format!(
            "The native memory adapter suite failed\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        )));
    }
    let receipt = tokio::fs::read(receipt).await.map_err(io_error)?;
    Ok(serde_json::from_slice(&receipt)?)
}

fn io_error(error: std::io::Error) -> AuthError {
    AuthError::internal(error.to_string())
}
