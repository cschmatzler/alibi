use super::{MongoField, MongoIndexType, MongoModel};
use ::mongodb::bson::{Bson, DateTime, Document, doc};
use ::mongodb::error::{Error, ErrorKind, WriteFailure};
use ::mongodb::options::IndexOptions;
use ::mongodb::{Collection, IndexModel};
use alibi_core::field_policy::FieldConfig;
use futures_util::TryStreamExt;
use serde_json::Value;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU8, Ordering},
};
use tokio::runtime::Handle;
use tokio::sync::Notify;
use tracing::instrument::WithSubscriber;

const PENDING: u8 = 0;
const RUNNING: u8 = 1;
const COMPLETE: u8 = 2;
const TRANSIENT_SERVER_CODES: &[i32] = &[
    6, 7, 89, 91, 189, 262, 9001, 10107, 11600, 11602, 13435, 13436,
];

pub(super) struct FieldIndex {
    collection: Collection<Document>,
    column: String,
    name: String,
    index: IndexModel,
    state: AtomicU8,
    settled: Notify,
    warned: AtomicBool,
}

impl FieldIndex {
    pub(super) fn for_model(
        model: &MongoModel,
        collection: &Collection<Document>,
    ) -> impl Iterator<Item = Arc<Self>> {
        model.fields.iter().filter_map(move |(logical, field)| {
            Self::for_field(model, collection, model.field_name(logical), field)
        })
    }

    pub(super) fn for_configured_field(
        model: &MongoModel,
        collection: &Collection<Document>,
        logical: &str,
        config: &FieldConfig,
    ) -> Option<Arc<Self>> {
        let column = config.field_name.as_deref().unwrap_or(logical);
        let flag = |name| config.schema.get(name).and_then(Value::as_bool) == Some(true);
        let field = MongoField {
            references_id: config
                .schema
                .pointer("/references/field")
                .and_then(Value::as_str)
                == Some("id"),
            unique: flag("unique"),
            indexed: flag("index"),
            optional: !config.required,
            index_type: match config.schema.get("type") {
                Some(Value::Array(_)) => MongoIndexType::String,
                Some(Value::String(kind)) => match kind.as_str() {
                    "string" => MongoIndexType::String,
                    "number" | "integer" => MongoIndexType::Number,
                    "date" => MongoIndexType::Date,
                    "boolean" => MongoIndexType::Boolean,
                    _ => MongoIndexType::Unindexable,
                },
                _ => MongoIndexType::Unindexable,
            },
            ..MongoField::new(column)
        };
        Self::for_field(model, collection, column, &field)
    }

    fn for_field(
        model: &MongoModel,
        collection: &Collection<Document>,
        column: &str,
        field: &MongoField,
    ) -> Option<Arc<Self>> {
        if model.disable_migrations
            || !(field.unique || field.indexed)
            || field.index_type == MongoIndexType::Unindexable
            || matches!(column, "id" | "_id")
            || model
                .indexes
                .iter()
                .any(|index| same_key(index, column) && (!field.unique || unique(index)))
        {
            return None;
        }
        let name = field_index_name(collection.name(), column, field.unique);
        let mut options = IndexOptions::builder()
            .name(name.clone())
            .unique(field.unique)
            .build();
        if field.unique && field.optional {
            options.partial_filter_expression = partial_filter(field, column);
        }
        let index = IndexModel::builder()
            .keys(doc! { column: 1 })
            .options(options)
            .build();
        Some(Arc::new(Self {
            collection: collection.clone(),
            column: column.to_owned(),
            name,
            index,
            state: AtomicU8::new(PENDING),
            settled: Notify::new(),
            warned: AtomicBool::new(false),
        }))
    }

    pub(super) fn same_definition(&self, other: &Self) -> bool {
        self.collection.name() == other.collection.name()
            && self.name == other.name
            && self.column == other.column
            && equivalent(&self.index, &other.index)
    }

    pub(super) fn start(self: &Arc<Self>, runtime: &Handle) {
        if self
            .state
            .compare_exchange(PENDING, RUNNING, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let attempt = IndexAttempt(Arc::clone(self));
        _ = runtime.spawn(attempt.run().with_current_subscriber());
    }

    pub(super) async fn wait_until_settled(&self) {
        loop {
            let settled = self.settled.notified();
            if self.state.load(Ordering::Acquire) != RUNNING {
                return;
            }
            settled.await;
        }
    }

    async fn build(&self) -> bool {
        let Err(error) = self.collection.create_index(self.index.clone()).await else {
            return true;
        };
        let server = server_failure(&error);
        let target = format!(
            "\"{}\" on {}.{}",
            self.name,
            self.collection.name(),
            self.column
        );
        if is_transient(&error, server.map(|(code, _)| code)) {
            if !self.warned.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    "Could not create the MongoDB index {target} yet. The next operation tries again."
                );
            }
            return false;
        }
        let Some((code, kind)) = server else {
            tracing::error!(
                "Could not create the MongoDB index {target} (MongoDB driver error). It is not retried until the application restarts."
            );
            return true;
        };
        if code == 11000 {
            tracing::error!(
                "Could not create the unique MongoDB index {target} because the collection already contains duplicate values ({kind} {code}). Uniqueness is not enforced until the duplicates are removed and the application restarts."
            );
            return true;
        }
        let same_keys = self.existing_same_key().await;
        if !same_keys.iter().any(|index| equivalent(index, &self.index)) {
            let reason = match code {
                13 => "the database user is not allowed to create indexes. Grant it the createIndex action or create the index yourself, then restart the application.".to_owned(),
                85 => {
                    let names = same_keys.iter().filter_map(|index| {
                        index.options.as_ref()?.name.as_ref().map(|name| format!("\"{name}\""))
                    }).collect::<Vec<_>>().join(", ");
                    format!("the index {names} has the same key and different options. Drop it and restart the application.")
                }
                86 => "an index with that name and a different definition already exists. Drop or rename it and restart the application.".to_owned(),
                _ => "of a server error. It is not retried until the application restarts.".to_owned(),
            };
            tracing::error!(
                "Could not create the MongoDB index {target} ({kind} {code}) because {reason}"
            );
        }
        true
    }

    async fn existing_same_key(&self) -> Vec<IndexModel> {
        let Ok(cursor) = self.collection.list_indexes().await else {
            return Vec::new();
        };
        let indexes: Vec<IndexModel> = cursor.try_collect().await.unwrap_or_default();
        indexes
            .into_iter()
            .filter(|index| same_key(index, &self.column))
            .collect()
    }
}

struct IndexAttempt(Arc<FieldIndex>);

impl IndexAttempt {
    async fn run(self) {
        if self.0.build().await {
            self.0.state.store(COMPLETE, Ordering::Release);
        }
    }
}

impl Drop for IndexAttempt {
    fn drop(&mut self) {
        // A canceled task and a transient failure both allow a later operation
        // to restart the build. Successful or permanent outcomes stay settled.
        _ = self
            .0
            .state
            .compare_exchange(RUNNING, PENDING, Ordering::AcqRel, Ordering::Acquire);
        self.0.settled.notify_waiters();
    }
}

fn same_key(index: &IndexModel, column: &str) -> bool {
    index.keys.len() == 1
        && matches!(
            index.keys.get(column),
            Some(Bson::Int32(1) | Bson::Int64(1) | Bson::Double(1.0))
        )
}

fn unique(index: &IndexModel) -> bool {
    index.options.as_ref().and_then(|options| options.unique) == Some(true)
}

fn partial(index: &IndexModel) -> Option<&Document> {
    index.options.as_ref()?.partial_filter_expression.as_ref()
}

fn equivalent(first: &IndexModel, second: &IndexModel) -> bool {
    unique(first) == unique(second) && partial(first) == partial(second)
}

fn partial_filter(field: &MongoField, name: &str) -> Option<Document> {
    let rule = if field.references_id {
        doc! { "$type": ["string", "objectId", "binData"] }
    } else {
        match field.index_type {
            MongoIndexType::String => doc! { "$gte": "" },
            MongoIndexType::Number => doc! { "$gte": f64::NEG_INFINITY },
            MongoIndexType::Date => doc! { "$gte": DateTime::from_millis(-8_640_000_000_000_000) },
            MongoIndexType::Boolean => doc! { "$type": "bool" },
            MongoIndexType::Unindexable => return None,
        }
    };
    Some(doc! { name: rule })
}

pub(super) fn field_index_name(collection: &str, column: &str, unique: bool) -> String {
    const LIMIT: usize = 63;
    let kind = if unique { "uidx" } else { "idx" };
    let stem = format!("{collection}_{column}");
    let name = format!("{stem}_{kind}");
    if name.len() <= LIMIT {
        return name;
    }
    let hash = name.encode_utf16().fold(0x811c_9dc5u32, |hash, unit| {
        (hash ^ u32::from(unit)).wrapping_mul(0x0100_0193)
    });
    let suffix = format!("_{hash:08x}_{kind}");
    let prefix = stem.floor_char_boundary(LIMIT - suffix.len());
    format!("{}{suffix}", stem.get(..prefix).unwrap_or_default())
}

pub(super) fn server_failure(error: &Error) -> Option<(i32, &str)> {
    let (code, name) = match &*error.kind {
        ErrorKind::Command(error) => (error.code, error.code_name.as_str()),
        ErrorKind::Write(WriteFailure::WriteError(error)) => {
            (error.code, error.code_name.as_deref().unwrap_or_default())
        }
        ErrorKind::Write(WriteFailure::WriteConcernError(error)) => {
            (error.code, error.code_name.as_str())
        }
        _ => return None,
    };
    Some((
        code,
        if name.is_empty() {
            "MongoServerError"
        } else {
            name
        },
    ))
}

fn is_transient(error: &Error, code: Option<i32>) -> bool {
    code.is_some_and(|code| TRANSIENT_SERVER_CODES.contains(&code))
        || matches!(
            &*error.kind,
            ErrorKind::Io(_)
                | ErrorKind::ServerSelection { .. }
                | ErrorKind::ConnectionPoolCleared { .. }
        )
}
