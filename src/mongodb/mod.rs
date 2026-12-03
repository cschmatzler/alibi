//! MongoDB model operations for Alibi.
//!
//! The adapter operates on registered BSON models and can share a caller's
//! MongoDB session. Model operations are also usable by application-defined
//! stores.

mod index;
mod model;
mod query;
mod records;

pub use ::mongodb as driver;
use ::mongodb::bson::{Bson, Document, doc, oid::ObjectId};
use ::mongodb::error::{ErrorKind, RETRYABLE_WRITE_ERROR};
use ::mongodb::options::ReturnDocument;
use ::mongodb::{ClientSession, Collection, Database};
use futures_util::{
    TryStreamExt,
    future::{BoxFuture, try_join_all},
};
use index::FieldIndex;
pub use model::{MongoField, MongoIdType, MongoIndexType, MongoModel};
pub use query::{
    MongoConnector, MongoJoin, MongoMatchMode, MongoOperator, MongoPredicate, MongoQuery, MongoSort,
};
pub use records::{MongoAccount, MongoSchema};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::runtime::Handle;
use tokio::sync::{Mutex, OnceCell, OwnedMutexGuard};

/// Failure to execute a MongoDB model operation.
#[derive(Clone, Debug, thiserror::Error)]
pub enum MongoError {
    #[error(transparent)]
    Driver(#[from] ::mongodb::error::Error),
    #[error("Unknown MongoDB model: {0}")]
    UnknownModel(String),
    #[error("Duplicate MongoDB model: {0}")]
    DuplicateModel(String),
    #[error("Invalid id value")]
    InvalidId,
    #[error("Invalid MongoDB value for auth field {0:?}")]
    InvalidField(String),
}

pub type MongoResult<T> = Result<T, MongoError>;

async fn release_failed_commit(session: &ClientSession) {
    // The Rust driver marks the transaction committed before sending its commit
    // command. It then rejects a local abort and does not expose the transaction
    // number needed for a raw abort. This session belongs solely to the failed
    // callback, so ending its server-side work also releases any open transaction.
    let admin = session.client().database("admin");
    let command = doc! { "killSessions": [session.id().clone()] };
    for attempt in 0..2 {
        match admin.run_command(command.clone()).await {
            Ok(_) => return,
            Err(error)
                if attempt == 0
                    && (error.contains_label(RETRYABLE_WRITE_ERROR)
                        || matches!(error.kind.as_ref(), ErrorKind::Io(_))) => {}
            Err(error) => {
                tracing::warn!(%error, "Failed to release MongoDB work after an unsuccessful commit");
                return;
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct MongoOptions {
    pub id_type: MongoIdType,
    pub use_plural: bool,
    pub default_find_many_limit: f64,
    /// Disable for deployments without transaction support.
    pub transactions: bool,
}

impl Default for MongoOptions {
    fn default() -> Self {
        Self {
            id_type: MongoIdType::ObjectId,
            use_plural: false,
            default_find_many_limit: 100.0,
            transactions: true,
        }
    }
}

/// Registered MongoDB models and their connection.
pub struct MongoAdapter {
    database: Database,
    options: MongoOptions,
    models: BTreeMap<String, RegisteredModel>,
    field_indexes: std::sync::Mutex<Vec<Arc<FieldIndex>>>,
    wallet_ownership: Mutex<()>,
    team_memberships: Mutex<()>,
    sso_mutations: Arc<Mutex<()>>,
    sso_fields: alibi_core::field_policy::SessionFields,
    verification: alibi_core::config::VerificationConfig,
}

struct RegisteredModel {
    definition: MongoModel,
    collection: Collection<Document>,
    indexes: Vec<OnceCell<()>>,
}

impl RegisteredModel {
    async fn ensure_indexes(&self) -> MongoResult<()> {
        _ = try_join_all(self.definition.indexes.iter().zip(&self.indexes).map(
            |(index, state)| {
                state.get_or_try_init(|| async {
                    _ = self.collection.create_index(index.clone()).await?;
                    Ok::<_, ::mongodb::error::Error>(())
                })
            },
        ))
        .await?;
        Ok(())
    }
}

impl MongoAdapter {
    pub fn new(
        database: Database,
        options: MongoOptions,
        models: impl IntoIterator<Item = MongoModel>,
    ) -> MongoResult<Self> {
        let mut registered = BTreeMap::new();
        for definition in models {
            let name = definition.name.clone();
            let collection = database.collection(&definition.collection_name(options.use_plural));
            let entry = registered.entry(name);
            match entry {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let index_count = if definition.disable_migrations {
                        0
                    } else {
                        definition.indexes.len()
                    };
                    let indexes = (0..index_count).map(|_| OnceCell::new()).collect();
                    _ = entry.insert(RegisteredModel {
                        definition,
                        collection,
                        indexes,
                    });
                }
                std::collections::btree_map::Entry::Occupied(entry) => {
                    return Err(MongoError::DuplicateModel(entry.key().clone()));
                }
            }
        }
        let mut field_indexes: Vec<Arc<FieldIndex>> = Vec::new();
        for model in registered.values() {
            for index in FieldIndex::for_model(&model.definition, &model.collection) {
                if !field_indexes
                    .iter()
                    .any(|existing| existing.same_definition(&index))
                {
                    field_indexes.push(index);
                }
            }
        }
        let adapter = Self {
            database,
            options,
            models: registered,
            field_indexes: std::sync::Mutex::new(field_indexes),
            wallet_ownership: Mutex::new(()),
            team_memberships: Mutex::new(()),
            sso_mutations: Arc::default(),
            sso_fields: Default::default(),
            verification: Default::default(),
        };
        adapter.start_field_indexes();
        Ok(adapter)
    }

    #[must_use]
    pub const fn database(&self) -> &Database {
        &self.database
    }

    /// Configure the storage-stage input and output callbacks for SSO provider fields.
    #[must_use]
    pub fn with_sso_provider_fields(
        mut self,
        fields: alibi_core::field_policy::SessionFields,
    ) -> Self {
        self.sso_fields = fields;
        self
    }

    /// Configure typed verification fields, their BSON policies and field indexes.
    #[must_use]
    pub fn with_verification_fields(
        mut self,
        fields: alibi_core::field_policy::FieldConfigs,
    ) -> Self {
        self.register_verification_indexes(&fields);
        self.verification.additional_fields = fields;
        self
    }

    fn register_verification_indexes(&self, fields: &alibi_core::field_policy::FieldConfigs) {
        let Some(model) = self.models.get("verification") else {
            return;
        };
        if fields.is_empty() {
            return;
        }
        let mut indexes = self
            .field_indexes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (name, field) in fields {
            if matches!(
                name.as_str(),
                "id" | "identifier" | "value" | "expiresAt" | "createdAt" | "updatedAt"
            ) {
                continue;
            }
            if let Some(index) =
                FieldIndex::for_configured_field(&model.definition, &model.collection, name, field)
                && !indexes
                    .iter()
                    .any(|existing| existing.same_definition(&index))
            {
                indexes.push(index);
            }
        }
        drop(indexes);
        self.start_field_indexes();
    }

    /// Create an adapter with the four core auth collections. Override a
    /// logical model by passing a customized definition to `new`.
    pub fn with_auth_models(database: Database, options: MongoOptions) -> MongoResult<Self> {
        Self::new(database, options, MongoModel::auth_defaults())
    }

    /// Ensure declared indexes and wait for generated field index attempts.
    pub async fn initialize_indexes(&self) -> MongoResult<()> {
        self.start_field_indexes();
        for model in self.models.values() {
            model.ensure_indexes().await?;
        }
        let fields = self
            .field_indexes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for field in fields {
            field.wait_until_settled().await;
        }
        Ok(())
    }

    #[must_use]
    pub const fn operations(&self) -> MongoOperations<'_> {
        MongoOperations {
            adapter: self,
            session: None,
            standalone_sso: None,
        }
    }

    #[must_use]
    pub const fn in_session<'a>(&'a self, session: &'a mut ClientSession) -> MongoOperations<'a> {
        MongoOperations {
            adapter: self,
            session: Some(session),
            standalone_sso: None,
        }
    }

    /// Execute against a MongoDB session, allowing the driver to retry
    /// transient failures. The callback may run more than once.
    /// When transactions are disabled the callback runs once without a session.
    pub async fn transaction<R>(
        &self,
        mut callback: impl for<'a> FnMut(MongoOperations<'a>) -> BoxFuture<'a, MongoResult<R>> + Send,
    ) -> MongoResult<R> {
        if !self.options.transactions {
            return callback(self.operations()).await;
        }
        self.initialize_indexes().await?;
        let mut session = self.database.client().start_session().await?;
        let mut commit_attempted = false;
        let result = session
            .start_transaction()
            .and_run(
                (self, callback, &mut commit_attempted),
                |session, (adapter, callback, commit_attempted)| {
                    Box::pin(async move {
                        let result = callback(adapter.in_session(session)).await;
                        **commit_attempted = result.is_ok();
                        result.map_err(|error| match error {
                            MongoError::Driver(error) => error,
                            other => ::mongodb::error::Error::custom(other),
                        })
                    })
                },
            )
            .await;
        if result.is_err() && commit_attempted {
            release_failed_commit(&session).await;
        }
        result.map_err(|error| {
            error
                .get_custom::<MongoError>()
                .cloned()
                .unwrap_or(MongoError::Driver(error))
        })
    }

    fn model(&self, name: &str) -> MongoResult<&RegisteredModel> {
        self.models
            .get(name)
            .ok_or_else(|| MongoError::UnknownModel(name.to_owned()))
    }

    fn start_field_indexes(&self) {
        if let Ok(runtime) = Handle::try_current() {
            let indexes = self
                .field_indexes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for index in &*indexes {
                index.start(&runtime);
            }
        }
    }
}

/// Model operations, optionally bound to a MongoDB session.
pub struct MongoOperations<'a> {
    adapter: &'a MongoAdapter,
    session: Option<&'a mut ClientSession>,
    standalone_sso: Option<OwnedMutexGuard<()>>,
}

macro_rules! execute {
    ($operations:ident, $action:expr) => {{
        let action = $action;
        if let Some(session) = $operations.session.as_deref_mut() {
            action.session(session).await
        } else {
            action.await
        }
    }};
}

impl<'a> MongoOperations<'a> {
    /// Make a real write against a row, then restore its original value in the
    /// same transaction. An overlapping native transaction must serialize
    /// against this write even when the final document has no field changes.
    async fn fence_record(
        &mut self,
        model: &str,
        predicates: &[MongoPredicate],
        marker: &str,
    ) -> MongoResult<Option<Document>> {
        let Some(session) = self.session.as_deref_mut() else {
            return self
                .find_one(
                    model,
                    MongoQuery {
                        filter: predicates,
                        ..MongoQuery::default()
                    },
                )
                .await;
        };
        let model = self.adapter.model(model)?;
        let filter = query::filter(&model.definition, self.adapter.options.id_type, predicates)?;
        let Some(mut before) = model
            .collection
            .find_one_and_update(filter, doc! { "$set": { marker: ObjectId::new() } })
            .return_document(ReturnDocument::Before)
            .session(&mut *session)
            .await?
        else {
            return Ok(None);
        };
        let id = before.get("_id").cloned().ok_or(MongoError::InvalidId)?;
        let restore = match before.get(marker) {
            Some(value) => doc! { "$set": { marker: value.clone() } },
            None => doc! { "$unset": { marker: "" } },
        };
        _ = model
            .collection
            .update_one(doc! { "_id": id }, restore)
            .session(session)
            .await?;
        _ = before.remove(marker);
        Ok(Some(model.definition.decode(before, None)))
    }
    fn model(&self, name: &str) -> MongoResult<&'a RegisteredModel> {
        if self.session.is_none() {
            self.adapter.start_field_indexes();
        }
        self.adapter.model(name)
    }

    async fn writable_model(&self, name: &str) -> MongoResult<&'a RegisteredModel> {
        let model = self.model(name)?;
        model.ensure_indexes().await?;
        Ok(model)
    }

    pub async fn create(&mut self, model: &str, data: Document) -> MongoResult<Document> {
        let model = self.writable_model(model).await?;
        let id_type = self.adapter.options.id_type;
        let mut data = model.definition.encode(data, id_type);
        if matches!(data.get("_id"), None | Some(Bson::Null | Bson::Undefined))
            && let Some(id) = id_type.generate()
        {
            _ = data.insert("_id", id);
        }

        let result = execute!(self, model.collection.insert_one(&data))?;
        _ = data.insert("_id", result.inserted_id);
        Ok(model.definition.decode(data, None))
    }

    pub async fn find_one(
        &mut self,
        model: &str,
        query: MongoQuery<'_>,
    ) -> MongoResult<Option<Document>> {
        Ok(self.find(model, query, true).await?.into_iter().next())
    }

    pub async fn find_many(
        &mut self,
        model: &str,
        query: MongoQuery<'_>,
    ) -> MongoResult<Vec<Document>> {
        self.find(model, query, false).await
    }

    async fn find(
        &mut self,
        model: &str,
        query: MongoQuery<'_>,
        one: bool,
    ) -> MongoResult<Vec<Document>> {
        let model = self.model(model)?;
        let filter = query::filter(
            &model.definition,
            self.adapter.options.id_type,
            query.filter,
        )?;
        let mut pipeline = vec![doc! { "$match": filter }];
        let mut joined = Vec::new();
        for join in query.joins {
            let target = self.adapter.model(join.model)?;
            let from = model.definition.field_name(join.from);
            let to = target.definition.field_name(join.to);
            let collection = target.collection.name();
            let unique = target.definition.is_unique(join.to);
            let use_pipeline = if one { !unique } else { !join.one };
            let limit = join.limit.filter(|limit| use_pipeline && *limit > 0.0);
            let lookup = if let Some(limit) = limit {
                doc! {
                    "from": collection,
                    "let": { "localFieldValue": format!("${from}") },
                    "pipeline": [
                        { "$match": { "$expr": { "$eq": [format!("${to}"), "$$localFieldValue".to_owned()] } } },
                        { "$limit": limit },
                    ],
                    "as": collection,
                }
            } else {
                doc! { "from": collection, "localField": from, "foreignField": to, "as": collection }
            };
            pipeline.push(doc! { "$lookup": lookup });
            if unique {
                pipeline.push(doc! { "$unwind": {
                    "path": format!("${collection}"), "preserveNullAndEmptyArrays": true,
                } });
            }
            joined.push((join, target));
        }
        if let Some(select) = query.select.filter(|fields| one || !fields.is_empty()) {
            let mut projection: Document = select
                .iter()
                .map(|field| {
                    (
                        model.definition.field_name(field).to_owned(),
                        Bson::Int32(1),
                    )
                })
                .collect();
            for (_, target) in &joined {
                _ = projection.insert(target.collection.name(), 1);
            }
            pipeline.push(doc! { "$project": projection });
        }
        if one {
            pipeline.push(doc! { "$limit": 1 });
        } else {
            if let Some(sort) = query.sort {
                let field = model.definition.field_name(sort.field);
                let order = if sort.descending { -1 } else { 1 };
                pipeline.push(doc! { "$sort": { field: order } });
            }
            if let Some(offset) = query.offset.filter(|offset| number_is_truthy(*offset)) {
                pipeline.push(doc! { "$skip": offset });
            }
            let limit = query
                .limit
                .unwrap_or(self.adapter.options.default_find_many_limit);
            if number_is_truthy(limit) {
                pipeline.push(doc! { "$limit": limit });
            }
        }

        let collection = &model.collection;
        let results: Vec<Document> = if let Some(session) = self.session.as_deref_mut() {
            let mut cursor = collection
                .aggregate(pipeline)
                .session(&mut *session)
                .await?;
            cursor.stream(session).try_collect().await?
        } else {
            collection.aggregate(pipeline).await?.try_collect().await?
        };
        Ok(results
            .into_iter()
            .map(|mut row| {
                let joined_data = joined
                    .iter()
                    .map(|(join, target)| {
                        let value = row.remove(target.collection.name()).unwrap_or(Bson::Null);
                        let value = match (value, join.one) {
                            (Bson::Array(values), true) => {
                                values.into_iter().next().unwrap_or(Bson::Null)
                            }
                            (Bson::Null, false) => Bson::Array(Vec::new()),
                            (row @ Bson::Document(_), false) => Bson::Array(vec![row]),
                            (value, _) => value,
                        };
                        (join.model, decode_join(&target.definition, value))
                    })
                    .collect::<Vec<_>>();
                let mut output = model.definition.decode(row, query.select);
                output.extend(
                    joined_data
                        .into_iter()
                        .map(|(name, value)| (name.to_owned(), value)),
                );
                output
            })
            .collect())
    }

    pub async fn count(&mut self, model: &str, predicates: &[MongoPredicate]) -> MongoResult<u64> {
        let model = self.model(model)?;
        let filter = query::filter(&model.definition, self.adapter.options.id_type, predicates)?;
        Ok(execute!(self, model.collection.count_documents(filter))?)
    }

    pub async fn update(
        &mut self,
        model: &str,
        predicates: &[MongoPredicate],
        set: Document,
    ) -> MongoResult<Option<Document>> {
        let model = self.writable_model(model).await?;
        let id_type = self.adapter.options.id_type;
        let filter = query::filter(&model.definition, id_type, predicates)?;
        let set = model.definition.encode(set, id_type);
        let operation = model
            .collection
            .find_one_and_update(filter, doc! { "$set": set })
            .return_document(ReturnDocument::After);
        Ok(execute!(self, operation)?.map(|doc| model.definition.decode(doc, None)))
    }

    pub async fn update_many(
        &mut self,
        model: &str,
        predicates: &[MongoPredicate],
        set: Document,
    ) -> MongoResult<u64> {
        let model = self.writable_model(model).await?;
        let id_type = self.adapter.options.id_type;
        let filter = query::filter(&model.definition, id_type, predicates)?;
        let set = model.definition.encode(set, id_type);
        Ok(execute!(
            self,
            model.collection.update_many(filter, doc! { "$set": set })
        )?
        .modified_count)
    }

    pub async fn delete(&mut self, model: &str, predicates: &[MongoPredicate]) -> MongoResult<()> {
        let model = self.model(model)?;
        let filter = query::filter(&model.definition, self.adapter.options.id_type, predicates)?;
        _ = execute!(self, model.collection.delete_one(filter))?;
        Ok(())
    }

    pub async fn delete_many(
        &mut self,
        model: &str,
        predicates: &[MongoPredicate],
    ) -> MongoResult<u64> {
        let model = self.model(model)?;
        let filter = query::filter(&model.definition, self.adapter.options.id_type, predicates)?;
        Ok(execute!(self, model.collection.delete_many(filter))?.deleted_count)
    }

    pub async fn consume_one(
        &mut self,
        model: &str,
        predicates: &[MongoPredicate],
    ) -> MongoResult<Option<Document>> {
        let model = self.model(model)?;
        let filter = query::filter(&model.definition, self.adapter.options.id_type, predicates)?;
        self.consume_filtered_one(model, filter).await
    }

    async fn consume_filtered_one(
        &mut self,
        model: &RegisteredModel,
        filter: Document,
    ) -> MongoResult<Option<Document>> {
        Ok(
            execute!(self, model.collection.find_one_and_delete(filter))?
                .map(|doc| model.definition.decode(doc, None)),
        )
    }

    pub async fn increment_one(
        &mut self,
        model: &str,
        predicates: &[MongoPredicate],
        increment: Document,
        set: Document,
    ) -> MongoResult<Option<Document>> {
        let model = self.writable_model(model).await?;
        let id_type = self.adapter.options.id_type;
        let filter = query::filter(&model.definition, id_type, predicates)?;
        let mut update = Document::new();
        if !increment.is_empty() {
            let increment: Document = increment
                .into_iter()
                .map(|(field, value)| (model.definition.field_name(&field).to_owned(), value))
                .collect();
            _ = update.insert("$inc", increment);
        }
        if !set.is_empty() {
            _ = update.insert("$set", model.definition.encode(set, id_type));
        }
        let result = if update.is_empty() {
            execute!(self, model.collection.find_one(filter))?
        } else {
            let operation = model
                .collection
                .find_one_and_update(filter, update)
                .return_document(ReturnDocument::After);
            execute!(self, operation)?
        };
        Ok(result.map(|doc| model.definition.decode(doc, None)))
    }
}

fn number_is_truthy(value: f64) -> bool {
    value != 0.0 && !value.is_nan()
}

fn decode_join(model: &MongoModel, value: Bson) -> Bson {
    match value {
        Bson::Document(row) => Bson::Document(model.decode(row, None)),
        Bson::Array(rows) => Bson::Array(
            rows.into_iter()
                .map(|value| decode_join(model, value))
                .collect(),
        ),
        other => other,
    }
}
