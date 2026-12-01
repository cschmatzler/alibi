//! Shared in-memory records for application-defined models.

mod debug;

use crate::store::{memory_transaction::merge_rows, memory_user_sort};
use crate::utils::javascript::slice_index;
use crate::utils::json::{JsDateReference, JsObject, JsString, JsValue};
use crate::{AuthError, AuthResult};
pub use debug::{MemoryDebugEntry, MemoryDebugLogs, MemoryOperation};
use indexmap::{IndexMap, IndexSet};
use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

/// Named records in an in-memory database.
pub type MemoryTables = IndexMap<String, Vec<JsObject>>;

/// Shared model collections and serial ID state.
#[derive(Clone, Default)]
pub struct MemoryDatabase {
    tables: Arc<Mutex<MemoryTables>>,
    serial_ids: Arc<Mutex<IndexMap<String, f64>>>,
}

impl MemoryDatabase {
    #[must_use]
    pub fn new(tables: MemoryTables) -> Self {
        Self {
            tables: Arc::new(Mutex::new(tables)),
            ..Self::default()
        }
    }

    /// Access the live model collections. Release the guard before using an adapter.
    /// # Errors
    /// Returns an error when the database's lock is poisoned.
    pub fn lock(&self) -> AuthResult<MutexGuard<'_, MemoryTables>> {
        self.tables
            .lock()
            .map_err(|_| AuthError::internal("Memory database lock poisoned"))
    }

    fn reserve_serial_id(&self, model: &str, rows: &[JsObject]) -> AuthResult<f64> {
        let mut counters = self
            .serial_ids
            .lock()
            .map_err(|_| AuthError::internal("Memory serial ID lock poisoned"))?;
        let counter = counters.entry(model.to_owned()).or_default();
        for row in rows {
            if let Some(JsValue::Number(id)) = row.get("id")
                && *id > *counter
            {
                *counter = *id;
            }
        }
        *counter += 1.0;
        Ok(*counter)
    }
}

/// A query over the native values of a custom model's physical fields.
#[derive(Clone, Debug)]
pub struct MemoryPredicate {
    pub field: JsString,
    pub value: JsValue,
    pub operator: MemoryOperator,
    pub connector: MemoryConnector,
    pub mode: MemoryMatchMode,
}

impl MemoryPredicate {
    #[must_use]
    pub fn equal(field: impl Into<JsString>, value: JsValue) -> Self {
        Self {
            field: field.into(),
            value,
            operator: MemoryOperator::Equal,
            connector: MemoryConnector::And,
            mode: MemoryMatchMode::Sensitive,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub enum MemoryConnector {
    #[default]
    And,
    Or,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum MemoryMatchMode {
    #[default]
    Sensitive,
    Insensitive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum MemoryOperator {
    #[default]
    Equal,
    NotEqual,
    In,
    NotIn,
    Contains,
    StartsWith,
    EndsWith,
    LessThan,
    LessThanOrEqual,
    GreaterThan,
    GreaterThanOrEqual,
}

impl MemoryOperator {
    const fn native(self) -> &'static str {
        match self {
            Self::Equal => "eq",
            Self::NotEqual => "ne",
            Self::In => "in",
            Self::NotIn => "not_in",
            Self::Contains => "contains",
            Self::StartsWith => "starts_with",
            Self::EndsWith => "ends_with",
            Self::LessThan => "lt",
            Self::LessThanOrEqual => "lte",
            Self::GreaterThan => "gt",
            Self::GreaterThanOrEqual => "gte",
        }
    }
}

/// Selection, ordering, and pagination for a custom model.
#[derive(Clone, Copy, Debug, Default)]
pub struct MemoryQuery<'a> {
    pub filter: &'a [MemoryPredicate],
    pub select: Option<&'a [JsString]>,
    pub sort: Option<MemorySort<'a>>,
    pub joins: &'a [MemoryJoin<'a>],
    pub offset: Option<f64>,
    pub limit: Option<f64>,
}

#[derive(Clone, Copy, Debug)]
pub struct MemorySort<'a> {
    pub field: &'a JsString,
    pub direction: MemorySortDirection,
}

#[derive(Clone, Copy, Debug, Default)]
pub enum MemorySortDirection {
    #[default]
    Ascending,
    Descending,
}

/// Join a physical model and expose its rows under the requested output field.
#[derive(Clone, Copy, Debug)]
pub struct MemoryJoin<'a> {
    pub model: &'a str,
    pub output: &'a str,
    pub from: &'a JsString,
    pub to: &'a JsString,
    pub relation: MemoryJoinRelation,
}

#[derive(Clone, Copy, Debug)]
pub enum MemoryJoinRelation {
    One,
    Many { limit: Option<f64> },
}

/// Mutable in-memory collections for custom model records.
///
/// Attached adapters share the original database and serialize each write.
#[derive(Clone)]
pub struct MemoryAdapter {
    database: MemoryDatabase,
    serial_ids: bool,
    native_joins: bool,
    default_find_many_limit: f64,
    debug: Option<Arc<debug::DebugState>>,
}

impl Default for MemoryAdapter {
    fn default() -> Self {
        Self::new(MemoryDatabase::default())
    }
}

impl MemoryAdapter {
    #[must_use]
    pub const fn new(database: MemoryDatabase) -> Self {
        Self {
            database,
            serial_ids: false,
            native_joins: true,
            default_find_many_limit: 100.0,
            debug: None,
        }
    }

    /// Use a different fallback limit when a query leaves it unspecified.
    #[must_use]
    pub const fn with_default_find_many_limit(mut self, limit: f64) -> Self {
        self.default_find_many_limit = limit;
        self
    }

    /// Resolve relations with separate adapter reads after paging the base rows.
    #[must_use]
    pub const fn with_fallback_joins(mut self) -> Self {
        self.native_joins = false;
        self
    }

    /// Generate serial IDs from the database, shared by attached adapters and transactions.
    #[must_use]
    pub const fn with_serial_ids(mut self) -> Self {
        self.serial_ids = true;
        self
    }

    /// Configure optional diagnostics for the adapter's database operations.
    #[must_use]
    pub fn with_debug_logs(mut self, mode: MemoryDebugLogs) -> Self {
        self.debug = debug::DebugState::new(mode);
        self
    }

    /// Return and clear the entries recorded in capture mode.
    pub fn take_debug_logs(&self) -> Vec<MemoryDebugEntry> {
        self.debug
            .as_deref()
            .map_or_else(Vec::new, debug::DebugState::take)
    }

    fn debug_call<'a>(
        &'a self,
        operation: MemoryOperation,
        model: &'a str,
    ) -> debug::DebugCall<'a> {
        debug::DebugCall::new(self.debug.as_deref(), operation, model)
    }

    /// Insert a record into the model, creating its collection when needed.
    /// # Errors
    /// Returns an error when the database's lock is poisoned.
    pub fn create(&self, model: &str, mut row: JsObject) -> AuthResult<JsObject> {
        let debug = self.debug_call(MemoryOperation::Create, model);
        debug.data(1, "Unsafe Input", || JsValue::Object(row.clone()));
        debug.data(2, "Parsed Input", || JsValue::Object(row.clone()));
        {
            let mut tables = self.database.lock()?;
            if self.serial_ids {
                let rows: &[JsObject] = tables.get(model).map_or(&[], Vec::as_slice);
                let id = self.database.reserve_serial_id(model, rows)?;
                _ = row.insert("id".into(), JsValue::Number(id));
            }
            tables
                .entry(model.to_owned())
                .or_default()
                .push(row.clone());
        }
        debug.emit(3, "DB Result", || [("res", JsValue::Object(row.clone()))]);
        debug.data(4, "Parsed Result", || JsValue::Object(row.clone()));
        Ok(row)
    }

    /// Read all model records matching the supplied predicates.
    /// # Errors
    /// Returns an error when the model or filter is invalid or the lock is poisoned.
    pub fn find(&self, model: &str, filter: &[MemoryPredicate]) -> AuthResult<Vec<JsObject>> {
        validate_filter(filter)?;
        self.read(model, filter, None, &[])
    }

    fn read(
        &self,
        model: &str,
        filter: &[MemoryPredicate],
        select: Option<&[JsString]>,
        joins: &[MemoryJoin<'_>],
    ) -> AuthResult<Vec<JsObject>> {
        let database = self.database.lock()?;
        let rows = database.get(model).ok_or_else(|| unknown_model(model))?;
        let rows: Vec<_> = matching_rows(rows, filter)?
            .into_iter()
            .map(|index| select_fields(&rows[index], select, joins))
            .collect();
        if !self.native_joins || joins.is_empty() || rows.is_empty() {
            return Ok(rows);
        }
        join_records(rows, &database, joins, self.default_find_many_limit)
    }

    /// Read the first matching record with optional projection and joins.
    /// # Errors
    /// Returns an error when the model, filter, or join is invalid or the lock is poisoned.
    pub fn find_one(
        &self,
        model: &str,
        filter: &[MemoryPredicate],
        select: Option<&[JsString]>,
        joins: &[MemoryJoin<'_>],
    ) -> AuthResult<Option<JsObject>> {
        let debug = self.debug_call(MemoryOperation::FindOne, model);
        validate_filter(filter)?;
        debug.emit(1, "", || {
            [
                ("where", debug::predicates(filter)),
                (
                    "select",
                    select.map_or(JsValue::Undefined, |fields| {
                        JsValue::Array(fields.iter().cloned().map(JsValue::String).collect())
                    }),
                ),
                ("join", debug::joins(joins, self.default_find_many_limit)),
            ]
        });
        let mut result = self.read(model, filter, select, joins)?.into_iter().next();
        debug.data(2, "DB Result", || debug::row(result.as_ref()));
        if let Some(row) = &mut result {
            self.complete_fallback_joins(std::slice::from_mut(row), joins)?;
        }
        debug.data(3, "Parsed Result", || debug::row(result.as_ref()));
        Ok(result)
    }

    /// Count all matching records before applying a page limit.
    /// # Errors
    /// Returns an error when the model or filter is invalid or the lock is poisoned.
    pub fn count(&self, model: &str, filter: &[MemoryPredicate]) -> AuthResult<usize> {
        let debug = self.debug_call(MemoryOperation::Count, model);
        validate_filter(filter)?;
        debug.emit(1, "", || [("where", debug::predicates(filter))]);
        let count = {
            let database = self.database.lock()?;
            let rows = database.get(model).ok_or_else(|| unknown_model(model))?;
            matching_rows(rows, filter)?.len()
        };
        debug.data(2, "", || JsValue::Number(count as f64));
        Ok(count)
    }

    /// Select fields, order the results, and apply JavaScript slice pagination.
    /// # Errors
    /// Returns an error when the query cannot read or order the model.
    pub fn find_many(&self, model: &str, query: MemoryQuery<'_>) -> AuthResult<Vec<JsObject>> {
        let debug = self.debug_call(MemoryOperation::FindMany, model);
        validate_filter(query.filter)?;
        let limit = query.limit.unwrap_or(self.default_find_many_limit);
        debug.emit(1, "", || {
            [
                ("where", debug::predicates(query.filter)),
                ("limit", JsValue::Number(limit)),
                (
                    "sortBy",
                    query.sort.map_or(JsValue::Undefined, |sort| {
                        let direction = match sort.direction {
                            MemorySortDirection::Ascending => "asc",
                            MemorySortDirection::Descending => "desc",
                        };
                        JsValue::Object(
                            [
                                ("field".into(), JsValue::String(sort.field.clone())),
                                ("direction".into(), JsValue::String(direction.into())),
                            ]
                            .into_iter()
                            .collect(),
                        )
                    }),
                ),
                (
                    "offset",
                    query.offset.map_or(JsValue::Undefined, JsValue::Number),
                ),
                (
                    "join",
                    debug::joins(query.joins, self.default_find_many_limit),
                ),
            ]
        });
        let mut rows = self.read(model, query.filter, query.select, query.joins)?;
        if let Some(sort) = query.sort
            && rows.len() > 1
        {
            rows = sort_rows(&rows, sort)?;
        }
        let start = query
            .offset
            .map_or(0, |offset| slice_index(offset, rows.len()));
        drop(rows.drain(..start));
        rows.truncate(slice_index(limit, rows.len()));
        let logged_rows = || JsValue::Array(rows.iter().cloned().map(JsValue::Object).collect());
        debug.data(2, "DB Result", logged_rows);
        self.complete_fallback_joins(&mut rows, query.joins)?;
        debug.data(3, "Parsed Result", || {
            JsValue::Array(rows.iter().cloned().map(JsValue::Object).collect())
        });
        Ok(rows)
    }

    fn complete_fallback_joins(
        &self,
        rows: &mut [JsObject],
        joins: &[MemoryJoin<'_>],
    ) -> AuthResult<()> {
        if self.native_joins || rows.is_empty() || joins.is_empty() {
            return Ok(());
        }
        let database = self.database.lock()?;
        for row in rows {
            // Each join uses the original base fields, even if a relation name
            // matches one of those fields.
            let mut relations = Vec::with_capacity(joins.len());
            for join in joins {
                let mut matching = match row.get(join.from) {
                    Some(key) if !key.is_null() && !key.is_undefined() => database
                        .get(join.model)
                        .ok_or_else(|| unknown_model(join.model))?
                        .iter()
                        .filter(|related| {
                            related
                                .get(join.to)
                                .is_some_and(|value| key.strictly_equal(value))
                        })
                        .collect::<Vec<_>>(),
                    _ => Vec::new(),
                };
                let value = match join.relation {
                    MemoryJoinRelation::One => matching
                        .first()
                        .map_or(JsValue::Null, |&row| JsValue::Object(row.clone())),
                    MemoryJoinRelation::Many { limit } => {
                        matching.truncate(slice_index(
                            limit.unwrap_or(self.default_find_many_limit),
                            matching.len(),
                        ));
                        JsValue::Array(matching.into_iter().cloned().map(JsValue::Object).collect())
                    }
                };
                relations.push((join.output.into(), value));
            }
            row.extend(relations);
        }
        Ok(())
    }

    /// Update the matching records and return the first updated record.
    /// An empty filter leaves the collection untouched.
    /// # Errors
    /// Returns an error when the model or filter is invalid or the lock is poisoned.
    pub fn update(
        &self,
        model: &str,
        filter: &[MemoryPredicate],
        patch: &JsObject,
    ) -> AuthResult<Option<JsObject>> {
        let debug = self.debug_call(MemoryOperation::Update, model);
        validate_filter(filter)?;
        if filter.is_empty() {
            return Ok(None);
        }
        debug.data(1, "Unsafe Input", || JsValue::Object(patch.clone()));
        debug.data(2, "Parsed Input", || JsValue::Object(patch.clone()));
        let result = self.mutate(model, filter, |rows, indices| {
            let first = indices.first().copied();
            for index in indices {
                rows[index].extend(patch.clone());
            }
            first.map(|index| rows[index].clone())
        })?;
        debug.data(3, "DB Result", || debug::row(result.as_ref()));
        debug.data(4, "Parsed Result", || debug::row(result.as_ref()));
        Ok(result)
    }

    /// Update every matching record and return the affected count.
    /// # Errors
    /// Returns an error when the model or filter is invalid or the lock is poisoned.
    pub fn update_many(
        &self,
        model: &str,
        filter: &[MemoryPredicate],
        patch: &JsObject,
    ) -> AuthResult<usize> {
        let debug = self.debug_call(MemoryOperation::UpdateMany, model);
        validate_filter(filter)?;
        debug.data(1, "Unsafe Input", || JsValue::Object(patch.clone()));
        debug.data(2, "Parsed Input", || JsValue::Object(patch.clone()));
        let count = self.mutate(model, filter, |rows, indices| {
            for index in &indices {
                rows[*index].extend(patch.clone());
            }
            indices.len()
        })?;
        debug.data(3, "DB Result", || JsValue::Number(count as f64));
        debug.data(4, "Parsed Result", || JsValue::Number(count as f64));
        Ok(count)
    }

    /// Remove matching records when a filter is supplied.
    /// # Errors
    /// Returns an error when the model or filter is invalid or the lock is poisoned.
    pub fn delete(&self, model: &str, filter: &[MemoryPredicate]) -> AuthResult<()> {
        let debug = self.debug_call(MemoryOperation::Delete, model);
        validate_filter(filter)?;
        debug.emit(1, "", || [("where", debug::predicates(filter))]);
        if !filter.is_empty() {
            _ = self.delete_matching(model, filter)?;
        }
        debug.emit(2, "DB Result", || []);
        Ok(())
    }

    /// Remove every matching record and return the affected count.
    /// # Errors
    /// Returns an error when the model or filter is invalid or the lock is poisoned.
    pub fn delete_many(&self, model: &str, filter: &[MemoryPredicate]) -> AuthResult<usize> {
        let debug = self.debug_call(MemoryOperation::DeleteMany, model);
        validate_filter(filter)?;
        debug.emit(1, "DeleteMany", || [("where", debug::predicates(filter))]);
        let count = self.delete_matching(model, filter)?;
        debug.data(2, "DB Result", || JsValue::Number(count as f64));
        Ok(count)
    }

    fn delete_matching(&self, model: &str, filter: &[MemoryPredicate]) -> AuthResult<usize> {
        self.mutate(model, filter, |rows, indices| {
            let count = indices.len();
            let mut matching = indices.into_iter().peekable();
            let mut current = 0;
            rows.retain(|_| {
                let keep = matching.next_if_eq(&current).is_none();
                current += 1;
                keep
            });
            count
        })
    }

    /// Atomically remove and return the first matching record.
    /// # Errors
    /// Returns an error when the model or filter is invalid or the lock is poisoned.
    pub fn consume_one(
        &self,
        model: &str,
        filter: &[MemoryPredicate],
    ) -> AuthResult<Option<JsObject>> {
        let debug = self.debug_call(MemoryOperation::ConsumeOne, model);
        validate_filter(filter)?;
        debug.emit(1, "ConsumeOne", || [("where", debug::predicates(filter))]);
        let result = self.mutate(model, filter, |rows, indices| {
            indices.first().map(|index| rows.remove(*index))
        })?;
        debug.data(2, "DB Result", || debug::row(result.as_ref()));
        debug.data(3, "Parsed Result", || debug::row(result.as_ref()));
        Ok(result)
    }

    /// Apply increments and then assignments to the first matching record.
    /// Missing and non-numeric counter values start at zero.
    /// # Errors
    /// Returns an error when the model or filter is invalid or the lock is poisoned.
    pub fn increment_one(
        &self,
        model: &str,
        filter: &[MemoryPredicate],
        increments: &[(JsString, f64)],
        set: &JsObject,
    ) -> AuthResult<Option<JsObject>> {
        if increments.is_empty() && set.is_empty() {
            return Err(AuthError::bad_request(
                "incrementOne requires a non-empty `increment` or `set`; both were empty.",
            ));
        }
        let debug = self.debug_call(MemoryOperation::IncrementOne, model);
        validate_filter(filter)?;
        debug.emit(1, "IncrementOne", || {
            [
                ("where", debug::predicates(filter)),
                (
                    "increment",
                    JsValue::Object(
                        increments
                            .iter()
                            .map(|(key, value)| (key.clone(), JsValue::Number(*value)))
                            .collect(),
                    ),
                ),
                ("set", JsValue::Object(set.clone())),
            ]
        });
        let result = self.mutate(model, filter, |rows, indices| {
            let row = rows.get_mut(*indices.first()?)?;
            for (field, delta) in increments {
                let previous = match row.get(field) {
                    Some(JsValue::Number(value)) => *value,
                    _ => 0.0,
                };
                _ = row.insert(field.clone(), JsValue::Number(previous + delta));
            }
            row.extend(set.clone());
            Some(row.clone())
        })?;
        debug.data(2, "DB Result", || debug::row(result.as_ref()));
        debug.data(3, "Parsed Result", || debug::row(result.as_ref()));
        Ok(result)
    }

    fn mutate<R>(
        &self,
        model: &str,
        filter: &[MemoryPredicate],
        apply: impl FnOnce(&mut Vec<JsObject>, Vec<usize>) -> R,
    ) -> AuthResult<R> {
        let mut database = self.database.lock()?;
        let rows = database
            .get_mut(model)
            .ok_or_else(|| unknown_model(model))?;
        let indices = matching_rows(rows, filter)?;
        Ok(apply(rows, indices))
    }

    /// Run work on a private snapshot and merge its changed rows into the shared
    /// database. An error discards the snapshot.
    ///
    /// # Errors
    /// Returns an error from the callback, a poisoned lock, or a non-scalar ID.
    pub async fn transaction<R>(
        &self,
        work: impl AsyncFnOnce(&Self) -> AuthResult<R>,
    ) -> AuthResult<R> {
        let base = self.database.lock()?.clone();
        let snapshot = Self {
            database: MemoryDatabase {
                tables: Arc::new(Mutex::new(snapshot_tables(&base))),
                serial_ids: Arc::clone(&self.database.serial_ids),
            },
            serial_ids: self.serial_ids,
            native_joins: self.native_joins,
            default_find_many_limit: self.default_find_many_limit,
            debug: self.debug.as_deref().and_then(debug::DebugState::fork),
        };
        let result = work(&snapshot).await?;
        let changed = snapshot.database.lock()?;
        let mut live = self.database.lock()?;
        let mut merged = live.clone();
        let models = base.keys().chain(changed.keys()).collect::<IndexSet<_>>();
        for model in models {
            let Some(changed_rows) = changed.get(model) else {
                _ = merged.shift_remove(model);
                continue;
            };
            let current = keyed(live.get(model).map_or(&[], Vec::as_slice))?;
            let before = keyed(base.get(model).map_or(&[], Vec::as_slice))?;
            let after = keyed(changed_rows)?;
            let pairs = merge_rows(
                current.iter().map(|(key, row)| (key, *row)),
                before.iter().map(|(key, row)| (key, *row)),
                after.iter().map(|(key, row)| (key, *row)),
            )?;
            _ = merged.insert(
                model.clone(),
                pairs.into_iter().map(|(_, row)| row).collect(),
            );
        }
        *live = merged;
        Ok(result)
    }
}

fn snapshot_tables(base: &MemoryTables) -> MemoryTables {
    let mut snapshot = base.clone();
    let mut dates = HashMap::new();
    for row in snapshot.values_mut().flatten() {
        for value in row.values_mut() {
            copy_date_references(value, &mut dates);
        }
    }
    snapshot
}

fn copy_date_references(value: &mut JsValue, seen: &mut HashMap<usize, JsDateReference>) {
    match value {
        JsValue::DateReference(date) => {
            *date = seen
                .entry(date.identity_key())
                .or_insert_with(|| JsDateReference::new(*date.value()))
                .clone();
        }
        JsValue::Array(values) => {
            for value in values {
                copy_date_references(value, seen);
            }
        }
        JsValue::Object(record) => {
            for value in record.values_mut() {
                copy_date_references(value, seen);
            }
        }
        _ => {}
    }
}

fn select_fields(
    row: &JsObject,
    select: Option<&[JsString]>,
    joins: &[MemoryJoin<'_>],
) -> JsObject {
    let Some(select) = select else {
        return row.clone();
    };
    if select.is_empty() && joins.is_empty() {
        return row.clone();
    }
    row.iter()
        .filter(|(field, _)| select.contains(field) || joins.iter().any(|join| join.from == *field))
        .map(|(field, value)| (field.clone(), value.clone()))
        .collect()
}

enum JoinedRows {
    One(Option<JsObject>),
    Many {
        rows: Vec<JsValue>,
        ids: IndexSet<RowId>,
        limit: f64,
    },
}

fn join_records(
    rows: Vec<JsObject>,
    database: &MemoryTables,
    joins: &[MemoryJoin<'_>],
    default_limit: f64,
) -> AuthResult<Vec<JsObject>> {
    let tables: Vec<_> = joins
        .iter()
        .map(|join| {
            database.get(join.model).ok_or_else(|| {
                AuthError::bad_request(format!("JoinOption model {} not found", join.model))
            })
        })
        .collect::<AuthResult<_>>()?;
    let mut groups = IndexMap::new();
    for row in rows {
        let id = row.get("id").unwrap_or(&JsValue::Undefined);
        let id = id.coerce_js_string().map_err(AuthError::bad_request)?;
        let (_, related) = groups.entry(id).or_insert_with(|| {
            let related: Vec<_> = joins
                .iter()
                .map(|join| match join.relation {
                    MemoryJoinRelation::One => JoinedRows::One(None),
                    MemoryJoinRelation::Many { limit } => JoinedRows::Many {
                        rows: Vec::new(),
                        ids: IndexSet::new(),
                        limit: limit.unwrap_or(default_limit),
                    },
                })
                .collect();
            (row.clone(), related)
        });
        for ((join, table), related) in joins.iter().zip(&tables).zip(related) {
            let key = row.get(join.from).unwrap_or(&JsValue::Undefined);
            let mut matching = table.iter().filter(|related| {
                let other = related.get(join.to).unwrap_or(&JsValue::Undefined);
                key.strictly_equal(other)
            });
            match related {
                JoinedRows::One(result) => *result = matching.next().cloned(),
                JoinedRows::Many { rows, ids, limit } => {
                    let mut count = 0.0;
                    for row in matching {
                        if count >= *limit {
                            break;
                        }
                        if ids.insert(row_id(row)?) {
                            rows.push(JsValue::Object(row.clone()));
                            count += 1.0;
                        }
                    }
                }
            }
        }
    }
    Ok(groups
        .into_values()
        .map(|(mut base, related)| {
            for (join, related) in joins.iter().zip(related) {
                let value = match related {
                    JoinedRows::One(row) => row.map_or(JsValue::Null, JsValue::Object),
                    JoinedRows::Many { rows, .. } => JsValue::Array(rows),
                };
                _ = base.insert(join.output.into(), value);
            }
            base
        })
        .collect())
}

fn sort_rows(rows: &[JsObject], sort: MemorySort<'_>) -> AuthResult<Vec<JsObject>> {
    let collator = icu_collator::Collator::try_new(
        icu_collator::CollatorPreferences::default(),
        icu_collator::options::CollatorOptions::default(),
    )
    .map_err(|error| AuthError::internal(error.to_string()))?;
    let error = RefCell::new(None);
    let value = |index: usize| rows[index].get(sort.field).unwrap_or(&JsValue::Undefined);
    let indices = memory_user_sort::indices(rows.len(), |left, right| {
        let order = compare_fields(value(left), value(right), &collator);
        let order = match order {
            Ok(order) => order,
            Err(reason) => {
                _ = error.borrow_mut().get_or_insert(reason);
                Ordering::Equal
            }
        };
        match sort.direction {
            MemorySortDirection::Ascending => order,
            MemorySortDirection::Descending => order.reverse(),
        }
    });
    if let Some(reason) = error.into_inner() {
        return Err(reason);
    }
    Ok(indices
        .into_iter()
        .map(|index| rows[index].clone())
        .collect())
}

fn compare_fields(
    left: &JsValue,
    right: &JsValue,
    collator: &icu_collator::CollatorBorrowed<'_>,
) -> AuthResult<Ordering> {
    use JsValue::{Bool, Null, Number, String, Undefined};

    if let (Some(left), Some(right)) = (left.as_date(), right.as_date()) {
        return Ok(left.timestamp_millis().cmp(&right.timestamp_millis()));
    }
    let compare_text = |left: &JsString, right: &JsString| {
        collator.compare_utf16(&left.code_units(), &right.code_units())
    };
    Ok(match (left, right) {
        (Null | Undefined, Null | Undefined) => Ordering::Equal,
        (Null | Undefined, _) => Ordering::Less,
        (_, Null | Undefined) => Ordering::Greater,
        (String(left), String(right)) => compare_text(left, right),
        (Number(left), Number(right)) => left.partial_cmp(right).unwrap_or(Ordering::Equal),
        (Bool(left), Bool(right)) => left.cmp(right),
        _ => compare_text(
            &left.coerce_js_string().map_err(AuthError::bad_request)?,
            &right.coerce_js_string().map_err(AuthError::bad_request)?,
        ),
    })
}

fn validate_filter(filter: &[MemoryPredicate]) -> AuthResult<()> {
    if filter
        .iter()
        .any(|term| term.operator == MemoryOperator::In && term.value.as_array().is_none())
    {
        return Err(AuthError::bad_request("Value must be an array"));
    }
    Ok(())
}

fn matching_rows(rows: &[JsObject], filter: &[MemoryPredicate]) -> AuthResult<Vec<usize>> {
    let mut matched = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        if matches(row, filter)? {
            matched.push(index);
        }
    }
    Ok(matched)
}

fn matches(row: &JsObject, filter: &[MemoryPredicate]) -> AuthResult<bool> {
    let Some((first, rest)) = filter.split_first() else {
        return Ok(true);
    };
    let mut matched = matches_term(row, first)?;
    for term in rest {
        let value = matches_term(row, term)?;
        matched = match term.connector {
            MemoryConnector::And => matched && value,
            MemoryConnector::Or => matched || value,
        };
    }
    Ok(matched)
}

fn matches_term(row: &JsObject, term: &MemoryPredicate) -> AuthResult<bool> {
    use MemoryOperator::{
        Contains, EndsWith, GreaterThan, GreaterThanOrEqual, In, LessThan, LessThanOrEqual, NotIn,
        StartsWith,
    };

    let lhs = row.get(&term.field).unwrap_or(&JsValue::Undefined);
    let rhs = &term.value;
    let op = term.operator;
    if matches!(
        op,
        LessThan | LessThanOrEqual | GreaterThan | GreaterThanOrEqual
    ) {
        return crate::user_query::matches_relational_operand(lhs, rhs, op.native())
            .map_err(AuthError::bad_request);
    }
    let insensitive = term.mode == MemoryMatchMode::Insensitive
        && (matches!(rhs, JsValue::String(_))
            || rhs
                .as_array()
                .is_some_and(|values| values.iter().all(|v| matches!(v, JsValue::String(_)))));

    if matches!(op, In | NotIn) {
        let operands = rhs
            .as_array()
            .ok_or_else(|| AuthError::bad_request("Value must be an array"))?;
        let matched = operands
            .iter()
            .any(|value| member_equal(lhs, value, insensitive));
        return Ok(matched == (op == In));
    }
    if matches!(op, Contains | StartsWith | EndsWith) {
        return string_matches(lhs, rhs, op, insensitive);
    }
    if insensitive
        && matches!(op, MemoryOperator::Equal | MemoryOperator::NotEqual)
        && let (JsValue::String(lhs), JsValue::String(rhs)) = (lhs, rhs)
    {
        return Ok(crate::user_query::matches_native_operand(
            &JsValue::String(lowercase(lhs)),
            &JsValue::String(lowercase(rhs)),
            op.native(),
        ));
    }
    Ok(crate::user_query::matches_native_operand(
        lhs,
        rhs,
        op.native(),
    ))
}

fn string_matches(
    lhs: &JsValue,
    rhs: &JsValue,
    operator: MemoryOperator,
    insensitive: bool,
) -> AuthResult<bool> {
    use MemoryOperator::{Contains, StartsWith};

    let (text, query) = if insensitive {
        let (JsValue::String(text), JsValue::String(query)) = (lhs, rhs) else {
            return Ok(false);
        };
        (lowercase(text), lowercase(query))
    } else {
        match (operator, lhs) {
            (_, JsValue::String(text)) => (
                text.clone(),
                rhs.coerce_js_string().map_err(AuthError::bad_request)?,
            ),
            (Contains, JsValue::Null | JsValue::Undefined) => return Ok(false),
            (Contains, JsValue::Array(items)) => {
                return Ok(items.iter().any(|item| member_equal(item, rhs, false)));
            }
            (Contains, _) => {
                return Err(AuthError::bad_request(
                    "record[field]?.includes is not a function",
                ));
            }
            (_, value) => {
                let member = if operator == StartsWith {
                    "startsWith"
                } else {
                    "endsWith"
                };
                let message = match value {
                    JsValue::Undefined => {
                        format!("Cannot read properties of undefined (reading '{member}')")
                    }
                    JsValue::Null => format!("Cannot read properties of null (reading '{member}')"),
                    _ => format!("record[field].{member} is not a function"),
                };
                return Err(AuthError::bad_request(message));
            }
        }
    };
    Ok(crate::user_query::matches_string_operand(
        &text,
        &query,
        operator.native(),
    ))
}

fn member_equal(lhs: &JsValue, rhs: &JsValue, insensitive: bool) -> bool {
    match (lhs, rhs) {
        (JsValue::String(lhs), JsValue::String(rhs)) if insensitive => {
            lowercase(lhs) == lowercase(rhs)
        }
        (JsValue::Number(lhs), JsValue::Number(rhs)) => {
            lhs == rhs || (lhs.is_nan() && rhs.is_nan())
        }
        _ => lhs.strictly_equal(rhs),
    }
}

fn lowercase(value: &JsString) -> JsString {
    if let Some(value) = value.as_str() {
        return value.to_lowercase().into();
    }
    let units = value.code_units();
    let mut lowered = Vec::with_capacity(units.len());
    let mut run = String::new();
    for character in char::decode_utf16(units.iter().copied()) {
        match character {
            Ok(character) => run.push(character),
            Err(error) => {
                lowered.extend(run.to_lowercase().encode_utf16());
                run.clear();
                lowered.push(error.unpaired_surrogate());
            }
        }
    }
    lowered.extend(run.to_lowercase().encode_utf16());
    JsString::from_code_units(lowered)
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum RowId {
    Undefined,
    Null,
    Bool(bool),
    Number(u64),
    String(JsString),
}

fn keyed(rows: &[JsObject]) -> AuthResult<Vec<(RowId, &JsObject)>> {
    rows.iter().map(|row| Ok((row_id(row)?, row))).collect()
}

fn row_id(row: &JsObject) -> AuthResult<RowId> {
    Ok(match row.get("id").unwrap_or(&JsValue::Undefined) {
        JsValue::Undefined => RowId::Undefined,
        JsValue::Null => RowId::Null,
        JsValue::Bool(value) => RowId::Bool(*value),
        JsValue::Number(value) if *value == 0.0 => RowId::Number(0),
        JsValue::Number(value) if value.is_nan() => RowId::Number(f64::NAN.to_bits()),
        JsValue::Number(value) => RowId::Number(value.to_bits()),
        JsValue::String(value) => RowId::String(value.clone()),
        _ => return Err(AuthError::bad_request("Memory row IDs must be scalar")),
    })
}

fn unknown_model(model: &str) -> AuthError {
    AuthError::internal(format!("Model {model} not found"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn debug_capture_keeps_operation_steps_and_transaction_instances() -> AuthResult<()> {
        let adapter = MemoryAdapter::default().with_debug_logs(MemoryDebugLogs::Capture);
        let row: JsObject = [
            ("id".into(), JsValue::String("fixture".into())),
            ("counter".into(), JsValue::Number(1.0)),
        ]
        .into_iter()
        .collect();
        let filter = [MemoryPredicate::equal(
            "id",
            JsValue::String("fixture".into()),
        )];
        let change = [("counter".into(), JsValue::Number(2.0))]
            .into_iter()
            .collect();
        let _ = adapter.create("record", row.clone())?;
        let _ = adapter.find_one("record", &filter, None, &[])?;
        let _ = adapter.find_many("record", MemoryQuery::default())?;
        let _ = adapter.count("record", &filter)?;
        let _ = adapter.update("record", &[], &change)?;
        let _ = adapter.update("record", &filter, &change)?;
        let _ = adapter.update_many("record", &filter, &change)?;
        let _ = adapter.increment_one(
            "record",
            &filter,
            &[("counter".into(), 1.0)],
            &JsObject::new(),
        )?;
        let _ = adapter.consume_one("record", &filter)?;
        adapter.delete("record", &filter)?;
        let _ = adapter.delete_many("record", &filter)?;

        let entries = adapter.take_debug_logs();
        assert_eq!(entries.len(), 30);
        assert!(
            entries
                .chunk_by(|a, b| a.sequence == b.sequence)
                .all(|steps| {
                    steps
                        .iter()
                        .zip(1..=steps.len() as u8)
                        .all(|(entry, step)| {
                            entry.step == step && usize::from(entry.steps) == steps.len()
                        })
                })
        );
        assert_eq!(
            entries[0].fields.get("data"),
            Some(&JsValue::Object(row.clone()))
        );
        assert_eq!(
            entries[2].fields.get("res"),
            Some(&JsValue::Object(row.clone()))
        );
        assert_eq!(
            entries[4].fields.get("where"),
            Some(&debug::predicates(&filter))
        );
        assert!(adapter.take_debug_logs().is_empty());

        adapter
            .transaction(async |snapshot| {
                let _ = snapshot.create("record", row)?;
                assert_eq!(snapshot.take_debug_logs().len(), 4);
                Ok(())
            })
            .await?;
        assert!(adapter.take_debug_logs().is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn transactions_copy_date_references_and_preserve_aliases() -> AuthResult<()> {
        let adapter = MemoryAdapter::default();
        let instant = chrono::DateTime::from_timestamp_millis(100)
            .ok_or_else(|| AuthError::internal("Invalid test timestamp"))?;
        let shared = JsValue::DateReference(JsDateReference::new(instant));
        let id = |id: &str| MemoryPredicate::equal("id", JsValue::String(id.into()));
        for name in ["one", "two"] {
            _ = adapter.create(
                "record",
                [
                    ("id".into(), JsValue::String(name.into())),
                    ("date".into(), shared.clone()),
                ]
                .into_iter()
                .collect(),
            )?;
        }
        let live_filter = [MemoryPredicate::equal("date", shared)];
        let copied = adapter
            .transaction(async |snapshot| {
                assert_eq!(snapshot.count("record", &live_filter)?, 0);
                let copied = snapshot
                    .find_one("record", &[id("one")], None, &[])?
                    .and_then(|row| row.get("date").cloned())
                    .ok_or_else(|| AuthError::internal("Missing copied date"))?;
                assert_eq!(
                    snapshot.count("record", &[MemoryPredicate::equal("date", copied.clone())])?,
                    2
                );
                _ = snapshot.update(
                    "record",
                    &[id("one")],
                    &[("changed".into(), JsValue::Bool(true))]
                        .into_iter()
                        .collect(),
                )?;
                Ok(copied)
            })
            .await?;
        let rows = adapter.find("record", &live_filter)?;
        assert!(
            matches!(rows.as_slice(), [row] if row.get("id").and_then(JsValue::as_str) == Some("two"))
        );
        let rows = adapter.find("record", &[MemoryPredicate::equal("date", copied)])?;
        assert!(
            matches!(rows.as_slice(), [row] if row.get("id").and_then(JsValue::as_str) == Some("one"))
        );
        Ok(())
    }
}
