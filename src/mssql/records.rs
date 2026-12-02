use super::store::values::Value;
use super::{MssqlConnection, query_error};
use alibi_core::{AuthError, AuthResult, config::FindManyLimit};
use std::fmt::Write as _;
use tiberius::{Row, ToSql};

/// One physical comparison supported by the SQL Server auth adapter.
#[derive(Clone, Copy)]
pub enum MssqlComparison<'a> {
    Equal(&'a dyn ToSql),
    NotEqual(&'a dyn ToSql),
    Greater(&'a dyn ToSql),
    GreaterOrEqual(&'a dyn ToSql),
    Less(&'a dyn ToSql),
    LessOrEqual(&'a dyn ToSql),
    IsNull,
    IsNotNull,
    In(&'a [&'a dyn ToSql]),
    NotIn(&'a [&'a dyn ToSql]),
    Like(&'a dyn ToSql),
}

/// Group predicates as Better Auth does: every AND condition and any OR condition.
#[derive(Clone, Copy, Default)]
pub struct MssqlFilter<'a> {
    pub all: &'a [(&'a str, MssqlComparison<'a>)],
    pub any: &'a [(&'a str, MssqlComparison<'a>)],
}

/// A physical sort column and direction.
#[derive(Clone, Copy)]
pub struct MssqlOrder<'a> {
    pub column: &'a str,
    pub descending: bool,
}

/// A physical auth model on SQL Server.
#[derive(Clone, Copy)]
pub struct MssqlRelation<'a> {
    pub schema: Option<&'a str>,
    pub table: &'a str,
    pub id: &'a str,
}

pub(super) enum JoinedColumns<'a> {
    RelatedRow,
    BaseRow,
    BaseWith { field: &'a str, alias: &'a str },
}

pub(super) struct ToOneJoin<'a> {
    pub related: MssqlRelation<'a>,
    pub foreign_key: &'a str,
    pub columns: JoinedColumns<'a>,
}

impl MssqlRelation<'_> {
    pub(super) async fn table_exists(&self, connection: &mut MssqlConnection) -> AuthResult<bool> {
        let quote = |name: &str| format!("[{}]", name.replace(']', "]]"));
        let table = self.schema.map_or_else(
            || quote(self.table),
            |schema| format!("{}.{}", quote(schema), quote(self.table)),
        );
        let row = connection
            .query("SELECT OBJECT_ID(@P1, N'U')", &[&table])
            .await
            .map_err(query_error)?
            .into_row()
            .await
            .map_err(query_error)?;
        Ok(match row {
            Some(row) => row
                .try_get::<i32, _>(0_usize)
                .map_err(query_error)?
                .is_some(),
            None => false,
        })
    }

    // Keep parent keys stable while dependent NO ACTION foreign keys are updated.
    pub(super) async fn lock_for_delete(
        &self,
        connection: &mut MssqlConnection,
        filter: MssqlFilter<'_>,
    ) -> AuthResult<()> {
        let mut statement = Statement::new("SELECT ");
        statement.identifier(self.id);
        statement.sql.push_str(" FROM ");
        statement.relation(self);
        statement.sql.push_str(" WITH (XLOCK, HOLDLOCK)");
        statement.filter(filter, " WHERE ");
        _ = statement.all(connection).await?;
        Ok(())
    }

    pub(super) async fn change_references(
        &self,
        connection: &mut MssqlConnection,
        field: &str,
        parent: &Self,
        scope: MssqlFilter<'_>,
        action: ReferenceChange,
    ) -> AuthResult<()> {
        let mut statement = Statement::new(match action {
            ReferenceChange::Delete => "DELETE FROM ",
            ReferenceChange::SetNull => "UPDATE ",
        });
        statement.relation(self);
        if matches!(action, ReferenceChange::SetNull) {
            statement.sql.push_str(" SET ");
            statement.identifier(field);
            statement.sql.push_str(" = NULL");
        }
        statement.sql.push_str(" WHERE ");
        statement.identifier(field);
        statement.sql.push_str(" IN (SELECT ");
        statement.identifier(parent.id);
        statement.sql.push_str(" FROM ");
        statement.relation(parent);
        statement.filter(scope, " WHERE ");
        statement.sql.push(')');
        _ = connection
            .execute(statement.sql, &statement.args)
            .await
            .map_err(query_error)?;
        Ok(())
    }

    /// Insert a record and return its database-generated postimage.
    pub async fn insert(
        &self,
        connection: &mut MssqlConnection,
        columns: &[(&str, &dyn ToSql)],
    ) -> AuthResult<Row> {
        let mut statement = Statement::new("INSERT INTO ");
        statement.relation(self);
        if columns.is_empty() {
            statement.sql.push_str(" OUTPUT inserted.* DEFAULT VALUES");
        } else {
            statement.sql.push_str(" (");
            projection(&mut statement, columns.iter().map(|(name, _)| *name));
            statement.sql.push_str(") OUTPUT inserted.* VALUES (");
            for (index, (_, value)) in columns.iter().enumerate() {
                if index > 0 {
                    statement.sql.push_str(", ");
                }
                statement.bind(*value);
            }
            statement.sql.push(')');
        }
        statement
            .first(connection)
            .await?
            .ok_or_else(|| AuthError::internal("SQL Server insert returned no record"))
    }

    /// Read a page from the physical model using SQL Server's TOP or OFFSET mode.
    pub async fn find_many(
        &self,
        connection: &mut MssqlConnection,
        fields: &[&str],
        filter: MssqlFilter<'_>,
        order: Option<MssqlOrder<'_>>,
        limit: Option<i64>,
        offset: Option<i64>,
    ) -> AuthResult<Vec<Row>> {
        let top = limit
            .filter(|_| offset.is_none())
            .map(|limit| limit.to_string());
        let fetch = limit.filter(|limit| *limit != 0).unwrap_or(100);
        let range = offset
            .as_ref()
            .map(|offset| (offset as &dyn ToSql, &fetch as &dyn ToSql));
        self.select(fields, filter, order, top.as_deref(), range, false)
            .all(connection)
            .await
    }

    pub(super) async fn find_many_source(
        &self,
        connection: &mut MssqlConnection,
        fields: &[&str],
        filter: MssqlFilter<'_>,
        order: Option<MssqlOrder<'_>>,
        limit: Option<f64>,
        offset: Option<f64>,
    ) -> AuthResult<Vec<Row>> {
        let top = limit
            .filter(|_| offset.is_none())
            .map(source_top)
            .transpose()?;
        let bound = if let Some(offset) = offset {
            let fetch = limit
                .filter(|limit| *limit != 0.0 && !limit.is_nan())
                .unwrap_or(100.0);
            Some((Value::number(offset)?, Value::number(fetch)?))
        } else {
            None
        };
        let range = bound
            .as_ref()
            .map(|(offset, fetch)| (offset as &dyn ToSql, fetch as &dyn ToSql));
        self.select(fields, filter, order, top.as_deref(), range, false)
            .all(connection)
            .await
    }

    // Apply the source model's TOP before adding the one-to-one relation.
    pub(super) async fn join_page(
        &self,
        connection: &mut MssqlConnection,
        filter: MssqlFilter<'_>,
        limit: FindManyLimit,
        join: ToOneJoin<'_>,
    ) -> AuthResult<Vec<Row>> {
        let top = match limit {
            FindManyLimit::Integer(limit) => i64::try_from(limit).unwrap_or(i64::MAX).to_string(),
            FindManyLimit::Number(limit) => source_top(limit)?,
        };
        let key = [join.foreign_key];
        let (fields, mut statement, clause) = match join.columns {
            JoinedColumns::RelatedRow => (
                &key[..],
                Statement::new("SELECT [related].*"),
                ") AS [base] INNER JOIN ",
            ),
            JoinedColumns::BaseRow => (
                &[][..],
                Statement::new("SELECT [base].*"),
                ") AS [base] INNER JOIN ",
            ),
            JoinedColumns::BaseWith { field, alias } => {
                let mut statement = Statement::new("SELECT [related].");
                statement.identifier(field);
                statement.sql.push_str(" AS ");
                statement.identifier(alias);
                statement.sql.push_str(", [base].*");
                (&[][..], statement, ") AS [base] LEFT JOIN ")
            }
        };
        let page = self.select(fields, filter, None, Some(&top), None, false);
        statement.args = page.args;
        statement.sql.push_str(" FROM (");
        statement.sql.push_str(&page.sql);
        statement.sql.push_str(clause);
        statement.relation(&join.related);
        statement.sql.push_str(" AS [related] ON [related].");
        statement.identifier(join.related.id);
        statement.sql.push_str(" = [base].");
        statement.identifier(join.foreign_key);
        statement.all(connection).await
    }

    fn select<'a>(
        &self,
        fields: &[&str],
        filter: MssqlFilter<'a>,
        order: Option<MssqlOrder<'_>>,
        top: Option<&str>,
        range: Option<(&'a dyn ToSql, &'a dyn ToSql)>,
        update_lock: bool,
    ) -> Statement<'a> {
        let mut statement = Statement::new("SELECT ");
        if let Some(top) = top {
            // TOP receives only a number rendered by the caller, like Kysely.
            statement.sql.push_str("TOP (");
            statement.sql.push_str(top);
            statement.sql.push_str(") ");
        }
        projection(&mut statement, fields.iter().copied());
        statement.sql.push_str(" FROM ");
        statement.relation(self);
        if update_lock {
            statement.sql.push_str(" WITH (UPDLOCK, HOLDLOCK)");
        }
        statement.filter(filter, " WHERE ");
        if let Some(order) = order.or_else(|| {
            range.map(|_| MssqlOrder {
                column: self.id,
                descending: false,
            })
        }) {
            statement.sql.push_str(" ORDER BY ");
            statement.identifier(order.column);
            if order.descending {
                statement.sql.push_str(" DESC");
            }
        }
        if let Some((offset, fetch)) = range {
            statement.sql.push_str(" OFFSET ");
            statement.bind(offset);
            statement.sql.push_str(" ROWS FETCH NEXT ");
            statement.bind(fetch);
            statement.sql.push_str(" ROWS ONLY");
        }
        statement
    }

    pub(super) async fn first_for_update(
        &self,
        connection: &mut MssqlConnection,
        filter: MssqlFilter<'_>,
    ) -> AuthResult<Option<Row>> {
        self.select(&[], filter, None, Some("1"), None, true)
            .first(connection)
            .await
    }

    pub(super) async fn page_for_update(
        &self,
        connection: &mut MssqlConnection,
        filter: MssqlFilter<'_>,
        limit: alibi_core::config::FindManyLimit,
    ) -> AuthResult<Vec<Row>> {
        let top = match limit {
            alibi_core::config::FindManyLimit::Integer(value) => value.to_string(),
            alibi_core::config::FindManyLimit::Number(value) => {
                alibi_core::utils::json::JsValue::Number(value)
                    .coerce_string()
                    .map_err(AuthError::internal)?
            }
        };
        self.select(&[], filter, None, Some(&top), None, true)
            .all(connection)
            .await
    }

    /// Count records that satisfy the physical filter.
    pub async fn count(
        &self,
        connection: &mut MssqlConnection,
        filter: MssqlFilter<'_>,
    ) -> AuthResult<u64> {
        let mut statement = Statement::new("SELECT COUNT(*) FROM ");
        statement.relation(self);
        statement.filter(filter, " WHERE ");
        let row = statement
            .first(connection)
            .await?
            .ok_or_else(|| AuthError::internal("SQL Server count returned no record"))?;
        let count = row
            .try_get::<i32, _>(0_usize)
            .map_err(query_error)?
            .ok_or_else(|| AuthError::internal("SQL Server count returned no value"))?;
        u64::try_from(count)
            .map_err(|_| AuthError::internal("SQL Server count returned a negative value"))
    }

    /// Update matching records and return the first postimage.
    pub async fn update(
        &self,
        connection: &mut MssqlConnection,
        filter: MssqlFilter<'_>,
        assignments: &[(&str, &dyn ToSql)],
    ) -> AuthResult<Option<Row>> {
        let mut statement = Statement::new("UPDATE ");
        statement.relation(self);
        statement.sql.push_str(" SET ");
        let mut first = true;
        for (column, value) in assignments {
            statement.assignment(column, *value, false, &mut first);
        }
        statement.sql.push_str(" OUTPUT inserted.*");
        statement.filter(filter, " WHERE ");
        statement.first(connection).await
    }

    /// Delete all matching records and return the affected-row count.
    pub async fn delete_many(
        &self,
        connection: &mut MssqlConnection,
        filter: MssqlFilter<'_>,
    ) -> AuthResult<u64> {
        let mut statement = Statement::new("DELETE FROM ");
        statement.relation(self);
        statement.filter(filter, " WHERE ");
        connection
            .execute(statement.sql, &statement.args)
            .await
            .map(|result| result.total())
            .map_err(query_error)
    }

    /// Remove one matching record and return its preimage.
    pub async fn consume_one(
        &self,
        connection: &mut MssqlConnection,
        filter: MssqlFilter<'_>,
    ) -> AuthResult<Option<Row>> {
        let delete = |destination: Option<&str>| {
            let mut statement = Statement::new("DELETE FROM ");
            statement.relation(self);
            statement.sql.push_str(" OUTPUT deleted.*");
            if let Some(destination) = destination {
                statement.sql.push_str(" INTO ");
                statement.identifier(destination);
            }
            self.single_row_guard(&mut statement, filter);
            statement
        };
        if !["user", "oauthClient"]
            .iter()
            .any(|table| table.eq_ignore_ascii_case(self.table))
        {
            return delete(None).first(connection).await;
        }

        // OAuth migration can install delete triggers on these two tables.
        // Copy the row shape without copying IDENTITY so OUTPUT can use INTO.
        let destination = format!("#alibi_consumed_{}", uuid::Uuid::new_v4().simple());
        let delete = delete(Some(&destination));
        let mut batch = Statement::new("SELECT TOP (0) [source].* INTO ");
        batch.identifier(&destination);
        batch.sql.push_str(" FROM ");
        batch.relation(self);
        batch
            .sql
            .push_str(" AS [source] CROSS JOIN (SELECT 1 AS [present]) AS [shape]; ");
        batch.sql.push_str(&delete.sql);
        batch.sql.push_str("; SELECT * FROM ");
        batch.identifier(&destination);
        batch.sql.push_str("; DROP TABLE ");
        batch.identifier(&destination);
        batch.args = delete.args;
        batch.first(connection).await
    }

    /// Atomically increment and set fields on one matching record and return its postimage.
    pub async fn increment_one(
        &self,
        connection: &mut MssqlConnection,
        filter: MssqlFilter<'_>,
        set: &[(&str, &dyn ToSql)],
        increment: &[(&str, &dyn ToSql)],
    ) -> AuthResult<Option<Row>> {
        let mut statement = Statement::new("UPDATE ");
        statement.relation(self);
        statement.sql.push_str(" SET ");
        let mut first = true;
        // An increment supersedes an absolute assignment to the same field.
        for (column, value) in set.iter().filter(|(column, _)| {
            increment
                .iter()
                .all(|(incremented, _)| incremented != column)
        }) {
            statement.assignment(column, *value, false, &mut first);
        }
        for (column, value) in increment {
            statement.assignment(column, *value, true, &mut first);
        }
        if first {
            return Err(AuthError::bad_request(
                "incrementOne requires a non-empty `increment` or `set`; both were empty.",
            ));
        }
        statement.sql.push_str(" OUTPUT inserted.*");
        self.single_row_guard(&mut statement, filter);
        statement.first(connection).await
    }

    fn single_row_guard<'f>(&self, statement: &mut Statement<'f>, filter: MssqlFilter<'f>) {
        statement.sql.push_str(" WHERE ");
        statement.identifier(self.id);
        statement.sql.push_str(" IN (SELECT TOP (1) ");
        statement.identifier(self.id);
        statement.sql.push_str(" FROM ");
        statement.relation(self);
        statement.filter(filter, " WHERE ");
        statement.sql.push(')');
        // The outer guard rechecks a row if a preceding writer changed it.
        statement.filter(filter, " AND ");
    }
}

fn source_top(limit: f64) -> AuthResult<String> {
    alibi_core::utils::json::JsValue::Number(limit)
        .coerce_string()
        .map_err(AuthError::internal)
}

pub(super) enum ReferenceChange {
    Delete,
    SetNull,
}

struct Statement<'a> {
    sql: String,
    args: Vec<&'a dyn ToSql>,
}

impl<'a> Statement<'a> {
    fn new(sql: &str) -> Self {
        Self {
            sql: sql.to_owned(),
            args: Vec::new(),
        }
    }

    fn identifier(&mut self, name: &str) {
        self.sql.push('[');
        self.sql.push_str(&name.replace(']', "]]"));
        self.sql.push(']');
    }

    fn relation(&mut self, relation: &MssqlRelation<'_>) {
        if let Some(schema) = relation.schema {
            self.identifier(schema);
            self.sql.push('.');
        }
        self.identifier(relation.table);
    }

    fn bind(&mut self, value: &'a dyn ToSql) {
        self.args.push(value);
        _ = write!(self.sql, "@P{}", self.args.len());
    }

    fn filter(&mut self, filter: MssqlFilter<'a>, prefix: &str) {
        let mut separator = prefix;
        for (conditions, connector) in [(filter.all, " AND "), (filter.any, " OR ")] {
            if conditions.is_empty() {
                continue;
            }
            self.sql.push_str(separator);
            self.sql.push('(');
            for (index, (column, comparison)) in conditions.iter().enumerate() {
                if index > 0 {
                    self.sql.push_str(connector);
                }
                self.predicate(column, comparison);
            }
            self.sql.push(')');
            separator = " AND ";
        }
    }

    fn predicate(&mut self, column: &str, comparison: &MssqlComparison<'a>) {
        use MssqlComparison as C;
        match comparison {
            C::In(values) | C::NotIn(values) => {
                let inverse = matches!(comparison, C::NotIn(_));
                if values.is_empty() {
                    self.sql.push_str(if inverse { "1 = 1" } else { "1 = 0" });
                    return;
                }
                self.identifier(column);
                self.sql
                    .push_str(if inverse { " NOT IN (" } else { " IN (" });
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        self.sql.push_str(", ");
                    }
                    self.bind(*value);
                }
                self.sql.push(')');
            }
            C::IsNull | C::IsNotNull => {
                self.identifier(column);
                self.sql.push_str(if matches!(comparison, C::IsNull) {
                    " IS NULL"
                } else {
                    " IS NOT NULL"
                });
            }
            C::Equal(value) => self.compare(column, " = ", *value),
            C::NotEqual(value) => self.compare(column, " <> ", *value),
            C::Greater(value) => self.compare(column, " > ", *value),
            C::GreaterOrEqual(value) => self.compare(column, " >= ", *value),
            C::Less(value) => self.compare(column, " < ", *value),
            C::LessOrEqual(value) => self.compare(column, " <= ", *value),
            C::Like(value) => self.compare(column, " LIKE ", *value),
        }
    }

    fn compare(&mut self, column: &str, operator: &str, value: &'a dyn ToSql) {
        self.identifier(column);
        self.sql.push_str(operator);
        self.bind(value);
    }

    fn assignment(
        &mut self,
        column: &str,
        value: &'a dyn ToSql,
        increment: bool,
        first: &mut bool,
    ) {
        if !*first {
            self.sql.push_str(", ");
        }
        *first = false;
        self.identifier(column);
        self.sql.push_str(" = ");
        if increment {
            self.identifier(column);
            self.sql.push_str(" + ");
        }
        self.bind(value);
    }

    async fn all(self, connection: &mut MssqlConnection) -> AuthResult<Vec<Row>> {
        connection
            .query(self.sql, &self.args)
            .await
            .map_err(query_error)?
            .into_first_result()
            .await
            .map_err(query_error)
    }

    async fn first(self, connection: &mut MssqlConnection) -> AuthResult<Option<Row>> {
        connection
            .query(self.sql, &self.args)
            .await
            .map_err(query_error)?
            .into_row()
            .await
            .map_err(query_error)
    }
}

fn projection(statement: &mut Statement<'_>, columns: impl IntoIterator<Item = impl AsRef<str>>) {
    let mut columns = columns.into_iter().peekable();
    if columns.peek().is_none() {
        statement.sql.push('*');
        return;
    }
    for (index, column) in columns.enumerate() {
        if index > 0 {
            statement.sql.push_str(", ");
        }
        statement.identifier(column.as_ref());
    }
}
