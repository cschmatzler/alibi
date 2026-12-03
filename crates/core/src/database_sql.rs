//! Relation qualification shared by relational adapters.
use crate::error::{AuthError, AuthResult};
use sqlparser::{
    ast::{
        AssignmentTarget, ColumnOption, Expr, Ident, IndexConstraint, ObjectName, ObjectNamePart,
        Query, SelectItem, SetExpr, Statement, TableConstraint, VisitMut, VisitorMut, visit_relations,
    },
    dialect::{GenericDialect, PostgreSqlDialect, SQLiteDialect},
    parser::Parser,
    tokenizer::{Token, Tokenizer},
};
use std::ops::ControlFlow;

/// Split a bundled SQLite migration into prepared statements for D1 batching.
#[doc(hidden)]
pub fn sqlite_migration_statements(script: &str) -> AuthResult<Vec<String>> {
    let statements = Parser::parse_sql(&SQLiteDialect {}, script)
        .map_err(|error| AuthError::internal(format!("Cannot parse bundled SQLite migration: {error}")))?;
    Ok(statements.into_iter().map(|statement| statement.to_string()).collect())
}

/// Qualify physical relations without touching values, columns or bind positions.
pub fn qualify_schema(sql: &str, schema: &str) -> AuthResult<String> {
    struct Qualifier<'a> {
        schema: &'a str,
        ctes: Vec<Vec<String>>,
    }
    impl VisitorMut for Qualifier<'_> {
        type Break = ();
        fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<()> {
            self.ctes.push(
                query
                    .with
                    .as_ref()
                    .map(|with| {
                        with.cte_tables
                            .iter()
                            .map(|cte| cte.alias.name.value.clone())
                            .collect()
                    })
                    .unwrap_or_default(),
            );
            ControlFlow::Continue(())
        }
        fn post_visit_query(&mut self, _: &mut Query) -> ControlFlow<()> {
            _ = self.ctes.pop();
            ControlFlow::Continue(())
        }
        fn pre_visit_statement(&mut self, statement: &mut Statement) -> ControlFlow<()> {
            if let Statement::CreateTable(table) = statement {
                // Foreign-key targets are ObjectNames but are not annotated as
                // relations by sqlparser's visitor, so visit them explicitly.
                for column in &mut table.columns {
                    for option in &mut column.options {
                        if let ColumnOption::ForeignKey(key) = &mut option.option {
                            _ = self.pre_visit_relation(&mut key.foreign_table);
                        }
                    }
                }
                for constraint in &mut table.constraints {
                    if let TableConstraint::ForeignKey(key) = constraint {
                        _ = self.pre_visit_relation(&mut key.foreign_table);
                    }
                }
            }
            ControlFlow::Continue(())
        }
        fn pre_visit_relation(&mut self, relation: &mut ObjectName) -> ControlFlow<()> {
            if let [ObjectNamePart::Identifier(name)] = relation.0.as_slice()
                && !self.ctes.iter().any(|scope| scope.contains(&name.value))
            {
                relation.0.insert(
                    0,
                    ObjectNamePart::Identifier(Ident::with_quote('"', self.schema)),
                );
            }
            ControlFlow::Continue(())
        }
    }
    let mut statements = Parser::parse_sql(&PostgreSqlDialect {}, sql)
        .map_err(|error| AuthError::internal(format!("Cannot qualify auth SQL: {error}")))?;
    _ = statements.visit(&mut Qualifier {
        schema,
        ctes: Vec::new(),
    });
    Ok(statements
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; "))
}

/// Apply a factor storage mapping only to statements targeting the factor table.
/// Result aliases stay canonical so typed model decoding remains unchanged.
pub fn map_two_factor(
    sql: &str,
    mapping: &crate::config::TwoFactorDatabaseConfig,
) -> AuthResult<String> {
    let columns = mapping
        .columns
        .iter()
        .map(|(name, value)| {
            (
                crate::config::two_factor_column(name).to_owned(),
                value.clone(),
            )
        })
        .collect();
    map_model(sql, "twoFactor", &mapping.table_name, &columns, false)
}
/// Apply SSO storage mapping while retaining canonical typed result aliases.
pub fn map_sso_provider(
    sql: &str,
    mapping: &crate::config::SsoProviderDatabaseConfig,
) -> AuthResult<String> {
    let columns = mapping
        .columns
        .iter()
        .map(|(name, value)| {
            (
                crate::config::sso_provider_column(name).to_owned(),
                value.clone(),
            )
        })
        .collect();
    map_model(sql, "ssoProvider", &mapping.table_name, &columns, false)
}

/// Bind typed API-key statements to application relations and columns.
pub fn map_api_key(sql: &str, mapping: &crate::config::ApiKeyDatabaseConfig) -> AuthResult<String> {
    map_model(
        sql,
        crate::config::ApiKeyDatabaseConfig::TABLE,
        &mapping.table_name,
        &mapping.columns,
        true,
    )
}

/// Render the bundled API-key schema under configured physical names.
pub fn api_key_schema_statements(
    schema: &str,
    mapping: &crate::config::ApiKeyDatabaseConfig,
    mysql: bool,
) -> AuthResult<Vec<String>> {
    mapping.validate()?;
    let quote = if mysql { '`' } else { '"' };
    let ident = |name: &str| Ident::with_quote(quote, name);
    let table_name = ObjectName::from(vec![ident(mapping.table_name.as_str())]);
    let invalid = || AuthError::internal("Unexpected bundled API key schema");
    let mut statements = Vec::new();
    for sql in schema.split(';').filter(|sql| alibi_schema_registry::is_api_key_statement(sql)) {
        statements.extend(Parser::parse_sql(&GenericDialect {}, sql).map_err(|_| invalid())?);
    }
    let mut statements = statements.into_iter();
    let Some(Statement::CreateTable(mut table)) = statements.next() else {
        return Err(invalid());
    };
    table.name = table_name.clone();
    table.if_not_exists = true;
    for column in &mut table.columns {
        column.name = ident(mapping.column(&column.name.value));
    }
    let mut indexes = Vec::new();
    for statement in statements {
        let Statement::CreateIndex(mut index) = statement else {
            return Err(invalid());
        };
        let [column] = index.columns.as_mut_slice() else {
            return Err(invalid());
        };
        let Expr::Identifier(field) = &mut column.column.expr else {
            return Err(invalid());
        };
        let physical = mapping.column(&field.value);
        let name = ident(&format!("{}_{physical}_idx", mapping.table_name));
        *field = ident(physical);
        if mysql {
            table.constraints.push(TableConstraint::Index(IndexConstraint {
                display_as_key: false,
                name: Some(name),
                index_type: index.using,
                columns: index.columns,
                index_options: index.index_options,
            }));
        } else {
            index.name = Some(ObjectName::from(vec![name]));
            index.table_name = table_name.clone();
            index.if_not_exists = true;
            indexes.push(index.to_string());
        }
    }
    let mut sql = vec![table.to_string()];
    sql.extend(indexes);
    Ok(sql)
}

fn map_model(
    sql: &str,
    canonical: &str,
    table_name: &str,
    columns: &std::collections::HashMap<String, String>,
    alias_projection: bool,
) -> AuthResult<String> {
    struct Mapper<'a> {
        canonical: &'a str,
        table_name: &'a str,
        columns: &'a std::collections::HashMap<String, String>,
        alias_projection: bool,
    }
    impl Mapper<'_> {
        fn identifier(&self, identifier: &mut Ident) {
            let physical = if identifier.value == self.canonical {
                Some(self.table_name)
            } else {
                self.columns.get(&identifier.value).map(String::as_str)
            };
            if let Some(physical) = physical {
                *identifier = Ident::with_quote(identifier.quote_style.unwrap_or('"'), physical);
            }
        }
        fn name(&self, name: &mut ObjectName) {
            for part in &mut name.0 {
                if let ObjectNamePart::Identifier(identifier) = part {
                    self.identifier(identifier);
                }
            }
        }

        fn projection(&self, items: &mut [SelectItem]) {
            if !self.alias_projection {
                return;
            }
            for item in items {
                let SelectItem::UnnamedExpr(expr) = item else {
                    continue;
                };
                let column = match expr {
                    Expr::Identifier(column) => Some(column),
                    Expr::CompoundIdentifier(parts) => parts.last_mut(),
                    _ => None,
                };
                if let Some(column) = column
                    && self.columns.get(&column.value).is_some_and(|name| name != &column.value)
                {
                    *item = SelectItem::ExprWithAlias {
                        alias: column.clone(),
                        expr: expr.clone(),
                    };
                }
            }
        }
    }
    impl VisitorMut for Mapper<'_> {
        type Break = ();
        fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<()> {
            if let SetExpr::Select(select) = query.body.as_mut() {
                self.projection(&mut select.projection);
            }
            ControlFlow::Continue(())
        }
        fn pre_visit_relation(&mut self, name: &mut ObjectName) -> ControlFlow<()> {
            self.name(name);
            ControlFlow::Continue(())
        }
        fn pre_visit_expr(&mut self, expression: &mut Expr) -> ControlFlow<()> {
            match expression {
                Expr::Identifier(identifier) => self.identifier(identifier),
                Expr::CompoundIdentifier(identifiers) => {
                    for identifier in identifiers {
                        self.identifier(identifier);
                    }
                }
                _ => {}
            }
            ControlFlow::Continue(())
        }
        fn pre_visit_statement(&mut self, statement: &mut Statement) -> ControlFlow<()> {
            match statement {
                Statement::Insert(insert) => {
                    if let Some(items) = &mut insert.returning {
                        self.projection(items);
                    }
                    for column in &mut insert.columns {
                        self.name(column);
                    }
                }
                Statement::Update(update) => {
                    if let Some(items) = &mut update.returning {
                        self.projection(items);
                    }
                    for assignment in &mut update.assignments {
                        match &mut assignment.target {
                            AssignmentTarget::ColumnName(name) => self.name(name),
                            AssignmentTarget::Tuple(names) => {
                                for name in names {
                                    self.name(name);
                                }
                            }
                        }
                    }
                }
                Statement::Delete(delete) => {
                    if let Some(items) = &mut delete.returning {
                        self.projection(items);
                    }
                }
                _ => {}
            }
            ControlFlow::Continue(())
        }
    }
    // Migration scripts remain in the migrator's DDL path. Tokenize to skip
    // comments safely without trying to parse unrelated SQLite DDL as DML.
    const DML: [&str; 5] = ["SELECT", "INSERT", "UPDATE", "DELETE", "WITH"];
    let tokens = Tokenizer::new(&GenericDialect {}, sql)
        .tokenize()
        .map_err(|error| {
            AuthError::internal(format!("Cannot tokenize mapped auth SQL: {error}"))
        })?;
    let is_dml = tokens
        .iter()
        .find(|token| !matches!(token, Token::Whitespace(_)))
        .is_some_and(|token| {
            matches!(token, Token::Word(word) if DML.contains(&word.value.to_ascii_uppercase().as_str()))
        });
    if !is_dml
        || !tokens
            .iter()
            .any(|token| matches!(token, Token::Word(word) if word.value == canonical))
    {
        return Ok(sql.to_owned());
    }
    let mut statements = Parser::parse_sql(&GenericDialect {}, sql)
        .map_err(|error| AuthError::internal(format!("Cannot map auth SQL: {error}")))?;
    for statement in &mut statements {
        // DDL is performed explicitly by the schema migrator; values never trigger mapping.
        if !matches!(
            statement,
            Statement::Query(_)
                | Statement::Insert(_)
                | Statement::Update(_)
                | Statement::Delete(_)
        ) {
            continue;
        }
        let mut target = false;
        _ = visit_relations(statement, |name| {
            target |= name.0.iter().any(
                |part| matches!(part, ObjectNamePart::Identifier(id) if id.value == canonical),
            );
            ControlFlow::<()>::Continue(())
        });
        if target {
            _ = statement.visit(&mut Mapper {
                canonical,
                table_name,
                columns,
                alias_projection,
            });
        }
    }
    Ok(statements
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; "))
}

#[cfg(test)]
mod tests {
    #[test]
    fn mapped_api_key_queries_keep_logical_result_names() {
        let mapping = crate::config::ApiKeyDatabaseConfig {
            table_name: "api credentials".into(),
            columns: [
                ("name".into(), "key label".into()),
                ("key".into(), "credential hash".into()),
                ("start".into(), "visible prefix".into()),
            ]
            .into(),
        };
        let sql = r#"SELECT "apikey"."name", CAST("apikey"."start" AS BLOB) AS "start" FROM "apikey" WHERE "key" = $1 ORDER BY "name""#;
        assert_eq!(
            super::map_api_key(sql, &mapping).unwrap(),
            r#"SELECT "api credentials"."key label" AS "name", CAST("api credentials"."visible prefix" AS BLOB) AS "start" FROM "api credentials" WHERE "credential hash" = $1 ORDER BY "key label""#
        );
        let sql = r#"UPDATE "apikey" SET "name" = 'apikey' WHERE "id" = ? RETURNING "name""#;
        assert_eq!(
            super::map_api_key(sql, &mapping).unwrap(),
            r#"UPDATE "api credentials" SET "key label" = 'apikey' WHERE "id" = ? RETURNING "key label" AS "name""#
        );
    }

    #[test]
    fn mapped_api_key_schema_keeps_native_settings_and_indexes() {
        use alibi_schema_registry::{MYSQL_AUTH_SCHEMA, POSTGRES_AUTH_SCHEMA, SQLITE_AUTH_SCHEMA};
        let mapping = crate::config::ApiKeyDatabaseConfig {
            table_name: "credential_records".into(),
            columns: [("referenceId".into(), "owner_id".into())].into(),
        };
        for schema in [SQLITE_AUTH_SCHEMA, POSTGRES_AUTH_SCHEMA] {
            let sql = super::api_key_schema_statements(schema, &mapping, false).unwrap();
            assert_eq!(sql.len(), 4);
            assert!(sql[0].starts_with(r#"CREATE TABLE IF NOT EXISTS "credential_records""#));
            assert!(sql.iter().any(|statement| statement.contains(
                r#"INDEX IF NOT EXISTS "credential_records_owner_id_idx" ON "credential_records" ("owner_id")"#,
            )));
        }
        let sql = super::api_key_schema_statements(MYSQL_AUTH_SCHEMA, &mapping, true).unwrap();
        assert_eq!(sql.len(), 1);
        assert!(sql[0].starts_with("CREATE TABLE IF NOT EXISTS `credential_records`"));
        assert!(sql[0].contains("INDEX `credential_records_owner_id_idx` (`owner_id`)"));
    }

    #[test]
    fn mapped_names_preserve_identifier_quoting_aliases_and_literals() {
        let mapping = crate::config::TwoFactorDatabaseConfig {
            table_name: "factor_records".into(),
            columns: [
                ("backup_codes".into(), "backup_values".into()),
                ("user_id".into(), "owner_id".into()),
                ("secret".into(), "shared_secret".into()),
            ]
            .into(),
        };
        for q in ['"', '`'] {
            let sql = format!(
                "SELECT {q}twoFactor{q}.{q}backupCodes{q} AS {q}backupCodes{q} FROM {q}twoFactor{q} WHERE {q}userId{q} = ? AND {q}secret{q} = 'twoFactor' FOR UPDATE"
            );
            let expected = format!(
                "SELECT {q}factor_records{q}.{q}backup_values{q} AS {q}backupCodes{q} FROM {q}factor_records{q} WHERE {q}owner_id{q} = ? AND {q}shared_secret{q} = 'twoFactor' FOR UPDATE"
            );
            assert_eq!(super::map_two_factor(&sql, &mapping).unwrap(), expected);
        }
    }
}
