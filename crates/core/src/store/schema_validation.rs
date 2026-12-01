//! Compare built-in adapter models with the live database schema.

use crate::{AuthError, AuthResult};
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, LazyLock, Weak};
use tokio::sync::{Mutex, watch};

/// A physical table and the columns the adapter expects to read or write.
#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub struct ExpectedTable {
    pub name: String,
    pub columns: Vec<String>,
}

/// Combine auth models that use the same physical table.
pub fn merge_expected_tables(tables: Vec<ExpectedTable>) -> Vec<ExpectedTable> {
    let mut merged = indexmap::IndexMap::<String, indexmap::IndexSet<String>>::new();
    for table in tables {
        merged.entry(table.name).or_default().extend(table.columns);
    }
    merged
        .into_iter()
        .map(|(name, columns)| ExpectedTable {
            name,
            columns: columns.into_iter().collect(),
        })
        .collect()
}

/// Physical column metadata used for validating the auth schema.
pub struct SchemaColumn {
    pub name: String,
    pub nullable: bool,
    pub has_default: bool,
}

/// An incompatibility found in the live schema.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SchemaFinding {
    MissingTable { table: String },
    MissingColumn { table: String, column: String },
    UnexpectedRequiredColumn { table: String, column: String },
}

/// The live database cannot hold the configured auth schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaMismatch {
    pub findings: Vec<SchemaFinding>,
}

impl SchemaMismatch {
    /// The public identifier for a schema mismatch.
    pub const CODE: &'static str = "SCHEMA_MISMATCH";
}

impl fmt::Display for SchemaMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut missing_tables = Vec::new();
        let mut missing_columns = Vec::new();
        let mut required_columns = Vec::new();
        let mut affected_tables = indexmap::IndexSet::new();
        let mut has_issuer = false;

        for finding in &self.findings {
            match finding {
                SchemaFinding::MissingTable { table } => missing_tables.push(table.as_str()),
                SchemaFinding::MissingColumn { table, column } => {
                    missing_columns.push(format!("{table}.{column}"));
                }
                SchemaFinding::UnexpectedRequiredColumn { table, column } => {
                    required_columns.push(format!("{table}.{column}"));
                    _ = affected_tables.insert(table.as_str());
                    has_issuer |= column == "issuer";
                }
            }
        }

        f.write_str("Database schema mismatch")?;
        if !missing_tables.is_empty() {
            write!(f, "\n\n  Missing tables\n    {}", missing_tables.join(", "))?;
        }
        if !missing_columns.is_empty() {
            write!(
                f,
                "\n\n  Missing columns\n    {}",
                missing_columns.join("\n    ")
            )?;
        }
        if !required_columns.is_empty() {
            write!(
                f,
                "\n\n  Required columns Better Auth never writes\n    {}",
                required_columns.join("\n    ")
            )?;
            write!(
                f,
                "\n\n  Inserts into {} will fail.",
                affected_tables.into_iter().collect::<Vec<_>>().join(", ")
            )?;
        }
        let mut help = Vec::new();
        if !required_columns.is_empty() {
            help.push("Make the listed columns nullable, give them defaults, or remove them.");
        }
        if !missing_tables.is_empty() || !missing_columns.is_empty() {
            help.push("Run `npx auth migrate` to add the missing tables and columns.");
        }
        if !help.is_empty() {
            write!(f, "\n\n  help: {}", help.join("\n        "))?;
        }
        if has_issuer {
            f.write_str("\n\n  note: If this column came from Better Auth 1.7.0 through 1.7.2,\n        follow the upgrade guide before removing it:\n        https://www.better-auth.com/docs/guides/1-7-upgrade-guide")?;
        }
        Ok(())
    }
}

impl std::error::Error for SchemaMismatch {}

/// Describe missing auth columns and required extra columns that prevent writes.
pub fn compare_schema_table(
    expected: &ExpectedTable,
    actual: &[SchemaColumn],
    findings: &mut Vec<SchemaFinding>,
) {
    if actual.is_empty() {
        findings.push(SchemaFinding::MissingTable {
            table: expected.name.clone(),
        });
        return;
    }
    for column in &expected.columns {
        if actual.iter().all(|candidate| candidate.name != *column) {
            findings.push(SchemaFinding::MissingColumn {
                table: expected.name.clone(),
                column: column.clone(),
            });
        }
    }
    for column in actual {
        if !column.nullable && !column.has_default && !expected.columns.contains(&column.name) {
            findings.push(SchemaFinding::UnexpectedRequiredColumn {
                table: expected.name.clone(),
                column: column.name.clone(),
            });
        }
    }
}

/// A completed schema check is reused until a migration changes its revision.
#[derive(Debug, Default)]
pub struct SchemaValidation {
    revision: Arc<watch::Sender<u64>>,
    results: std::sync::Mutex<HashMap<Vec<ExpectedTable>, CachedVerdict>>,
}

type CachedVerdict = Arc<Mutex<Option<(u64, Result<(), SchemaMismatch>)>>>;

static DATABASE_REVISIONS: LazyLock<std::sync::Mutex<HashMap<usize, Weak<watch::Sender<u64>>>>> =
    LazyLock::new(std::sync::Mutex::default);

impl SchemaValidation {
    /// Share migration invalidation with other stores built on the same pool.
    /// Each store still caches the result for its own expected schema.
    ///
    /// The caller must keep the pool that owns `identity` alive for this check
    /// and supply a reference whose address is stable across pool clones.
    #[doc(hidden)]
    #[must_use]
    pub fn with_database_identity<T: ?Sized>(identity: &T) -> Self {
        let id = std::ptr::from_ref(identity).addr();
        let mut revisions = DATABASE_REVISIONS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        revisions.retain(|_, revision| revision.strong_count() > 0);
        let revision = revisions
            .get(&id)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| {
                let revision = Arc::new(watch::Sender::new(0));
                _ = revisions.insert(id, Arc::downgrade(&revision));
                revision
            });
        Self {
            revision,
            results: std::sync::Mutex::default(),
        }
    }

    pub fn invalidate(&self) {
        self.revision
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    /// Check once per schema revision. Database access errors remain retryable.
    ///
    /// # Errors
    /// Returns schema findings or an error from the introspection query.
    pub async fn check<F, Fut>(&self, expected: &[ExpectedTable], inspect: F) -> AuthResult<()>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = AuthResult<Vec<SchemaFinding>>>,
    {
        let cached = {
            let mut results = self
                .results
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(verdict) = results.get(expected) {
                Arc::clone(verdict)
            } else {
                let verdict = CachedVerdict::default();
                _ = results.insert(expected.to_vec(), Arc::clone(&verdict));
                verdict
            }
        };
        let mut state = cached.lock().await;
        let mut revisions = self.revision.subscribe();
        loop {
            let revision = *revisions.borrow_and_update();
            if let Some((cached_revision, result)) = state.as_ref()
                && *cached_revision == revision
            {
                return result.clone().map_err(AuthError::SchemaMismatch);
            }

            let result = tokio::select! {
                biased;
                _ = revisions.changed() => continue,
                result = inspect() => result,
            };
            if *revisions.borrow() != revision {
                continue;
            }
            let findings = result?;
            let result = if findings.is_empty() {
                Ok(())
            } else {
                Err(SchemaMismatch { findings })
            };
            *state = Some((revision, result.clone()));
            return result.map_err(AuthError::SchemaMismatch);
        }
    }
}

#[doc(hidden)]
pub const SQLITE_SCHEMA_COLUMNS: &str = r#"
SELECT name, "notnull" = 0,
    dflt_value IS NOT NULL OR (
        lower(type) = 'integer'
        AND pk = 1
        AND NOT EXISTS (SELECT 1 FROM pragma_index_list(?1) WHERE origin = 'pk')
    )
FROM pragma_table_info(?1)
WHERE EXISTS (SELECT 1 FROM sqlite_schema WHERE name = ?1 AND type = 'table')
ORDER BY cid
"#;

#[doc(hidden)]
pub const POSTGRES_SCHEMA_COLUMNS: &str = r#"
WITH auth_relation AS (
    SELECT c.oid, n.nspname, c.relname
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relname = $1 AND c.relkind IN ('r', 'v', 'p', 'f')
      AND n.nspname !~ '^pg_'
      AND pg_catalog.has_schema_privilege(n.oid, 'USAGE')
      AND (
        ($2::text IS NULL AND n.nspname = ANY (pg_catalog.current_schemas(true)))
        OR n.nspname = $2
      )
    ORDER BY pg_catalog.array_position(pg_catalog.current_schemas(true), n.nspname)
    LIMIT 1
)
SELECT a.attname::text AS name, NOT a.attnotnull,
    a.atthasdef OR pg_catalog.pg_get_serial_sequence(
        pg_catalog.quote_ident(c.nspname) || '.' || pg_catalog.quote_ident(c.relname),
        a.attname
    ) IS NOT NULL
FROM auth_relation c
JOIN pg_catalog.pg_attribute a ON c.oid = a.attrelid
WHERE a.attnum > 0 AND NOT a.attisdropped
ORDER BY a.attnum
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    #[test]
    fn models_bound_to_one_table_share_the_expected_columns() {
        let tables = merge_expected_tables(vec![
            ExpectedTable {
                name: "shared".into(),
                columns: vec!["id".into(), "name".into()],
            },
            ExpectedTable {
                name: "shared".into(),
                columns: vec!["id".into(), "identifier".into()],
            },
        ]);
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].columns, ["id", "name", "identifier"]);
    }

    #[tokio::test]
    async fn concurrent_callers_share_the_checked_schema() {
        let validation = SchemaValidation::default();
        let queries = AtomicUsize::new(0);
        let inspect = || async {
            _ = queries.fetch_add(1, Ordering::Relaxed);
            tokio::task::yield_now().await;
            Ok(Vec::new())
        };

        let (first, second) = tokio::join!(
            validation.check(&[], inspect),
            validation.check(&[], inspect)
        );
        first.unwrap();
        second.unwrap();
        assert_eq!(queries.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn migration_replaces_a_stalled_lookup() {
        let validation = SchemaValidation::default();
        let queries = AtomicUsize::new(0);
        let started = Notify::new();
        let check = validation.check(&[], || async {
            if queries.fetch_add(1, Ordering::Relaxed) == 0 {
                started.notify_one();
                return std::future::pending().await;
            }
            Ok(Vec::new())
        });
        let migrate = async {
            started.notified().await;
            validation.invalidate();
            validation
                .check(&[], || async {
                    _ = queries.fetch_add(1, Ordering::Relaxed);
                    Ok(Vec::new())
                })
                .await
        };

        let (first, second) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(check, migrate)
        })
        .await
        .unwrap();
        first.unwrap();
        second.unwrap();
        assert_eq!(queries.load(Ordering::Relaxed), 2);
    }
}
