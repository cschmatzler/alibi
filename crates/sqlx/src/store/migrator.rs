//! Apply bundled migrations using the shared migration ledger.

use crate::pool::{Engine, Exec, SqlxPool};
use crate::sql::Sql;
use alibi_core::config::AuthConfig;
use alibi_core::error::{AuthError, AuthResult, DatabaseError};
use alibi_schema_registry::{
    AUTH_MIGRATION_LEDGER, AUTH_MIGRATIONS, BundledMigration, POSTGRES_AUTH_SCHEMA,
    SQLITE_AUTH_SCHEMA, is_verification_statement,
};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Apply the bundled auth schema.
///
/// # Errors
///
/// Returns the database error; a failed migration is rolled back and not recorded.
pub async fn run_migrations(pool: &SqlxPool) -> AuthResult<()> {
    apply_scoped(pool, AUTH_MIGRATION_LEDGER, AUTH_MIGRATIONS, None).await?;
    ensure_verification_schema(pool, None).await
}

/// Apply pending migrations in order, each in its own transaction with its
/// ledger row. Ledger rows naming unknown migrations fail before any change.
pub(crate) async fn apply(
    pool: &SqlxPool,
    ledger: &'static str,
    migrations: &[BundledMigration],
) -> AuthResult<()> {
    apply_scoped(pool, ledger, migrations, None).await
}

pub(crate) async fn run_migrations_scoped(
    pool: &SqlxPool,
    config: &Arc<AuthConfig>,
) -> AuthResult<()> {
    let mapped_api_key = config
        .advanced.database.api_key.as_ref()
        .map(|mapping| api_key_schema(pool.engine(), mapping))
        .transpose()?;
    apply_scoped(pool, AUTH_MIGRATION_LEDGER, AUTH_MIGRATIONS, Some(config)).await?;
    if config.verification.uses_database() {
        ensure_verification_schema(pool, Some(config)).await?;
    }
    if let Some(statements) = mapped_api_key {
        install_api_key_schema(pool, config, statements).await?;
    } else if !has_table(Exec::pool(pool).with_config(config), "apikey").await? {
        // A previous mapped installation can have recorded the core migration.
        let statements = api_key_schema(pool.engine(), &Default::default())?;
        install_api_key_schema(pool, config, statements).await?;
    }
    Ok(())
}

fn api_key_schema(
    backend: Engine,
    mapping: &alibi_core::config::ApiKeyDatabaseConfig,
) -> AuthResult<Vec<String>> {
    let schema = match backend {
        Engine::Sqlite => SQLITE_AUTH_SCHEMA,
        Engine::Postgres => POSTGRES_AUTH_SCHEMA,
    };
    alibi_core::database_sql::api_key_schema_statements(schema, mapping, false)
}

async fn install_api_key_schema(
    pool: &SqlxPool,
    config: &Arc<AuthConfig>,
    statements: Vec<String>,
) -> AuthResult<()> {
    let backend = pool.engine();
    #[cfg(feature = "d1")]
    if let SqlxPool::D1(d1) = pool {
        let exec = Exec::pool(pool).with_config(config);
        let batch = statements.iter().map(|sql| Sql::with(backend, sql)).collect();
        _ = exec.execute_d1_batch(d1, batch).await?;
        return Ok(());
    }
    let mut transaction = pool.begin(backend == Engine::Sqlite).await?;
    transaction.config = Some(config.clone());
    let exec = Exec::tx(&transaction);
    if backend == Engine::Postgres {
        _ = exec
            .execute(Sql::with(
                backend,
                "SELECT pg_advisory_xact_lock(hashtextextended('alibi_api_key_schema', 0))",
            ))
            .await?;
    }
    for sql in statements {
        _ = exec.execute(Sql::with(backend, &sql)).await?;
    }
    transaction.commit().await
}

async fn ensure_verification_schema(
    pool: &SqlxPool,
    config: Option<&Arc<AuthConfig>>,
) -> AuthResult<()> {
    let exec = Exec::pool(pool);
    let exec = config.map_or(exec, |config| exec.with_config(config));
    if has_table(exec, "verification").await? {
        return Ok(());
    }
    let backend = pool.engine();
    let schema = match backend {
        Engine::Sqlite => SQLITE_AUTH_SCHEMA,
        Engine::Postgres => POSTGRES_AUTH_SCHEMA,
    };
    let statements = schema
        .split(';')
        .map(str::trim)
        .filter(|sql| is_verification_statement(sql));
    #[cfg(feature = "d1")]
    if let SqlxPool::D1(d1) = pool {
        let statements = statements
            .map(|statement| {
                let sql = statement
                    .replacen("create table ", "create table if not exists ", 1)
                    .replacen("create index ", "create index if not exists ", 1);
                Sql::with(backend, &sql)
            })
            .collect();
        _ = exec.execute_d1_batch(d1, statements).await?;
        return Ok(());
    }
    let mut transaction = pool.begin(backend == Engine::Sqlite).await?;
    transaction.config = config.cloned();
    let exec = Exec::tx(&transaction);
    if backend == Engine::Postgres {
        let mut lock = Sql::with(
            backend,
            "SELECT pg_advisory_xact_lock(hashtextextended(COALESCE(",
        );
        lock.bind(exec.schema_name());
        lock.push(", current_schema()) || '.verification', 0))");
        _ = exec.execute(lock).await?;
    }
    if !has_table(exec, "verification").await? {
        for statement in statements {
            _ = exec.execute(Sql::with(backend, statement)).await?;
        }
    }
    transaction.commit().await
}

async fn apply_scoped(
    pool: &SqlxPool,
    ledger: &'static str,
    migrations: &[BundledMigration],
    config: Option<&Arc<AuthConfig>>,
) -> AuthResult<()> {
    let mut exec = Exec::pool(pool);
    if let Some(config) = config {
        if pool.engine() == Engine::Postgres
            && let Some(schema) = &config.advanced.database.schema_name
        {
            let mut create = Sql::with(pool.engine(), "CREATE SCHEMA IF NOT EXISTS ");
            create.ident(schema);
            _ = exec.execute(create).await?;
        }
        exec = exec.with_config(config.as_ref());
    }
    let skip_verification = config.is_some_and(|config| !config.verification.uses_database());
    let skip_api_key = config.is_some_and(|config| config.advanced.database.api_key.is_some());
    let backend = pool.engine();
    let applied_at = match backend {
        Engine::Sqlite => "integer",
        Engine::Postgres => "bigint",
    };
    let mut install = Sql::with(backend, "CREATE TABLE IF NOT EXISTS ");
    install.ident(ledger);
    install.push(" ( \"version\" varchar NOT NULL PRIMARY KEY, \"applied_at\" ");
    install.push(applied_at);
    install.push(" NOT NULL )");
    _ = exec.execute(install).await?;

    let mut select = Sql::with(backend, "SELECT \"version\" FROM ");
    select.ident(ledger);
    select.push(" ORDER BY \"version\" ASC");
    let applied: Vec<String> = exec.fetch_all_scalar(select).await?;
    let missing: Vec<String> = applied
        .iter()
        .filter(|version| !migrations.iter().any(|migration| migration.name == *version))
        .map(|version| {
            format!("Migration file of version '{version}' is missing, this migration has been applied but its file is missing")
        })
        .collect();
    if !missing.is_empty() {
        return Err(AuthError::Database(DatabaseError::Query(format!(
            "Custom Error: {}",
            missing.join("\n")
        ))));
    }

    for migration in migrations
        .iter()
        .filter(|migration| !applied.iter().any(|version| version == migration.name))
    {
        let applied_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_error| AuthError::internal("System time is before the Unix epoch"))?
            .as_secs();
        let mut record = Sql::with(backend, "INSERT INTO ");
        record.ident(ledger);
        record.push(" (\"version\", \"applied_at\") VALUES (");
        record.bind(migration.name);
        record.push(", ");
        record.bind(i64::try_from(applied_at).unwrap_or(i64::MAX));
        record.push(")");
        let script = match backend {
            Engine::Sqlite => migration.sqlite,
            Engine::Postgres => migration.postgres,
        };
        let script = if skip_verification || skip_api_key {
            script
                .split_inclusive(';')
                .filter(|statement| !skip_verification || !is_verification_statement(statement))
                .filter(|statement| {
                    !skip_api_key || !alibi_schema_registry::is_api_key_statement(statement)
                })
                .collect()
        } else {
            script.to_owned()
        };
        #[cfg(feature = "d1")]
        if let SqlxPool::D1(d1) = pool {
            use alibi_core::store::d1::D1Statement;
            let script = exec.qualify(script)?;
            let mut statements = alibi_core::database_sql::sqlite_migration_statements(&script)?
                .into_iter()
                .map(D1Statement::new)
                .collect::<Vec<_>>();
            let (statement, args) = record.into_parts();
            statements.push(crate::d1::statement(exec.qualify(statement)?, args)?);
            if let Err(error) = d1.batch(statements).await {
                let mut recorded = Sql::with(backend, "SELECT COUNT(*) FROM ");
                recorded.ident(ledger);
                recorded.push(" WHERE ");
                recorded.ident("version");
                recorded.push(" = ");
                recorded.bind(migration.name);
                // A competing installer can finish after the initial ledger read.
                if exec.fetch_scalar::<i64>(recorded).await.ok().flatten() != Some(1) {
                    return Err(error);
                }
            }
            continue;
        }
        let mut transaction = pool.begin(false).await?;
        transaction.config = config.cloned();
        let exec = Exec::tx(&transaction);
        exec.execute_script(script).await?;
        _ = exec.execute(record).await?;
        transaction.commit().await?;
    }
    Ok(())
}

/// Whether a base table exists in the current schema.
pub(crate) async fn has_table(exec: Exec<'_>, table: &str) -> AuthResult<bool> {
    let mut sql = Sql::new(exec.engine());
    match exec.engine() {
        Engine::Sqlite => sql.push(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name <> 'sqlite_sequence' AND name = ",
        ),
        Engine::Postgres => {
            sql.push("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = ");
            if let Some(schema) = exec.schema_name() {
                sql.bind(schema);
            } else {
                sql.push("CURRENT_SCHEMA()");
            }
            sql.push(" AND table_type = 'BASE TABLE' AND table_name = ");
        }
    }
    sql.bind(table);
    Ok(exec.fetch_scalar::<i64>(sql).await?.unwrap_or_default() > 0)
}

pub(crate) async fn has_column(exec: Exec<'_>, table: &str, column: &str) -> AuthResult<bool> {
    let mut sql = Sql::new(exec.engine());
    match exec.engine() {
        Engine::Sqlite => {
            sql.push("SELECT COUNT(*) FROM pragma_table_info(");
            sql.bind(table);
            sql.push(") WHERE name = ");
        }
        Engine::Postgres => {
            sql.push("SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = ");
            if let Some(schema) = exec.schema_name() {
                sql.bind(schema);
            } else {
                sql.push("CURRENT_SCHEMA()");
            }
            sql.push(" AND table_name = ");
            sql.bind(table);
            sql.push(" AND column_name = ");
        }
    }
    sql.bind(column);
    Ok(exec.fetch_scalar::<i64>(sql).await?.unwrap_or_default() > 0)
}

pub(super) async fn sso_field_statements(
    exec: Exec<'_>,
    table: &str,
    fields: &alibi_core::field_policy::SessionFields,
) -> AuthResult<Vec<Sql>> {
    let mut statements = Vec::new();
    for (name, field) in &fields.0 {
        let column = alibi_core::store::sso_field_column(name, field);
        if !has_column(exec, table, column).await? {
            let definition = alibi_core::store::sso_field_definition(
                name,
                field,
                exec.engine() == Engine::Postgres,
            )?;
            let mut ddl = Sql::with(exec.engine(), "ALTER TABLE ");
            ddl.ident(table);
            ddl.push(" ADD COLUMN ");
            ddl.push(&definition);
            statements.push(ddl);
        }
    }
    Ok(statements)
}
