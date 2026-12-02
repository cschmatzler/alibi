//! MySQL can apply every SSO column rename, including a permutation, as one DDL statement.

use alibi_core::{AuthError, AuthResult, DatabaseError, config::SsoProviderDatabaseConfig};
use sea_orm::sqlx::{self, AssertSqlSafe, MySqlConnection};

const TABLE: &str = "ssoProvider";
const COLUMNS: [&str; 9] = [
    "id",
    "issuer",
    "oidcConfig",
    "samlConfig",
    "userId",
    "providerId",
    "organizationId",
    "domain",
    "domainVerified",
];

pub(super) async fn migrate_layout(
    db: &sea_orm::DatabaseConnection,
    mapping: &SsoProviderDatabaseConfig,
) -> AuthResult<()> {
    let renames = mapping.column_renames()?;
    if renames.is_empty() && mapping.table_name == TABLE {
        return Ok(());
    }
    let mut desired: [&str; COLUMNS.len()] = COLUMNS;
    for (column, field) in desired.iter_mut().zip(COLUMNS) {
        if let Some((_, name)) = renames.iter().find(|(canonical, _)| *canonical == field) {
            *column = name;
        }
    }
    if desired.iter().enumerate().any(|(index, column)| {
        desired[..index]
            .iter()
            .any(|other| other.eq_ignore_ascii_case(column))
    }) {
        return Err(AuthError::config(
            "SSO provider storage columns must be distinct",
        ));
    }

    let mut connection = db
        .get_mysql_connection_pool()
        .acquire()
        .await
        .map_err(sql_error)?;
    // Dropping a cancelled migration closes the session and releases its named lock.
    connection.close_on_drop();
    let locked: Option<i64> = sqlx::query_scalar(
        "SELECT GET_LOCK(CONCAT('alibi:sso:', LEFT(SHA2(DATABASE(), 256), 52)), 10)",
    )
    .fetch_one(&mut *connection)
    .await
    .map_err(sql_error)?;
    if locked != Some(1) {
        return Err(AuthError::internal(
            "Unable to lock the MySQL SSO provider schema",
        ));
    }
    migrate_locked(&mut connection, &mapping.table_name, &desired, renames).await
}

async fn migrate_locked(
    db: &mut MySqlConnection,
    destination: &str,
    desired: &[&str],
    renames: Vec<(&str, &str)>,
) -> AuthResult<()> {
    let source = columns(db, TABLE).await?;
    let target = if destination == TABLE {
        &source
    } else {
        &columns(db, destination).await?
    };
    let same_names = desired.iter().all(|name| COLUMNS.contains(name));
    let matches_layout = |columns: &[String], expected: &[&str]| {
        let fields = columns
            .iter()
            .map(String::as_str)
            .filter(|name| COLUMNS.contains(name) || desired.contains(name))
            .collect::<Vec<_>>();
        if same_names {
            // A permutation is visible through physical ordinals even when the name set is unchanged.
            fields.as_slice() == expected
        } else {
            fields.len() == expected.len() && fields.iter().all(|name| expected.contains(name))
        }
    };
    if matches_layout(target, desired) {
        if destination != TABLE && !source.is_empty() {
            let original_row = sqlx::query("SELECT 1 FROM `ssoProvider` LIMIT 1")
                .fetch_optional(&mut *db)
                .await
                .map_err(sql_error)?;
            if original_row.is_some() {
                return Err(AuthError::config(
                    "Both canonical and mapped MySQL SSO provider tables exist with canonical rows",
                ));
            }
        }
        return Ok(());
    }
    if !matches_layout(&source, &COLUMNS) || (destination != TABLE && !target.is_empty()) {
        return Err(AuthError::config(
            "The MySQL SSO provider columns do not match the canonical or configured layout",
        ));
    }
    let quote = |name: &str| format!("`{}`", name.replace('`', "``"));
    let mut clauses = renames
        .into_iter()
        .map(|(old, new)| format!("RENAME COLUMN {} TO {}", quote(old), quote(new)))
        .collect::<Vec<_>>();
    if destination != TABLE {
        clauses.push(format!("RENAME TO {}", quote(destination)));
    }
    _ = sqlx::query(AssertSqlSafe(format!(
        "ALTER TABLE `ssoProvider` {}",
        clauses.join(", ")
    )))
    .execute(&mut *db)
    .await
    .map_err(sql_error)?;
    Ok(())
}

async fn columns(db: &mut MySqlConnection, table: &str) -> AuthResult<Vec<String>> {
    sqlx::query_scalar(
        "SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND BINARY TABLE_NAME = BINARY ? ORDER BY ORDINAL_POSITION",
    )
    .bind(table)
    .fetch_all(&mut *db)
    .await
    .map_err(sql_error)
}

fn sql_error(error: sqlx::Error) -> AuthError {
    AuthError::Database(DatabaseError::Query(error.to_string()))
}
