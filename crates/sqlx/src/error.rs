//! Map `SQLx` failures to auth errors.

use alibi_core::error::{AuthError, DatabaseError};

/// Unique and foreign-key violations become constraint errors; everything
/// else is a query error.
#[expect(
    clippy::needless_pass_by_value,
    reason = "Result::map_err transfers ownership to this error-boundary adapter"
)]
pub(crate) fn map_sqlx_err(error: sqlx::Error) -> AuthError {
    if let sqlx::Error::Database(database) = &error {
        let unique = database.is_unique_violation();
        #[cfg(feature = "sqlite")]
        let unique = unique
            || database
                .try_downcast_ref::<sqlx::sqlite::SqliteError>()
                .is_some_and(|_| database.code().as_deref() == Some("2579"));
        if unique || database.is_foreign_key_violation() {
            return DatabaseError::DriverConstraint {
                message: database.message().to_owned(),
                unique,
            }
            .into();
        }
    }
    AuthError::Database(DatabaseError::Query(error.to_string()))
}

/// A model update matched no row.
pub(crate) fn record_not_updated() -> AuthError {
    AuthError::Database(DatabaseError::Query("the update matched no row".to_owned()))
}

/// A row-returning insert produced no row.
pub(crate) fn record_not_inserted() -> AuthError {
    AuthError::Database(DatabaseError::Query(
        "the insert returned no row".to_owned(),
    ))
}

#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
mod tests {
    use super::*;

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sqlite_rowid_collision_is_a_unique_violation() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        _ = sqlx::raw_sql(
            "CREATE TABLE fixture (value TEXT); INSERT INTO fixture (rowid) VALUES (1)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let error = sqlx::query("INSERT INTO fixture (rowid) VALUES (1)")
            .execute(&pool)
            .await
            .unwrap_err();

        assert_eq!(
            error.as_database_error().unwrap().code().as_deref(),
            Some("2579")
        );
        assert!(map_sqlx_err(error).is_unique_violation());
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[ignore = "requires BETTER_AUTH_TEST_POSTGRES_URL pointing to a disposable database"]
    async fn postgres_foreign_key_diagnostic_cannot_change_the_violation_kind() {
        let url = std::env::var("BETTER_AUTH_TEST_POSTGRES_URL").unwrap();
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        let mut transaction = pool.begin().await.unwrap();
        _ = sqlx::raw_sql(
            r#"
            CREATE TEMP TABLE parent (id BIGINT PRIMARY KEY);
            CREATE TEMP TABLE "duplicate key" (parent_id BIGINT REFERENCES parent(id));
        "#,
        )
        .execute(&mut *transaction)
        .await
        .unwrap();
        let error = sqlx::query(r#"INSERT INTO "duplicate key" (parent_id) VALUES (127)"#)
            .execute(&mut *transaction)
            .await
            .unwrap_err();
        let diagnostic = error.as_database_error().unwrap();
        assert_eq!(diagnostic.code().as_deref(), Some("23503"));
        assert!(diagnostic.message().contains("duplicate key"));
        assert!(!map_sqlx_err(error).is_unique_violation());
    }
}
