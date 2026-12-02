//! Native SQL Server connections and schema metadata.

mod metadata;
mod migrations;
mod records;
mod store;
mod verification_layout;

use alibi_core::{AuthError, AuthResult, DatabaseError};
pub use metadata::{MssqlColumn, MssqlExpectedTable, MssqlIndex, MssqlIndexColumn, MssqlTable};
pub use records::{MssqlComparison, MssqlFilter, MssqlOrder, MssqlRelation};
use std::sync::Arc;
pub use store::{MssqlAccount, MssqlSchema, MssqlStore};
use tiberius::SqlBrowser;
pub use tiberius::{AuthMethod, Config, EncryptionLevel, Query, Row, ToSql};
use tokio::net::TcpStream;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};

/// A SQL Server connection using the TDS wire protocol.
pub type MssqlConnection = tiberius::Client<Compat<TcpStream>>;

/// Connection configuration for one SQL Server database.
#[derive(Clone)]
pub struct MssqlDatabase {
    config: Arc<Config>,
}

impl MssqlDatabase {
    /// Create a database handle using the caller's authentication and TLS settings.
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self {
            config: Arc::new(config),
        }
    }

    /// Parse SQL Server's ADO.NET connection string.
    pub fn from_ado_string(connection_string: &str) -> AuthResult<Self> {
        let config = Config::from_ado_string(connection_string)
            .map_err(|_| AuthError::config("Invalid SQL Server connection string"))?;
        Ok(Self::new(config))
    }

    /// Open a SQL Server connection. Dropping it releases any open transaction.
    pub async fn connect(&self) -> AuthResult<MssqlConnection> {
        let socket = TcpStream::connect_named(&self.config)
            .await
            .map_err(connection_error)?;
        socket.set_nodelay(true).map_err(connection_error)?;
        let mut connection =
            tiberius::Client::connect(self.config.as_ref().clone(), socket.compat_write())
                .await
                .map_err(connection_error)?;
        // SQL Server requires these settings for writes to tables with filtered indexes.
        _ = connection
            .simple_query(
                "SET ANSI_NULLS ON; SET ANSI_PADDING ON; SET ANSI_WARNINGS ON; SET ARITHABORT ON;
             SET CONCAT_NULL_YIELDS_NULL ON; SET QUOTED_IDENTIFIER ON; SET NUMERIC_ROUNDABORT OFF;",
            )
            .await
            .map_err(query_error)?
            .into_results()
            .await
            .map_err(query_error)?;
        Ok(connection)
    }

    /// Run operations on a single native transaction and commit on success.
    pub async fn transaction<T>(
        &self,
        work: impl AsyncFnOnce(&mut MssqlConnection) -> AuthResult<T>,
    ) -> AuthResult<T> {
        self.transaction_with_error(work).await
    }

    async fn transaction_with_error<T, E: From<AuthError>>(
        &self,
        work: impl AsyncFnOnce(&mut MssqlConnection) -> Result<T, E>,
    ) -> Result<T, E> {
        let mut connection = self.connect().await?;
        connection.begin_transaction().await.map_err(query_error)?;
        match work(&mut connection).await {
            Ok(value) => {
                connection.commit_transaction().await.map_err(query_error)?;
                Ok(value)
            }
            Err(error) => {
                if let Err(rollback) = connection.rollback_transaction().await {
                    tracing::debug!(%rollback, "SQL Server transaction rollback failed");
                }
                Err(error)
            }
        }
    }
}

fn connection_error(error: impl std::fmt::Display) -> AuthError {
    DatabaseError::Query(format!("SQL Server connection failed: {error}")).into()
}

fn query_error(error: tiberius::error::Error) -> AuthError {
    let code = error.code();
    let message = error.to_string();
    match code {
        Some(2601 | 2627) => DatabaseError::DriverConstraint {
            message,
            unique: true,
        },
        Some(547) => DatabaseError::DriverConstraint {
            message,
            unique: false,
        },
        _ => DatabaseError::Query(message),
    }
    .into()
}

async fn lock_transaction_resource(
    connection: &mut MssqlConnection,
    resource: &str,
) -> AuthResult<()> {
    let row = connection
        .query(
            r#"
        DECLARE @result int;
        EXEC @result = sys.sp_getapplock @Resource = @P1, @LockMode = 'Exclusive',
            @LockOwner = 'Transaction';
        SELECT @result AS result;
    "#,
            &[&resource],
        )
        .await
        .map_err(query_error)?
        .into_row()
        .await
        .map_err(query_error)?;
    let Some(row) = row else {
        return Err(
            DatabaseError::Query("SQL Server returned no application lock status".into()).into(),
        );
    };
    match row.try_get::<i32, _>("result").map_err(query_error)? {
        Some(code) if code >= 0 => Ok(()),
        status => Err(DatabaseError::Query(format!(
            "SQL Server could not acquire the application lock ({status:?})"
        ))
        .into()),
    }
}
