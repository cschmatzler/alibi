use super::{ACCESS, CLIENT, CONSENT, REFRESH};
use crate::mssql::store::{filter, sessions};
use crate::mssql::{
    MssqlComparison as Compare, MssqlConnection, MssqlFilter, query_error, records::ReferenceChange,
};
use alibi_core::AuthResult;

async fn provider_installed(connection: &mut MssqlConnection) -> AuthResult<bool> {
    let row = connection
        .query("SELECT OBJECT_ID(N'[oauthAccessToken]', N'U')", &[])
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

pub(in crate::mssql::store) async fn detach_sessions(
    connection: &mut MssqlConnection,
    scope: MssqlFilter<'_>,
) -> AuthResult<()> {
    if !provider_installed(connection).await? {
        return Ok(());
    }
    sessions::MODEL.lock_for_delete(connection, scope).await?;
    for token in [REFRESH, ACCESS] {
        token
            .change_references(
                connection,
                "sessionId",
                &sessions::MODEL,
                scope,
                ReferenceChange::SetNull,
            )
            .await?;
    }
    Ok(())
}

pub(super) async fn delete_refresh_rows(
    connection: &mut MssqlConnection,
    conditions: &[(&str, Compare<'_>)],
) -> AuthResult<()> {
    let scope = filter(conditions);
    REFRESH.lock_for_delete(connection, scope).await?;
    ACCESS
        .change_references(
            connection,
            "refreshId",
            &REFRESH,
            scope,
            ReferenceChange::Delete,
        )
        .await?;
    _ = REFRESH.delete_many(connection, scope).await?;
    Ok(())
}

pub(super) async fn delete_client(
    connection: &mut MssqlConnection,
    client: &str,
) -> AuthResult<()> {
    let conditions = [("clientId", Compare::Equal(&client))];
    let scope = filter(&conditions);
    CLIENT.lock_for_delete(connection, scope).await?;
    delete_refresh_rows(connection, &conditions).await?;
    _ = CLIENT.delete_many(connection, scope).await?;
    Ok(())
}

pub(in crate::mssql::store) async fn retire_user(
    connection: &mut MssqlConnection,
    user: &str,
) -> AuthResult<()> {
    if !provider_installed(connection).await? {
        return Ok(());
    }
    let scope = [("userId", Compare::Equal(&user))];
    CLIENT.lock_for_delete(connection, filter(&scope)).await?;
    // Access tokens may reference a refresh row owned by another user or client.
    // Remove those references before the native client cascade runs.
    _ = connection.query(
        r#"
        SELECT [id] FROM [oauthRefreshToken] WITH (XLOCK, HOLDLOCK)
        WHERE [userId] = @P1 OR [clientId] IN (SELECT [clientId] FROM [oauthClient] WHERE [userId] = @P1)
        "#,
        &[&user],
    ).await.map_err(query_error)?.into_results().await.map_err(query_error)?;
    _ = connection
        .execute(
            r#"
        DELETE FROM [oauthAccessToken] WHERE [userId] = @P1 OR [refreshId] IN (
            SELECT [id] FROM [oauthRefreshToken] WHERE [userId] = @P1 OR [clientId] IN (
                SELECT [clientId] FROM [oauthClient] WHERE [userId] = @P1
            )
        )
        "#,
            &[&user],
        )
        .await
        .map_err(query_error)?;
    _ = REFRESH.delete_many(connection, filter(&scope)).await?;
    _ = CONSENT.delete_many(connection, filter(&scope)).await?;
    // Surviving tokens owned by a different user retain their grants when a session ends.
    detach_sessions(connection, filter(&scope)).await
}
