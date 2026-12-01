//! Committed competing writes are visible only after the losing transaction rolls back.
use super::*;
use crate::storage::Raw;
use alibi::plugins::ScimPlugin;
use std::time::Duration;

postgres_tests!(scim_losing_writes_recheck_committed_uniqueness);

const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

fn scim(method: HttpMethod, path: &str, body: Value) -> AuthRequest {
    let mut request = request(&format!("/scim/v2/{path}"), Some(body), "");
    request.method = method;
    _ = request
        .headers
        .insert("authorization".into(), "Bearer group-reader".into());
    request
}

async fn race<S: AuthSchema>(
    auth: &Arc<Alibi<S>>,
    pool: &sqlx::PgPool,
    lock: i64,
    paused: AuthRequest,
    winner: AuthRequest,
) -> TestResult<AuthResponse> {
    let mut gate = pool.begin().await?;
    _ = sqlx::query(sqlx::AssertSqlSafe("SELECT pg_advisory_xact_lock($1)"))
        .bind(lock)
        .execute(&mut *gate)
        .await?;
    let pending = tokio::spawn({
        let auth = auth.clone();
        async move { Box::pin(auth.handle_request(paused)).await }
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let waiting: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(
                "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype = 'advisory' \
                 AND NOT granted AND classid = 0 AND objsubid = 1 AND objid::bigint = $1)",
            ))
            .bind(lock)
            .fetch_one(&mut *gate)
            .await?;
            if waiting {
                return Ok::<(), sqlx::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    let committed = tokio::time::timeout(
        Duration::from_secs(5),
        Box::pin(auth.handle_request(winner)),
    )
    .await??;
    assert!(
        (200..300).contains(&committed.status),
        "{}",
        body(&committed)
    );
    gate.commit().await?;
    let rejected = tokio::time::timeout(Duration::from_secs(5), pending).await???;
    assert_eq!(rejected.status, 409, "{}", body(&rejected));
    assert_eq!(body(&rejected)["scimType"], "uniqueness");
    Ok(rejected)
}

async fn scim_losing_writes_recheck_committed_uniqueness<B: Backend>(db: Db) -> TestResult {
    let Raw::Postgres(pool) = &db.raw else {
        return Err("PostgreSQL is required".into());
    };
    let (connection, _) = db.migrated::<B>(SECRET).await?;
    let auth = Arc::new(
        builder::<B>(&connection)
            .plugin(ScimPlugin::new().connections(super::scim_group_read::connections()))
            .build()
            .await?,
    );
    let [a, b, c, d, ..] = *uuid::Uuid::new_v4().as_bytes();
    let lock = i64::from(u32::from_be_bytes([a, b, c, d]));
    _ = sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION wait_for_competitor() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN PERFORM pg_advisory_xact_lock({lock}); RETURN NEW; END; $$",
    )))
    .execute(pool)
    .await?;
    _ = sqlx::query(sqlx::AssertSqlSafe(
        "CREATE TRIGGER test_group_competitor BEFORE UPDATE ON \"scimGroup\" FOR EACH ROW \
         WHEN (OLD.\"displayName\" = 'Paused Group' AND (NEW.\"displayNameKey\" <> OLD.\"displayNameKey\" \
         OR NEW.\"externalIdKey\" IS DISTINCT FROM OLD.\"externalIdKey\")) \
         EXECUTE FUNCTION wait_for_competitor()",
    ))
    .execute(pool)
    .await?;
    _ = sqlx::query(sqlx::AssertSqlSafe(
        "CREATE TRIGGER test_user_competitor BEFORE UPDATE ON \"user\" FOR EACH ROW \
         WHEN (OLD.email = 'paused@example.com' AND NEW.email IS DISTINCT FROM OLD.email) \
         EXECUTE FUNCTION wait_for_competitor()",
    ))
    .execute(pool)
    .await?;

    let paused = call(
        &auth,
        scim(
            HttpMethod::Post,
            "Groups",
            json!({"schemas":[GROUP],"displayName":"Paused Group"}),
        ),
        201,
    )
    .await;
    let other = call(
        &auth,
        scim(
            HttpMethod::Post,
            "Groups",
            json!({"schemas":[GROUP],"displayName":"Other Group"}),
        ),
        201,
    )
    .await;
    let paused_path = format!("Groups/{}", body(&paused)["id"].as_str().unwrap());
    let other_path = format!("Groups/{}", body(&other)["id"].as_str().unwrap());
    let lost_name = race(
        &auth,
        pool,
        lock,
        scim(
            HttpMethod::Patch,
            &paused_path,
            json!({"schemas":[PATCH],"Operations":[{"path":"displayName","value":"Shared Group"}]}),
        ),
        scim(
            HttpMethod::Put,
            &other_path,
            json!({"schemas":[GROUP],"displayName":"Shared Group"}),
        ),
    )
    .await?;
    assert_eq!(
        body(&lost_name)["detail"],
        "SCIM Group displayName already exists"
    );
    let lost_external = race(
        &auth,
        pool,
        lock,
        scim(
            HttpMethod::Put,
            &paused_path,
            json!({"schemas":[GROUP],"displayName":"Paused Group","externalId":"shared"}),
        ),
        scim(
            HttpMethod::Patch,
            &other_path,
            json!({"schemas":[PATCH],"Operations":[{"path":"externalId","value":"shared"}]}),
        ),
    )
    .await?;
    assert_eq!(
        body(&lost_external)["detail"],
        "SCIM Group externalId already exists"
    );

    let paused = call(
        &auth,
        scim(
            HttpMethod::Post,
            "Users",
            json!({"schemas":[USER],"userName":"paused@example.com"}),
        ),
        201,
    )
    .await;
    let other = call(
        &auth,
        scim(
            HttpMethod::Post,
            "Users",
            json!({"schemas":[USER],"userName":"other@example.com"}),
        ),
        201,
    )
    .await;
    let paused_path = format!("Users/{}", body(&paused)["id"].as_str().unwrap());
    let other_path = format!("Users/{}", body(&other)["id"].as_str().unwrap());
    let lost_email = race(&auth, pool, lock,
        scim(HttpMethod::Patch, &paused_path, json!({"schemas":[PATCH],"Operations":[{"path":"emails","value":[{"value":"shared@example.com"}]}]})),
        scim(HttpMethod::Put, &other_path, json!({"schemas":[USER],"userName":"other@example.com","emails":[{"value":"shared@example.com"}]})),
    ).await?;
    assert_eq!(
        body(&lost_email)["detail"],
        "A Better Auth User already uses this email"
    );
    let rows = db.table("user").await?;
    assert!(rows.contains("paused@example.com"));
    assert!(rows.contains("shared@example.com"));
    B::close(connection).await
}
