#![cfg(all(feature = "seaorm-mysql", feature = "sqlx-sqlite"))]
#![expect(
    unused_crate_dependencies,
    reason = "Cargo shares dependencies across integration tests"
)]

#[path = "support/auth_interop.rs"]
mod shared;

use alibi::config::DatabaseIdStrategy;
use alibi::seaorm::{
    SeaOrmStore, sea_orm, store::__private_test_support::bundled_schema::BundledSchema,
};
use alibi::store::{SchemaMigrator, UserStore, transaction};
use alibi::{AuthConfig, AuthError, AuthResult, AuthUser as _, CreateUser};
use shared::{MysqlDatabase, TestResult};
use std::{collections::BTreeSet, sync::Arc};

#[tokio::test]
#[ignore = "requires BETTER_AUTH_TEST_MYSQL_URL pointing to a disposable database"]
async fn mysql_serial_ids_are_atomic_and_resume_after_existing_rows() -> TestResult {
    let target = MysqlDatabase::new().await?;
    let pool = sea_orm::Database::connect(target.url()).await?;
    let mut config = AuthConfig::new(shared::SECRET);
    config.advanced.database.generate_id = Some(DatabaseIdStrategy::Serial);
    let store = Arc::new(SeaOrmStore::<BundledSchema>::new(
        Arc::new(config),
        pool.clone(),
    ));
    store.migrate().await?;

    for id in ["19", "nonnumeric"] {
        _ = store
            .create_user(CreateUser {
                id: Some(id.into()),
                name: Some("Imported user".into()),
                email: Some(format!("{id}@mysql.example")),
                ..Default::default()
            })
            .await?;
    }
    let tasks = (0..8)
        .map(|index| {
            let store = Arc::clone(&store);
            tokio::spawn(async move {
                let user = store
                    .create_user(
                        CreateUser::new().with_email(format!("parallel-{index}@mysql.example")),
                    )
                    .await?;
                Ok::<_, AuthError>(user.id().parse::<u64>())
            })
        })
        .collect::<Vec<_>>();
    let mut ids = BTreeSet::new();
    for result in tasks {
        _ = ids.insert(result.await???);
    }
    assert_eq!(ids, BTreeSet::from_iter(20..28));

    _ = store
        .create_user(CreateUser {
            id: Some("150".into()),
            name: Some("Imported high ID".into()),
            email: Some("imported@mysql.example".into()),
            ..Default::default()
        })
        .await?;
    let aborted: AuthResult<()> = transaction(store.as_ref(), |tx| {
        Box::pin(async move {
            let created = tx
                .create_user(CreateUser::new().with_email("aborted@mysql.example"))
                .await?;
            assert_eq!(created.id(), "151");
            Err(AuthError::internal("deliberate rollback"))
        })
    })
    .await;
    assert!(matches!(aborted, Err(AuthError::Internal(_))));
    assert!(store.get_user_by_id("151").await?.is_none());
    let retried = store
        .create_user(CreateUser::new().with_email("retried@mysql.example"))
        .await?;
    assert_eq!(retried.id(), "151");
    drop(store);
    pool.close().await?;
    target.cleanup().await
}
