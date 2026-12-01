use alibi::config::DatabaseIdStrategy;
use alibi::integrations::axum::AxumIntegration;
use alibi::middleware::RateLimitConfig;
use alibi::plugins::{AccountManagementPlugin, EmailPasswordPlugin, SessionManagementPlugin};
use alibi::store::{StatelessStore, UserStore, transaction};
use alibi::{
    AuthBuilder, AuthConfig, AuthError, AuthResult, CreateUser, ListUsersParams, UpdateUser,
    UserFilterValue,
};
use axum::{
    Json, Router,
    extract::Request,
    http::StatusCode,
    routing::{get, post},
};
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::sync::RwLock;
use tower::ServiceExt;

pub(crate) async fn router(config: &AuthConfig) -> AuthResult<Router> {
    let default_path = "/__test/profiles/memory-adapter/api/auth";
    let serial_path = "/__test/profiles/memory-adapter-serial/api/auth";
    let mut serial_config = config.clone().base_path(serial_path);
    serial_config.advanced.database.generate_id = Some(DatabaseIdStrategy::Serial);
    let serial = Arc::new(RwLock::new(auth_router(serial_config.clone()).await?));
    let serial_dispatch = serial.clone();
    let probe_config = config.clone();
    Ok(Router::new()
        .nest(
            default_path,
            auth_router(config.clone().base_path(default_path)).await?,
        )
        .nest(
            serial_path,
            Router::new().fallback(move |request: Request| async move {
                let router = serial_dispatch.read().await.clone();
                router.oneshot(request).await.unwrap()
            }),
        )
        .route(
            "/__test/memory-adapter/reset-serial",
            post(move || async move {
                let router = auth_router(serial_config).await?;
                *serial.write().await = router;
                Ok::<_, alibi::AuthError>(StatusCode::NO_CONTENT)
            }),
        )
        .route(
            "/api/auth/__test/memory-adapter/serial-force",
            get(move || serial_force_probe(probe_config)),
        )
        .route(
            "/api/auth/__test/memory-adapter/custom-joins",
            get(custom_joins_probe),
        )
        .route(
            "/api/auth/__test/memory-adapter/custom-order",
            get(custom_order_probe),
        )
        .route(
            "/api/auth/__test/memory-adapter/custom-filters",
            get(custom_filter_probe),
        )
        .route(
            "/api/auth/__test/memory-adapter/custom-relations",
            get(memory_relations_probe),
        )
        .route(
            "/api/auth/__test/memory-adapter/custom-serial",
            get(custom_serial_probe),
        )
        .route(
            "/api/auth/__test/memory-adapter/custom-model",
            get(custom_model_probe),
        )
        .route(
            "/api/auth/__test/memory-adapter/debug",
            get(memory_debug_probe),
        )
        .route(
            "/api/auth/__test/memory-adapter/membership",
            get(membership_probe),
        )
        .route(
            "/api/auth/__test/memory-adapter/pagination",
            get(pagination_probe),
        )
        .route(
            "/api/auth/__test/memory-adapter/transactions",
            get(transaction_probe),
        ))
}

async fn memory_relations_probe() -> AuthResult<Json<Value>> {
    use alibi::store::memory::{MemoryAdapter, MemoryOperator, MemoryPredicate};
    use alibi::utils::json::JsValue;

    #[derive(serde::Deserialize)]
    struct Input {
        label: String,
        #[serde(default = "missing")]
        value: JsValue,
        number: Option<String>,
        date: Option<i64>,
    }
    fn missing() -> JsValue {
        JsValue::Undefined
    }
    let inputs: Vec<Input> =
        serde_json::from_str(include_str!("../../../fixtures/memory-relations.json"))
            .map_err(|error| AuthError::internal(error.to_string()))?;
    let operands = inputs
        .into_iter()
        .map(|input| {
            let value = match (input.number.as_deref(), input.date) {
                (Some(number), _) => JsValue::Number(
                    number
                        .parse()
                        .map_err(|_| AuthError::internal("Invalid fixture number"))?,
                ),
                (None, Some(date)) => JsValue::Date(
                    chrono::DateTime::from_timestamp_millis(date)
                        .ok_or_else(|| AuthError::internal("Invalid fixture date"))?,
                ),
                (None, None) => input.value,
            };
            Ok((input.label, value))
        })
        .collect::<AuthResult<Vec<_>>>()?;

    let mut observations = Vec::new();
    for (label, left) in &operands {
        let adapter = MemoryAdapter::default();
        _ = adapter.create(
            "widget",
            [("tag".into(), left.clone())].into_iter().collect(),
        )?;
        let mut row = serde_json::Map::new();
        _ = row.insert("label".into(), json!(label));
        for (name, operator) in [
            ("lt", MemoryOperator::LessThan),
            ("lte", MemoryOperator::LessThanOrEqual),
            ("gt", MemoryOperator::GreaterThan),
            ("gte", MemoryOperator::GreaterThanOrEqual),
        ] {
            let mut comparisons = String::new();
            for (_, right) in &operands {
                let filter = [MemoryPredicate {
                    operator,
                    ..MemoryPredicate::equal("tag", right.clone())
                }];
                comparisons.push(match adapter.find("widget", &filter) {
                    Ok(rows) if rows.is_empty() => '0',
                    Ok(_) => '1',
                    Err(error)
                        if error.error_payload().2
                            == "Cannot convert object to primitive value" =>
                    {
                        'E'
                    }
                    Err(error) => return Err(error),
                });
            }
            _ = row.insert(name.into(), Value::String(comparisons));
        }
        observations.push(Value::Object(row));
    }
    Ok(Json(Value::Array(observations)))
}

async fn memory_debug_probe() -> AuthResult<Json<Value>> {
    use alibi::store::memory::{
        MemoryAdapter, MemoryDatabase, MemoryDebugLogs, MemoryPredicate, MemoryQuery, MemorySort,
        MemorySortDirection,
    };
    use alibi::utils::json::JsValue;

    let adapter = MemoryAdapter::default().with_debug_logs(MemoryDebugLogs::Capture);
    let model = "widget";
    let filter = [MemoryPredicate::equal(
        "id",
        JsValue::String("fixed".into()),
    )];
    _ = adapter.create(
        model,
        memory_record(json!({ "id": "fixed", "name": "Fixture", "count": 2 })),
    )?;
    _ = adapter.find_one(model, &filter, Some(&["name".into()]), &[])?;
    _ = adapter.find_many(
        model,
        MemoryQuery {
            filter: &filter,
            limit: Some(3.0),
            offset: Some(0.0),
            sort: Some(MemorySort {
                field: &"count".into(),
                direction: MemorySortDirection::Descending,
            }),
            ..MemoryQuery::default()
        },
    )?;
    let silent = MemoryAdapter::new(MemoryDatabase::new(
        [(model.into(), Vec::new())].into_iter().collect(),
    ));
    _ = silent.count(model, &[])?;
    _ = adapter.count(model, &filter)?;
    _ = adapter.update(model, &filter, &memory_record(json!({ "name": "Updated" })))?;
    _ = adapter.update_many(model, &filter, &memory_record(json!({ "count": 3 })))?;
    _ = adapter.increment_one(
        model,
        &filter,
        &[("count".into(), 2.0)],
        &memory_record(json!({ "name": "Counted" })),
    )?;
    _ = adapter.consume_one(model, &filter)?;
    adapter.delete(model, &filter)?;
    _ = adapter.delete_many(model, &filter)?;
    _ = adapter.find_one(model, &filter, None, &[])?;
    _ = adapter.update(model, &[], &memory_record(json!({ "name": "Unused" })))?;
    adapter.delete(model, &[])?;

    let logs = adapter.take_debug_logs();
    let first_sequence = logs.first().map_or(0, |entry| entry.sequence);
    Ok(Json(Value::Array(
        logs.into_iter()
            .map(|entry| {
                json!({
                    "operation": entry.operation.name(),
                    "sequence": entry.sequence - first_sequence,
                    "step": entry.step,
                    "steps": entry.steps,
                    "action": entry.action,
                    "fields": JsValue::Object(entry.fields),
                })
            })
            .collect(),
    )))
}

async fn auth_router(config: AuthConfig) -> AuthResult<Router> {
    let auth = Arc::new(
        AuthBuilder::in_memory(config)
            .rate_limit(RateLimitConfig::new().enabled(false))
            .plugin(EmailPasswordPlugin::new().enable_username(false))
            .plugin(SessionManagementPlugin::new())
            .plugin(AccountManagementPlugin::new())
            .build()
            .await?,
    );
    Ok(auth.clone().axum_router().with_state(auth))
}

async fn serial_force_probe(mut config: AuthConfig) -> AuthResult<Json<Value>> {
    config.advanced.database.generate_id = Some(DatabaseIdStrategy::Serial);
    let auth = AuthBuilder::in_memory(config).build().await?;
    let store = &auth.context().database;
    let first = store
        .create_user(CreateUser {
            id: Some("90".into()),
            email: Some("force@example.test".into()),
            ..Default::default()
        })
        .await?;
    let create = |email: &str| CreateUser {
        email: Some(email.into()),
        ..Default::default()
    };
    let second = store.create_user(create("next@example.test")).await?;
    store.delete_user(&first.id).await?;
    let third = store
        .create_user(create("after-delete@example.test"))
        .await?;
    let fourth = store.create_user(create("latest@example.test")).await?;
    let removed = store.get_user_by_id(&first.id).await?.is_none();
    let retained = store.get_user_by_id(&second.id).await?.is_some();
    Ok(Json(json!({
        "ids": [first.id, second.id, third.id, fourth.id],
        "removed": removed,
        "retained": retained,
    })))
}

async fn transaction_probe() -> AuthResult<Json<Value>> {
    let store = Arc::new(StatelessStore::with_in_memory_sessions(100));
    let target = store.create_user(transaction_user("target")).await?;
    let sibling = store.create_user(transaction_user("sibling")).await?;
    let remove = store.create_user(transaction_user("remove")).await?;
    let target_id = target.id;
    let sibling_id = sibling.id;
    let remove_id = remove.id.clone();
    let live = store.clone();
    let (observed, pending_id, concurrent_id) = transaction(store.as_ref(), {
        let target_id = target_id.clone();
        let sibling_id = sibling_id.clone();
        move |tx| {
            Box::pin(async move {
                tx.update_user(&target_id, transaction_name("committed"))
                    .await?;
                let pending = tx.create_user(transaction_user("pending")).await?;
                tx.delete_prepared_user(remove).await?;

                let observed = json!({
                    "target": live.get_user_by_id(&target_id).await?.and_then(|row| row.name),
                    "pending": live.get_user_by_id(&pending.id).await?.is_some(),
                    "removed": live.get_user_by_id(&remove_id).await?.is_none(),
                });
                live.update_user(&sibling_id, transaction_name("concurrent"))
                    .await?;
                let concurrent = live.create_user(transaction_user("concurrent")).await?;
                Ok((observed, pending.id, concurrent.id))
            })
        }
    })
    .await?;

    let committed = json!({
        "target": store.get_user_by_id(&target_id).await?.and_then(|row| row.name),
        "sibling": store.get_user_by_id(&sibling_id).await?.and_then(|row| row.name),
        "pending": store.get_user_by_id(&pending_id).await?.is_some(),
        "concurrent": store.get_user_by_id(&concurrent_id).await?.is_some(),
        "removed": store.get_user_by_email(&"remove@example.test".into()).await?.is_none(),
    });

    let live = store.clone();
    let rolled_back: AuthResult<()> = transaction(store.as_ref(), {
        let target_id = target_id.clone();
        move |tx| {
            Box::pin(async move {
                tx.update_user(&target_id, transaction_name("discarded"))
                    .await?;
                tx.create_user(transaction_user("discarded")).await?;
                live.create_user(transaction_user("survivor")).await?;
                Err(AuthError::BadRequest("fixture rollback".into()))
            })
        }
    })
    .await;
    match rolled_back {
        Err(AuthError::BadRequest(message)) if message == "fixture rollback" => {}
        Err(error) => return Err(error),
        Ok(()) => {
            return Err(AuthError::internal(
                "memory transaction unexpectedly committed",
            ));
        }
    }
    Ok(Json(json!({
        "observed": observed,
        "committed": committed,
        "rolledBack": {
            "target": store.get_user_by_id(&target_id).await?.and_then(|row| row.name),
            "discarded": store.get_user_by_email(&"discarded@example.test".into()).await?.is_some(),
            "survivor": store.get_user_by_email(&"survivor@example.test".into()).await?.is_some(),
        }
    })))
}

fn transaction_user(name: &str) -> CreateUser {
    CreateUser {
        name: Some(name.into()),
        email: Some(format!("{name}@example.test")),
        ..Default::default()
    }
}

fn transaction_name(name: &str) -> UpdateUser {
    UpdateUser {
        name: Some(name.into()),
        ..Default::default()
    }
}

async fn pagination_probe() -> AuthResult<Json<Value>> {
    let store = StatelessStore::with_in_memory_sessions(2);
    for name in ["C", "A", "E", "B", "D"] {
        store
            .create_user(
                CreateUser::new()
                    .with_name(name)
                    .with_email(format!("{}@example.test", name.to_ascii_lowercase())),
            )
            .await?;
    }
    let list = async |offset, limit, sorted: bool| {
        let (users, total) = store
            .list_users(ListUsersParams {
                source_offset: offset,
                source_limit: limit,
                sort_by: sorted.then(|| "name".into()),
                ..Default::default()
            })
            .await?;
        Ok::<_, AuthError>((
            users.into_iter().map(|user| user.name).collect::<Vec<_>>(),
            total,
        ))
    };
    let (defaults, total) = list(None, None, false).await?;
    Ok(Json(json!({
        "total": total,
        "defaults": defaults,
        "zero": list(None, Some(0.0), false).await?.0,
        "fractions": list(Some(1.9), Some(2.9), false).await?.0,
        "negativeBoth": list(Some(-2.9), Some(-1.1), false).await?.0,
        "negativeLimit": list(Some(1.0), Some(-2.0), false).await?.0,
        "saturated": list(Some(-100.0), Some(100.0), false).await?.0,
        "infiniteOffset": list(Some(f64::INFINITY), Some(100.0), false).await?.0,
        "infiniteLimit": list(Some(f64::NEG_INFINITY), Some(f64::NEG_INFINITY), false).await?.0,
        "sorted": list(Some(1.0), Some(-1.0), true).await?.0,
    })))
}

async fn membership_probe() -> AuthResult<Json<Value>> {
    let store = StatelessStore::with_in_memory_sessions(2);
    let email = "one@example.test";
    let list = async |operator: &str, value: UserFilterValue| {
        let result = store
            .list_users(ListUsersParams {
                filter_operator: Some(operator.into()),
                filter_value: Some(value),
                filter_field: Some("email".into()),
                ..Default::default()
            })
            .await;
        match result {
            Ok((rows, _)) => {
                json!({ "names": rows.into_iter().map(|user| user.name).collect::<Vec<_>>() })
            }
            Err(error) => json!({ "error": error.error_payload().2 }),
        }
    };
    let empty_in = list("in", email.into()).await;
    let empty_not_in = list("not_in", email.into()).await;
    store
        .create_user(CreateUser::new().with_name("One").with_email(email))
        .await?;
    Ok(Json(json!({
        "emptyIn": empty_in,
        "emptyNotIn": empty_not_in,
        "scalarIn": list("in", email.into()).await,
        "scalarNotIn": list("not_in", email.into()).await,
        "arrayIn": list("in", vec![email.to_owned()].into()).await,
        "arrayNotIn": list("not_in", vec![email.to_owned()].into()).await,
    })))
}

async fn custom_model_probe() -> AuthResult<Json<Value>> {
    use alibi::store::memory::{
        MemoryAdapter, MemoryConnector, MemoryDatabase, MemoryMatchMode, MemoryOperator,
        MemoryPredicate,
    };
    use alibi::utils::json::JsValue;

    let model = "widget";
    let database = MemoryDatabase::default();
    let adapter = MemoryAdapter::new(database.clone());
    let record = memory_record;
    let id = |value: &str| MemoryPredicate {
        field: "id".into(),
        value: JsValue::String(value.into()),
        connector: MemoryConnector::Or,
        operator: MemoryOperator::Equal,
        mode: MemoryMatchMode::Sensitive,
    };
    let increment = |current: &MemoryAdapter, target: &str, delta, set: Value| {
        current.increment_one(
            model,
            &[id(target)],
            &[("count".into(), delta)],
            &record(set),
        )
    };

    for value in [
        json!({ "id": "1", "name": "Alice", "count": 5 }),
        json!({ "id": "2", "name": "Bob" }),
        json!({ "id": "3", "name": "Carol", "count": 1 }),
    ] {
        _ = adapter.create(model, record(value))?;
    }
    let empty_update = adapter.update(model, &[], &record(json!({ "name": "Skipped" })))?;
    adapter.delete(model, &[])?;
    let after_empty = adapter.find(model, &[])?;
    let positive = increment(&adapter, "1", 3.0, json!({}))?;
    let negative = increment(&adapter, "1", -2.0, json!({}))?;
    let missing_counter = increment(&adapter, "2", 7.0, json!({ "tag": "ready" }))?;
    let no_match = increment(&adapter, "missing", 10.0, json!({}))?;
    let multiple_counters = adapter.increment_one(
        model,
        &[id("2")],
        &[("count".into(), 0.0), ("spare".into(), -2.0)],
        &record(json!({})),
    )?;
    adapter.update(model, &[id("2")], &record(json!({ "spare": 0 })))?;
    let rollback: AuthResult<()> = adapter
        .transaction(async |current| {
            _ = increment(current, "1", 100.0, json!({ "tag": "discarded" }))?;
            Err(AuthError::internal("Synthetic rollback"))
        })
        .await;
    let rollback =
        matches!(rollback, Err(AuthError::Internal(message)) if message == "Synthetic rollback");
    let after_rollback = adapter.find(model, &[id("1")])?.into_iter().next();
    let empty_group = adapter.update_many(
        model,
        &[MemoryPredicate {
            field: "tag".into(),
            value: JsValue::String("absent".into()),
            connector: MemoryConnector::And,
            operator: MemoryOperator::Equal,
            mode: MemoryMatchMode::Sensitive,
        }],
        &record(json!({ "tag": "skipped" })),
    )?;
    let grouped = adapter.update_many(
        model,
        &[id("1"), id("2")],
        &record(json!({ "tag": "grouped" })),
    )?;
    let guarded = adapter.increment_one(
        model,
        &[MemoryPredicate {
            field: "tag".into(),
            value: JsValue::String("grouped".into()),
            connector: MemoryConnector::And,
            operator: MemoryOperator::Equal,
            mode: MemoryMatchMode::Sensitive,
        }],
        &[("count".into(), 1.0)],
        &record(json!({})),
    )?;
    let all = adapter.update_many(model, &[], &record(json!({ "tag": "everyone" })))?;
    let final_rows = adapter.find(model, &[])?;
    let updated = adapter.update(model, &[id("3")], &record(json!({ "tag": "done" })))?;
    let consumed = adapter.consume_one(
        model,
        &[MemoryPredicate {
            field: "tag".into(),
            value: JsValue::String("everyone".into()),
            connector: MemoryConnector::And,
            operator: MemoryOperator::Equal,
            mode: MemoryMatchMode::Sensitive,
        }],
    )?;
    let deleted = adapter.delete_many(model, &[id("3")])?;
    let committed = adapter
        .transaction(async |current| increment(current, "2", 2.0, json!({ "tag": "committed" })))
        .await?;
    let shared_remainder = database.lock()?.get(model).cloned().unwrap_or_default();
    Ok(Json(json!({
        "emptyUpdate": empty_update,
        "afterEmpty": after_empty,
        "positive": positive,
        "negative": negative,
        "missingCounter": missing_counter,
        "noMatch": no_match,
        "multipleCounters": multiple_counters,
        "rollback": rollback,
        "afterRollback": after_rollback,
        "emptyGroup": empty_group,
        "grouped": grouped,
        "guarded": guarded,
        "all": all,
        "final": final_rows,
        "updated": updated,
        "consumed": consumed,
        "deleted": deleted,
        "committed": committed,
        "remaining": adapter.find(model, &[])?,
        "sharedRemainder": shared_remainder,
    })))
}

fn memory_record(value: Value) -> alibi::utils::json::JsObject {
    use alibi::utils::json::JsValue;
    match JsValue::from(value) {
        JsValue::Object(value) => value,
        _ => unreachable!("fixture record is an object"),
    }
}

async fn custom_serial_probe() -> AuthResult<Json<Value>> {
    use alibi::store::memory::{
        MemoryAdapter, MemoryConnector, MemoryDatabase, MemoryMatchMode, MemoryOperator,
        MemoryPredicate,
    };
    use alibi::utils::json::{JsObject, JsValue};
    use tokio::sync::oneshot;

    let model = "widget";
    let database = MemoryDatabase::new(
        [(
            model.to_owned(),
            vec![memory_record(json!({ "id": 90, "name": "Seed" }))],
        )]
        .into_iter()
        .collect(),
    );
    let shared = MemoryAdapter::new(database.clone()).with_serial_ids();
    let sibling = MemoryAdapter::new(database.clone()).with_serial_ids();
    let raw_id = |row: &JsObject| {
        row.get("id")
            .and_then(JsValue::as_u64)
            .ok_or_else(|| AuthError::internal("Expected a numeric serial ID"))
    };
    let create = |adapter: &MemoryAdapter, name: &str| {
        raw_id(&adapter.create(model, memory_record(json!({ "name": name })))?)
    };
    let id = |value: u64| MemoryPredicate {
        field: "id".into(),
        value: JsValue::from(json!(value)),
        connector: MemoryConnector::And,
        operator: MemoryOperator::Equal,
        mode: MemoryMatchMode::Sensitive,
    };
    let forced = raw_id(&shared.create(
        model,
        memory_record(json!({ "id": "900", "name": "Forced" })),
    )?)?;
    shared.delete(model, &[id(forced)])?;
    let after_deletion = create(&shared, "After deletion")?;

    let (staged, entered) = oneshot::channel();
    let (resume, blocked) = oneshot::channel();
    let first = shared.transaction(async move |current| {
        let serial = create(current, "First transaction")?;
        _ = staged.send(serial);
        _ = blocked.await;
        Ok(serial)
    });
    let second = async {
        let pending_id = entered
            .await
            .map_err(|_| AuthError::internal("Missing staged serial ID"))?;
        let pending_visible = !sibling.find(model, &[id(pending_id)])?.is_empty();
        let second = sibling
            .transaction(async |current| create(current, "Second transaction"))
            .await;
        _ = resume.send(());
        Ok::<_, AuthError>((second?, pending_visible))
    };
    let (first_id, (second_id, pending_visible)) = tokio::try_join!(first, second)?;

    let mut rolled_back_id = None;
    let rollback: AuthResult<()> = shared
        .transaction(async |current| {
            rolled_back_id = Some(create(current, "Rolled back")?);
            Err(AuthError::internal("Synthetic rollback"))
        })
        .await;
    if !matches!(rollback, Err(AuthError::Internal(message)) if message == "Synthetic rollback") {
        return Err(AuthError::internal("Expected synthetic rollback"));
    }
    let next = create(&sibling, "After rollback")?;
    let tables = database.lock()?;
    let live_ids = tables
        .get(model)
        .ok_or_else(|| AuthError::internal("Missing widget model"))?
        .iter()
        .map(raw_id)
        .collect::<AuthResult<Vec<_>>>()?;
    Ok(Json(json!({
        "forced": forced,
        "afterDeletion": after_deletion,
        "pendingVisible": pending_visible,
        "firstId": first_id,
        "secondId": second_id,
        "rolledBackId": rolled_back_id,
        "next": next,
        "liveIds": live_ids,
    })))
}

async fn custom_filter_probe() -> AuthResult<Json<Value>> {
    use MemoryOperator::{
        Contains, EndsWith, Equal, GreaterThan, GreaterThanOrEqual, In, LessThan, LessThanOrEqual,
        NotEqual, NotIn, StartsWith,
    };
    use alibi::store::memory::{
        MemoryAdapter, MemoryConnector, MemoryMatchMode, MemoryOperator, MemoryPredicate,
    };
    use alibi::utils::json::JsValue;

    let model = "widget";
    let adapter = MemoryAdapter::default();
    for row in [
        json!({ "id": "1", "name": "Alice", "count": 2, "tag": "ready", "published": null }),
        json!({ "id": "2", "name": "alice", "count": 3 }),
        json!({ "id": "3", "name": "CAROL", "count": 4, "tag": null }),
        json!({ "id": "4", "name": "Ångström", "count": 5, "tag": "ready" }),
        json!({ "id": "5", "name": "İstanbul", "count": 6 }),
    ] {
        _ = adapter.create(model, memory_record(row))?;
    }
    let query = |filter: &[MemoryPredicate]| -> AuthResult<Vec<JsValue>> {
        Ok(adapter
            .find(model, filter)?
            .into_iter()
            .map(|mut row| row.shift_remove("id").unwrap_or(JsValue::Undefined))
            .collect())
    };
    let name = |operator, value: Value| MemoryPredicate {
        operator,
        mode: MemoryMatchMode::Insensitive,
        ..MemoryPredicate::equal("name", value.into())
    };
    let count = |operator, value: Value| MemoryPredicate {
        operator,
        ..MemoryPredicate::equal("count", value.into())
    };
    let error = |field, operator, value: Value| {
        query(&[MemoryPredicate {
            operator,
            ..MemoryPredicate::equal(field, value.into())
        }])
        .err()
        .map(|error| error.to_string())
    };
    Ok(Json(json!({
        "sensitive": query(&[MemoryPredicate::equal("name", json!("alice").into())])?,
        "equal": query(&[name(Equal, json!("ALICE"))])?,
        "different": query(&[name(NotEqual, json!("ALICE"))])?,
        "contains": query(&[name(Contains, json!("NGSTRÖ"))])?,
        "prefix": query(&[name(StartsWith, json!("i\u{0307}ST"))])?,
        "suffix": query(&[name(EndsWith, json!("rol"))])?,
        "optionalContains": query(&[MemoryPredicate {
            operator: Contains,
            ..MemoryPredicate::equal("tag", JsValue::String("ad".into()))
        }])?,
        "in": query(&[name(In, json!(["ALICE", "carol"]))])?,
        "notIn": query(&[name(NotIn, json!(["ALICE", "carol"]))])?,
        "mixed": query(&[name(In, json!(["alice", 2]))])?,
        "nullish": query(&[MemoryPredicate::equal("tag", JsValue::Null)])?,
        "presentTag": query(&[MemoryPredicate { operator: NotEqual, ..MemoryPredicate::equal("tag", JsValue::Null) }])?,
        "strictGreater": query(&[count(GreaterThan, json!(4))])?,
        "inclusiveGreater": query(&[count(GreaterThanOrEqual, json!(4))])?,
        "strictLess": query(&[count(LessThan, json!(4))])?,
        "inclusiveLess": query(&[count(LessThanOrEqual, json!(4))])?,
        "nullComparison": query(&[count(GreaterThan, Value::Null)])?,
        "diagnostics": {
            "numericContains": error("count", Contains, json!(2)),
            "absentPrefix": error("tag", StartsWith, json!("read")),
            "nullSuffix": error("published", EndsWith, json!("true")),
            "numericPrefix": error("count", StartsWith, json!(2)),
            "invalidOperand": error("name", Contains, json!({ "toString": 1 })),
        },
        "orThenAnd": query(&[
            name(Equal, json!("ALICE")),
            MemoryPredicate { connector: MemoryConnector::Or, ..count(GreaterThanOrEqual, json!(4)) },
            MemoryPredicate::equal("tag", json!("ready").into()),
        ])?,
    })))
}

async fn custom_order_probe() -> AuthResult<Json<Value>> {
    use MemorySortDirection::{Ascending, Descending};
    use alibi::store::memory::{
        MemoryAdapter, MemoryPredicate, MemoryQuery, MemorySort, MemorySortDirection,
    };
    use alibi::utils::json::{JsString, JsValue};
    use chrono::{TimeZone, Utc};

    let adapter = MemoryAdapter::default().with_default_find_many_limit(3.0);
    let model = "widget";
    for (row, day) in [
        (
            json!({ "id": "1", "name": "z", "count": 10, "tag": "2", "published": true }),
            Some(3),
        ),
        (
            json!({ "id": "2", "name": "Á", "count": 2, "tag": false, "published": false }),
            Some(1),
        ),
        (
            json!({ "id": "3", "name": "a", "count": -1, "tag": 10, "published": true }),
            Some(2),
        ),
        (json!({ "id": "4", "name": "é", "tag": null }), None),
        (json!({ "id": "5", "name": "b" }), None),
    ] {
        let mut row = memory_record(row);
        if let Some(day) = day {
            let time = Utc
                .with_ymd_and_hms(2026, 1, day, 0, 0, 0)
                .single()
                .unwrap();
            _ = row.insert("updatedAt".into(), JsValue::Date(time));
        }
        _ = adapter.create(model, row)?;
    }
    let ids = |query: MemoryQuery<'_>| -> AuthResult<Vec<JsValue>> {
        Ok(adapter
            .find_many(model, query)?
            .into_iter()
            .map(|mut row| row.shift_remove("id").unwrap())
            .collect())
    };
    let sorted = |field: &str, direction, limit| {
        let field = JsString::from(field);
        ids(MemoryQuery {
            sort: Some(MemorySort {
                field: &field,
                direction,
            }),
            limit: Some(limit),
            ..MemoryQuery::default()
        })
    };
    let name = JsString::from("name");
    let name_sort = Some(MemorySort {
        field: &name,
        direction: Ascending,
    });
    let published = [MemoryPredicate::equal("published", JsValue::Bool(true))];
    let absent = [MemoryPredicate::equal(
        "id",
        JsValue::String("absent".into()),
    )];
    Ok(Json(json!({
        "defaultLimit": ids(MemoryQuery::default())?,
        "afterOffset": ids(MemoryQuery { offset: Some(2.), ..MemoryQuery::default() })?,
        "omittedSortField": ids(MemoryQuery { select: Some(&["id".into()]), sort: name_sort, limit: Some(5.), ..MemoryQuery::default() })?,
        "selectedSortField": ids(MemoryQuery { select: Some(&["id".into(), "name".into()]), sort: name_sort, limit: Some(5.), ..MemoryQuery::default() })?,
        "name": sorted("name", Ascending, 5.)?,
        "descendingName": sorted("name", Descending, 5.)?,
        "count": sorted("count", Ascending, 5.)?,
        "published": sorted("published", Ascending, 5.)?,
        "dateOrder": sorted("updatedAt", Ascending, 5.)?,
        "mixed": sorted("tag", Ascending, 5.)?,
        "negativeSlices": ids(MemoryQuery { offset: Some(-3.8), limit: Some(-1.7), ..MemoryQuery::default() })?,
        "empty": sorted("name", Ascending, 0.)?,
        "slicedSort": ids(MemoryQuery { sort: name_sort, offset: Some(-3.), limit: Some(2.), ..MemoryQuery::default() })?,
        "total": adapter.count(model, &[])?,
        "filteredTotal": adapter.count(model, &published)?,
        "first": adapter.find_one(model, &published, Some(std::slice::from_ref(&name)), &[])?,
        "missing": adapter.find_one(model, &absent, Some(&[name]), &[])?,
    })))
}

async fn custom_joins_probe() -> AuthResult<Json<Value>> {
    use alibi::store::memory::{
        MemoryAdapter, MemoryDatabase, MemoryJoin, MemoryJoinRelation, MemoryPredicate,
        MemoryQuery, MemorySort, MemorySortDirection,
    };
    use alibi::utils::json::{JsString, JsValue};

    let users = [
        json!({ "id": "ada", "email": "ada@example.test" }),
        json!({ "id": "grace", "email": "grace@example.test" }),
        json!({ "id": "empty", "email": "empty@example.test" }),
    ]
    .into_iter()
    .map(memory_record)
    .collect::<Vec<_>>();
    let sessions = [
        json!({ "id": "01", "userId": "ada", "token": "first" }),
        json!({ "id": "01", "userId": "ada", "token": "duplicate" }),
        json!({ "id": "02", "userId": "ada", "token": "second" }),
        json!({ "id": "03", "userId": "ada", "token": "third" }),
        json!({ "id": "04", "userId": "grace", "token": "other" }),
        json!({ "id": "05", "userId": "absent", "token": "orphan" }),
    ]
    .into_iter()
    .map(memory_record)
    .collect();
    let adapter = MemoryAdapter::new(MemoryDatabase::new(
        [
            ("account".into(), users.clone()),
            ("identity".into(), Vec::new()),
            ("session".into(), sessions),
        ]
        .into_iter()
        .collect(),
    ))
    .with_default_find_many_limit(2.0);
    let fallback = adapter.clone().with_fallback_joins();
    let id = JsString::from("id");
    let user_id = JsString::from("userId");
    let user = MemoryJoin {
        model: "account",
        output: "user",
        from: &user_id,
        to: &id,
        relation: MemoryJoinRelation::One,
    };
    let owner = |token: &str| {
        adapter.find_one(
            "session",
            &[MemoryPredicate::equal(
                "token",
                JsValue::String(token.into()),
            )],
            Some(&["token".into()]),
            &[user],
        )
    };
    let first = owner("first")?.map(|row| {
        let mut projection = row
            .keys()
            .map(|key| key.as_str().unwrap())
            .collect::<Vec<_>>();
        projection.sort_unstable();
        json!({
            "email": row.get("user").and_then(|value| value.get("email")),
            "projection": projection,
        })
    });
    let sessions = |limit| MemoryJoin {
        model: "session",
        output: "session",
        from: &id,
        to: &user_id,
        relation: MemoryJoinRelation::Many { limit },
    };
    let many = |store: &MemoryAdapter, limit| -> AuthResult<Vec<Value>> {
        Ok(store
            .find_many(
                "account",
                MemoryQuery {
                    select: Some(std::slice::from_ref(&id)),
                    sort: Some(MemorySort {
                        field: &id,
                        direction: MemorySortDirection::Ascending,
                    }),
                    limit: Some(5.0),
                    joins: &[sessions(limit)],
                    ..MemoryQuery::default()
                },
            )?
            .into_iter()
            .map(|row| {
                let tokens = row
                    .get("session")
                    .and_then(JsValue::as_array)
                    .unwrap()
                    .iter()
                    .map(|session| session.get("token").unwrap())
                    .collect::<Vec<_>>();
                json!({ "id": row.get("id"), "tokens": tokens })
            })
            .collect())
    };

    let missing_table = MemoryAdapter::new(MemoryDatabase::new(
        [("account".to_owned(), users)].into_iter().collect(),
    ));
    let fallback_missing = missing_table.clone().with_fallback_joins();
    let missing = |store: &MemoryAdapter, id: &str, limit| {
        store.find_many(
            "account",
            MemoryQuery {
                filter: &[MemoryPredicate::equal("id", JsValue::String(id.into()))],
                joins: &[sessions(None)],
                limit,
                ..MemoryQuery::default()
            },
        )
    };
    let error = missing(&missing_table, "ada", None)
        .err()
        .map(|error| error.error_payload().2);
    Ok(Json(json!({
        "owner": first,
        "orphan": owner("orphan")?.and_then(|mut row| row.shift_remove("user")),
        "absentSession": owner("absent")?,
        "defaultLimit": many(&adapter, None)?,
        "single": many(&adapter, Some(1.0))?,
        "fractional": many(&adapter, Some(1.2))?,
        "zero": many(&adapter, Some(0.0))?,
        "fallback": {
            "defaultLimit": many(&fallback, None)?,
            "fractional": many(&fallback, Some(1.2))?,
            "negative": many(&fallback, Some(-1.2))?,
            "nan": many(&fallback, Some(f64::NAN))?,
            "infinite": many(&fallback, Some(f64::INFINITY))?,
            "skippedJoin": missing(&fallback_missing, "ada", Some(0.0))?,
        },
        "missingJoinError": error,
        "emptyJoin": missing(&missing_table, "absent", None)?,
    })))
}
