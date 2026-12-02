use alibi::field_policy::{FieldConfig, FieldConfigs, FieldValues};
use alibi::mongodb::driver::Collection;
use alibi::mongodb::driver::bson::{Document, doc};
use alibi::mongodb::{MongoAdapter, MongoSchema};
use alibi::utils::json::JsValue;
use alibi::verification::{VerificationCreation, VerificationSnapshot};
use alibi::{
    Alibi, AuthConfig, AuthError, AuthPlugin, AuthResult, AuthRoute, CreateVerification, UpdateVerification,
};
use chrono::{DateTime, Duration, Utc};
use futures_util::TryStreamExt;
use serde_json::{Value, json};
use std::sync::Arc;

const IDENTIFIER: &str = "configured-verification-fields";

struct VerificationFields;

#[async_trait::async_trait]
impl AuthPlugin<MongoSchema> for VerificationFields {
    fn name(&self) -> &'static str {
        "verification-field-probe"
    }

    fn routes(&self) -> Vec<AuthRoute> {
        Vec::new()
    }

    fn verification_fields(&self) -> FieldConfigs {
        fields()
    }

    async fn on_request(
        &self,
        _request: &alibi::AuthRequest,
        _context: &alibi::AuthContext<MongoSchema>,
    ) -> AuthResult<Option<alibi::AuthResponse>> {
        Ok(None)
    }
}

pub(super) fn fields() -> FieldConfigs {
    let output = |value: Option<JsValue>| async move {
        Ok(Some(JsValue::Object(
            value
                .into_iter()
                .map(|value| ("stored".into(), value))
                .collect(),
        )))
    };
    FieldConfigs::from([
        (
            "label".into(),
            FieldConfig::new(json!({"type":"string","index":true}))
                .field_name("label_cell")
                .default_callback(|| JsValue::String("initial".into()))
                .transform(|value| {
                    Ok(value
                        .and_then(JsValue::as_str)
                        .map(|value| JsValue::String(format!("{value}:bound").into())))
                })
                .transform_output(move |value| async move {
                    if value.as_ref().and_then(JsValue::as_str) == Some("reject") {
                        return Err(AuthError::internal(
                            "verification field projection rejected",
                        ));
                    }
                    output(value).await
                }),
        ),
        (
            "payload".into(),
            FieldConfig::new(json!({"type":"json","index":true})).transform_output(output),
        ),
        (
            "labels".into(),
            FieldConfig::new(json!({"type":"string[]","index":true})),
        ),
        (
            "flag".into(),
            FieldConfig::new(json!({"type":"boolean","unique":true}))
                .field_name("flag_cell")
                .transform_output(output),
        ),
        (
            "rotated".into(),
            FieldConfig::new(json!({"type":"string"}))
                .on_update(|| JsValue::String("renewed".into())),
        ),
    ])
}

fn creation(value: &str, at: DateTime<Utc>, fields: Value) -> AuthResult<VerificationCreation> {
    let mut creation = VerificationCreation::from(CreateVerification {
        identifier: IDENTIFIER.into(),
        value: value.into(),
        expires_at: at + Duration::days(1),
    });
    creation.created_at = at;
    creation.updated_at = at;
    creation.additional_fields = input_fields(fields)?;
    Ok(creation)
}

fn input_fields(value: Value) -> AuthResult<FieldValues> {
    Ok(serde_json::from_value(value)?)
}

fn selected(snapshot: &VerificationSnapshot) -> AuthResult<Value> {
    let mut output = snapshot.data().to_json_value()?;
    output.as_object_mut().unwrap().retain(|name, _| {
        matches!(
            name.as_str(),
            "value" | "label" | "payload" | "labels" | "flag" | "rotated"
        )
    });
    Ok(output)
}

async fn field_indexes(rows: &Collection<Document>) -> Result<Value, Box<dyn std::error::Error>> {
    let indexes = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let indexes = rows.list_indexes().await?.try_collect::<Vec<_>>().await?;
            if indexes.len() >= 4 {
                return Ok::<_, alibi::mongodb::driver::error::Error>(indexes);
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await??;
    let mut fields = serde_json::Map::new();
    for index in indexes {
        let Some(options) = index.options else {
            continue;
        };
        let Some(name) = options.name.filter(|name| name != "_id_") else {
            continue;
        };
        _ = fields.insert(
            name,
            json!({
                "key": index.keys,
                "unique": options.unique.unwrap_or(false),
                "partial": options.partial_filter_expression,
            }),
        );
    }
    Ok(Value::Object(fields))
}

pub(super) async fn observe(
    adapter: Arc<MongoAdapter>,
    plugin_fields: bool,
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut config = AuthConfig::new("local-mongodb-verification-field-probe-secret");
    if !plugin_fields {
        config.verification.additional_fields = fields();
    }
    let rows = adapter.database().collection::<Document>("verifications");
    let auth = Alibi::<MongoSchema>::new(config).store_arc(adapter);
    let auth = if plugin_fields { auth.plugin(VerificationFields) } else { auth };
    let auth = auth.build().await?;
    let service = auth.context().verifications();
    let at = "2099-12-01T04:05:06.789Z".parse()?;
    let created = service.create(creation("older", at, json!({
        "payload":{"z":1,"a":[true,null]}, "labels":["a","b"], "flag":true, "ignored":"unknown",
    }))?).await?.ok_or("Missing initial MongoDB verification")?;
    let newer = service
        .create(creation(
            "newer",
            at + Duration::seconds(1),
            json!({"label":"latest"}),
        )?)
        .await?
        .ok_or("Missing second MongoDB verification")?;
    let raw = rows
        .find_one(doc! { "identifier": IDENTIFIER, "value": "older" })
        .await?
        .ok_or("Missing physical MongoDB verification")?;
    let physical = json!({
        "label": raw.get_str("label_cell")?, "payload": raw.get_str("payload")?,
        "flag": raw.get_bool("flag_cell")?, "hasRotated": raw.contains_key("rotated"),
    });
    let updated = service
        .update(
            IDENTIFIER,
            UpdateVerification {
                additional_fields: input_fields(
                    json!({"label":"changed","payload":null,"flag":false}),
                )?,
                ..Default::default()
            },
        )
        .await?
        .ok_or("Missing MongoDB verification postimage")?;
    assert_eq!(updated.value()?, "older");
    let found = service
        .find(IDENTIFIER)
        .await?
        .ok_or("Missing latest MongoDB verification")?;
    assert_eq!(selected(&found)?, selected(&newer)?);

    _ = rows
        .update_one(
            doc! { "identifier": IDENTIFIER, "value": "newer" },
            doc! { "$set": { "label_cell": "reject" } },
        )
        .await?;
    let rejected = matches!(
        service.consume(IDENTIFIER).await,
        Err(AuthError::CallbackFailure(_))
    );
    let after_rejection = rows
        .count_documents(doc! { "identifier": IDENTIFIER })
        .await?;
    assert_eq!(after_rejection, 2);
    _ = rows
        .update_one(
            doc! { "identifier": IDENTIFIER, "value": "newer" },
            doc! { "$set": { "label_cell": "recovered" } },
        )
        .await?;
    let consumed = service
        .consume(IDENTIFIER)
        .await?
        .ok_or("Missing consumed MongoDB verification")?;
    let missing = service.find(IDENTIFIER).await?.is_none();
    Ok(json!({
        "created": selected(&created)?, "updated": selected(&updated)?, "found": selected(&found)?,
        "physical": physical, "indexes": field_indexes(&rows).await?,
        "rejected": rejected, "afterRejection": after_rejection,
        "consumed": selected(&consumed)?, "missing": missing,
    }))
}
