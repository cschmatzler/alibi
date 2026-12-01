use super::{bson_date, decode_record, from_bson, to_bson};
use crate::mongodb::{MongoAdapter, MongoOperations, MongoPredicate, MongoQuery, query};
use ::mongodb::bson::{Bson, Document, doc};
use alibi_core::store::DeviceCodeStore;
use alibi_core::utils::json::JsValue;
use alibi_core::{AuthError, AuthResult, CreateDeviceCode, DeviceCode, UpdateDeviceCode};
use async_trait::async_trait;
use serde_json::{Map, Value};

const MODEL: &str = "deviceCode";
const CORE: &[&str] = &[
    "id",
    "_id",
    "deviceCode",
    "userCode",
    "userId",
    "expiresAt",
    "status",
    "lastPolledAt",
    "pollingInterval",
    "clientId",
    "scope",
];

fn patch(data: UpdateDeviceCode) -> Document {
    let mut row = Document::new();
    if let Some(status) = data.status {
        _ = row.insert("status", status);
    }
    if let Some(owner) = data.user_id {
        _ = row.insert("userId", owner.map_or(Bson::Null, Bson::String));
    }
    if let Some(poll) = data.last_polled_at {
        _ = row.insert(
            "lastPolledAt",
            poll.map_or(Bson::Null, |value| Bson::DateTime(bson_date(value))),
        );
    }
    row
}

impl MongoOperations<'_> {
    async fn read_device_code(&mut self, field: &str, value: &str) -> AuthResult<Option<Document>> {
        Ok(self
            .find_one(
                MODEL,
                MongoQuery {
                    filter: &[MongoPredicate::equal(field, value)],
                    ..MongoQuery::default()
                },
            )
            .await?)
    }
}

#[async_trait]
impl DeviceCodeStore for MongoAdapter {
    async fn create_device_code(&self, input: CreateDeviceCode) -> AuthResult<DeviceCode> {
        self.create_device_code_with_fields(input, Map::new()).await
    }

    async fn create_device_code_with_fields(
        &self,
        input: CreateDeviceCode,
        fields: Map<String, Value>,
    ) -> AuthResult<DeviceCode> {
        let model = &self.model(MODEL)?.definition;
        let core_names = CORE
            .iter()
            .map(|name| model.field_name(name))
            .collect::<Vec<_>>();
        if fields.keys().any(|name| {
            let physical = model.field_name(name);
            CORE.contains(&name.as_str())
                || core_names.contains(&physical)
                || physical.starts_with('$')
                || physical.contains('.')
                || physical.is_empty()
        }) {
            return Err(AuthError::bad_request(
                "Application device fields must use distinct document fields",
            ));
        }
        let mut row = doc! {
            "deviceCode": input.device_code, "userCode": input.user_code,
            "status": input.status, "expiresAt": bson_date(input.expires_at),
        };
        for (field, value) in [
            ("userId", input.user_id),
            ("clientId", input.client_id),
            ("scope", input.scope),
        ] {
            if let Some(value) = value {
                _ = row.insert(field, value);
            }
        }
        if let Some(value) = input.last_polled_at {
            _ = row.insert("lastPolledAt", bson_date(value));
        }
        if let Some(value) = input.polling_interval {
            _ = row.insert("pollingInterval", value);
        }
        row.extend(
            fields
                .into_iter()
                .map(|(key, value)| (key, to_bson(&JsValue::from(value)))),
        );
        decode_record(self.operations().create(MODEL, row).await?)
    }

    async fn device_code_fields(&self, id: &str) -> AuthResult<Map<String, Value>> {
        self.operations()
            .read_device_code("id", id)
            .await?
            .into_iter()
            .flatten()
            .filter(|(name, value)| {
                !CORE.contains(&name.as_str()) && !matches!(value, Bson::Undefined)
            })
            .map(|(name, value)| {
                serde_json::to_value(from_bson(value))
                    .map(|value| (name, value))
                    .map_err(Into::into)
            })
            .collect()
    }

    async fn consume_device_code(
        &self,
        id: &str,
        status: &str,
        ownership: &Map<String, Value>,
    ) -> AuthResult<Option<DeviceCode>> {
        let mut operations = self.operations();
        let model = operations.model(MODEL)?;
        let filter = query::filter(
            &model.definition,
            self.options.id_type,
            &[
                MongoPredicate::equal("id", id),
                MongoPredicate::equal("status", status),
            ],
        )?;
        let mut conditions = vec![filter];
        for (name, value) in ownership {
            let field = model.definition.field_name(name);
            if field.starts_with('$') || field.contains('.') || field.is_empty() {
                return Err(AuthError::bad_request("Invalid device ownership field"));
            }
            let value = to_bson(&JsValue::from(value.clone()));
            // Compare application data as a literal. An explicit null is an
            // ownership value only when the field is actually present.
            conditions.push(doc! {
                field: { "$exists": true },
                "$expr": { "$eq": [format!("${field}"), { "$literal": value }] },
            });
        }
        operations
            .consume_filtered_one(model, doc! { "$and": conditions })
            .await?
            .map(decode_record)
            .transpose()
    }

    async fn get_device_code_by_device_code(&self, value: &str) -> AuthResult<Option<DeviceCode>> {
        self.operations()
            .read_device_code("deviceCode", value)
            .await?
            .map(decode_record)
            .transpose()
    }

    async fn get_device_code_by_user_code(&self, value: &str) -> AuthResult<Option<DeviceCode>> {
        self.operations()
            .read_device_code("userCode", value)
            .await?
            .map(decode_record)
            .transpose()
    }

    async fn update_device_code(
        &self,
        id: &str,
        update: UpdateDeviceCode,
    ) -> AuthResult<DeviceCode> {
        let row = self
            .operations()
            .increment_one(
                MODEL,
                &[MongoPredicate::equal("id", id)],
                Document::new(),
                patch(update),
            )
            .await?
            .ok_or_else(|| AuthError::not_found("Device code not found"))?;
        decode_record(row)
    }

    async fn update_device_code_if_status(
        &self,
        id: &str,
        current_status: &str,
        update: UpdateDeviceCode,
    ) -> AuthResult<bool> {
        Ok(self
            .operations()
            .increment_one(
                MODEL,
                &[
                    MongoPredicate::equal("id", id),
                    MongoPredicate::equal("status", current_status),
                ],
                Document::new(),
                patch(update),
            )
            .await?
            .is_some())
    }

    async fn claim_device_code(&self, id: &str, user_id: &str) -> AuthResult<bool> {
        Ok(self
            .operations()
            .update(
                MODEL,
                &[
                    MongoPredicate::equal("id", id),
                    MongoPredicate::equal("status", "pending"),
                    MongoPredicate::equal("userId", Bson::Null),
                ],
                doc! { "userId": user_id },
            )
            .await?
            .is_some())
    }

    async fn delete_device_code(&self, id: &str) -> AuthResult<()> {
        Ok(self
            .operations()
            .delete(MODEL, &[MongoPredicate::equal("id", id)])
            .await?)
    }

    async fn delete_device_code_if_status(&self, id: &str, status: &str) -> AuthResult<bool> {
        Ok(self
            .operations()
            .consume_one(
                MODEL,
                &[
                    MongoPredicate::equal("id", id),
                    MongoPredicate::equal("status", status),
                ],
            )
            .await?
            .is_some())
    }
}
