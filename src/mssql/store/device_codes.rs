use super::{
    MssqlStore, filter,
    values::{
        Bindings, Value, additional_fields, id, iso, optional_integer, optional_text,
        optional_timestamp, required, timestamp,
    },
};
use crate::mssql::{MssqlComparison as Compare, MssqlRelation, Row};
use alibi_core::{
    AuthError, AuthResult, CreateDeviceCode, DeviceCode, UpdateDeviceCode, store::DeviceCodeStore,
    utils::json::JsValue,
};
use alibi_schema_registry::{MSSQL_DEVICE_SCHEMA, MSSQL_DEVICE_SERIAL_SCHEMA};
use async_trait::async_trait;
use serde_json::{Map, Value as Json};

const MODEL: MssqlRelation<'_> = MssqlRelation {
    table: "deviceCode",
    schema: None,
    id: "id",
};
const CORE: &[&str] = &[
    "id",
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

fn decode(row: Row) -> AuthResult<DeviceCode> {
    Ok(DeviceCode {
        id: id(&row, "id")?,
        device_code: required::<&str>(&row, "deviceCode")?.to_owned(),
        user_code: required::<&str>(&row, "userCode")?.to_owned(),
        user_id: optional_text(&row, "userId")?,
        expires_at: timestamp(&row, "expiresAt")?,
        status: required::<&str>(&row, "status")?.to_owned(),
        last_polled_at: optional_timestamp(&row, "lastPolledAt")?,
        polling_interval: optional_integer(&row, "pollingInterval")?,
        client_id: optional_text(&row, "clientId")?,
        scope: optional_text(&row, "scope")?,
    })
}

fn application_value(value: &Json) -> AuthResult<JsValue> {
    if value.is_array() || value.is_object() {
        Ok(JsValue::String(
            alibi_core::utils::json::to_string(value)?.into(),
        ))
    } else {
        Ok(value.clone().into())
    }
}

fn patch(data: UpdateDeviceCode) -> Bindings {
    let mut bindings = Bindings::default();
    if data.status.is_some() {
        bindings.text("status", data.status);
    }
    if let Some(owner) = data.user_id {
        bindings.text("userId", owner);
    }
    if let Some(time) = data.last_polled_at {
        bindings.text("lastPolledAt", time.map(iso));
    }
    bindings
}

impl MssqlStore {
    /// Install the default SQL Server Device Authorization model.
    pub async fn migrate_device_authorization(&self) -> AuthResult<()> {
        let sql = if self.config.advanced.database.serial_ids() {
            MSSQL_DEVICE_SERIAL_SCHEMA
        } else {
            MSSQL_DEVICE_SCHEMA
        };
        self.database.apply_schema_asset(sql).await
    }

    async fn device_row_on(&self, column: &str, value: &str) -> AuthResult<Option<Row>> {
        let scope = [(column, Compare::Equal(&value))];
        Ok(MODEL
            .find_many(
                &mut self.database.connect().await?,
                &[],
                filter(&scope),
                None,
                Some(1),
                None,
            )
            .await?
            .pop())
    }
}

#[async_trait]
impl DeviceCodeStore for MssqlStore {
    async fn create_device_code(&self, data: CreateDeviceCode) -> AuthResult<DeviceCode> {
        self.create_device_code_with_fields(data, Map::new()).await
    }

    async fn create_device_code_with_fields(
        &self,
        data: CreateDeviceCode,
        fields: Map<String, Json>,
    ) -> AuthResult<DeviceCode> {
        if fields
            .keys()
            .any(|name| CORE.iter().any(|core| name.eq_ignore_ascii_case(core)))
        {
            return Err(AuthError::bad_request(
                "Application device fields cannot replace core columns",
            ));
        }
        let mut bindings = Bindings::default();
        if let Some(id) = self.new_id(MODEL.table)? {
            bindings.text(MODEL.id, Some(id));
        }
        bindings.text("deviceCode", Some(data.device_code));
        bindings.text("userCode", Some(data.user_code));
        bindings.text("userId", data.user_id);
        bindings.date("expiresAt", data.expires_at);
        bindings.text("status", Some(data.status));
        bindings.text("lastPolledAt", data.last_polled_at.map(iso));
        bindings.text("clientId", data.client_id);
        bindings.text("scope", data.scope);
        if let Some(interval) = data.polling_interval {
            bindings.integer("pollingInterval", interval);
        }
        for (column, value) in fields {
            bindings.native(&column, &application_value(&value)?)?;
        }
        decode(
            MODEL
                .insert(&mut self.database.connect().await?, &bindings.parameters())
                .await?,
        )
    }

    async fn device_code_fields(&self, id: &str) -> AuthResult<Map<String, Json>> {
        let Some(row) = self.device_row_on(MODEL.id, id).await? else {
            return Ok(Map::new());
        };
        additional_fields(&row, CORE)?
            .into_iter()
            .map(|(name, value)| Ok((name.to_utf8_binding(), value.to_json_value()?)))
            .collect()
    }

    async fn consume_device_code(
        &self,
        id: &str,
        status: &str,
        ownership: &Map<String, Json>,
    ) -> AuthResult<Option<DeviceCode>> {
        let mut values = Vec::with_capacity(ownership.len());
        for (name, value) in ownership {
            let value = Value::from_js(&application_value(value)?)?.ok_or_else(|| {
                AuthError::bad_request("Invalid application device ownership value")
            })?;
            values.push((name.as_str(), value));
        }
        let mut scope = vec![
            (MODEL.id, Compare::Equal(&id)),
            ("status", Compare::Equal(&status)),
        ];
        scope.extend(values.iter().map(|(name, value)| {
            (
                *name,
                if matches!(value, Value::Text(None)) {
                    Compare::IsNull
                } else {
                    Compare::Equal(value)
                },
            )
        }));
        MODEL
            .consume_one(&mut self.database.connect().await?, filter(&scope))
            .await?
            .map(decode)
            .transpose()
    }

    async fn get_device_code_by_device_code(&self, code: &str) -> AuthResult<Option<DeviceCode>> {
        self.device_row_on("deviceCode", code)
            .await?
            .map(decode)
            .transpose()
    }

    async fn get_device_code_by_user_code(&self, code: &str) -> AuthResult<Option<DeviceCode>> {
        self.device_row_on("userCode", code)
            .await?
            .map(decode)
            .transpose()
    }

    async fn update_device_code(&self, id: &str, data: UpdateDeviceCode) -> AuthResult<DeviceCode> {
        let bindings = patch(data);
        let params = bindings.parameters();
        let row = if params.is_empty() {
            self.device_row_on(MODEL.id, id).await?
        } else {
            let scope = [(MODEL.id, Compare::Equal(&id))];
            MODEL
                .update(&mut self.database.connect().await?, filter(&scope), &params)
                .await?
        };
        row.map(decode)
            .transpose()?
            .ok_or_else(|| AuthError::not_found("Device code not found"))
    }

    async fn update_device_code_if_status(
        &self,
        id: &str,
        status: &str,
        data: UpdateDeviceCode,
    ) -> AuthResult<bool> {
        let scope = [
            (MODEL.id, Compare::Equal(&id)),
            ("status", Compare::Equal(&status)),
        ];
        let bindings = patch(data);
        Ok(MODEL
            .update(
                &mut self.database.connect().await?,
                filter(&scope),
                &bindings.parameters(),
            )
            .await?
            .is_some())
    }

    async fn claim_device_code(&self, id: &str, user_id: &str) -> AuthResult<bool> {
        let scope = [
            (MODEL.id, Compare::Equal(&id)),
            ("status", Compare::Equal(&"pending")),
            ("userId", Compare::IsNull),
        ];
        Ok(MODEL
            .update(
                &mut self.database.connect().await?,
                filter(&scope),
                &[("userId", &user_id)],
            )
            .await?
            .is_some())
    }

    async fn delete_device_code(&self, id: &str) -> AuthResult<()> {
        let scope = [(MODEL.id, Compare::Equal(&id))];
        _ = MODEL
            .delete_many(&mut self.database.connect().await?, filter(&scope))
            .await?;
        Ok(())
    }

    async fn delete_device_code_if_status(&self, id: &str, status: &str) -> AuthResult<bool> {
        let scope = [
            (MODEL.id, Compare::Equal(&id)),
            ("status", Compare::Equal(&status)),
        ];
        Ok(MODEL
            .consume_one(&mut self.database.connect().await?, filter(&scope))
            .await?
            .is_some())
    }
}
