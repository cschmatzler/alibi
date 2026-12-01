use super::{
    MssqlStore, filter,
    values::{Bindings, additional_fields, id, optional_boolean, optional_integer, required},
};
use crate::mssql::{MssqlComparison as Compare, MssqlConnection, MssqlRelation, Row};
use alibi_core::{
    AuthError, AuthResult, CreatePasskey, DatabaseError, Passkey, store::PasskeyStore,
    types::UpdatePasskeyAuthentication, utils::json::JsString,
};
use alibi_schema_registry::{MSSQL_PASSKEY_SCHEMA, MSSQL_PASSKEY_SERIAL_SCHEMA};
use async_trait::async_trait;

const MODEL: MssqlRelation<'_> = MssqlRelation {
    table: "passkey",
    schema: None,
    id: "id",
};

fn decode(row: Row) -> AuthResult<Passkey> {
    let mut fields = additional_fields(
        &row,
        &[
            "id",
            "publicKey",
            "userId",
            "credentialID",
            "counter",
            "deviceType",
            "backedUp",
        ],
    )?;
    let counter = optional_integer(&row, "counter")?
        .and_then(|value| u64::try_from(value).ok())
        .ok_or_else(|| {
            DatabaseError::Query("SQL Server returned an invalid passkey counter".into())
        })?;
    let backed_up = optional_boolean(&row, "backedUp")?.ok_or_else(|| {
        DatabaseError::Query("SQL Server omitted the passkey backup state".into())
    })?;
    Ok(Passkey {
        id: id(&row, "id")?,
        name: fields.shift_remove("name").unwrap_or_default(),
        public_key: required::<&str>(&row, "publicKey")?.to_owned(),
        user_id: id(&row, "userId")?,
        credential_id: required::<&str>(&row, "credentialID")?.to_owned(),
        counter,
        device_type: required::<&str>(&row, "deviceType")?.to_owned(),
        backed_up,
        transports: fields.shift_remove("transports").unwrap_or_default(),
        created_at: fields.shift_remove("createdAt").unwrap_or_default(),
        aaguid: fields.shift_remove("aaguid").unwrap_or_default(),
    })
}

fn bind_counter(bindings: &mut Bindings, value: u64) -> AuthResult<()> {
    let value = i64::try_from(value)
        .map_err(|_| AuthError::bad_request("Passkey counter exceeds SQL Server BIGINT"))?;
    bindings.integer("counter", value);
    Ok(())
}

impl MssqlStore {
    /// Install the default SQL Server Passkey table after the core schema.
    pub async fn migrate_passkey(&self) -> AuthResult<()> {
        let sql = if self.config.advanced.database.serial_ids() {
            MSSQL_PASSKEY_SERIAL_SCHEMA
        } else {
            MSSQL_PASSKEY_SCHEMA
        };
        self.database.apply_schema_asset(sql).await
    }

    pub(super) async fn insert_passkey(
        &self,
        connection: &mut MssqlConnection,
        mut input: CreatePasskey,
    ) -> AuthResult<Passkey> {
        input.normalize_created_at()?;
        let mut bindings = Bindings::default();
        if let Some(id) = self.new_id(MODEL.table)? {
            bindings.text(MODEL.id, Some(id));
        }
        for (column, value) in [
            ("publicKey", input.public_key),
            ("userId", input.user_id),
            ("credentialID", input.credential_id),
            ("deviceType", input.device_type),
        ] {
            bindings.text(column, Some(value));
        }
        bind_counter(&mut bindings, input.counter)?;
        bindings.boolean("backedUp", input.backed_up);
        for (column, value) in [
            ("name", input.name),
            ("transports", input.transports),
            ("createdAt", input.created_at),
            ("aaguid", input.aaguid),
        ] {
            bindings.native(column, &value)?;
        }
        decode(MODEL.insert(connection, &bindings.parameters()).await?)
    }

    async fn passkey_on(&self, column: &str, value: &str) -> AuthResult<Option<Passkey>> {
        let scope = [(column, Compare::Equal(&value))];
        MODEL
            .find_many(
                &mut self.database.connect().await?,
                &[],
                filter(&scope),
                None,
                Some(1),
                None,
            )
            .await?
            .pop()
            .map(decode)
            .transpose()
    }
}

#[async_trait]
impl PasskeyStore for MssqlStore {
    async fn create_passkey(&self, input: CreatePasskey) -> AuthResult<Passkey> {
        self.insert_passkey(&mut self.database.connect().await?, input)
            .await
    }

    async fn get_passkey_by_id(&self, id: &str) -> AuthResult<Option<Passkey>> {
        self.passkey_on(MODEL.id, id).await
    }

    async fn get_passkey_by_credential_id(&self, id: &str) -> AuthResult<Option<Passkey>> {
        self.passkey_on("credentialID", id).await
    }

    async fn list_passkeys_by_user(&self, user: &str) -> AuthResult<Vec<Passkey>> {
        let scope = [("userId", Compare::Equal(&user))];
        let limit = self.config.advanced.database.find_many_limit().as_number();
        MODEL
            .find_many_source(
                &mut self.database.connect().await?,
                &[],
                filter(&scope),
                None,
                Some(limit),
                None,
            )
            .await?
            .into_iter()
            .map(decode)
            .collect()
    }

    async fn update_passkey_authentication(
        &self,
        id: &str,
        input: UpdatePasskeyAuthentication,
    ) -> AuthResult<Option<Passkey>> {
        let scope = [(MODEL.id, Compare::Equal(&id))];
        let mut bindings = Bindings::default();
        bind_counter(&mut bindings, input.counter)?;
        bindings.boolean("backedUp", input.backed_up);
        bindings.text("deviceType", Some(input.device_type));
        MODEL
            .update(
                &mut self.database.connect().await?,
                filter(&scope),
                &bindings.parameters(),
            )
            .await?
            .map(decode)
            .transpose()
    }

    async fn update_passkey_name(&self, id: &str, name: &JsString) -> AuthResult<Passkey> {
        let scope = [(MODEL.id, Compare::Equal(&id))];
        let name = name.to_utf8_binding();
        MODEL
            .update(
                &mut self.database.connect().await?,
                filter(&scope),
                &[("name", &name)],
            )
            .await?
            .map(decode)
            .transpose()?
            .ok_or_else(|| AuthError::not_found("Passkey not found"))
    }

    async fn delete_passkey(&self, id: &str) -> AuthResult<()> {
        let scope = [(MODEL.id, Compare::Equal(&id))];
        _ = MODEL
            .delete_many(&mut self.database.connect().await?, filter(&scope))
            .await?;
        Ok(())
    }
}
