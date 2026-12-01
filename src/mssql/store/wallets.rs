use super::{
    MssqlStore, filter,
    values::{Bindings, Value, id, optional_boolean, optional_integer, required, timestamp},
};
use crate::mssql::{MssqlComparison as Compare, MssqlConnection, MssqlRelation, Row, query_error};
use alibi_core::{
    AuthError, AuthResult, CreateWalletAddress, DatabaseError, WalletAddress,
    store::WalletAddressStore, utils::json::JsValue,
};
use alibi_schema_registry::{MSSQL_SIWE_SCHEMA, MSSQL_SIWE_SERIAL_SCHEMA};
use async_trait::async_trait;
use chrono::Utc;

const MODEL: MssqlRelation<'_> = MssqlRelation {
    table: "walletAddress",
    schema: None,
    id: "id",
};

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "The SIWE API exposes SQL integers as JavaScript numbers"
)]
fn decode(row: Row) -> AuthResult<WalletAddress> {
    let chain_id = optional_integer(&row, "chainId")?
        .ok_or_else(|| DatabaseError::Query("SQL Server omitted the wallet chain ID".into()))?;
    let is_primary = optional_boolean(&row, "isPrimary")?
        .ok_or_else(|| DatabaseError::Query("SQL Server omitted the wallet primary flag".into()))?;
    Ok(WalletAddress {
        id: id(&row, "id")?,
        user_id: id(&row, "userId")?,
        address: required::<&str>(&row, "address")?.to_owned(),
        chain_id: chain_id as f64,
        is_primary,
        created_at: timestamp(&row, "createdAt")?,
    })
}

pub(super) async fn remove_owned_wallets(
    connection: &mut MssqlConnection,
    user: &str,
) -> AuthResult<()> {
    let relation = connection
        .query("SELECT OBJECT_ID(N'walletAddress', N'U') AS table_id", &[])
        .await
        .map_err(query_error)?
        .into_row()
        .await
        .map_err(query_error)?;
    if let Some(relation) = relation
        && relation
            .try_get::<i32, _>("table_id")
            .map_err(query_error)?
            .is_some()
    {
        let scope = [("userId", Compare::Equal(&user))];
        _ = MODEL.delete_many(connection, filter(&scope)).await?;
    }
    Ok(())
}

impl MssqlStore {
    /// Install the default SQL Server SIWE wallet table after the core schema.
    pub async fn migrate_siwe(&self) -> AuthResult<()> {
        let sql = if self.config.advanced.database.serial_ids() {
            MSSQL_SIWE_SERIAL_SCHEMA
        } else {
            MSSQL_SIWE_SCHEMA
        };
        self.database.apply_schema_asset(sql).await
    }

    pub(super) async fn insert_wallet(
        &self,
        connection: &mut MssqlConnection,
        input: CreateWalletAddress,
    ) -> AuthResult<WalletAddress> {
        if !input.chain_id.is_finite() {
            return Err(AuthError::bad_request("Wallet chain ID must be finite"));
        }
        let owner = self
            .lock_user_on(connection, &input.user_id)
            .await?
            .ok_or(AuthError::UserNotFound)?;
        let mut bindings = Bindings::default();
        if let Some(id) = self.new_id(MODEL.table)? {
            bindings.text(MODEL.id, Some(id));
        }
        bindings.text("userId", Some(owner.id));
        bindings.text("address", Some(input.address));
        bindings.native("chainId", &JsValue::Number(input.chain_id))?;
        bindings.boolean("isPrimary", input.is_primary);
        bindings.date("createdAt", Utc::now());
        decode(MODEL.insert(connection, &bindings.parameters()).await?)
    }
}

#[async_trait]
impl WalletAddressStore for MssqlStore {
    async fn get_wallet_address(
        &self,
        address: &str,
        chain_id: Option<f64>,
    ) -> AuthResult<Option<WalletAddress>> {
        let chain = chain_id.map(Value::number).transpose()?;
        let mut scope = vec![("address", Compare::Equal(&address))];
        if let Some(chain) = &chain {
            scope.push(("chainId", Compare::Equal(chain)));
        }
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

    async fn create_wallet_address(&self, input: CreateWalletAddress) -> AuthResult<WalletAddress> {
        self.database
            .transaction(async move |connection| self.insert_wallet(connection, input).await)
            .await
    }
}
