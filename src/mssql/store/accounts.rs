use super::{
    MssqlSchema, MssqlStore, filter,
    values::{
        Bindings, Value, additional_fields, id, optional_text, optional_timestamp, required,
        timestamp,
    },
};
use crate::mssql::{
    MssqlComparison as Compare, MssqlConnection, MssqlFilter, MssqlRelation, Row, query_error,
};
use alibi_core::{
    AccountView, AdapterRecord, AuthAccount, AuthError, AuthResult, CreateAccount, DatabaseError,
    UpdateAccount,
    config::FindManyLimit,
    store::AccountStore,
    utils::json::{JsObject, JsString},
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::borrow::Cow;

pub(super) const MODEL: MssqlRelation<'_> = MssqlRelation {
    table: "account",
    schema: None,
    id: "id",
};

/// A provider account and its physical SQL Server extension fields.
#[derive(Clone, Debug, Serialize)]
pub struct MssqlAccount {
    #[serde(flatten)]
    stored: AccountView,
    #[serde(flatten)]
    additional: JsObject,
}

macro_rules! account_accessors {
    ($($method:ident => $result:ty),* $(,)?) => {
        $(fn $method(&self) -> $result { self.stored.$method() })*
    };
}

impl AuthAccount for MssqlAccount {
    account_accessors! {
        id => Cow<'_, str>,
        account_id => JsString,
        provider_id => &str,
        user_id => Cow<'_, str>,
        access_token => Option<&str>,
        refresh_token => Option<&str>,
        id_token => Option<&str>,
        access_token_expires_at => Option<DateTime<Utc>>,
        refresh_token_expires_at => Option<DateTime<Utc>>,
        scope => Option<&str>,
        password => Option<&str>,
        created_at => DateTime<Utc>,
        updated_at => DateTime<Utc>,
    }

    fn additional_js_fields(&self) -> AuthResult<JsObject> {
        Ok(self.additional.clone())
    }

    fn adapter_js_fields(
        &self,
        _exact: &std::collections::BTreeSet<String>,
    ) -> AuthResult<JsObject> {
        Ok(self.additional.clone())
    }
}

fn decode(row: Row) -> AuthResult<MssqlAccount> {
    const CANONICAL: &[&str] = &[
        "id",
        "accountId",
        "providerId",
        "userId",
        "accessToken",
        "refreshToken",
        "idToken",
        "accessTokenExpiresAt",
        "refreshTokenExpiresAt",
        "scope",
        "password",
        "createdAt",
        "updatedAt",
    ];
    Ok(MssqlAccount {
        stored: AccountView {
            id: id(&row, "id")?,
            account_id: required::<&str>(&row, "accountId")?.into(),
            provider_id: required::<&str>(&row, "providerId")?.to_owned(),
            user_id: id(&row, "userId")?,
            access_token: optional_text(&row, "accessToken")?,
            refresh_token: optional_text(&row, "refreshToken")?,
            id_token: optional_text(&row, "idToken")?,
            access_token_expires_at: optional_timestamp(&row, "accessTokenExpiresAt")?,
            refresh_token_expires_at: optional_timestamp(&row, "refreshTokenExpiresAt")?,
            scope: optional_text(&row, "scope")?,
            password: optional_text(&row, "password")?,
            created_at: timestamp(&row, "createdAt")?,
            updated_at: timestamp(&row, "updatedAt")?,
        },
        additional: additional_fields(&row, CANONICAL)?,
    })
}

async fn find(
    connection: &mut MssqlConnection,
    scope: MssqlFilter<'_>,
    limit: Option<i64>,
) -> AuthResult<Vec<MssqlAccount>> {
    MODEL
        .find_many(connection, &[], scope, None, limit, None)
        .await?
        .into_iter()
        .map(decode)
        .collect()
}

pub(super) async fn account_on(
    connection: &mut MssqlConnection,
    provider: &str,
    account_id: &JsString,
) -> AuthResult<Option<MssqlAccount>> {
    let account_id = account_id.to_utf8_binding();
    let scope = [
        ("providerId", Compare::Equal(&provider)),
        ("accountId", Compare::Equal(&account_id)),
    ];
    let mut rows = find(connection, filter(&scope), Some(2)).await?;
    if rows.len() > 1 {
        return Err(DatabaseError::AmbiguousAccount {
            provider: provider.to_owned(),
        }
        .into());
    }
    Ok(rows.pop())
}

impl MssqlStore {
    pub(super) async fn insert_account(
        &self,
        connection: &mut MssqlConnection,
        mut input: CreateAccount,
    ) -> AuthResult<MssqlAccount> {
        let now = Utc::now();
        let mut fields = std::mem::take(&mut input.additional_fields);
        fields.take_timestamp_input("accessTokenExpiresAt", &mut input.access_token_expires_at);
        fields.take_timestamp_input("refreshTokenExpiresAt", &mut input.refresh_token_expires_at);
        let mut bindings = Bindings::default();
        if let Some(id) = self.new_id(MODEL.table)? {
            bindings.text(MODEL.id, Some(id));
        }
        bindings.text("accountId", Some(input.account_id.to_utf8_binding()));
        bindings.text("providerId", Some(input.provider_id));
        bindings.text("userId", Some(input.user_id));
        bindings.date("createdAt", now);
        bindings.date("updatedAt", now);
        append_account_changes(
            &mut bindings,
            UpdateAccount {
                access_token: input.access_token,
                refresh_token: input.refresh_token,
                id_token: input.id_token,
                access_token_expires_at: input.access_token_expires_at,
                refresh_token_expires_at: input.refresh_token_expires_at,
                scope: input.scope,
                password: input.password,
                ..Default::default()
            },
        );
        bindings.apply(&mut fields).await?;
        decode(MODEL.insert(connection, &bindings.parameters()).await?)
    }

    pub(super) async fn update_account_on(
        &self,
        connection: &mut MssqlConnection,
        id: &str,
        mut input: UpdateAccount,
    ) -> AuthResult<MssqlAccount> {
        let mut fields = std::mem::take(&mut input.additional_fields);
        fields.take_timestamp_input("accessTokenExpiresAt", &mut input.access_token_expires_at);
        fields.take_timestamp_input("refreshTokenExpiresAt", &mut input.refresh_token_expires_at);
        let mut bindings = Bindings::default();
        bindings.date("updatedAt", Utc::now());
        append_account_changes(&mut bindings, input);
        bindings.apply(&mut fields).await?;
        let scope = [(MODEL.id, Compare::Equal(&id))];
        let updated = MODEL
            .update(connection, filter(&scope), &bindings.parameters())
            .await?
            .ok_or_else(|| AuthError::not_found("Account not found"))?;
        decode(updated)
    }
}

fn append_account_changes(bindings: &mut Bindings, input: UpdateAccount) {
    for ((column, token), clear) in [
        ("accessToken", input.access_token),
        ("refreshToken", input.refresh_token),
        ("idToken", input.id_token),
    ]
    .into_iter()
    .zip(input.provider_token_nulls)
    {
        if token.is_some() || clear {
            bindings.text(column, token);
        }
    }
    for (column, date) in [
        ("accessTokenExpiresAt", input.access_token_expires_at),
        ("refreshTokenExpiresAt", input.refresh_token_expires_at),
    ] {
        if let Some(date) = date {
            bindings.date(column, date);
        }
    }
    for (column, value) in [("scope", input.scope), ("password", input.password)] {
        if value.is_some() {
            bindings.text(column, value);
        }
    }
}

#[async_trait]
impl AccountStore<MssqlSchema> for MssqlStore {
    async fn provider_token_text(&self, value: &serde_json::Value) -> AuthResult<Option<String>> {
        let value = match value {
            serde_json::Value::Null => return Ok(None),
            serde_json::Value::String(value) => return Ok(Some(value.clone())),
            serde_json::Value::Bool(value) => Value::Bool(*value),
            serde_json::Value::Number(value) => Value::number(
                value
                    .as_f64()
                    .ok_or_else(|| AuthError::internal("Invalid SQL Server numeric token"))?,
            )?,
            _ => {
                return Err(AuthError::internal(
                    "Unsupported provider token SQL parameter",
                ));
            }
        };
        let mut connection = self.database.connect().await?;
        let row = connection
            .query("SELECT CONVERT(varchar(8000), @P1) AS token", &[&value])
            .await
            .map_err(query_error)?
            .into_row()
            .await
            .map_err(query_error)?
            .ok_or_else(|| AuthError::internal("SQL Server returned no token value"))?;
        optional_text(&row, "token")
    }

    async fn create_account(&self, input: CreateAccount) -> AuthResult<MssqlAccount> {
        self.insert_account(&mut self.database.connect().await?, input)
            .await
    }

    async fn get_account(
        &self,
        provider: &str,
        account_id: &JsString,
    ) -> AuthResult<Option<MssqlAccount>> {
        account_on(&mut self.database.connect().await?, provider, account_id).await
    }

    async fn get_credential_account_record(
        &self,
        user_id: &str,
    ) -> AuthResult<Option<AdapterRecord<MssqlAccount>>> {
        let scope = [
            ("userId", Compare::Equal(&user_id)),
            ("accountId", Compare::Equal(&user_id)),
            ("providerId", Compare::Equal(&"credential")),
        ];
        find(&mut self.database.connect().await?, filter(&scope), Some(1))
            .await?
            .pop()
            .map(AdapterRecord::physical)
            .transpose()
    }

    async fn get_user_accounts(&self, user_id: &str) -> AuthResult<Vec<MssqlAccount>> {
        let scope = [("userId", Compare::Equal(&user_id))];
        find(&mut self.database.connect().await?, filter(&scope), None).await
    }

    async fn find_user_accounts(
        &self,
        user_id: &str,
        limit: usize,
    ) -> AuthResult<Vec<MssqlAccount>> {
        let scope = [("userId", Compare::Equal(&user_id))];
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        find(
            &mut self.database.connect().await?,
            filter(&scope),
            Some(limit),
        )
        .await
    }

    async fn find_user_accounts_page(
        &self,
        user_id: &str,
        limit: FindManyLimit,
    ) -> AuthResult<Vec<MssqlAccount>> {
        let limit = match limit {
            FindManyLimit::Integer(limit) => return self.find_user_accounts(user_id, limit).await,
            FindManyLimit::Number(limit) => limit,
        };
        let scope = [("userId", Compare::Equal(&user_id))];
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

    async fn update_account(&self, id: &str, data: UpdateAccount) -> AuthResult<MssqlAccount> {
        self.update_account_on(&mut self.database.connect().await?, id, data)
            .await
    }

    async fn delete_account(&self, id: &str) -> AuthResult<()> {
        let scope = [(MODEL.id, Compare::Equal(&id))];
        _ = MODEL
            .delete_many(&mut self.database.connect().await?, filter(&scope))
            .await?;
        Ok(())
    }
}
