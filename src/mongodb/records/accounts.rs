use super::{
    MongoSchema, apply_fields, bson_date, date, js_object, optional_date, optional_text, text,
};
use crate::mongodb::{MongoAdapter, MongoOperations, MongoPredicate, MongoQuery, MongoResult};
use ::mongodb::bson::{Bson, Document, doc};
use alibi_core::config::FindManyLimit;
use alibi_core::store::AccountStore;
use alibi_core::utils::json::{JsObject, JsString};
use alibi_core::{
    AccountView, AdapterRecord, AuthAccount, AuthError, AuthResult, CreateAccount, DatabaseError,
    UpdateAccount,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::borrow::Cow;

const MODEL: &str = "account";

/// Provider account with the MongoDB fields used by output policies.
#[derive(Clone, Debug, Serialize)]
pub struct MongoAccount {
    #[serde(flatten)]
    stored: AccountView,
    #[serde(flatten)]
    additional: JsObject,
}

macro_rules! identity_accessors {
    ($($method:ident => $result:ty),* $(,)?) => {
        $(fn $method(&self) -> $result { self.stored.$method() })*
    };
}

impl AuthAccount for MongoAccount {
    identity_accessors! {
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

    fn adapter_js_fields(&self, _: &std::collections::BTreeSet<String>) -> AuthResult<JsObject> {
        self.additional_js_fields()
    }
}

impl MongoAccount {
    fn decode(mut row: Document) -> MongoResult<Self> {
        let stored = AccountView {
            id: text(&row, "id")?,
            account_id: text(&row, "accountId")?.into(),
            provider_id: text(&row, "providerId")?,
            user_id: text(&row, "userId")?,
            access_token: optional_text(&row, "accessToken")?,
            refresh_token: optional_text(&row, "refreshToken")?,
            id_token: optional_text(&row, "idToken")?,
            access_token_expires_at: optional_date(&row, "accessTokenExpiresAt")?,
            refresh_token_expires_at: optional_date(&row, "refreshTokenExpiresAt")?,
            scope: optional_text(&row, "scope")?,
            password: optional_text(&row, "password")?,
            created_at: date(&row, "createdAt")?,
            updated_at: date(&row, "updatedAt")?,
        };
        for field in [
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
        ] {
            _ = row.remove(field);
        }
        Ok(Self {
            stored,
            additional: js_object(row),
        })
    }
}

impl MongoOperations<'_> {
    pub(super) async fn create_account_record(
        &mut self,
        mut input: CreateAccount,
    ) -> AuthResult<MongoAccount> {
        let mut fields = std::mem::take(&mut input.additional_fields);
        fields.take_timestamp_input("accessTokenExpiresAt", &mut input.access_token_expires_at);
        fields.take_timestamp_input("refreshTokenExpiresAt", &mut input.refresh_token_expires_at);
        fields.apply_adapter_transforms_with_json_text().await?;
        let now = bson_date(Utc::now());
        let mut row = doc! {
            "userId": input.user_id,
            "accountId": input.account_id.to_utf8_binding(),
            "providerId": input.provider_id,
            "createdAt": now,
            "updatedAt": now,
        };
        for (name, value) in [
            ("accessToken", input.access_token.map(Bson::String)),
            ("refreshToken", input.refresh_token.map(Bson::String)),
            ("idToken", input.id_token.map(Bson::String)),
            (
                "accessTokenExpiresAt",
                input
                    .access_token_expires_at
                    .map(|value| Bson::DateTime(bson_date(value))),
            ),
            (
                "refreshTokenExpiresAt",
                input
                    .refresh_token_expires_at
                    .map(|value| Bson::DateTime(bson_date(value))),
            ),
            ("scope", input.scope.map(Bson::String)),
            ("password", input.password.map(Bson::String)),
        ] {
            if let Some(value) = value {
                _ = row.insert(name, value);
            }
        }
        apply_fields(&mut row, &fields);
        Ok(MongoAccount::decode(self.create(MODEL, row).await?)?)
    }

    pub(super) async fn lookup_account(
        &mut self,
        provider: &str,
        account_id: &JsString,
    ) -> AuthResult<Option<MongoAccount>> {
        let filter = [
            MongoPredicate::equal("providerId", provider),
            MongoPredicate::equal("accountId", account_id.to_utf8_binding()),
        ];
        let mut rows = self
            .find_many(
                MODEL,
                MongoQuery {
                    filter: &filter,
                    limit: Some(2.0),
                    ..Default::default()
                },
            )
            .await?
            .into_iter();
        let first = rows.next();
        if rows.next().is_some() {
            return Err(DatabaseError::AmbiguousAccount {
                provider: provider.to_owned(),
            }
            .into());
        }
        Ok(first.map(MongoAccount::decode).transpose()?)
    }

    async fn list_accounts(
        &mut self,
        user_id: &str,
        limit: Option<f64>,
    ) -> AuthResult<Vec<MongoAccount>> {
        self.find_many(
            MODEL,
            MongoQuery {
                filter: &[MongoPredicate::equal("userId", user_id)],
                limit,
                ..Default::default()
            },
        )
        .await?
        .into_iter()
        .map(|row| MongoAccount::decode(row).map_err(AuthError::from))
        .collect()
    }

    pub(super) async fn update_account_record(
        &mut self,
        id: &str,
        mut input: UpdateAccount,
    ) -> AuthResult<MongoAccount> {
        let mut fields = std::mem::take(&mut input.additional_fields);
        fields.take_timestamp_input("accessTokenExpiresAt", &mut input.access_token_expires_at);
        fields.take_timestamp_input("refreshTokenExpiresAt", &mut input.refresh_token_expires_at);
        fields.apply_adapter_transforms_with_json_text().await?;
        let mut row = doc! { "updatedAt": bson_date(Utc::now()) };
        for ((key, token), clear) in [
            ("accessToken", input.access_token),
            ("refreshToken", input.refresh_token),
            ("idToken", input.id_token),
        ]
        .into_iter()
        .zip(input.provider_token_nulls)
        {
            if let Some(value) = token {
                _ = row.insert(key, value);
            } else if clear {
                _ = row.insert(key, Bson::Null);
            }
        }
        for (key, value) in [
            (
                "accessTokenExpiresAt",
                input
                    .access_token_expires_at
                    .map(|date| Bson::DateTime(bson_date(date))),
            ),
            (
                "refreshTokenExpiresAt",
                input
                    .refresh_token_expires_at
                    .map(|date| Bson::DateTime(bson_date(date))),
            ),
            ("scope", input.scope.map(Bson::String)),
            ("password", input.password.map(Bson::String)),
        ] {
            if let Some(value) = value {
                _ = row.insert(key, value);
            }
        }
        apply_fields(&mut row, &fields);
        let updated = self
            .update(MODEL, &[MongoPredicate::equal("id", id)], row)
            .await?
            .ok_or_else(|| AuthError::not_found("Account not found"))?;
        Ok(MongoAccount::decode(updated)?)
    }
}

#[async_trait]
impl AccountStore<MongoSchema> for MongoAdapter {
    async fn create_account(&self, input: CreateAccount) -> AuthResult<MongoAccount> {
        self.operations().create_account_record(input).await
    }

    async fn get_account(
        &self,
        provider: &str,
        account_id: &JsString,
    ) -> AuthResult<Option<MongoAccount>> {
        self.operations().lookup_account(provider, account_id).await
    }

    async fn get_credential_account_record(
        &self,
        user_id: &str,
    ) -> AuthResult<Option<AdapterRecord<MongoAccount>>> {
        let filter = [
            MongoPredicate::equal("userId", user_id),
            MongoPredicate::equal("providerId", "credential"),
            MongoPredicate::equal("accountId", user_id),
        ];
        self.operations()
            .find_one(
                MODEL,
                MongoQuery {
                    filter: &filter,
                    ..Default::default()
                },
            )
            .await?
            .map(|row| AdapterRecord::physical(MongoAccount::decode(row)?))
            .transpose()
    }

    async fn get_user_accounts(&self, user_id: &str) -> AuthResult<Vec<MongoAccount>> {
        self.operations().list_accounts(user_id, Some(0.0)).await
    }

    async fn find_user_accounts(
        &self,
        user_id: &str,
        limit: usize,
    ) -> AuthResult<Vec<MongoAccount>> {
        self.find_user_accounts_page(user_id, FindManyLimit::Integer(limit))
            .await
    }

    async fn find_user_accounts_page(
        &self,
        user_id: &str,
        limit: FindManyLimit,
    ) -> AuthResult<Vec<MongoAccount>> {
        self.operations()
            .list_accounts(user_id, Some(limit.as_number()))
            .await
    }

    async fn update_account(&self, id: &str, input: UpdateAccount) -> AuthResult<MongoAccount> {
        self.operations().update_account_record(id, input).await
    }

    async fn delete_account(&self, id: &str) -> AuthResult<()> {
        Ok(self
            .operations()
            .delete(MODEL, &[MongoPredicate::equal("id", id)])
            .await?)
    }
}
