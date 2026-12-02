mod resources;
mod tokens;

use super::{
    bson_date, date, from_bson, optional_date, optional_text, server_failure, text, to_bson,
    transaction::finish_typed_session,
};
use crate::mongodb::{MongoAdapter, MongoError, MongoOperations, MongoPredicate, MongoQuery};
use ::mongodb::bson::{Bson, DateTime as BsonDate, Document, doc};
use alibi_core::store::oauth_clients::{
    OAuthClientRegistrationWriteError, PersistOAuthClientRegistration, metadata_from_columns,
    metadata_to_columns,
};
use alibi_core::store::{
    CreateOAuthClient, CreateOAuthClientResource, CreateOAuthConsent, CreateOAuthResource,
    CreateOAuthToken, OAuthClient, OAuthClientResource, OAuthClientStore, OAuthConsent,
    OAuthResource, OAuthToken, OAuthTokenKind,
};
use alibi_core::utils::datetime::parse_date_millis;
use alibi_core::utils::json::JsValue;
use alibi_core::{AuthError, AuthResult};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use std::time::Instant;

const CLIENT: &str = "oauthClient";
const CONSENT: &str = "oauthConsent";
const ASSERTION: &str = "oauthClientAssertion";
const CONSENT_FIELDS: &[&str] = &[
    "referenceId",
    "resources",
    "requestedUserInfoClaims",
    "scopes",
];

fn equals(field: &str, value: &str) -> MongoPredicate {
    MongoPredicate::equal(field, value)
}

fn optional(value: Option<String>) -> Bson {
    value.map_or(Bson::Null, Bson::String)
}

fn columns(
    value: Value,
    allowed: Option<&[&str]>,
    json_fields: &[&str],
    dates: &[&str],
) -> AuthResult<Document> {
    let Value::Object(fields) = value else {
        return Err(AuthError::bad_request("OAuth fields must be an object"));
    };
    fields
        .into_iter()
        .filter(|(name, _)| allowed.is_none_or(|fields| fields.contains(&name.as_str())))
        .map(|(name, value)| {
            let bson = if dates.contains(&name.as_str()) && !value.is_null() {
                let millis = value
                    .as_str()
                    .and_then(parse_date_millis)
                    .ok_or_else(|| AuthError::bad_request("Invalid OAuth field date"))?;
                Bson::DateTime(BsonDate::from_millis(millis))
            } else if json_fields.contains(&name.as_str())
                && (value.is_object() || value.is_array() || value.is_null())
            {
                Bson::String(alibi_core::utils::json::to_string(&value)?)
            } else {
                to_bson(&JsValue::from(value))
            };
            Ok((name, bson))
        })
        .collect()
}

fn document_metadata(
    row: Document,
    allowed: Option<&[&str]>,
    json_fields: &[&str],
) -> AuthResult<Value> {
    let values = row
        .into_iter()
        .filter(|(name, value)| {
            !matches!(value, Bson::Undefined)
                && allowed.is_none_or(|fields| fields.contains(&name.as_str()))
        })
        .map(|(name, value)| {
            let value = match value {
                Bson::String(value) if json_fields.contains(&name.as_str()) => {
                    alibi_core::utils::json::parse_adapter_value(&value)
                }
                value => from_bson(value),
            };
            Ok((name, value.to_json_value()?))
        })
        .collect::<AuthResult<Map<_, _>>>()?;
    Ok(Value::Object(values))
}

fn read_client(row: Document) -> AuthResult<OAuthClient> {
    Ok(OAuthClient {
        id: text(&row, "id")?,
        client_id: text(&row, "clientId")?,
        user_id: optional_text(&row, "userId")?,
        client_secret: optional_text(&row, "clientSecret")?,
        created_at: optional_date(&row, "createdAt")?,
        updated_at: optional_date(&row, "updatedAt")?,
        metadata: metadata_from_columns(&document_metadata(row, None, &["metadata"])?)?,
    })
}

fn read_consent(row: Document) -> AuthResult<OAuthConsent> {
    Ok(OAuthConsent {
        id: text(&row, "id")?,
        client_id: text(&row, "clientId")?,
        user_id: optional_text(&row, "userId")?,
        created_at: date(&row, "createdAt")?,
        updated_at: date(&row, "updatedAt")?,
        metadata: document_metadata(row, Some(CONSENT_FIELDS), &[])?,
    })
}

fn client_patch(metadata: Value, replacement: bool) -> AuthResult<Document> {
    let has_redirects = metadata.get("redirect_uris").is_some();
    let mut fields = metadata_to_columns(metadata)?;
    if replacement && let Some(fields) = fields.as_object_mut() {
        if !has_redirects {
            _ = fields.remove("redirectUris");
        }
        if fields.get("metadata").is_some_and(Value::is_null) {
            _ = fields.remove("metadata");
        }
    }
    columns(fields, None, &["metadata"], &[])
}

fn client_creation(data: CreateOAuthClient, updated_at: DateTime<Utc>) -> AuthResult<Document> {
    let mut row = client_patch(data.metadata, false)?;
    for (field, default) in [
        ("disabled", Bson::Boolean(false)),
        ("dpopBoundAccessTokens", Bson::Boolean(false)),
        ("clientCredentialsScopes", Bson::Array(Vec::new())),
    ] {
        if !row.contains_key(field) {
            _ = row.insert(field, default);
        }
    }
    row.extend(doc! {
        "clientId": data.client_id, "userId": optional(data.user_id), "clientSecret": optional(data.client_secret),
        "createdAt": bson_date(data.created_at), "updatedAt": bson_date(updated_at),
    });
    Ok(row)
}

impl MongoOperations<'_> {
    async fn oauth_row(
        &mut self,
        model: &str,
        filter: &[MongoPredicate],
    ) -> AuthResult<Option<Document>> {
        Ok(self
            .find_one(
                model,
                MongoQuery {
                    filter,
                    ..MongoQuery::default()
                },
            )
            .await?)
    }

    async fn oauth_page<T>(
        &mut self,
        model: &str,
        filter: &[MongoPredicate],
        decode: impl Fn(Document) -> AuthResult<T>,
    ) -> AuthResult<Vec<T>> {
        self.find_many(
            model,
            MongoQuery {
                filter,
                ..MongoQuery::default()
            },
        )
        .await?
        .into_iter()
        .map(decode)
        .collect()
    }

    pub(in crate::mongodb::records) async fn oauth_client(
        &mut self,
        id: &str,
    ) -> AuthResult<Option<OAuthClient>> {
        self.oauth_row(CLIENT, &[equals("clientId", id)])
            .await?
            .map(read_client)
            .transpose()
    }

    async fn update_oauth_client(
        &mut self,
        filter: &[MongoPredicate],
        row: Document,
    ) -> AuthResult<Option<OAuthClient>> {
        self.update(CLIENT, filter, row)
            .await?
            .map(read_client)
            .transpose()
    }

    async fn register_oauth_client(
        &mut self,
        data: PersistOAuthClientRegistration,
    ) -> Result<Option<OAuthClient>, OAuthClientRegistrationWriteError> {
        let client_id = data.client.client_id.clone();
        let client = if let Some(replacement) = data.replacement {
            let mut patch = client_patch(data.client.metadata, true)?;
            if let Some(created) = replacement.existing_created_at {
                _ = patch.insert("createdAt", bson_date(created));
            }
            _ = patch.insert("updatedAt", bson_date(data.updated_at));
            let Some(client) = self
                .update_oauth_client(
                    &[
                        equals("clientId", &client_id),
                        equals("clientDiscoveryId", &replacement.discovery_id),
                    ],
                    patch,
                )
                .await?
            else {
                return Ok(None);
            };
            client
        } else {
            let row = client_creation(data.client, data.updated_at)?;
            let row = self
                .create(CLIENT, row)
                .await
                .map_err(|error| OAuthClientRegistrationWriteError::classify(error.into(), None))?;
            read_client(row)?
        };
        let linked_at = Utc::now();
        for resource_id in data.resources {
            if self.oauth_link_exists(&client_id, &resource_id).await? {
                continue;
            }
            self.insert_oauth_link(CreateOAuthClientResource {
                client_id: client_id.clone(),
                resource_id: resource_id.clone(),
                created_at: linked_at,
            })
            .await
            .map_err(|error| {
                OAuthClientRegistrationWriteError::classify(error, Some(resource_id))
            })?;
        }
        Ok(Some(client))
    }
}

#[async_trait]
impl OAuthClientStore for MongoAdapter {
    async fn create_oauth_client(&self, data: CreateOAuthClient) -> AuthResult<OAuthClient> {
        let created = data.created_at;
        read_client(
            self.operations()
                .create(CLIENT, client_creation(data, created)?)
                .await?,
        )
    }

    async fn get_oauth_client(&self, id: &str) -> AuthResult<Option<OAuthClient>> {
        self.operations().oauth_client(id).await
    }

    async fn list_oauth_clients_by_user(&self, id: &str) -> AuthResult<Vec<OAuthClient>> {
        self.operations()
            .oauth_page(CLIENT, &[equals("userId", id)], read_client)
            .await
    }

    async fn update_oauth_client_secret(
        &self,
        id: &str,
        secret: String,
        updated: DateTime<Utc>,
    ) -> AuthResult<Option<OAuthClient>> {
        self.operations()
            .update_oauth_client(
                &[equals("clientId", id)],
                doc! { "clientSecret": secret, "updatedAt": bson_date(updated) },
            )
            .await
    }

    async fn update_oauth_client_metadata(
        &self,
        id: &str,
        data: Value,
        updated: DateTime<Utc>,
    ) -> AuthResult<Option<OAuthClient>> {
        let mut row = client_patch(data, true)?;
        _ = row.insert("updatedAt", bson_date(updated));
        self.operations()
            .update_oauth_client(&[equals("clientId", id)], row)
            .await
    }

    async fn replace_oauth_client_jwks(
        &self,
        id: &str,
        expected: &str,
        jwks: String,
        updated: DateTime<Utc>,
    ) -> AuthResult<Option<OAuthClient>> {
        self.operations()
            .update_oauth_client(
                &[equals("clientId", id), equals("jwks", expected)],
                doc! { "jwks": jwks, "updatedAt": bson_date(updated) },
            )
            .await
    }

    async fn delete_oauth_client(&self, id: &str) -> AuthResult<()> {
        Ok(self
            .operations()
            .delete(CLIENT, &[equals("clientId", id)])
            .await?)
    }

    async fn persist_oauth_client_registration(
        &self,
        data: PersistOAuthClientRegistration,
    ) -> Result<Option<OAuthClient>, OAuthClientRegistrationWriteError> {
        if data.resources.is_empty() {
            return self.operations().register_oauth_client(data).await;
        }
        if !self.options.transactions {
            return Err(AuthError::config(
                "OAuth registration with resource links requires MongoDB transactions",
            )
            .into());
        }
        let started = Instant::now();
        let mut session = self.begin_typed_session().await?;
        let Some(active_session) = session.as_mut() else {
            return Err(AuthError::config(
                "OAuth registration with resource links requires MongoDB transactions",
            )
            .into());
        };
        let result = self
            .in_session(active_session)
            .register_oauth_client(data)
            .await;
        finish_typed_session(session, started, result).await
    }

    async fn claim_oauth_client_assertion(
        &self,
        id: &str,
        expires: DateTime<Utc>,
    ) -> AuthResult<bool> {
        match self
            .operations()
            .create(
                ASSERTION,
                doc! { "id": id, "expiresAt": bson_date(expires) },
            )
            .await
        {
            Ok(_) => Ok(true),
            Err(MongoError::Driver(error))
                if matches!(server_failure(&error), Some((11000 | 11001, _))) =>
            {
                Ok(false)
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn create_oauth_consent(&self, data: CreateOAuthConsent) -> AuthResult<OAuthConsent> {
        let mut row = columns(data.metadata, Some(CONSENT_FIELDS), &[], &[])?;
        row.extend(
            doc! { "clientId": data.client_id, "userId": optional(data.user_id),
            "createdAt": bson_date(data.created_at), "updatedAt": bson_date(data.created_at) },
        );
        read_consent(self.operations().create(CONSENT, row).await?)
    }

    async fn list_oauth_consents_by_user(&self, id: &str) -> AuthResult<Vec<OAuthConsent>> {
        self.operations()
            .oauth_page(CONSENT, &[equals("userId", id)], read_consent)
            .await
    }

    async fn get_oauth_consent(&self, id: &str) -> AuthResult<Option<OAuthConsent>> {
        self.operations()
            .oauth_row(CONSENT, &[equals("id", id)])
            .await?
            .map(read_consent)
            .transpose()
    }

    async fn update_oauth_consent_metadata(
        &self,
        id: &str,
        metadata: Value,
        updated: DateTime<Utc>,
    ) -> AuthResult<Option<OAuthConsent>> {
        let mut row = columns(metadata, Some(CONSENT_FIELDS), &[], &[])?;
        _ = row.insert("updatedAt", bson_date(updated));
        self.operations()
            .update(CONSENT, &[equals("id", id)], row)
            .await?
            .map(read_consent)
            .transpose()
    }

    async fn delete_oauth_consent(&self, id: &str) -> AuthResult<()> {
        Ok(self
            .operations()
            .delete(CONSENT, &[equals("id", id)])
            .await?)
    }

    async fn create_oauth_resource(&self, data: CreateOAuthResource) -> AuthResult<OAuthResource> {
        self.operations().insert_oauth_resource(data).await
    }

    async fn get_oauth_resource(&self, id: &str) -> AuthResult<Option<OAuthResource>> {
        self.operations().oauth_resource(id).await
    }

    async fn list_oauth_resources(&self) -> AuthResult<Vec<OAuthResource>> {
        self.operations()
            .oauth_page(resources::RESOURCE, &[], resources::read_resource)
            .await
    }

    async fn update_oauth_resource(
        &self,
        id: &str,
        metadata: Value,
        updated: DateTime<Utc>,
    ) -> AuthResult<Option<OAuthResource>> {
        self.operations()
            .patch_oauth_resource(id, metadata, updated)
            .await
    }

    async fn delete_oauth_resource(&self, id: &str) -> AuthResult<()> {
        Ok(self
            .operations()
            .delete(resources::RESOURCE, &[equals("identifier", id)])
            .await?)
    }

    async fn create_oauth_client_resource(
        &self,
        data: CreateOAuthClientResource,
    ) -> AuthResult<OAuthClientResource> {
        self.operations().insert_oauth_link(data).await
    }

    async fn has_oauth_client_resource(&self, client: &str, resource: &str) -> AuthResult<bool> {
        self.operations().oauth_link_exists(client, resource).await
    }

    async fn list_oauth_client_resources(
        &self,
        client: &str,
    ) -> AuthResult<Vec<OAuthClientResource>> {
        self.operations()
            .oauth_page(
                resources::LINK,
                &[equals("clientId", client)],
                resources::read_link,
            )
            .await
    }

    async fn delete_oauth_client_resource(&self, client: &str, resource: &str) -> AuthResult<()> {
        Ok(self
            .operations()
            .delete(
                resources::LINK,
                &[equals("clientId", client), equals("resourceId", resource)],
            )
            .await?)
    }

    async fn create_oauth_token(
        &self,
        kind: OAuthTokenKind,
        data: CreateOAuthToken,
    ) -> AuthResult<OAuthToken> {
        self.operations().insert_oauth_token(kind, data).await
    }

    async fn get_oauth_token(
        &self,
        kind: OAuthTokenKind,
        token: &str,
    ) -> AuthResult<Option<OAuthToken>> {
        self.operations()
            .oauth_row(tokens::model(kind), &[equals("token", token)])
            .await?
            .map(tokens::read_token)
            .transpose()
    }

    async fn list_oauth_tokens_for_session(
        &self,
        kind: OAuthTokenKind,
        id: &str,
    ) -> AuthResult<Vec<OAuthToken>> {
        self.operations().oauth_session_tokens(kind, id).await
    }

    async fn claim_oauth_refresh_rotation_by_id(
        &self,
        id: &str,
        at: DateTime<Utc>,
        replay: Option<DateTime<Utc>>,
    ) -> AuthResult<bool> {
        self.operations()
            .rotate_oauth_refresh(equals("id", id), at, replay)
            .await
    }

    async fn claim_oauth_refresh_rotation(
        &self,
        token: &str,
        at: DateTime<Utc>,
        replay: Option<DateTime<Utc>>,
    ) -> AuthResult<bool> {
        self.operations()
            .rotate_oauth_refresh(equals("token", token), at, replay)
            .await
    }

    async fn revoke_oauth_refresh_token(&self, token: &str, at: DateTime<Utc>) -> AuthResult<bool> {
        self.operations()
            .claim_oauth_refresh(equals("token", token), doc! { "revoked": bson_date(at) })
            .await
    }

    async fn mark_oauth_token_revoked(
        &self,
        kind: OAuthTokenKind,
        id: &str,
        at: DateTime<Utc>,
    ) -> AuthResult<()> {
        _ = self
            .operations()
            .update(
                tokens::model(kind),
                &[equals("id", id)],
                doc! { "revoked": bson_date(at) },
            )
            .await?;
        Ok(())
    }

    async fn store_oauth_refresh_replay(&self, id: &str, ciphertext: &str) -> AuthResult<()> {
        _ = self
            .operations()
            .update(
                tokens::REFRESH,
                &[equals("id", id)],
                doc! { "rotationReplayResponse": ciphertext },
            )
            .await?;
        Ok(())
    }

    async fn delete_oauth_token(&self, kind: OAuthTokenKind, token: &str) -> AuthResult<()> {
        Ok(self
            .operations()
            .delete(tokens::model(kind), &[equals("token", token)])
            .await?)
    }

    async fn delete_oauth_access_tokens_for_refresh(&self, id: &str) -> AuthResult<()> {
        _ = self
            .operations()
            .delete_many(tokens::ACCESS, &[equals("refreshId", id)])
            .await?;
        Ok(())
    }

    async fn delete_oauth_refresh_family(&self, client: &str, user: &str) -> AuthResult<()> {
        let family = [equals("clientId", client), equals("userId", user)];
        self.operations()
            .delete_oauth_token_pair(&family, true)
            .await
    }

    async fn delete_oauth_tokens_for_code(&self, code: &str) -> AuthResult<()> {
        self.operations()
            .delete_oauth_token_pair(&[equals("authorizationCodeId", code)], false)
            .await
    }
}
