pub(super) mod lifecycle;
mod values;

use super::{
    MssqlStore, default_page, filter, first, relation,
    values::{Bindings, id, iso, optional_text, optional_timestamp, required, timestamp},
};
use crate::mssql::{MssqlComparison as Compare, MssqlConnection, MssqlRelation, Row};
use alibi_core::{
    AuthResult,
    store::{
        CreateOAuthClient, CreateOAuthClientResource, CreateOAuthConsent, CreateOAuthResource,
        CreateOAuthToken, OAuthClient, OAuthClientResource, OAuthClientStore, OAuthConsent,
        OAuthResource, OAuthToken, OAuthTokenKind,
        oauth_clients::{
            OAuthClientRegistrationWriteError, PersistOAuthClientRegistration,
            metadata_from_columns, metadata_to_columns,
        },
    },
};
use alibi_schema_registry::{MSSQL_OAUTH_PROVIDER_SCHEMA, MSSQL_OAUTH_PROVIDER_SERIAL_SCHEMA};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

pub(super) const CLIENT: MssqlRelation<'_> = relation("oauthClient");
const CONSENT: MssqlRelation<'_> = relation("oauthConsent");
const RESOURCE: MssqlRelation<'_> = relation("oauthResource");
const LINK: MssqlRelation<'_> = relation("oauthClientResource");
const ASSERTION: MssqlRelation<'_> = relation("oauthClientAssertion");
const ACCESS: MssqlRelation<'_> = relation("oauthAccessToken");
const REFRESH: MssqlRelation<'_> = relation("oauthRefreshToken");

const CONSENT_FIELDS: &[&str] = &[
    "referenceId",
    "resources",
    "requestedUserInfoClaims",
    "scopes",
];
const RESOURCE_FIELDS: &[&str] = &[
    "name",
    "accessTokenTtl",
    "refreshTokenTtl",
    "signingAlgorithm",
    "signingKeyId",
    "allowedScopes",
    "customClaims",
    "dpopBoundAccessTokensRequired",
    "disabled",
    "policyVersion",
    "metadata",
];
const ACCESS_FIELDS: &[&str] = &[
    "referenceId",
    "resources",
    "requestedUserInfoClaims",
    "refreshId",
    "revoked",
    "confirmation",
    "scopes",
];
const REFRESH_FIELDS: &[&str] = &[
    "referenceId",
    "resources",
    "requestedUserInfoClaims",
    "revoked",
    "rotatedAt",
    "rotationReplayResponse",
    "rotationReplayExpiresAt",
    "authTime",
    "confirmation",
    "scopes",
];

const fn token_model(kind: OAuthTokenKind) -> MssqlRelation<'static> {
    match kind {
        OAuthTokenKind::Access => ACCESS,
        OAuthTokenKind::Refresh => REFRESH,
    }
}

fn read_client(row: Row) -> AuthResult<OAuthClient> {
    let native = values::read(
        &row,
        None,
        &[
            "id",
            "clientId",
            "userId",
            "clientSecret",
            "createdAt",
            "updatedAt",
        ],
    )?;
    Ok(OAuthClient {
        id: id(&row, "id")?,
        client_id: required::<&str>(&row, "clientId")?.to_owned(),
        user_id: values::optional_id(&row, "userId")?,
        client_secret: optional_text(&row, "clientSecret")?,
        created_at: optional_timestamp(&row, "createdAt")?,
        updated_at: optional_timestamp(&row, "updatedAt")?,
        metadata: metadata_from_columns(&native)?,
    })
}

fn read_consent(row: Row) -> AuthResult<OAuthConsent> {
    Ok(OAuthConsent {
        id: id(&row, "id")?,
        client_id: required::<&str>(&row, "clientId")?.to_owned(),
        user_id: values::optional_id(&row, "userId")?,
        created_at: timestamp(&row, "createdAt")?,
        updated_at: timestamp(&row, "updatedAt")?,
        metadata: values::read(&row, Some(CONSENT_FIELDS), &[])?,
    })
}

fn read_resource(row: Row) -> AuthResult<OAuthResource> {
    Ok(OAuthResource {
        id: id(&row, "id")?,
        identifier: required::<&str>(&row, "identifier")?.to_owned(),
        created_at: optional_timestamp(&row, "createdAt")?,
        updated_at: optional_timestamp(&row, "updatedAt")?,
        metadata: values::read(&row, Some(RESOURCE_FIELDS), &[])?,
    })
}

fn read_link(row: Row) -> AuthResult<OAuthClientResource> {
    Ok(OAuthClientResource {
        id: id(&row, "id")?,
        client_id: required::<&str>(&row, "clientId")?.to_owned(),
        resource_id: required::<&str>(&row, "resourceId")?.to_owned(),
        created_at: optional_timestamp(&row, "createdAt")?,
        metadata: values::link_metadata(&row)?,
    })
}

fn read_token(row: Row) -> AuthResult<OAuthToken> {
    Ok(OAuthToken {
        id: id(&row, "id")?,
        token: required::<&str>(&row, "token")?.to_owned(),
        client_id: required::<&str>(&row, "clientId")?.to_owned(),
        user_id: values::optional_id(&row, "userId")?,
        session_id: values::optional_id(&row, "sessionId")?,
        authorization_code_id: optional_text(&row, "authorizationCodeId")?,
        created_at: timestamp(&row, "createdAt")?,
        expires_at: timestamp(&row, "expiresAt")?,
        metadata: values::read(
            &row,
            None,
            &[
                "id",
                "token",
                "clientId",
                "userId",
                "sessionId",
                "authorizationCodeId",
                "createdAt",
                "expiresAt",
            ],
        )?,
    })
}

fn client_patch(metadata: Value, creating: bool) -> AuthResult<Bindings> {
    let has_redirects = metadata.get("redirect_uris").is_some();
    let mut fields = metadata_to_columns(metadata)?;
    if let Some(fields) = fields.as_object_mut() {
        if creating {
            for (field, default) in [
                ("disabled", Value::Bool(false)),
                ("dpopBoundAccessTokens", Value::Bool(false)),
                ("clientCredentialsScopes", json!([])),
            ] {
                _ = fields.entry(field).or_insert(default);
            }
        } else {
            if !has_redirects {
                _ = fields.remove("redirectUris");
            }
            if fields.get("metadata").is_some_and(Value::is_null) {
                _ = fields.remove("metadata");
            }
        }
    }
    values::bind(fields, None)
}

async fn patch<T>(
    model: MssqlRelation<'_>,
    connection: &mut MssqlConnection,
    scope: &[(&str, Compare<'_>)],
    patch: &Bindings,
    decode: fn(Row) -> AuthResult<T>,
) -> AuthResult<Option<T>> {
    model
        .update(connection, filter(scope), &patch.parameters())
        .await?
        .map(decode)
        .transpose()
}

impl MssqlStore {
    /// Install the default OAuth Provider tables and indexes.
    pub async fn migrate_oauth_provider(&self) -> AuthResult<()> {
        let schema = if self.config.advanced.database.serial_ids() {
            MSSQL_OAUTH_PROVIDER_SERIAL_SCHEMA
        } else {
            MSSQL_OAUTH_PROVIDER_SCHEMA
        };
        self.database.apply_schema_asset(schema).await
    }

    async fn oauth_page<T>(
        &self,
        connection: &mut MssqlConnection,
        model: MssqlRelation<'_>,
        scope: &[(&str, Compare<'_>)],
        decode: fn(Row) -> AuthResult<T>,
    ) -> AuthResult<Vec<T>> {
        default_page(self, model, connection, &[], scope)
            .await?
            .into_iter()
            .map(decode)
            .collect()
    }

    async fn insert_oauth_client(
        &self,
        connection: &mut MssqlConnection,
        data: CreateOAuthClient,
        updated: DateTime<Utc>,
    ) -> AuthResult<Row> {
        let mut row = client_patch(data.metadata, true)?;
        self.bind_id(&mut row, CLIENT.table, None)?;
        row.text("clientId", Some(data.client_id));
        row.text("userId", data.user_id);
        row.text("clientSecret", data.client_secret);
        row.date("createdAt", data.created_at);
        row.date("updatedAt", updated);
        CLIENT.insert(connection, &row.parameters()).await
    }

    pub(super) async fn oauth_client_on(
        &self,
        connection: &mut MssqlConnection,
        client: &str,
    ) -> AuthResult<Option<OAuthClient>> {
        let scope = [("clientId", Compare::Equal(&client))];
        first(CLIENT, connection, &scope)
            .await?
            .map(read_client)
            .transpose()
    }

    pub(super) async fn oauth_session_tokens_on(
        &self,
        connection: &mut MssqlConnection,
        kind: OAuthTokenKind,
        session: &str,
    ) -> AuthResult<Vec<OAuthToken>> {
        let scope = [("sessionId", Compare::Equal(&session))];
        self.oauth_page(connection, token_model(kind), &scope, read_token)
            .await
    }

    async fn insert_oauth_link(
        &self,
        connection: &mut MssqlConnection,
        data: CreateOAuthClientResource,
    ) -> AuthResult<OAuthClientResource> {
        let mut row = Bindings::default();
        self.bind_id(&mut row, LINK.table, None)?;
        row.text("clientId", Some(data.client_id));
        row.text("resourceId", Some(data.resource_id));
        row.date("createdAt", data.created_at);
        read_link(LINK.insert(connection, &row.parameters()).await?)
    }
}

async fn oauth_link_exists(
    connection: &mut MssqlConnection,
    client: &str,
    resource: &str,
) -> AuthResult<bool> {
    let scope = [
        ("clientId", Compare::Equal(&client)),
        ("resourceId", Compare::Equal(&resource)),
    ];
    Ok(first(LINK, connection, &scope).await?.is_some())
}

async fn rotate_refresh(
    connection: &mut MssqlConnection,
    field: &str,
    value: &str,
    at: DateTime<Utc>,
    replay: Option<DateTime<Utc>>,
) -> AuthResult<bool> {
    let scope = [
        (field, Compare::Equal(&value)),
        ("revoked", Compare::IsNull),
    ];
    let mut patch = Bindings::default();
    patch.date("revoked", at);
    patch.date("rotatedAt", at);
    if let Some(replay) = replay {
        patch.date("rotationReplayExpiresAt", replay);
    }
    Ok(REFRESH
        .update(connection, filter(&scope), &patch.parameters())
        .await?
        .is_some())
}

#[async_trait]
impl OAuthClientStore for MssqlStore {
    async fn create_oauth_client(&self, data: CreateOAuthClient) -> AuthResult<OAuthClient> {
        let created = data.created_at;
        read_client(
            self.insert_oauth_client(&mut self.database.connect().await?, data, created)
                .await?,
        )
    }

    async fn get_oauth_client(&self, id: &str) -> AuthResult<Option<OAuthClient>> {
        self.oauth_client_on(&mut self.database.connect().await?, id)
            .await
    }

    async fn list_oauth_clients_by_user(&self, user: &str) -> AuthResult<Vec<OAuthClient>> {
        let scope = [("userId", Compare::Equal(&user))];
        self.oauth_page(
            &mut self.database.connect().await?,
            CLIENT,
            &scope,
            read_client,
        )
        .await
    }

    async fn update_oauth_client_secret(
        &self,
        client: &str,
        secret: String,
        updated: DateTime<Utc>,
    ) -> AuthResult<Option<OAuthClient>> {
        let scope = [("clientId", Compare::Equal(&client))];
        let mut row = Bindings::default();
        row.text("clientSecret", Some(secret));
        row.date("updatedAt", updated);
        patch(
            CLIENT,
            &mut self.database.connect().await?,
            &scope,
            &row,
            read_client,
        )
        .await
    }

    async fn update_oauth_client_metadata(
        &self,
        client: &str,
        metadata: Value,
        updated: DateTime<Utc>,
    ) -> AuthResult<Option<OAuthClient>> {
        let scope = [("clientId", Compare::Equal(&client))];
        let mut row = client_patch(metadata, false)?;
        row.date("updatedAt", updated);
        patch(
            CLIENT,
            &mut self.database.connect().await?,
            &scope,
            &row,
            read_client,
        )
        .await
    }

    async fn replace_oauth_client_jwks(
        &self,
        client: &str,
        expected: &str,
        jwks: String,
        updated: DateTime<Utc>,
    ) -> AuthResult<Option<OAuthClient>> {
        let scope = [
            ("clientId", Compare::Equal(&client)),
            ("jwks", Compare::Equal(&expected)),
        ];
        let mut row = Bindings::default();
        row.text("jwks", Some(jwks));
        row.date("updatedAt", updated);
        patch(
            CLIENT,
            &mut self.database.connect().await?,
            &scope,
            &row,
            read_client,
        )
        .await
    }

    async fn delete_oauth_client(&self, client: &str) -> AuthResult<()> {
        self.database
            .transaction(async |connection| lifecycle::delete_client(connection, client).await)
            .await
    }

    async fn persist_oauth_client_registration(
        &self,
        data: PersistOAuthClientRegistration,
    ) -> Result<Option<OAuthClient>, OAuthClientRegistrationWriteError> {
        self.database
            .transaction_with_error(async move |connection| {
                let client_id = data.client.client_id.clone();
                let client = if let Some(replacement) = data.replacement {
                    let mut row = client_patch(data.client.metadata, false)?;
                    if let Some(created) = replacement.existing_created_at {
                        row.date("createdAt", created);
                    }
                    row.date("updatedAt", data.updated_at);
                    let scope = [
                        ("clientId", Compare::Equal(&client_id)),
                        (
                            "clientDiscoveryId",
                            Compare::Equal(&replacement.discovery_id),
                        ),
                    ];
                    let Some(client) = patch(CLIENT, connection, &scope, &row, read_client).await?
                    else {
                        return Ok(None);
                    };
                    client
                } else {
                    let created = self
                        .insert_oauth_client(connection, data.client, data.updated_at)
                        .await
                        .map_err(|error| {
                            OAuthClientRegistrationWriteError::classify(error, None)
                        })?;
                    read_client(created)?
                };
                let linked_at = Utc::now();
                for resource in data.resources {
                    if oauth_link_exists(connection, &client_id, &resource).await? {
                        continue;
                    }
                    self.insert_oauth_link(
                        connection,
                        CreateOAuthClientResource {
                            client_id: client_id.clone(),
                            resource_id: resource.clone(),
                            created_at: linked_at,
                        },
                    )
                    .await
                    .map_err(|error| {
                        OAuthClientRegistrationWriteError::classify(error, Some(resource))
                    })?;
                }
                Ok(Some(client))
            })
            .await
    }

    async fn claim_oauth_client_assertion(
        &self,
        id: &str,
        expires: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let mut row = Bindings::default();
        row.text("id", Some(id.to_owned()));
        row.date("expiresAt", expires);
        match ASSERTION
            .insert(&mut self.database.connect().await?, &row.parameters())
            .await
        {
            Ok(_) => Ok(true),
            Err(error) if error.is_unique_violation() => Ok(false),
            Err(error) => Err(error),
        }
    }

    async fn create_oauth_consent(&self, data: CreateOAuthConsent) -> AuthResult<OAuthConsent> {
        let mut row = values::bind(data.metadata, Some(CONSENT_FIELDS))?;
        self.bind_id(&mut row, CONSENT.table, None)?;
        row.text("clientId", Some(data.client_id));
        row.text("userId", data.user_id);
        row.date("createdAt", data.created_at);
        row.date("updatedAt", data.created_at);
        read_consent(
            CONSENT
                .insert(&mut self.database.connect().await?, &row.parameters())
                .await?,
        )
    }

    async fn get_oauth_consent(&self, id: &str) -> AuthResult<Option<OAuthConsent>> {
        let scope = [("id", Compare::Equal(&id))];
        first(CONSENT, &mut self.database.connect().await?, &scope)
            .await?
            .map(read_consent)
            .transpose()
    }

    async fn list_oauth_consents_by_user(&self, user: &str) -> AuthResult<Vec<OAuthConsent>> {
        let scope = [("userId", Compare::Equal(&user))];
        self.oauth_page(
            &mut self.database.connect().await?,
            CONSENT,
            &scope,
            read_consent,
        )
        .await
    }

    async fn update_oauth_consent_metadata(
        &self,
        id: &str,
        metadata: Value,
        updated: DateTime<Utc>,
    ) -> AuthResult<Option<OAuthConsent>> {
        let scope = [("id", Compare::Equal(&id))];
        let mut row = values::bind(metadata, Some(CONSENT_FIELDS))?;
        row.date("updatedAt", updated);
        patch(
            CONSENT,
            &mut self.database.connect().await?,
            &scope,
            &row,
            read_consent,
        )
        .await
    }

    async fn delete_oauth_consent(&self, id: &str) -> AuthResult<()> {
        let scope = [("id", Compare::Equal(&id))];
        _ = CONSENT
            .delete_many(&mut self.database.connect().await?, filter(&scope))
            .await?;
        Ok(())
    }

    async fn create_oauth_resource(
        &self,
        mut data: CreateOAuthResource,
    ) -> AuthResult<OAuthResource> {
        if let Some(fields) = data.metadata.as_object_mut() {
            for (field, default) in [
                ("disabled", Value::Bool(false)),
                ("dpopBoundAccessTokensRequired", Value::Bool(false)),
                ("policyVersion", Value::from(1)),
            ] {
                _ = fields.entry(field).or_insert(default);
            }
        }
        let mut row = values::bind(data.metadata, Some(RESOURCE_FIELDS))?;
        self.bind_id(&mut row, RESOURCE.table, None)?;
        row.text("identifier", Some(data.identifier));
        row.date("createdAt", data.created_at);
        row.date("updatedAt", data.created_at);
        read_resource(
            RESOURCE
                .insert(&mut self.database.connect().await?, &row.parameters())
                .await?,
        )
    }

    async fn get_oauth_resource(&self, id: &str) -> AuthResult<Option<OAuthResource>> {
        let scope = [("identifier", Compare::Equal(&id))];
        first(RESOURCE, &mut self.database.connect().await?, &scope)
            .await?
            .map(read_resource)
            .transpose()
    }

    async fn list_oauth_resources(&self) -> AuthResult<Vec<OAuthResource>> {
        self.oauth_page(
            &mut self.database.connect().await?,
            RESOURCE,
            &[],
            read_resource,
        )
        .await
    }

    async fn update_oauth_resource(
        &self,
        id: &str,
        metadata: Value,
        updated: DateTime<Utc>,
    ) -> AuthResult<Option<OAuthResource>> {
        let scope = [("identifier", Compare::Equal(&id))];
        let mut row = values::bind(metadata, Some(RESOURCE_FIELDS))?;
        row.date("updatedAt", updated);
        patch(
            RESOURCE,
            &mut self.database.connect().await?,
            &scope,
            &row,
            read_resource,
        )
        .await
    }

    async fn delete_oauth_resource(&self, id: &str) -> AuthResult<()> {
        let scope = [("identifier", Compare::Equal(&id))];
        _ = RESOURCE
            .delete_many(&mut self.database.connect().await?, filter(&scope))
            .await?;
        Ok(())
    }

    async fn create_oauth_client_resource(
        &self,
        data: CreateOAuthClientResource,
    ) -> AuthResult<OAuthClientResource> {
        self.insert_oauth_link(&mut self.database.connect().await?, data)
            .await
    }

    async fn has_oauth_client_resource(&self, client: &str, resource: &str) -> AuthResult<bool> {
        oauth_link_exists(&mut self.database.connect().await?, client, resource).await
    }

    async fn list_oauth_client_resources(
        &self,
        client: &str,
    ) -> AuthResult<Vec<OAuthClientResource>> {
        let scope = [("clientId", Compare::Equal(&client))];
        self.oauth_page(&mut self.database.connect().await?, LINK, &scope, read_link)
            .await
    }

    async fn delete_oauth_client_resource(&self, client: &str, resource: &str) -> AuthResult<()> {
        let scope = [
            ("clientId", Compare::Equal(&client)),
            ("resourceId", Compare::Equal(&resource)),
        ];
        _ = LINK
            .delete_many(&mut self.database.connect().await?, filter(&scope))
            .await?;
        Ok(())
    }

    async fn create_oauth_token(
        &self,
        kind: OAuthTokenKind,
        data: CreateOAuthToken,
    ) -> AuthResult<OAuthToken> {
        let fields = match kind {
            OAuthTokenKind::Access => ACCESS_FIELDS,
            OAuthTokenKind::Refresh => REFRESH_FIELDS,
        };
        let model = token_model(kind);
        let mut row = values::bind(data.metadata, Some(fields))?;
        self.bind_id(&mut row, model.table, None)?;
        row.text("token", Some(data.token));
        row.text("clientId", Some(data.client_id));
        row.text("userId", data.user_id);
        row.text("sessionId", data.session_id);
        row.text("authorizationCodeId", data.authorization_code_id);
        row.date("createdAt", data.created_at);
        row.date("expiresAt", data.expires_at);
        read_token(
            model
                .insert(&mut self.database.connect().await?, &row.parameters())
                .await?,
        )
    }

    async fn get_oauth_token(
        &self,
        kind: OAuthTokenKind,
        token: &str,
    ) -> AuthResult<Option<OAuthToken>> {
        let scope = [("token", Compare::Equal(&token))];
        first(
            token_model(kind),
            &mut self.database.connect().await?,
            &scope,
        )
        .await?
        .map(read_token)
        .transpose()
    }

    async fn list_oauth_tokens_for_session(
        &self,
        kind: OAuthTokenKind,
        id: &str,
    ) -> AuthResult<Vec<OAuthToken>> {
        self.oauth_session_tokens_on(&mut self.database.connect().await?, kind, id)
            .await
    }

    async fn claim_oauth_refresh_rotation_by_id(
        &self,
        id: &str,
        at: DateTime<Utc>,
        replay: Option<DateTime<Utc>>,
    ) -> AuthResult<bool> {
        rotate_refresh(&mut self.database.connect().await?, "id", id, at, replay).await
    }

    async fn claim_oauth_refresh_rotation(
        &self,
        token: &str,
        at: DateTime<Utc>,
        replay: Option<DateTime<Utc>>,
    ) -> AuthResult<bool> {
        rotate_refresh(
            &mut self.database.connect().await?,
            "token",
            token,
            at,
            replay,
        )
        .await
    }

    async fn revoke_oauth_refresh_token(&self, token: &str, at: DateTime<Utc>) -> AuthResult<bool> {
        let scope = [
            ("token", Compare::Equal(&token)),
            ("revoked", Compare::IsNull),
        ];
        let time = iso(at);
        Ok(REFRESH
            .update(
                &mut self.database.connect().await?,
                filter(&scope),
                &[("revoked", &time)],
            )
            .await?
            .is_some())
    }

    async fn mark_oauth_token_revoked(
        &self,
        kind: OAuthTokenKind,
        id: &str,
        at: DateTime<Utc>,
    ) -> AuthResult<()> {
        let scope = [("id", Compare::Equal(&id))];
        let time = iso(at);
        _ = token_model(kind)
            .update(
                &mut self.database.connect().await?,
                filter(&scope),
                &[("revoked", &time)],
            )
            .await?;
        Ok(())
    }

    async fn store_oauth_refresh_replay(&self, id: &str, ciphertext: &str) -> AuthResult<()> {
        let scope = [("id", Compare::Equal(&id))];
        _ = REFRESH
            .update(
                &mut self.database.connect().await?,
                filter(&scope),
                &[("rotationReplayResponse", &ciphertext)],
            )
            .await?;
        Ok(())
    }

    async fn delete_oauth_token(&self, kind: OAuthTokenKind, token: &str) -> AuthResult<()> {
        let scope = [("token", Compare::Equal(&token))];
        match kind {
            OAuthTokenKind::Access => {
                _ = ACCESS
                    .delete_many(&mut self.database.connect().await?, filter(&scope))
                    .await?;
                Ok(())
            }
            OAuthTokenKind::Refresh => {
                self.database
                    .transaction(async |connection| {
                        lifecycle::delete_refresh_rows(connection, &scope).await
                    })
                    .await
            }
        }
    }

    async fn delete_oauth_access_tokens_for_refresh(&self, id: &str) -> AuthResult<()> {
        let scope = [("refreshId", Compare::Equal(&id))];
        _ = ACCESS
            .delete_many(&mut self.database.connect().await?, filter(&scope))
            .await?;
        Ok(())
    }

    async fn delete_oauth_refresh_family(&self, client: &str, user: &str) -> AuthResult<()> {
        let scope = [
            ("clientId", Compare::Equal(&client)),
            ("userId", Compare::Equal(&user)),
        ];
        self.database
            .transaction(async |connection| {
                lifecycle::delete_refresh_rows(connection, &scope).await?;
                let linked = [scope[0], scope[1], ("refreshId", Compare::IsNotNull)];
                _ = ACCESS.delete_many(connection, filter(&linked)).await?;
                Ok(())
            })
            .await
    }

    async fn delete_oauth_tokens_for_code(&self, code: &str) -> AuthResult<()> {
        let scope = [("authorizationCodeId", Compare::Equal(&code))];
        self.database
            .transaction(async |connection| {
                lifecycle::delete_refresh_rows(connection, &scope).await?;
                _ = ACCESS.delete_many(connection, filter(&scope)).await?;
                Ok(())
            })
            .await
    }
}
