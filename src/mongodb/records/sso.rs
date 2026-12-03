use super::{apply_fields, js_object, optional_text, text, transaction::finish_typed_session};
use crate::mongodb::{
    MongoAdapter, MongoError, MongoOperations, MongoPredicate, MongoQuery, MongoResult, MongoSort,
};
use ::mongodb::bson::{Bson, Document, doc};
use alibi_core::store::{
    SsoProvider, SsoProviderStore, SsoProviderUpdate, SsoProviderUpdateWork,
    prepare_sso_field_bindings, project_sso_native_provider,
};
use alibi_core::{AuthError, AuthResult};
use async_trait::async_trait;
use std::sync::Arc;
use std::time::Instant;

const MODEL: &str = "ssoProvider";
const FENCE: &str = "_alibiSsoProviderWriteFence";
const BUILT_IN: &[&str] = &[
    "id",
    "_id",
    "issuer",
    "domain",
    "providerId",
    "userId",
    "organizationId",
    "oidcConfig",
    "samlConfig",
    "domainVerified",
];

fn provider_id(id: &str) -> MongoPredicate {
    MongoPredicate::equal("providerId", id)
}

fn provider_filter(id: &str, namespace: &str) -> [MongoPredicate; 2] {
    [MongoPredicate::equal("id", id), provider_id(namespace)]
}

fn nullable_text(value: Option<String>) -> Bson {
    value.map_or(Bson::Null, Bson::String)
}

fn api_conflict() -> AuthError {
    AuthError::Api {
        status: 409,
        code: None,
        message: "Cannot change SSO provider identity fields while linked accounts exist".into(),
    }
}

impl MongoAdapter {
    async fn project_provider(&self, mut row: Document) -> AuthResult<SsoProvider> {
        let verified = match row.get("domainVerified") {
            Some(Bson::Boolean(value)) => Some(*value),
            None | Some(Bson::Null | Bson::Undefined) => None,
            _ => return Err(MongoError::InvalidField("domainVerified".into()).into()),
        };
        let provider = SsoProvider {
            id: text(&row, "id")?,
            issuer: text(&row, "issuer")?,
            domain: text(&row, "domain")?,
            provider_id: text(&row, "providerId")?,
            user_id: optional_text(&row, "userId")?,
            organization_id: optional_text(&row, "organizationId")?,
            oidc_config: optional_text(&row, "oidcConfig")?,
            saml_config: optional_text(&row, "samlConfig")?,
            domain_verified: verified,
            additional_fields: Default::default(),
        };
        for field in BUILT_IN {
            _ = row.remove(*field);
        }
        project_sso_native_provider(&self.sso_fields, provider, js_object(row), false).await
    }

    async fn provider_additional_fields(
        &self,
        data: &serde_json::Map<String, serde_json::Value>,
        create: bool,
        output: &mut Document,
    ) -> AuthResult<()> {
        let definition = &self.model(MODEL)?.definition;
        let values = prepare_sso_field_bindings(&self.sso_fields, data, create, true).await?;
        for name in values.keys() {
            let physical = definition.field_name(values.binding_name(name));
            if BUILT_IN
                .iter()
                .any(|key| *key == name || definition.field_name(key) == physical)
                || physical == FENCE
            {
                return Err(AuthError::config(
                    "additional SSO fields cannot overwrite provider fields",
                ));
            }
        }
        apply_fields(output, &values);
        Ok(())
    }

    async fn list_sso_rows(&self, query: MongoQuery<'_>) -> AuthResult<Vec<SsoProvider>> {
        let rows = self.operations().find_many(MODEL, query).await?;
        let mut result = Vec::with_capacity(rows.len());
        for row in rows {
            result.push(self.project_provider(row).await?);
        }
        Ok(result)
    }
}

impl MongoOperations<'_> {
    async fn fence_sso_provider(
        &mut self,
        id: &str,
        namespace: &str,
    ) -> MongoResult<Option<Document>> {
        if self.session.is_none() && self.standalone_sso.is_none() {
            self.standalone_sso = Some(Arc::clone(&self.adapter.sso_mutations).lock_owned().await);
        }
        self.fence_record(MODEL, &provider_filter(id, namespace), FENCE)
            .await
    }

    pub(super) async fn lock_sso_row(
        &mut self,
        id: &str,
        namespace: &str,
    ) -> AuthResult<Option<SsoProvider>> {
        let Some(row) = self.fence_sso_provider(id, namespace).await? else {
            return Ok(None);
        };
        self.adapter.project_provider(row).await.map(Some)
    }

    pub(super) async fn update_sso_row(
        &mut self,
        update: SsoProviderUpdate,
    ) -> AuthResult<Option<SsoProvider>> {
        let SsoProviderUpdate {
            provider,
            identity_changed,
            additional_field_changes,
            ..
        } = update;
        let Some(before) = self
            .fence_sso_provider(&provider.id, &provider.provider_id)
            .await?
        else {
            return Ok(None);
        };
        if identity_changed
            && self
                .find_one(
                    "account",
                    MongoQuery {
                        filter: &[provider_id(&provider.provider_id)],
                        select: Some(&["id"]),
                        ..MongoQuery::default()
                    },
                )
                .await?
                .is_some()
        {
            return Err(api_conflict());
        }
        let mut patch = Document::new();
        for (field, value) in [
            ("issuer", Bson::String(provider.issuer)),
            ("domain", Bson::String(provider.domain)),
            ("oidcConfig", nullable_text(provider.oidc_config)),
            ("samlConfig", nullable_text(provider.saml_config)),
            (
                "domainVerified",
                provider.domain_verified.map_or(Bson::Null, Bson::Boolean),
            ),
        ] {
            if before.get(field).unwrap_or(&Bson::Null) != &value {
                _ = patch.insert(field, value);
            }
        }
        self.adapter
            .provider_additional_fields(&additional_field_changes, false, &mut patch)
            .await?;
        let stored = self
            .increment_one(
                MODEL,
                &provider_filter(&provider.id, &provider.provider_id),
                Document::new(),
                patch,
            )
            .await?;
        match stored {
            Some(row) => self.adapter.project_provider(row).await.map(Some),
            None => Ok(None),
        }
    }

    pub(super) async fn delete_sso_row(&mut self, id: &str, namespace: &str) -> MongoResult<bool> {
        if self.fence_sso_provider(id, namespace).await?.is_none() {
            return Ok(false);
        }
        _ = self
            .delete_many("account", &[provider_id(namespace)])
            .await?;
        self.delete(MODEL, &provider_filter(id, namespace)).await?;
        Ok(true)
    }
}

#[async_trait]
impl SsoProviderStore for MongoAdapter {
    async fn mark_sso_domain_verified(&self, id: &str, domain: &str) -> AuthResult<bool> {
        let _guard = if self.options.transactions {
            None
        } else {
            Some(self.sso_mutations.lock().await)
        };
        Ok(self
            .operations()
            .update(
                MODEL,
                &[
                    MongoPredicate::equal("id", id),
                    MongoPredicate::equal("domain", domain),
                ],
                doc! { "domainVerified": true },
            )
            .await?
            .is_some())
    }

    async fn create_sso_provider(&self, data: SsoProvider) -> AuthResult<SsoProvider> {
        let mut row = doc! {
            "issuer": data.issuer, "domain": data.domain, "providerId": data.provider_id,
            "userId": nullable_text(data.user_id), "organizationId": nullable_text(data.organization_id),
            "oidcConfig": nullable_text(data.oidc_config), "samlConfig": nullable_text(data.saml_config),
        };
        if !data.id.is_empty() {
            _ = row.insert("id", data.id);
        }
        if let Some(verified) = data.domain_verified {
            _ = row.insert("domainVerified", verified);
        }
        self.provider_additional_fields(&data.additional_fields, true, &mut row)
            .await?;
        let stored = self.operations().create(MODEL, row).await?;
        self.project_provider(stored).await
    }

    async fn get_sso_provider(&self, id: &str) -> AuthResult<Option<SsoProvider>> {
        let record = self
            .operations()
            .find_one(
                MODEL,
                MongoQuery {
                    filter: &[provider_id(id)],
                    ..MongoQuery::default()
                },
            )
            .await?;
        match record {
            Some(row) => self.project_provider(row).await.map(Some),
            None => Ok(None),
        }
    }

    async fn list_sso_providers(&self) -> AuthResult<Vec<SsoProvider>> {
        self.list_sso_rows(MongoQuery::default()).await
    }

    #[expect(
        clippy::cast_precision_loss,
        reason = "Mongo query pagination follows JavaScript number semantics"
    )]
    async fn list_verified_sso_providers_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> AuthResult<Vec<SsoProvider>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        self.list_sso_rows(MongoQuery {
            filter: &[MongoPredicate::equal("domainVerified", true)],
            sort: Some(MongoSort {
                field: "providerId",
                descending: false,
            }),
            offset: Some(offset as f64),
            limit: Some(limit as f64),
            ..MongoQuery::default()
        })
        .await
    }

    async fn list_sso_providers_by_user(&self, id: &str) -> AuthResult<Vec<SsoProvider>> {
        self.list_sso_rows(MongoQuery {
            filter: &[MongoPredicate::equal("userId", id)],
            ..MongoQuery::default()
        }).await
    }

    async fn count_sso_providers_by_user(&self, id: &str) -> AuthResult<usize> {
        let count = self
            .operations()
            .count(MODEL, &[MongoPredicate::equal("userId", id)])
            .await?;
        usize::try_from(count).map_err(|_| AuthError::internal("SSO provider count overflow"))
    }

    async fn update_sso_provider(
        &self,
        id: &str,
        namespace: &str,
        prepare: &SsoProviderUpdateWork,
    ) -> AuthResult<Option<SsoProvider>> {
        let started = Instant::now();
        let mut session = self.begin_typed_session().await?;
        let mut operations = session
            .as_mut()
            .map_or_else(|| self.operations(), |session| self.in_session(session));
        let outcome = async {
            let Some(provider) = operations.lock_sso_row(id, namespace).await? else {
                return Ok(None);
            };
            let update = prepare(&provider)?;
            if update.provider.id != id || update.provider.provider_id != namespace {
                return Err(AuthError::config("SSO provider update changed the selected record"));
            }
            operations.update_sso_row(update).await
        }
        .await;
        drop(operations);
        finish_typed_session(session, started, outcome).await
    }

    async fn delete_sso_provider_and_accounts(
        &self,
        id: &str,
        namespace: &str,
    ) -> AuthResult<bool> {
        let (id, namespace) = (id.to_owned(), namespace.to_owned());
        Ok(self
            .transaction(move |mut operations| {
                let (id, namespace) = (id.clone(), namespace.clone());
                Box::pin(async move { operations.delete_sso_row(&id, &namespace).await })
            })
            .await?)
    }
}
