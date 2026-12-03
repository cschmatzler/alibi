mod migration;

use super::{
    MssqlStore, default_page, filter, first,
    values::{
        Bindings, FIELD_STORAGE, additional_fields, id, optional_boolean, optional_text, required,
    },
};
use crate::mssql::{MssqlComparison as Compare, MssqlConnection, MssqlOrder, MssqlRelation, Row};
use alibi_core::{
    AuthError, AuthResult,
    store::{
        SsoProvider, SsoProviderStore, SsoProviderUpdate, SsoProviderUpdateWork,
        prepare_sso_field_bindings_with_storage, project_sso_native_provider_with_storage,
    },
};
use async_trait::async_trait;
use serde_json::{Map, Value};

const COLUMNS: &[&str] = &[
    "id",
    "issuer",
    "oidcConfig",
    "samlConfig",
    "userId",
    "providerId",
    "organizationId",
    "domain",
    "domainVerified",
];

fn namespace_conflict() -> AuthError {
    AuthError::Api {
        status: 409,
        code: None,
        message: "Cannot change SSO provider identity fields while linked accounts exist".into(),
    }
}

impl MssqlStore {
    fn sso_model(&self) -> MssqlRelation<'_> {
        MssqlRelation {
            schema: None,
            table: self
                .config
                .advanced
                .database
                .sso_provider
                .as_ref()
                .map_or("ssoProvider", |config| config.table_name.as_str()),
            id: self.sso_column("id"),
        }
    }

    fn sso_column<'a>(&'a self, field: &'a str) -> &'a str {
        let Some(mapping) = &self.config.advanced.database.sso_provider else {
            return field;
        };
        let key = sso_column_key(field);
        mapping
            .columns
            .get(key)
            .or_else(|| mapping.columns.get(field))
            .map_or(field, String::as_str)
    }

    fn sso_scope<'a>(&'a self, id: &'a &str, namespace: &'a &str) -> [(&'a str, Compare<'a>); 2] {
        [
            (self.sso_column("id"), Compare::Equal(id)),
            (self.sso_column("providerId"), Compare::Equal(namespace)),
        ]
    }

    async fn project_sso(&self, row: Row) -> AuthResult<SsoProvider> {
        let column = |field| self.sso_column(field);
        let verified = column("domainVerified");
        let domain_verified = if row.columns().iter().any(|column| column.name() == verified) {
            optional_boolean(&row, verified)?
        } else {
            None
        };
        let provider = SsoProvider {
            id: id(&row, column("id"))?,
            provider_id: required::<&str>(&row, column("providerId"))?.to_owned(),
            issuer: required::<&str>(&row, column("issuer"))?.to_owned(),
            domain: required::<&str>(&row, column("domain"))?.to_owned(),
            user_id: Some(id(&row, column("userId"))?),
            organization_id: optional_text(&row, column("organizationId"))?,
            oidc_config: optional_text(&row, column("oidcConfig"))?,
            saml_config: optional_text(&row, column("samlConfig"))?,
            domain_verified,
            additional_fields: Map::new(),
        };
        let builtin: Vec<_> = COLUMNS.iter().map(|name| column(name)).collect();
        let policy = &self.config.advanced.database.sso_provider_fields;
        let extra = additional_fields(&row, &builtin)?;
        project_sso_native_provider_with_storage(policy, provider, extra, FIELD_STORAGE).await
    }

    async fn project_sso_optional(&self, row: Option<Row>) -> AuthResult<Option<SsoProvider>> {
        match row {
            Some(row) => self.project_sso(row).await.map(Some),
            None => Ok(None),
        }
    }

    async fn project_sso_page(
        &self,
        scope: &[(&str, Compare<'_>)],
    ) -> AuthResult<Vec<SsoProvider>> {
        let rows = default_page(
            self,
            self.sso_model(),
            &mut self.database.connect().await?,
            &[],
            scope,
        )
        .await?;
        self.project_sso_rows(rows).await
    }

    async fn project_sso_rows(&self, rows: Vec<Row>) -> AuthResult<Vec<SsoProvider>> {
        let mut providers = Vec::with_capacity(rows.len());
        for row in rows {
            providers.push(self.project_sso(row).await?);
        }
        Ok(providers)
    }

    async fn bind_sso_extensions(
        &self,
        bindings: &mut Bindings,
        fields: &Map<String, Value>,
        create: bool,
    ) -> AuthResult<()> {
        let config = &self.config.advanced.database;
        let fields = prepare_sso_field_bindings_with_storage(
            &config.sso_provider_fields,
            fields,
            create,
            FIELD_STORAGE,
        )
        .await?;
        for (name, value) in &fields {
            let physical = fields.binding_name(name);
            if COLUMNS.iter().any(|key| {
                key.eq_ignore_ascii_case(name)
                    || self.sso_column(key).eq_ignore_ascii_case(physical)
            }) {
                return Err(AuthError::config(
                    "additional SSO fields cannot overwrite provider fields",
                ));
            }
            bindings.native(physical, value)?;
        }
        Ok(())
    }

    pub(super) async fn lock_sso_on(
        &self,
        connection: &mut MssqlConnection,
        id: &str,
        provider: &str,
    ) -> AuthResult<Option<SsoProvider>> {
        let scope = self.sso_scope(&id, &provider);
        let record = self
            .sso_model()
            .first_for_update(connection, filter(&scope))
            .await?;
        self.project_sso_optional(record).await
    }

    pub(super) async fn update_sso_on(
        &self,
        connection: &mut MssqlConnection,
        update: SsoProviderUpdate,
    ) -> AuthResult<Option<SsoProvider>> {
        let provider = update.provider;
        if update.identity_changed {
            let scope = [("providerId", Compare::Equal(&provider.provider_id))];
            if first(super::accounts::MODEL, connection, &scope)
                .await?
                .is_some()
            {
                return Err(namespace_conflict());
            }
        }
        let mut patch = Bindings::default();
        for (field, value) in [
            ("issuer", Some(provider.issuer)),
            ("domain", Some(provider.domain)),
            ("oidcConfig", provider.oidc_config),
            ("samlConfig", provider.saml_config),
        ] {
            patch.text(self.sso_column(field), value);
        }
        if let Some(verified) = provider.domain_verified {
            patch.boolean(self.sso_column("domainVerified"), verified);
        }
        self.bind_sso_extensions(&mut patch, &update.additional_field_changes, false)
            .await?;
        let id = provider.id.as_str();
        let namespace = provider.provider_id.as_str();
        let scope = self.sso_scope(&id, &namespace);
        let record = self
            .sso_model()
            .update(connection, filter(&scope), &patch.parameters())
            .await?;
        self.project_sso_optional(record).await
    }

    pub(super) async fn delete_sso_on(
        &self,
        connection: &mut MssqlConnection,
        id: &str,
        provider: &str,
    ) -> AuthResult<bool> {
        let model = self.sso_model();
        let scope = self.sso_scope(&id, &provider);
        if model
            .first_for_update(connection, filter(&scope))
            .await?
            .is_none()
        {
            return Ok(false);
        }
        let namespace = [("providerId", Compare::Equal(&provider))];
        _ = super::accounts::MODEL
            .delete_many(connection, filter(&namespace))
            .await?;
        Ok(model.delete_many(connection, filter(&scope)).await? != 0)
    }
}

fn sso_column_key(field: &str) -> &str {
    match field {
        "providerId" => "provider_id",
        "userId" => "user_id",
        "organizationId" => "organization_id",
        "oidcConfig" => "oidc_config",
        "samlConfig" => "saml_config",
        "domainVerified" => "domain_verified",
        name => name,
    }
}

#[async_trait]
impl SsoProviderStore for MssqlStore {
    async fn mark_sso_domain_verified(&self, id: &str, domain: &str) -> AuthResult<bool> {
        let predicate = self
            .config
            .advanced
            .database
            .sso_provider
            .as_ref()
            .map_or("domain", |mapping| mapping.predicate_field("domain"));
        let scope = [
            (self.sso_column("id"), Compare::Equal(&id)),
            (self.sso_column(predicate), Compare::Equal(&domain)),
        ];
        Ok(self
            .sso_model()
            .update(
                &mut self.database.connect().await?,
                filter(&scope),
                &[(self.sso_column("domainVerified"), &true)],
            )
            .await?
            .is_some())
    }

    async fn update_sso_provider(
        &self,
        id: &str,
        provider: &str,
        prepare: &SsoProviderUpdateWork,
    ) -> AuthResult<Option<SsoProvider>> {
        self.database
            .transaction(async |connection| {
                let Some(provider) = self.lock_sso_on(connection, id, provider).await? else {
                    return Ok(None);
                };
                self.update_sso_on(connection, prepare(&provider)?).await
            })
            .await
    }

    async fn delete_sso_provider_and_accounts(&self, id: &str, provider: &str) -> AuthResult<bool> {
        self.database
            .transaction(async |connection| self.delete_sso_on(connection, id, provider).await)
            .await
    }

    async fn create_sso_provider(&self, provider: SsoProvider) -> AuthResult<SsoProvider> {
        let mut insert = Bindings::default();
        self.bind_id_column(
            &mut insert,
            "ssoProvider",
            self.sso_column("id"),
            Some(provider.id),
        )?;
        for (field, value) in [
            ("issuer", Some(provider.issuer)),
            ("domain", Some(provider.domain)),
            ("providerId", Some(provider.provider_id)),
            ("userId", provider.user_id),
            ("organizationId", provider.organization_id),
            ("oidcConfig", provider.oidc_config),
            ("samlConfig", provider.saml_config),
        ] {
            insert.text(self.sso_column(field), value);
        }
        if let Some(verified) = provider.domain_verified {
            insert.boolean(self.sso_column("domainVerified"), verified);
        }
        self.bind_sso_extensions(&mut insert, &provider.additional_fields, true)
            .await?;
        let stored = self
            .sso_model()
            .insert(&mut self.database.connect().await?, &insert.parameters())
            .await?;
        self.project_sso(stored).await
    }

    async fn get_sso_provider(&self, provider: &str) -> AuthResult<Option<SsoProvider>> {
        let scope = [(self.sso_column("providerId"), Compare::Equal(&provider))];
        let row = first(
            self.sso_model(),
            &mut self.database.connect().await?,
            &scope,
        )
        .await?;
        self.project_sso_optional(row).await
    }

    async fn list_sso_providers(&self) -> AuthResult<Vec<SsoProvider>> {
        self.project_sso_page(&[]).await
    }

    async fn list_verified_sso_providers_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> AuthResult<Vec<SsoProvider>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let scope = [(self.sso_column("domainVerified"), Compare::Equal(&true))];
        let order = MssqlOrder {
            column: self.sso_column("providerId"),
            descending: false,
        };
        let rows = self
            .sso_model()
            .find_many(
                &mut self.database.connect().await?,
                &[],
                filter(&scope),
                Some(order),
                Some(i64::try_from(limit).unwrap_or(i64::MAX)),
                Some(i64::try_from(offset).unwrap_or(i64::MAX)),
            )
            .await?;
        self.project_sso_rows(rows).await
    }

    async fn list_sso_providers_by_user(&self, user: &str) -> AuthResult<Vec<SsoProvider>> {
        self.project_sso_page(&[(self.sso_column("userId"), Compare::Equal(&user))])
            .await
    }

    async fn count_sso_providers_by_user(&self, user: &str) -> AuthResult<usize> {
        let scope = [(self.sso_column("userId"), Compare::Equal(&user))];
        let count = self
            .sso_model()
            .count(&mut self.database.connect().await?, filter(&scope))
            .await?;
        usize::try_from(count).map_err(|_| AuthError::internal("SSO provider count overflow"))
    }
}
