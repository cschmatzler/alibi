use super::{
    MssqlStore, default_page, filter, first, relation,
    values::{Bindings, additional_fields, id, optional_text, required, timestamp},
};
use crate::mssql::{MssqlComparison as Compare, MssqlConnection, MssqlRelation, Row, ToSql};
use alibi_core::{
    AuthError, AuthResult, CreateOrganization, Organization, UpdateOrganization,
    field_policy::FieldValues,
    store::OrganizationStore,
    utils::json::{JsValue, parse_value, to_string},
};
use alibi_schema_registry::{
    MSSQL_ORGANIZATION_ROLES_SCHEMA, MSSQL_ORGANIZATION_ROLES_SERIAL_SCHEMA,
    MSSQL_ORGANIZATION_SCHEMA, MSSQL_ORGANIZATION_SERIAL_SCHEMA, MSSQL_ORGANIZATION_TEAMS_SCHEMA,
    MSSQL_ORGANIZATION_TEAMS_SERIAL_SCHEMA,
};
use async_trait::async_trait;
use chrono::Utc;
use std::collections::BTreeMap;

pub(super) const MODEL: MssqlRelation<'_> = relation("organization");
const CORE: &[&str] = &["id", "name", "slug", "logo", "metadata", "createdAt"];

fn decode(row: Row) -> AuthResult<Organization> {
    let extra = additional_fields(&row, CORE)?
        .into_iter()
        .map(|(name, value)| Ok((name.to_utf8_binding(), value.to_json_value()?)))
        .collect::<AuthResult<BTreeMap<_, _>>>()?;
    let metadata = optional_text(&row, "metadata")?
        .filter(|value| !value.is_empty())
        .map(|value| parse_value(&value).unwrap_or(JsValue::Null));
    Ok(Organization {
        id: id(&row, "id")?,
        name: required::<&str>(&row, "name")?.to_owned(),
        slug: required::<&str>(&row, "slug")?.to_owned(),
        logo: optional_text(&row, "logo")?,
        metadata,
        additional_fields: extra,
        created_at: timestamp(&row, "createdAt")?,
    })
}

async fn apply_fields(bindings: &mut Bindings, mut fields: FieldValues) -> AuthResult<()> {
    for (name, _) in &fields {
        let column = fields.binding_name(name);
        if CORE
            .iter()
            .chain(&["_id", "created_at"])
            .any(|key| key.eq_ignore_ascii_case(name) || key.eq_ignore_ascii_case(column))
        {
            return Err(AuthError::config(
                "additional organization fields cannot overwrite plugin fields",
            ));
        }
    }
    bindings.apply(&mut fields).await
}

pub(super) async fn related_by_ids(
    model: MssqlRelation<'_>,
    connection: &mut MssqlConnection,
    ids: &[String],
) -> AuthResult<Vec<Row>> {
    let mut rows = Vec::new();
    for page in ids.chunks(1000) {
        let bindings: Vec<&dyn ToSql> = page.iter().map(|id| id as &dyn ToSql).collect();
        let scoped = [("id", Compare::In(&bindings))];
        rows.extend(
            model
                .find_many(connection, &[], filter(&scoped), None, None, None)
                .await?,
        );
    }
    Ok(rows)
}

impl MssqlStore {
    /// Install default organization models, plus the enabled team and role models.
    pub async fn migrate_organization(&self, teams: bool, dynamic_roles: bool) -> AuthResult<()> {
        let (base, team, role) = if self.config.advanced.database.serial_ids() {
            (
                MSSQL_ORGANIZATION_SERIAL_SCHEMA,
                MSSQL_ORGANIZATION_TEAMS_SERIAL_SCHEMA,
                MSSQL_ORGANIZATION_ROLES_SERIAL_SCHEMA,
            )
        } else {
            (
                MSSQL_ORGANIZATION_SCHEMA,
                MSSQL_ORGANIZATION_TEAMS_SCHEMA,
                MSSQL_ORGANIZATION_ROLES_SCHEMA,
            )
        };
        let mut assets = vec![base];
        if teams {
            assets.push(team);
        }
        if dynamic_roles {
            assets.push(role);
        }
        self.database.apply_schema_assets(&assets).await
    }

    async fn read_organization(&self, key: &str, value: &str) -> AuthResult<Option<Organization>> {
        first(
            MODEL,
            &mut self.database.connect().await?,
            &[(key, Compare::Equal(&value))],
        )
        .await?
        .map(decode)
        .transpose()
    }
}

#[async_trait]
impl OrganizationStore for MssqlStore {
    async fn create_organization(&self, data: CreateOrganization) -> AuthResult<Organization> {
        let mut insert = Bindings::default();
        self.bind_id(&mut insert, "organization", data.id)?;
        insert.text("name", Some(data.name));
        insert.text("slug", Some(data.slug));
        insert.text("logo", data.logo);
        insert.date("createdAt", Utc::now());
        if let Some(metadata) = data
            .metadata
            .filter(|value| JsValue::from(value.clone()).is_truthy())
        {
            insert.text("metadata", Some(to_string(&metadata)?));
        }
        apply_fields(&mut insert, data.additional_fields).await?;
        decode(
            MODEL
                .insert(&mut self.database.connect().await?, &insert.parameters())
                .await?,
        )
    }

    async fn get_organization_by_id(&self, id: &str) -> AuthResult<Option<Organization>> {
        self.read_organization("id", id).await
    }

    async fn get_organization_by_slug(&self, slug: &str) -> AuthResult<Option<Organization>> {
        self.read_organization("slug", slug).await
    }

    async fn list_organizations_by_ids(&self, ids: &[String]) -> AuthResult<Vec<Organization>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut organizations = related_by_ids(MODEL, &mut self.database.connect().await?, ids)
            .await?
            .into_iter()
            .map(decode)
            .collect::<AuthResult<Vec<_>>>()?;
        let mut seen = std::collections::HashSet::new();
        organizations.retain(|row| seen.insert(row.id.clone()));
        Ok(organizations)
    }

    async fn update_organization(
        &self,
        id: &str,
        data: UpdateOrganization,
    ) -> AuthResult<Organization> {
        self.update_organization_if_present(id, data)
            .await?
            .ok_or_else(|| AuthError::not_found("Organization not found"))
    }

    async fn update_organization_if_present(
        &self,
        id: &str,
        data: UpdateOrganization,
    ) -> AuthResult<Option<Organization>> {
        self.patch_organization_if_present(id, data).await
    }

    async fn patch_organization_if_present(
        &self,
        id: &str,
        data: UpdateOrganization,
    ) -> AuthResult<Option<Organization>> {
        let mut patch = Bindings::default();
        for (field, value) in [("name", data.name), ("slug", data.slug)] {
            if let Some(value) = value {
                patch.text(field, Some(value));
            }
        }
        if let Some(logo) = data.logo {
            patch.text("logo", logo);
        }
        if let Some(metadata) = data.metadata {
            let text = match metadata {
                serde_json::Value::Object(_)
                | serde_json::Value::Array(_)
                | serde_json::Value::Null => to_string(&metadata)?,
                serde_json::Value::String(text) => text,
                scalar => JsValue::from(scalar)
                    .coerce_string()
                    .map_err(AuthError::internal)?,
            };
            patch.text("metadata", Some(text));
        }
        apply_fields(&mut patch, data.additional_fields).await?;
        let scoped = [("id", Compare::Equal(&id))];
        MODEL
            .update(
                &mut self.database.connect().await?,
                filter(&scoped),
                &patch.parameters(),
            )
            .await?
            .map(decode)
            .transpose()
    }

    async fn delete_organization(&self, id: &str) -> AuthResult<()> {
        self.database
            .transaction(async |connection| {
                super::teams::lock_organization_team_changes(connection, id).await?;
                let key = [("id", Compare::Equal(&id))];
                _ = MODEL.first_for_update(connection, filter(&key)).await?;
                let scoped = [("organizationId", Compare::Equal(&id))];
                _ = super::members::MODEL
                    .delete_many(connection, filter(&scoped))
                    .await?;
                _ = super::invitations::MODEL
                    .delete_many(connection, filter(&scoped))
                    .await?;
                _ = MODEL.delete_many(connection, filter(&key)).await?;
                Ok(())
            })
            .await
    }

    async fn list_user_organizations(&self, user: &str) -> AuthResult<Vec<Organization>> {
        let mut connection = self.database.connect().await?;
        let scoped = [("userId", Compare::Equal(&user))];
        let keys = default_page(
            self,
            super::members::MODEL,
            &mut connection,
            &["organizationId"],
            &scoped,
        )
        .await?
        .into_iter()
        .map(|row| id(&row, "organizationId"))
        .collect::<AuthResult<Vec<_>>>()?;
        let organizations = related_by_ids(MODEL, &mut connection, &keys)
            .await?
            .into_iter()
            .map(decode)
            .map(|row| row.map(|row| (row.id.clone(), row)))
            .collect::<AuthResult<BTreeMap<_, _>>>()?;
        Ok(keys
            .iter()
            .filter_map(|id| organizations.get(id).cloned())
            .collect())
    }
}
