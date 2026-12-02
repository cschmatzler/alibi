//! Canonical UPDATE input. Values have one owner; policies carry no pre-hook values.
use crate::field_policy::{FieldConfigs, FieldValues};
use crate::utils::json::{JsObject, JsValue};
use crate::{AuthResult, UpdateUser};
use indexmap::IndexMap;
use std::sync::Arc;

#[derive(Clone, Debug, Default)]
pub struct UserUpdateFieldMetadata {
    pub(crate) adapter_fields: Option<Arc<FieldConfigs>>,
    pub(crate) binding_names: IndexMap<String, String>,
    pub(crate) declared_fields: std::collections::BTreeSet<String>,
}

#[derive(Clone, Debug, Default)]
pub struct PreparedUserUpdate {
    pub data: JsObject,
    pub metadata: UserUpdateFieldMetadata,
}

impl PreparedUserUpdate {
    #[must_use]
    pub fn from_typed(input: &UpdateUser) -> Self {
        Self {
            data: reify_user_update(input),
            metadata: input.additional_fields.update_metadata(),
        }
    }

    pub(crate) fn from_internal_adapter(input: &UpdateUser) -> Self {
        let mut update = Self::from_typed(input);
        if let Some(JsValue::String(email)) = update.data.get_mut("email") {
            *email = email.to_lowercase();
        }
        update
    }

    /// Resolve the source schema before physical binding. Without initialized
    /// policies a native model supplies its own declared column schema.
    #[must_use]
    pub fn declares(&self, name: &str) -> bool {
        is_core_field(name)
            || self.metadata.declared_fields.contains(name)
            || self
                .metadata
                .adapter_fields
                .as_ref()
                .is_none_or(|fields| fields.contains_key(name))
    }

    pub(crate) fn include_installed_fields<S: crate::AuthSchema>(
        &mut self,
        context: &crate::AuthContext<S>,
    ) {
        for plugin in alibi_schema_registry::plugin_schemas() {
            let flag = if plugin.name == "two-factor" {
                "two_factor.enabled".to_owned()
            } else {
                format!("{}.enabled", plugin.name)
            };
            if context.feature_enabled(&flag) {
                self.metadata.declared_fields.extend(
                    plugin
                        .user_fields
                        .iter()
                        .map(|field| field.column_name.unwrap_or(field.name).to_owned()),
                );
            }
        }
    }

    #[must_use]
    pub fn requires_binding(&self, name: &str) -> bool {
        self.metadata.adapter_fields.is_some() && self.declares(name) || is_core_field(name)
    }

    #[must_use]
    pub fn physical_binding(&self, name: &str) -> Option<&str> {
        self.metadata.binding_names.get(name).map(String::as_str)
    }

    /// Input policies already revived original strings; callback results must
    /// reach the driver without another date conversion.
    #[must_use]
    pub fn has_input_policy(&self, name: &str) -> bool {
        name == "updatedAt"
            || self
                .metadata
                .adapter_fields
                .as_ref()
                .is_some_and(|fields| fields.contains_key(name))
    }

    /// Resolve declared update fields while retaining the driver's column type.
    pub fn bindings<'a, Column>(
        &'a self,
        mut physical_column: impl FnMut(&str) -> Option<Column> + 'a,
        mut logical_column: impl FnMut(&str) -> Option<Column> + 'a,
    ) -> impl Iterator<Item = AuthResult<(Column, &'a JsValue, bool)>> + 'a
    where
        Column: 'a,
    {
        self.data.iter().filter_map(move |(name, value)| {
            let name = name.as_str().filter(|name| self.declares(name))?;
            let column = match self.physical_binding(name) {
                Some(physical) => physical_column(physical),
                None => logical_column(name),
            };
            if let Some(column) = column {
                Some(Ok((column, value, self.has_input_policy(name))))
            } else if self.requires_binding(name) {
                Some(Err(crate::AuthError::config(format!(
                    "Declared user field {name} has no model column"
                ))))
            } else {
                None
            }
        })
    }

    /// Runs once, after both application and physical before hooks.
    pub async fn apply_adapter_transforms(&mut self) -> AuthResult<()> {
        self.apply_adapter_transforms_with_storage(
            crate::field_policy::AdapterFieldStorage::with_native_json(true),
        )
        .await
    }

    /// Bind object-valued JSON as text after the configured input transforms.
    pub async fn apply_adapter_transforms_with_json_text(&mut self) -> AuthResult<()> {
        self.apply_adapter_transforms_with_storage(
            crate::field_policy::AdapterFieldStorage::with_native_json(false),
        )
        .await
    }

    /// Apply input policy and encode declared values for the target adapter.
    pub async fn apply_adapter_transforms_with_storage(
        &mut self,
        storage: crate::field_policy::AdapterFieldStorage,
    ) -> AuthResult<()> {
        let mut data = std::mem::take(&mut self.data);
        data.retain(|key, _| key.as_str().is_some_and(|key| self.declares(key)));
        let mut fields = FieldValues::from_user_update(data, self.metadata.clone())?;
        fields
            .apply_adapter_transforms_with_storage(storage)
            .await?;
        self.data = fields.update_own_properties();
        // The source ID input transform omits falsy values, including null/NaN.
        self.data
            .retain(|key, value| key != "id" || value.is_truthy());
        Ok(())
    }
}

fn is_core_field(name: &str) -> bool {
    alibi_schema_registry::core_fields(alibi_schema_registry::EntityRole::User)
        .iter()
        .any(|field| field.column_name.unwrap_or(field.name) == name)
}

pub(crate) fn reify_user_update(input: &UpdateUser) -> JsObject {
    let mut data = input.additional_fields.update_own_properties();
    macro_rules! text {
        ($($field:ident => $name:literal),* $(,)?) => { $(
            if let Some(value) = &input.$field {
                _ = data.insert($name.into(), JsValue::String(value.clone().into()));
            }
        )* };
    }
    text! {
        email => "email", name => "name", image => "image",
        username => "username", display_username => "displayUsername",
        role => "role", ban_reason => "banReason",
    }
    macro_rules! boolean {
        ($($field:ident => $name:literal),* $(,)?) => { $(
            if let Some(value) = input.$field {
                _ = data.insert($name.into(), JsValue::Bool(value));
            }
        )* };
    }
    boolean! {
        email_verified => "emailVerified", banned => "banned",
        two_factor_enabled => "twoFactorEnabled", is_anonymous => "isAnonymous",
        phone_number_verified => "phoneNumberVerified",
    }
    if input.clear_ban_reason {
        _ = data.insert("banReason".into(), JsValue::Null);
    }
    if let Some(value) = input.ban_expires {
        _ = data.insert(
            "banExpires".into(),
            value.map_or(JsValue::Null, JsValue::Date),
        );
    }
    for (name, value) in [
        ("phoneNumber", &input.phone_number),
        ("lastLoginMethod", &input.last_login_method),
    ] {
        if let Some(value) = value {
            _ = data.insert(
                name.into(),
                value
                    .as_ref()
                    .map_or(JsValue::Null, |value| JsValue::String(value.clone().into())),
            );
        }
    }
    if let Some(value) = &input.metadata {
        _ = data.insert("metadata".into(), JsValue::from(value.clone()));
    }
    for (name, value) in [
        ("name", &input.provider_name),
        ("email", &input.provider_email),
        ("image", &input.provider_image),
        ("emailVerified", &input.provider_email_verified),
    ] {
        if let Some(value) = value {
            _ = data.insert(name.into(), value.clone());
        }
    }
    data.extend(
        input
            .adapter_native_fields
            .iter()
            .map(|(name, value)| (name.clone().into(), value.clone())),
    );
    data
}
