use super::{MssqlRelation, migrations::mapping::valid_identifier};
use alibi_core::{
    AuthError, AuthResult, config::VerificationConfig, field_policy::FieldConfig,
    store::schema_validation::ExpectedTable,
};
use std::collections::HashSet;

pub(super) const TABLE: &str = "verification";
pub(super) const COLUMNS: [&str; 6] = [
    "id",
    "identifier",
    "value",
    "expiresAt",
    "createdAt",
    "updatedAt",
];

#[derive(Clone, Copy)]
pub(super) struct VerificationLayout<'a>(pub(super) &'a VerificationConfig);

impl<'a> VerificationLayout<'a> {
    pub(super) fn relation(self) -> MssqlRelation<'a> {
        MssqlRelation {
            schema: None,
            table: self
                .0
                .database
                .as_ref()
                .map_or(TABLE, |mapping| mapping.table_name.as_str()),
            id: "id",
        }
    }

    pub(super) fn column(self, field: &'static str) -> &'a str {
        self.0
            .database
            .as_ref()
            .and_then(|mapping| mapping.columns.get(field))
            .map_or(field, String::as_str)
    }

    pub(super) fn fields(self) -> impl Iterator<Item = (&'a str, &'a str, &'a FieldConfig)> {
        self.0.additional_fields.iter().filter_map(|(name, field)| {
            if COLUMNS.contains(&name.as_str()) {
                return None;
            }
            Some((
                name.as_str(),
                field.field_name.as_deref().unwrap_or(name),
                field,
            ))
        })
    }

    pub(super) fn expected_table(self) -> ExpectedTable {
        ExpectedTable {
            name: self.relation().table.to_owned(),
            columns: COLUMNS
                .into_iter()
                .map(|field| self.column(field).to_owned())
                .chain(self.fields().map(|(_, column, _)| column.to_owned()))
                .collect(),
        }
    }

    pub(super) fn validate(self) -> AuthResult<()> {
        let table = self.relation().table;
        if !valid_identifier(table)
            || ["user", "session", "account"]
                .iter()
                .any(|name| name.eq_ignore_ascii_case(table))
            || self.0.database.as_ref().is_some_and(|mapping| {
                mapping.columns.iter().any(|(field, name)| {
                    field == "id" || !COLUMNS.contains(&field.as_str()) || !valid_identifier(name)
                })
            })
        {
            return Err(AuthError::config(
                "Invalid SQL Server verification storage mapping",
            ));
        }
        let mut names = HashSet::new();
        for field in COLUMNS {
            let column = self.column(field);
            if !names.insert(column.to_lowercase()) {
                return Err(AuthError::config(format!(
                    "Duplicate SQL Server verification column \"{column}\""
                )));
            }
        }
        for (logical, column, _) in self.fields() {
            if !valid_identifier(logical)
                || !valid_identifier(column)
                || !names.insert(column.to_lowercase())
            {
                return Err(AuthError::config(format!(
                    r#"Invalid or duplicate SQL Server verification column "{column}""#
                )));
            }
        }
        Ok(())
    }
}
