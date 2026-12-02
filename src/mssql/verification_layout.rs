use super::{MssqlRelation, migrations::mapping::valid_identifier};
use alibi_core::{
    AuthError, AuthResult, config::VerificationDatabaseConfig,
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
pub(super) struct VerificationLayout<'a>(pub(super) Option<&'a VerificationDatabaseConfig>);

impl<'a> VerificationLayout<'a> {
    pub(super) fn relation(self) -> MssqlRelation<'a> {
        MssqlRelation {
            schema: None,
            table: self.0.map_or(TABLE, |mapping| mapping.table_name.as_str()),
            id: "id",
        }
    }

    pub(super) fn column(self, field: &'static str) -> &'a str {
        self.0
            .and_then(|mapping| mapping.columns.get(field))
            .map_or(field, String::as_str)
    }

    pub(super) fn expected_table(self) -> ExpectedTable {
        ExpectedTable {
            name: self.relation().table.to_owned(),
            columns: COLUMNS.map(|field| self.column(field).to_owned()).to_vec(),
        }
    }

    pub(super) fn validate(self) -> AuthResult<()> {
        let table = self.relation().table;
        if !valid_identifier(table)
            || ["user", "session", "account"]
                .iter()
                .any(|name| name.eq_ignore_ascii_case(table))
            || self.0.is_some_and(|mapping| {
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
        Ok(())
    }
}
