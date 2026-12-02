use crate::mssql::{
    MssqlConnection, lock_transaction_resource,
    migrations::{
        mapping::{MigrationTable, execute, find_table},
        quote_identifier as quote,
    },
    query_error,
    store::values,
};
use alibi_core::{AuthError, AuthResult};
use std::fmt::Write as _;

const CLIENT_TRIGGER: &str = "__alibi_oauth_delete_client";
const USER_TRIGGER: &str = "__alibi_oauth_delete_user";

#[derive(Clone, Copy)]
enum DeleteAction {
    NoAction,
    Cascade,
    SetNull,
}

impl DeleteAction {
    const fn sql(self) -> &'static str {
        match self {
            Self::NoAction => "NO ACTION",
            Self::Cascade => "CASCADE",
            Self::SetNull => "SET NULL",
        }
    }

    const fn catalog(self) -> i32 {
        match self {
            Self::NoAction => 0,
            Self::Cascade => 1,
            Self::SetNull => 2,
        }
    }
}

use DeleteAction::{Cascade, NoAction, SetNull};

struct Reference {
    child: &'static str,
    column: &'static str,
    parent: &'static str,
    key: &'static str,
    delete: DeleteAction,
}

const REFERENCES: &[Reference] = &[
    Reference {
        child: "oauthClient",
        column: "userId",
        parent: "user",
        key: "id",
        delete: NoAction,
    },
    Reference {
        child: "oauthClientResource",
        column: "clientId",
        parent: "oauthClient",
        key: "clientId",
        delete: Cascade,
    },
    Reference {
        child: "oauthClientResource",
        column: "resourceId",
        parent: "oauthResource",
        key: "identifier",
        delete: Cascade,
    },
    Reference {
        child: "oauthRefreshToken",
        column: "clientId",
        parent: "oauthClient",
        key: "clientId",
        delete: Cascade,
    },
    Reference {
        child: "oauthRefreshToken",
        column: "userId",
        parent: "user",
        key: "id",
        delete: NoAction,
    },
    Reference {
        child: "oauthRefreshToken",
        column: "sessionId",
        parent: "session",
        key: "id",
        delete: SetNull,
    },
    Reference {
        child: "oauthAccessToken",
        column: "clientId",
        parent: "oauthClient",
        key: "clientId",
        delete: NoAction,
    },
    Reference {
        child: "oauthAccessToken",
        column: "userId",
        parent: "user",
        key: "id",
        delete: NoAction,
    },
    Reference {
        child: "oauthAccessToken",
        column: "sessionId",
        parent: "session",
        key: "id",
        delete: SetNull,
    },
    Reference {
        child: "oauthAccessToken",
        column: "refreshId",
        parent: "oauthRefreshToken",
        key: "id",
        delete: Cascade,
    },
    Reference {
        child: "oauthConsent",
        column: "clientId",
        parent: "oauthClient",
        key: "clientId",
        delete: Cascade,
    },
    Reference {
        child: "oauthConsent",
        column: "userId",
        parent: "user",
        key: "id",
        delete: NoAction,
    },
];

pub(super) struct ReferenceTargets {
    user: MigrationTable,
    session: MigrationTable,
}

impl ReferenceTargets {
    pub(super) async fn resolve(
        connection: &mut MssqlConnection,
        schema: &str,
    ) -> AuthResult<Self> {
        let missing = || {
            AuthError::config(
                "Install the SQL Server core user and session tables before OAuth Provider",
            )
        };
        let user = find_table(connection, schema, "user")
            .await?
            .ok_or_else(missing)?;
        let session = find_table(connection, schema, "session")
            .await?
            .ok_or_else(missing)?;
        if schema != "dbo" && (user.schema == "dbo" || session.schema == "dbo") {
            lock_transaction_resource(connection, "Alibi Better Auth schema dbo").await?;
        }
        Ok(Self { user, session })
    }

    fn parent<'a>(&'a self, schema: &'a str, table: &'a str) -> (&'a str, &'a str) {
        match table {
            "user" => (&self.user.schema, &self.user.name),
            "session" => (&self.session.schema, &self.session.name),
            _ => (schema, table),
        }
    }

    pub(super) async fn install(
        &self,
        connection: &mut MssqlConnection,
        schema: &str,
    ) -> AuthResult<()> {
        self.install_keys(connection, schema).await?;
        install_client_trigger(connection, schema).await?;
        self.install_user_trigger(connection).await
    }

    async fn install_keys(&self, connection: &mut MssqlConnection, schema: &str) -> AuthResult<()> {
        let rows = connection
            .query(
                r#"
                SELECT f.name AS constraint_name, ct.name AS child_table, cc.name AS child_column,
                    ps.name AS parent_schema, pt.name AS parent_table, pc.name AS parent_column,
                    CONVERT(int, f.delete_referential_action) AS delete_action,
                    CONVERT(bit, CASE WHEN f.is_disabled = 0 AND f.is_not_trusted = 0
                        AND f.is_not_for_replication = 0 AND f.update_referential_action = 0
                        THEN 1 ELSE 0 END) AS is_enforced
                FROM sys.foreign_keys AS f
                INNER JOIN sys.foreign_key_columns AS fc ON fc.constraint_object_id = f.object_id
                INNER JOIN sys.tables AS ct ON ct.object_id = f.parent_object_id
                INNER JOIN sys.schemas AS cs ON cs.schema_id = ct.schema_id
                INNER JOIN sys.columns AS cc ON cc.object_id = ct.object_id AND cc.column_id = fc.parent_column_id
                INNER JOIN sys.tables AS pt ON pt.object_id = f.referenced_object_id
                INNER JOIN sys.schemas AS ps ON ps.schema_id = pt.schema_id
                INNER JOIN sys.columns AS pc ON pc.object_id = pt.object_id AND pc.column_id = fc.referenced_column_id
                WHERE cs.name = @P1 AND ct.name IN (N'oauthClient', N'oauthClientResource',
                    N'oauthRefreshToken', N'oauthAccessToken', N'oauthConsent')
                    AND NOT EXISTS (SELECT 1 FROM sys.foreign_key_columns AS extra
                        WHERE extra.constraint_object_id = f.object_id AND extra.constraint_column_id > 1)
                ORDER BY f.name
                "#,
                &[&schema],
            )
            .await.map_err(query_error)?
            .into_first_result().await.map_err(query_error)?;
        let mut drop = Vec::new();
        let mut add = Vec::new();
        for reference in REFERENCES {
            let (parent_schema, parent_table) = self.parent(schema, reference.parent);
            let mut matching = false;
            let mut previous_name = None;
            for row in &rows {
                if values::required::<&str>(row, "child_table")? != reference.child
                    || values::required::<&str>(row, "child_column")? != reference.column
                    || values::required::<&str>(row, "parent_schema")? != parent_schema
                    || values::required::<&str>(row, "parent_table")? != parent_table
                    || values::required::<&str>(row, "parent_column")? != reference.key
                {
                    continue;
                }
                if values::required::<i32>(row, "delete_action")? == reference.delete.catalog()
                    && values::required::<bool>(row, "is_enforced")?
                {
                    matching = true;
                } else {
                    let name = values::required::<&str>(row, "constraint_name")?;
                    _ = previous_name.get_or_insert(name);
                    drop.push((reference.child, name));
                }
            }
            if !matching {
                let name = previous_name.map_or_else(
                    || format!("alibi_{}_{}_fkey", reference.child, reference.column),
                    str::to_owned,
                );
                add.push((reference, parent_schema, parent_table, name));
            }
        }
        // Remove the old cascade edges before adding the new paths.
        for (child, name) in drop {
            let child = qualified(schema, child);
            execute(
                connection,
                format!("ALTER TABLE {child} DROP CONSTRAINT {}", quote(name)),
            )
            .await?;
        }
        for (reference, parent_schema, parent, name) in add {
            let child = qualified(schema, reference.child);
            let parent = qualified(parent_schema, parent);
            execute(connection, format!(
                "ALTER TABLE {child} WITH CHECK ADD CONSTRAINT {} FOREIGN KEY ({}) REFERENCES {parent} ({}) ON DELETE {}",
                quote(&name), quote(reference.column), quote(reference.key), reference.delete.sql(),
            )).await?;
        }
        Ok(())
    }

    async fn install_user_trigger(&self, connection: &mut MssqlConnection) -> AuthResult<()> {
        let user = self.user.sql();
        // Multiple OAuth schemas can share the same default dbo user table, which
        // supports only one INSTEAD OF DELETE trigger.
        let schemas = connection.query(
            r#"
            SELECT DISTINCT s.name AS oauth_schema
            FROM sys.triggers AS tr
            INNER JOIN sys.tables AS t ON t.object_id = tr.parent_id
            INNER JOIN sys.schemas AS s ON s.schema_id = t.schema_id
            INNER JOIN sys.foreign_keys AS f ON f.parent_object_id = t.object_id
            INNER JOIN sys.foreign_key_columns AS fc ON fc.constraint_object_id = f.object_id
            INNER JOIN sys.columns AS c ON c.object_id = t.object_id AND c.column_id = fc.parent_column_id
            WHERE tr.name = @P1 AND tr.is_disabled = 0 AND t.name = N'oauthClient'
                AND c.name = N'userId' AND f.referenced_object_id = OBJECT_ID(@P2, N'U')
            ORDER BY s.name
            "#,
            &[&CLIENT_TRIGGER, &user],
        ).await.map_err(query_error)?.into_first_result().await.map_err(query_error)?;
        let mut body = format!(
            "DECLARE @locked int;
             SELECT @locked = 1 FROM {user} AS parent WITH (XLOCK, HOLDLOCK)
                 INNER JOIN deleted AS d ON parent.[id] = d.[id];"
        );
        for row in &schemas {
            let schema = values::required::<&str>(row, "oauth_schema")?;
            let tables = [
                "oauthClient",
                "oauthAccessToken",
                "oauthRefreshToken",
                "oauthConsent",
            ]
            .map(|table| qualified(schema, table));
            // A schema that removed its OAuth tables no longer participates in the trigger.
            let exists = tables
                .iter()
                .map(|table| {
                    format!(
                        "OBJECT_ID(N'{}', N'U') IS NOT NULL",
                        table.replace('\'', "''")
                    )
                })
                .collect::<Vec<_>>()
                .join(" AND ");
            _ = write!(body, "\nIF {exists} BEGIN\n");
            for table in &tables {
                _ = writeln!(
                    body,
                    "DELETE child FROM {table} AS child INNER JOIN deleted AS d ON child.[userId] = d.[id];"
                );
            }
            body.push_str("END;");
        }
        _ = write!(
            body,
            "\nDELETE parent FROM {user} AS parent INNER JOIN deleted AS d ON parent.[id] = d.[id];"
        );
        install_trigger(connection, &self.user.schema, USER_TRIGGER, &user, &body).await
    }
}

async fn install_client_trigger(connection: &mut MssqlConnection, schema: &str) -> AuthResult<()> {
    let client = qualified(schema, "oauthClient");
    let access = qualified(schema, "oauthAccessToken");
    let body = format!(
        "DECLARE @locked int;
         SELECT @locked = 1 FROM {client} AS parent WITH (XLOCK, HOLDLOCK)
             INNER JOIN deleted AS d ON parent.[clientId] = d.[clientId];
         DELETE child FROM {access} AS child INNER JOIN deleted AS d ON child.[clientId] = d.[clientId];
         DELETE parent FROM {client} AS parent INNER JOIN deleted AS d ON parent.[clientId] = d.[clientId];"
    );
    install_trigger(connection, schema, CLIENT_TRIGGER, &client, &body).await
}

fn qualified(schema: &str, table: &str) -> String {
    format!("{}.{}", quote(schema), quote(table))
}

async fn install_trigger(
    connection: &mut MssqlConnection,
    schema: &str,
    name: &str,
    table: &str,
    body: &str,
) -> AuthResult<()> {
    let name = qualified(schema, name);
    let sql = format!(
        "CREATE OR ALTER TRIGGER {name} ON {table} INSTEAD OF DELETE AS
         BEGIN
             IF ROWCOUNT_BIG() = 0 RETURN;
             SET NOCOUNT ON;
             {body}
         END"
    );
    // Send trigger definitions as a batch so CREATE is its first statement.
    _ = connection
        .simple_query(sql)
        .await
        .map_err(query_error)?
        .into_results()
        .await
        .map_err(query_error)?;
    Ok(())
}
