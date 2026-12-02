#![allow(
    unreachable_pub,
    reason = "SeaORM derives public entity associated types inside private test fixtures"
)]

// Model the same generated SQLite schema through each adapter's derive.
macro_rules! auth_model {
    (sqlx, $module:ident, $name:literal, {$($fields:tt)*}) => {
        pub mod $module {
            #[derive(alibi::sqlx::AuthEntity, Clone, Debug, serde::Serialize, sqlx::FromRow)]
            #[auth(role = $name, table = $name)]
            pub struct Model {
                pub id: String,
                $($fields)*
            }
        }
    };
    (seaorm, $module:ident, $name:literal, {$($fields:tt)*}) => {
        pub mod $module {
            use alibi::seaorm::sea_orm::{self, entity::prelude::*};

            #[derive(alibi::seaorm::AuthEntity, Clone, Debug, serde::Serialize, DeriveEntityModel)]
            #[auth(role = $name)]
            #[sea_orm(table_name = $name)]
            pub struct Model {
                #[sea_orm(primary_key, auto_increment = false)]
                pub id: String,
                $($fields)*
            }

            #[derive(Clone, Copy, Debug, EnumIter, DeriveRelation)]
            pub enum Relation {}

            impl ActiveModelBehavior for ActiveModel {}
        }
    };
}

macro_rules! models {
    ($backend:ident) => {
        auth_model!($backend, user, "user", {
            pub name: String,
            pub email: String,
            pub email_verified: bool,
            pub image: Option<String>,
            pub created_at: i64,
            pub updated_at: i64,
        });
        auth_model!($backend, session, "session", {
            pub expires_at: i64,
            pub token: String,
            pub created_at: i64,
            pub updated_at: i64,
            pub ip_address: Option<String>,
            pub user_agent: Option<String>,
            pub user_id: String,
        });
        auth_model!($backend, account, "account", {
            pub account_id: String,
            pub provider_id: String,
            pub user_id: String,
            pub access_token: Option<String>,
            pub refresh_token: Option<String>,
            pub id_token: Option<String>,
            pub access_token_expires_at: Option<i64>,
            pub refresh_token_expires_at: Option<i64>,
            pub scope: Option<String>,
            pub password: Option<String>,
            pub created_at: i64,
            pub updated_at: i64,
        });
        auth_model!($backend, verification, "verification", {
            pub identifier: String,
            pub value: String,
            pub expires_at: i64,
            pub created_at: i64,
            pub updated_at: i64,
        });

        pub struct Schema;

        impl alibi::AuthSchema for Schema {
            type User = user::Model;
            type Session = session::Model;
            type Account = account::Model;
            type Verification = verification::Model;
        }
    };
}

pub(super) mod sqlx {
    models!(sqlx);
}

pub(super) mod seaorm {
    models!(seaorm);
}
