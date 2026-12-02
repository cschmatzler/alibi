#![allow(
    unreachable_pub,
    reason = "SeaORM derives public entity associated types inside private test fixtures"
)]

// Model the generated authentication schemas through each adapter's derive.
macro_rules! auth_model {
    (sqlx, $module:ident, $name:literal, $columns:literal, {$($fields:tt)*}) => {
        pub mod $module {
            #[derive(alibi::sqlx::AuthEntity, Clone, Debug, serde::Serialize, sqlx::FromRow)]
            #[auth(role = $name, table = $name)]
            #[sqlx(rename_all = $columns)]
            pub struct Model {
                pub id: String,
                $($fields)*
            }
        }
    };
    (seaorm, $module:ident, $name:literal, $columns:literal, {$($fields:tt)*}) => {
        pub mod $module {
            use alibi::seaorm::sea_orm::{self, entity::prelude::*};

            #[derive(alibi::seaorm::AuthEntity, Clone, Debug, serde::Serialize, DeriveEntityModel)]
            #[auth(role = $name)]
            #[sea_orm(table_name = $name, rename_all = $columns)]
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
    ($backend:ident, $columns:literal, $date:ty) => {
        auth_model!($backend, user, "user", $columns, {
            pub name: String,
            pub email: String,
            pub email_verified: bool,
            pub image: Option<String>,
            pub created_at: $date,
            pub updated_at: $date,
        });
        auth_model!($backend, session, "session", $columns, {
            pub expires_at: $date,
            pub token: String,
            pub created_at: $date,
            pub updated_at: $date,
            pub ip_address: Option<String>,
            pub user_agent: Option<String>,
            pub user_id: String,
        });
        auth_model!($backend, account, "account", $columns, {
            pub account_id: String,
            pub provider_id: String,
            pub user_id: String,
            pub access_token: Option<String>,
            pub refresh_token: Option<String>,
            pub id_token: Option<String>,
            pub access_token_expires_at: Option<$date>,
            pub refresh_token_expires_at: Option<$date>,
            pub scope: Option<String>,
            pub password: Option<String>,
            pub created_at: $date,
            pub updated_at: $date,
        });
        auth_model!($backend, verification, "verification", $columns, {
            pub identifier: String,
            pub value: String,
            pub expires_at: $date,
            pub created_at: $date,
            pub updated_at: $date,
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

pub mod sqlx {
    models!(sqlx, "snake_case", i64);

    #[cfg(feature = "sqlx-postgres")]
    pub mod postgres {
        models!(sqlx, "snake_case", chrono::NaiveDateTime);
    }
}

pub mod seaorm {
    models!(seaorm, "snake_case", i64);

    #[cfg(feature = "seaorm-mysql")]
    pub mod mysql {
        models!(seaorm, "snake_case", chrono::DateTime<chrono::Utc>);
    }

    #[cfg(any(feature = "sqlx-postgres", feature = "seaorm-mysql"))]
    pub mod naive {
        models!(seaorm, "snake_case", chrono::NaiveDateTime);
    }
}

pub mod prisma_sqlx {
    pub mod integer {
        models!(sqlx, "camelCase", i64);
    }

    #[cfg(feature = "sqlx-postgres")]
    pub mod postgres {
        models!(sqlx, "camelCase", chrono::NaiveDateTime);
    }

    pub mod text {
        models!(sqlx, "camelCase", chrono::DateTime<chrono::Utc>);
    }
}

pub mod prisma_seaorm {
    pub mod integer {
        models!(seaorm, "camelCase", i64);
    }

    #[cfg(any(feature = "sqlx-postgres", feature = "seaorm-mysql"))]
    pub mod naive {
        models!(seaorm, "camelCase", chrono::NaiveDateTime);
    }

    pub mod text {
        models!(seaorm, "camelCase", chrono::DateTime<chrono::Utc>);
    }
}
