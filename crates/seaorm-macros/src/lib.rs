//! Proc macros for the Alibi `SeaORM` integration.
mod entities;
mod fields;

use alibi_entity_codegen::{self as codegen, EntityRole};
use entities::{account_impl, session_impl, user_impl, verification_impl};
use fields::model_fields;
use proc_macro::TokenStream as ProcMacroTokenStream;
use proc_macro2::TokenStream;
use quote::quote;
use syn::{DeriveInput, parse_macro_input};

fn try_generate(input: &DeriveInput) -> syn::Result<TokenStream> {
    let roots = codegen::Integration::SeaOrm.expansion_paths();
    let attributes = codegen::parse_auth_attributes(input, false)?;
    let generated_id = codegen::generated_id(&attributes, &roots.core);
    let fields = codegen::named_fields(input)?;
    codegen::validate_core_fields(input, attributes.role, fields)?;
    let model_fields = model_fields(fields)?;
    let entity_fields: Vec<codegen::EntityField> = model_fields
        .iter()
        .map(|field| codegen::EntityField {
            ident: field.ident.clone(),
            camel: field.camel.clone(),
            physical: field.physical.clone(),
            output: {
                let ty = &field.ty;
                quote!(#ty).to_string().contains("JsonMetadata").then(|| {
                    let name = &field.ident;
                    let column = &field.column;
                    let adapter = &roots.adapter;
                    let core = &roots.core;
                    quote! {
                        if matches!(#adapter::sea_orm::ColumnTrait::def(&Column::#column).get_column_type(), #adapter::sea_orm::sea_query::ColumnType::Text) {
                            #adapter::additional_fields::physical_json_value(self.#name.clone().into(), true)?
                        } else {
                            #core::utils::json::to_js_value(&self.#name)?
                        }
                    }
                })
            },
        })
        .collect();
    let ident = &input.ident;
    let secondary = attributes.secondary_storage;
    let core_root = &roots.core;
    let adapter_output = crate::entities::adapter_output(&model_fields, attributes.role, &roots);
    Ok(match attributes.role {
        EntityRole::User => {
            let adapter = &roots.adapter;
            let adapter_metadata = quote! {
                #adapter_output
                fn storage_table_name() -> &'static str {
                    #adapter::sea_orm::EntityName::table_name(&Entity::default())
                }
            };
            let auth = codegen::auth_user_impl(
                ident,
                fields,
                &entity_fields,
                secondary,
                core_root,
                &adapter_metadata,
            );
            let model = user_impl(ident, fields, &model_fields, &roots, &generated_id);
            quote! { #auth #model }
        }
        EntityRole::Session => {
            let auth = codegen::auth_session_impl(
                ident,
                fields,
                &entity_fields,
                secondary,
                core_root,
                &adapter_output,
            );
            let model = session_impl(ident, fields, &model_fields, &roots, &generated_id);
            quote! { #auth #model }
        }
        EntityRole::Account => {
            let auth =
                codegen::auth_account_impl(ident, &entity_fields, core_root, &adapter_output);
            let model = account_impl(ident, fields, &model_fields, &roots, &generated_id);
            quote! { #auth #model }
        }
        EntityRole::Verification => {
            let auth =
                codegen::auth_verification_impl(ident, &entity_fields, core_root, &adapter_output);
            let model = verification_impl(ident, fields, &model_fields, &roots, &generated_id);
            quote! { #auth #model }
        }
    })
}

/// Derive macro that generates `Auth*` trait impls and `SeaOrm*Model` impls
/// for a `SeaORM` entity.
///
/// # Usage
///
/// Annotate a `SeaORM` `Model` struct with `#[derive(AuthEntity)]` and
/// `#[auth(role = "...")]` where role is one of `user`, `session`, `account`,
/// or `verification`. `id_generator = "path::to::function"` selects a String ID
/// factory; the default remains a UUID.
///
/// ```ignore
/// #[derive(DeriveEntityModel, AuthEntity)]
/// #[auth(role = "user")]
/// #[sea_orm(table_name = "users")]
/// pub struct Model {
///     #[sea_orm(primary_key, auto_increment = false)]
///     pub id: String,
///     // ... core fields ...
/// }
/// ```
///
/// # Extra fields
///
/// The struct may contain fields beyond the core set required by the auth
/// role. They are set to `ActiveValue::NotSet` in the generated
/// `new_active()`, so use database defaults or
/// `ActiveModelBehavior::before_save` to populate them.
#[proc_macro_derive(AuthEntity, attributes(auth))]
pub fn derive_auth_entity(input: ProcMacroTokenStream) -> ProcMacroTokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    try_generate(&input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}
