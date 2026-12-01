use crate::HttpMethod;
use crate::utils::json::{JsObject, JsValue};
use std::collections::HashMap;
/// Generates the [`AuthPlugin`](crate::AuthPlugin) impl for a plugin with static route dispatch.
///
/// Eliminates the dual declaration of routes in `routes()` and `on_request()`
/// by generating both from a single route table.
///
/// # Exceptions (must keep manual impl)
/// - `OAuthPlugin` — dynamic path matching for `/callback/{provider}`
/// - `SessionManagementPlugin` — match guards and OR patterns
/// - `EmailPasswordPlugin` — conditional routes based on config
/// - `UserManagementPlugin` — conditional routes based on config
/// - `PasswordManagementPlugin` — dynamic path matching for `/reset-password/{token}`
/// - `OrganizationPlugin` — handlers accept extra `&self.config` argument
#[macro_export]
macro_rules! impl_auth_plugin {
    (@pat get) => { $crate::HttpMethod::Get };
    (@pat post) => { $crate::HttpMethod::Post };
    (@pat put) => { $crate::HttpMethod::Put };
    (@pat delete) => { $crate::HttpMethod::Delete };
    (@pat patch) => { $crate::HttpMethod::Patch };
    (@pat head) => { $crate::HttpMethod::Head };
    (@pat wildcard) => { $crate::HttpMethod::Wildcard };

    (@route get) => { $crate::AuthRoute::get };
    (@route post) => { $crate::AuthRoute::post };
    (@route put) => { $crate::AuthRoute::put };
    (@route delete) => { $crate::AuthRoute::delete };

    (
        $plugin:ty, $name:expr;
        routes {
            $( $method:ident $path:literal => $handler:ident, $op_id:literal );* $(;)?
        }
        $( extra { $($extra:tt)* } )?
    ) => {
        #[::async_trait::async_trait]
        impl<S: $crate::AuthSchema> $crate::AuthPlugin<S> for $plugin {
            fn name(&self) -> &'static str { $name }

            fn routes(&self) -> Vec<$crate::AuthRoute> {
                vec![
                    $( $crate::AuthRoute::new($crate::impl_auth_plugin!(@pat $method), $path, $op_id), )*
                ]
            }

            async fn on_request(
                &self,
                req: &$crate::AuthRequest,
                ctx: &$crate::AuthContext<S>,
            ) -> $crate::AuthResult<Option<$crate::AuthResponse>> {
                match (req.method(), req.path()) {
                    $(
                        ($crate::impl_auth_plugin!(@pat $method), $path) => {
                            Ok(Some(self.$handler(req, ctx).await?))
                        }
                    )*
                    _ => Ok(None),
                }
            }

            $( $($extra)* )?
        }
    };
}

/// The admitted endpoint's logical callback path and matched path parameters.
/// Original request bytes and URI remain in the request itself.
#[derive(Clone, Debug, Default)]
pub struct ResolvedEndpoint {
    pub path: String,
    pub params: HashMap<String, String>,
}

/// Route captures in JavaScript property order, including unmatched groups.
#[derive(Clone, Debug, Default)]
pub struct RouteParams(pub JsObject);

impl RouteParams {
    /// Project captures into the native string map used by existing plugins.
    #[must_use]
    pub fn strings(&self) -> HashMap<String, String> {
        self.0
            .iter()
            .filter_map(|(name, value)| {
                let JsValue::String(value) = value else {
                    return None;
                };
                Some((
                    name.as_str()?.to_owned(),
                    String::from_utf16_lossy(value.code_units()),
                ))
            })
            .collect()
    }
}

/// Syntax for endpoint and router middleware patterns declared by a plugin.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RouteSyntax {
    /// Accept Axum-style whole-segment parameters such as `{id}`.
    #[default]
    Native,
    /// Interpret braces as groups, as in Better Call and rou3.
    BetterCall,
}

/// Route definition for plugins.
#[derive(Debug, Clone)]
pub struct AuthRoute {
    pub path: String,
    /// Logical callback template when it differs from native routing syntax.
    pub context_path: Option<String>,
    pub method: HttpMethod,
    /// Identifier used as the `OpenAPI` `operationId` for this route.
    pub operation_id: String,
}

impl AuthRoute {
    #[must_use]
    pub fn new(
        method: HttpMethod,
        path: impl Into<String>,
        operation_id: impl Into<String>,
    ) -> Self {
        Self {
            path: path.into(),
            context_path: None,
            method,
            operation_id: operation_id.into(),
        }
    }

    #[must_use]
    pub fn with_context_path(mut self, path: impl Into<String>) -> Self {
        self.context_path = Some(path.into());
        self
    }

    #[must_use]
    pub fn get(path: impl Into<String>, operation_id: impl Into<String>) -> Self {
        Self::new(HttpMethod::Get, path, operation_id)
    }

    #[must_use]
    pub fn post(path: impl Into<String>, operation_id: impl Into<String>) -> Self {
        Self::new(HttpMethod::Post, path, operation_id)
    }

    #[must_use]
    pub fn put(path: impl Into<String>, operation_id: impl Into<String>) -> Self {
        Self::new(HttpMethod::Put, path, operation_id)
    }

    #[must_use]
    pub fn delete(path: impl Into<String>, operation_id: impl Into<String>) -> Self {
        Self::new(HttpMethod::Delete, path, operation_id)
    }
}
