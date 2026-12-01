use super::published_endpoint_keys;
use super::{AuthPlugin, AuthRoute, AuthSchema};
use alibi_core::endpoint::EndpointDefinition;
use alibi_plugins::user_management::BuiltinUserEndpoints;
use std::borrow::Cow;
use std::collections::HashMap;

const BASE_KEYS: &[(&str, &str, Option<&str>)] = &[
    ("signInSocial", "oauth", Some("/sign-in/social")),
    ("callbackOAuth", "oauth", Some("/callback/{provider}")),
    ("getSession", "session-management", Some("/get-session")),
    ("signOut", "session-management", Some("/sign-out")),
    ("signUpEmail", "email-password", Some("/sign-up/email")),
    ("signInEmail", "email-password", Some("/sign-in/email")),
    (
        "resetPassword",
        "password-management",
        Some("/reset-password"),
    ),
    (
        "verifyPassword",
        "password-management",
        Some("/verify-password"),
    ),
    ("verifyEmail", "email-verification", Some("/verify-email")),
    (
        "sendVerificationEmail",
        "email-verification",
        Some("/send-verification-email"),
    ),
    ("changeEmail", "user-management", Some("/change-email")),
    (
        "changePassword",
        "password-management",
        Some("/change-password"),
    ),
    ("setPassword", "password-management", None),
    (
        "updateSession",
        "session-management",
        Some("/update-session"),
    ),
    ("updateUser", "core", Some("/update-user")),
    ("deleteUser", "user-management", Some("/delete-user")),
    (
        "requestPasswordReset",
        "password-management",
        Some("/request-password-reset"),
    ),
    (
        "requestPasswordResetCallback",
        "password-management",
        Some("/reset-password/{token}"),
    ),
    ("listSessions", "session-management", Some("/list-sessions")),
    (
        "revokeSession",
        "session-management",
        Some("/revoke-session"),
    ),
    (
        "revokeSessions",
        "session-management",
        Some("/revoke-sessions"),
    ),
    (
        "revokeOtherSessions",
        "session-management",
        Some("/revoke-other-sessions"),
    ),
    ("linkSocialAccount", "oauth", Some("/link-social")),
    (
        "listUserAccounts",
        "account-management",
        Some("/list-accounts"),
    ),
    (
        "deleteUserCallback",
        "user-management",
        Some("/delete-user/callback"),
    ),
    (
        "unlinkAccount",
        "account-management",
        Some("/unlink-account"),
    ),
    ("refreshToken", "oauth", Some("/refresh-token")),
    ("getAccessToken", "oauth", Some("/get-access-token")),
    ("accountInfo", "oauth", Some("/account-info")),
];

pub(super) fn is_builtin_key(key: &str) -> bool {
    matches!(key, "ok" | "error") || BASE_KEYS.iter().any(|&(name, _, _)| name == key)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EndpointOwner {
    Builtin,
    Plugin(usize),
}

impl EndpointOwner {
    pub(super) fn plugin<S: AuthSchema>(
        self,
        plugins: &[Box<dyn AuthPlugin<S>>],
    ) -> Option<&dyn AuthPlugin<S>> {
        match self {
            Self::Builtin => None,
            Self::Plugin(index) => plugins.get(index).map(AsRef::as_ref),
        }
    }
}

struct Declaration {
    key: Option<String>,
    owner: EndpointOwner,
    routes: Vec<AuthRoute>,
    direct: Option<EndpointDefinition>,
}

impl Declaration {
    fn new(key: Option<&str>, owner: EndpointOwner) -> Self {
        Self {
            key: key.map(str::to_owned),
            owner,
            routes: Vec::new(),
            direct: None,
        }
    }
}

#[derive(Default)]
struct Declarations {
    slots: Vec<Declaration>,
    by_key: HashMap<String, usize>,
}

impl Declarations {
    fn append(&mut self, declaration: Declaration) -> bool {
        if let Some(key) = &declaration.key {
            if let Some(index) = self.by_key.get(key).copied() {
                self.slots[index] = declaration;
                return true;
            }
            self.by_key.insert(key.clone(), self.slots.len());
        }
        self.slots.push(declaration);
        false
    }

    fn for_key(&mut self, key: &str, owner: EndpointOwner) -> &mut Declaration {
        let index = *self.by_key.entry(key.to_owned()).or_insert_with(|| {
            let index = self.slots.len();
            self.slots.push(Declaration::new(Some(key), owner));
            index
        });
        &mut self.slots[index]
    }
}

pub(super) struct EndpointRegistry {
    pub(super) http: Vec<(EndpointOwner, AuthRoute)>,
    direct: HashMap<String, (EndpointOwner, EndpointDefinition)>,
    shared_dispatch: bool,
}

impl EndpointRegistry {
    pub(super) fn compile<S: AuthSchema>(plugins: &[Box<dyn AuthPlugin<S>>]) -> Self {
        let builtin =
            <BuiltinUserEndpoints as AuthPlugin<S>>::server_endpoints(&BuiltinUserEndpoints);
        let sources = plugins
            .iter()
            .map(|plugin| (plugin.routes(), plugin.server_endpoints()))
            .collect::<Vec<_>>();
        let mut declarations = Declarations::default();
        for &(key, name, path) in BASE_KEYS {
            let index = plugins.iter().position(|plugin| plugin.name() == name);
            let owner = index.map_or(EndpointOwner::Builtin, EndpointOwner::Plugin);
            let mut declaration = Declaration::new(Some(key), owner);
            if name == "core" {
                declaration = builtin_declaration(key, &builtin);
            } else if let Some((routes, definitions)) = index.and_then(|index| sources.get(index)) {
                declaration.routes = routes
                    .iter()
                    .filter(|route| path == Some(route.path.as_str()))
                    .cloned()
                    .collect();
                declaration.direct = definitions
                    .iter()
                    .find(|definition| definition.name == key)
                    .cloned();
            }
            _ = declarations.append(declaration);
        }

        let mut shared_dispatch = false;
        for (index, ((routes, definitions), plugin)) in sources.iter().zip(plugins).enumerate() {
            let owner = EndpointOwner::Plugin(index);
            let mut current = Declarations::default();
            let published = published_endpoint_keys::keys(plugin.name());
            for definition in definitions {
                let explicit = plugin.endpoint_key(definition.name);
                shared_dispatch |= explicit.is_some();
                if let Some(key) = explicit
                    .or_else(|| published_endpoint_keys::key_for_name(published, definition.name))
                {
                    current.for_key(key, owner).direct = Some(definition.clone());
                }
            }
            for route in routes {
                let explicit = plugin.endpoint_key(&route.operation_id);
                shared_dispatch |= explicit.is_some();
                if let Some(key) = explicit.or_else(|| {
                    published_endpoint_keys::key_for_route(published, route, definitions)
                }) {
                    current.for_key(key, owner).routes.push(route.clone());
                } else if !BASE_KEYS.iter().any(|&(_, name, path)| {
                    plugin.name() == name && path == Some(route.path.as_str())
                }) {
                    let mut declaration = Declaration::new(None, owner);
                    declaration.routes.push(route.clone());
                    _ = current.append(declaration);
                }
            }
            if !published.is_empty() {
                current.slots.sort_by_key(|entry| {
                    published
                        .iter()
                        .position(|key| entry.key.as_deref() == Some(*key))
                        .unwrap_or(usize::MAX)
                });
            }
            for declaration in current.slots {
                shared_dispatch |= declarations.append(declaration);
            }
        }
        // These two JavaScript keys are assigned after the plugin spread.
        for key in ["ok", "error"] {
            _ = declarations.append(builtin_declaration(key, &builtin));
        }
        // ECMAScript enumerates integer index keys before ordinary strings.
        declarations.slots.sort_by_key(|declaration| {
            let numeric = declaration.key.as_deref().and_then(array_index);
            (numeric.is_none(), numeric.unwrap_or_default())
        });

        let http = if shared_dispatch {
            declarations
                .slots
                .iter()
                .filter(|entry| entry.key.as_deref() != Some("__proto__"))
                .flat_map(|declaration| {
                    declaration
                        .routes
                        .iter()
                        .cloned()
                        .map(move |route| (declaration.owner, route))
                })
                .collect()
        } else {
            let core = builtin
                .iter()
                .filter_map(builtin_route)
                .map(|route| (EndpointOwner::Builtin, route));
            core.chain(
                sources
                    .into_iter()
                    .enumerate()
                    .flat_map(|(index, (routes, _))| {
                        routes
                            .into_iter()
                            .map(move |route| (EndpointOwner::Plugin(index), route))
                    }),
            )
            .collect()
        };
        let direct = declarations
            .slots
            .into_iter()
            .filter_map(|declaration| {
                Some((declaration.key?, (declaration.owner, declaration.direct?)))
            })
            .collect();
        Self {
            http,
            direct,
            shared_dispatch,
        }
    }

    pub(super) fn http_routes<S: AuthSchema>(
        &self,
        plugins: &[Box<dyn AuthPlugin<S>>],
    ) -> Cow<'_, [(EndpointOwner, AuthRoute)]> {
        if self.shared_dispatch {
            return Cow::Borrowed(&self.http);
        }
        let core = self
            .http
            .iter()
            .take_while(|(owner, _)| *owner == EndpointOwner::Builtin)
            .cloned();
        let native = plugins.iter().enumerate().flat_map(|(index, plugin)| {
            plugin
                .routes()
                .into_iter()
                .map(move |route| (EndpointOwner::Plugin(index), route))
        });
        Cow::Owned(core.chain(native).collect())
    }

    pub(super) fn direct(&self, key: &str) -> Option<(EndpointOwner, EndpointDefinition)> {
        self.direct.get(key).cloned()
    }
}

fn array_index(key: &str) -> Option<u32> {
    let index = key.parse::<u32>().ok()?;
    (index < u32::MAX && index.to_string() == key).then_some(index)
}

fn builtin_declaration(key: &'static str, builtin: &[EndpointDefinition]) -> Declaration {
    let mut declaration = Declaration::new(Some(key), EndpointOwner::Builtin);
    if let Some(definition) = builtin.iter().find(|definition| definition.name == key) {
        declaration.routes.extend(builtin_route(definition));
        declaration.direct = Some(definition.clone());
    }
    declaration
}

fn builtin_route(definition: &EndpointDefinition) -> Option<AuthRoute> {
    Some(AuthRoute::new(
        definition.method.clone(),
        definition.path.as_deref()?,
        definition.operation_id,
    ))
}
