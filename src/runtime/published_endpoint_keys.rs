use super::AuthRoute;
use alibi_core::endpoint::EndpointDefinition;

pub(super) fn keys(plugin: &str) -> &'static [&'static str] {
    // Keep endpoint object order from the pinned release. Native-only
    // operations stay outside the shared key space.
    match plugin {
        "admin" => &[
            "setRole",
            "getUser",
            "createUser",
            "adminUpdateUser",
            "listUsers",
            "listUserSessions",
            "unbanUser",
            "banUser",
            "impersonateUser",
            "stopImpersonating",
            "revokeUserSession",
            "revokeUserSessions",
            "removeUser",
            "setUserPassword",
            "userHasPermission",
        ],
        "anonymous" => &["signInAnonymous", "deleteAnonymousUser"],
        "api-key" => &[
            "createApiKey",
            "verifyApiKey",
            "getApiKey",
            "updateApiKey",
            "deleteApiKey",
            "listApiKeys",
            "deleteAllExpiredApiKeys",
        ],
        "device-authorization" => &[
            "deviceCode",
            "deviceToken",
            "deviceVerify",
            "deviceApprove",
            "deviceDeny",
        ],
        "electron" => &[
            "electronToken",
            "electronInitOAuthProxy",
            "electronTransferUser",
        ],
        "email-otp" => &[
            "sendVerificationOTP",
            "createVerificationOTP",
            "getVerificationOTP",
            "checkVerificationOTP",
            "verifyEmailOTP",
            "signInEmailOTP",
            "requestPasswordResetEmailOTP",
            "forgetPasswordEmailOTP",
            "resetPasswordEmailOTP",
            "requestEmailChangeEmailOTP",
            "changeEmailEmailOTP",
        ],
        "email-password" => &["signInUsername", "isUsernameAvailable"],
        "expo" => &["expoAuthorizationProxy"],
        "jwt" => &["getJwks", "getToken", "signJWT", "verifyJWT"],
        "magic-link" => &["signInMagicLink", "magicLinkVerify"],
        "multi-session" => &[
            "listDeviceSessions",
            "setActiveSession",
            "revokeDeviceSession",
        ],
        "oauth-popup" => &["oauthPopupStart"],
        "oauth-provider" => &[
            "getOAuthServerConfig",
            "getOpenIdConfig",
            "oauth2Authorize",
            "oauth2Consent",
            "oauth2Continue",
            "oauth2Token",
            "oauth2Introspect",
            "oauth2Revoke",
            "oauth2UserInfo",
            "oauth2EndSession",
            "oauth2EndSessionConfirmation",
            "registerOAuthClient",
            "adminCreateOAuthClient",
            "createOAuthClient",
            "getOAuthClient",
            "getOAuthClientPublic",
            "getOAuthClientPublicPrelogin",
            "getOAuthClients",
            "adminUpdateOAuthClient",
            "updateOAuthClient",
            "rotateClientSecret",
            "rotateClientKeys",
            "deleteOAuthClient",
            "getOAuthConsent",
            "getOAuthConsents",
            "updateOAuthConsent",
            "deleteOAuthConsent",
            "adminCreateOAuthResource",
            "adminListOAuthResources",
            "adminGetOAuthResource",
            "adminUpdateOAuthResource",
            "adminDeleteOAuthResource",
            "adminLinkClientResource",
            "adminUnlinkClientResource",
        ],
        "oauth-proxy" => &["oAuthProxy", "oAuthProxyCompletion"],
        "one-tap" => &["oneTapCallback"],
        "one-time-token" => &["generateOneTimeToken", "verifyOneTimeToken"],
        "open-api" => &["generateOpenAPISchema", "openAPIReference"],
        "organization" => &[
            "createOrganization",
            "updateOrganization",
            "deleteOrganization",
            "setActiveOrganization",
            "getOrganization",
            "getFullOrganization",
            "listOrganizations",
            "createInvitation",
            "cancelInvitation",
            "acceptInvitation",
            "getInvitation",
            "rejectInvitation",
            "listInvitations",
            "getActiveMember",
            "checkOrganizationSlug",
            "addMember",
            "removeMember",
            "updateMemberRole",
            "leaveOrganization",
            "listUserInvitations",
            "listMembers",
            "getActiveMemberRole",
            "createTeam",
            "listOrganizationTeams",
            "removeTeam",
            "updateTeam",
            "setActiveTeam",
            "listUserTeams",
            "listTeamMembers",
            "addTeamMember",
            "removeTeamMember",
            "createOrgRole",
            "deleteOrgRole",
            "listOrgRoles",
            "getOrgRole",
            "updateOrgRole",
            "hasPermission",
        ],
        "passkey" => &[
            "generatePasskeyRegistrationOptions",
            "generatePasskeyAuthenticationOptions",
            "verifyPasskeyRegistration",
            "verifyPasskeyAuthentication",
            "listPasskeys",
            "deletePasskey",
            "updatePasskey",
        ],
        "phone-number" => &[
            "signInPhoneNumber",
            "sendPhoneNumberOTP",
            "consumePhoneNumberOTP",
            "verifyPhoneNumber",
            "requestPasswordResetPhoneNumber",
            "resetPasswordPhoneNumber",
        ],
        "scim" => &[
            "createSCIMManagedConnection",
            "listSCIMManagedConnections",
            "getSCIMManagedConnection",
            "rotateSCIMManagedCredential",
            "revokeSCIMManagedCredential",
            "listSCIMManagedConnectionEvents",
            "decommissionSCIMManagedConnection",
            "decommissionSCIMConnection",
            "reconcileSCIMProjection",
            "createSCIMGroup",
            "deleteSCIMGroup",
            "getSCIMGroup",
            "listSCIMGroups",
            "patchSCIMGroup",
            "replaceSCIMGroup",
            "createSCIMUser",
            "deleteSCIMUser",
            "getSCIMUser",
            "listSCIMUsers",
            "patchSCIMUser",
            "replaceSCIMUser",
            "getSCIMServiceProviderConfig",
            "getSCIMSchemas",
            "getSCIMSchema",
            "getSCIMResourceTypes",
            "getSCIMResourceType",
        ],
        "siwe" => &["getSiweNonce", "getNonce", "verifySiweMessage"],
        "sso" => &[
            "spMetadata",
            "registerSSOProvider",
            "signInSSO",
            "callbackSSO",
            "callbackSSOShared",
            "acsEndpoint",
            "sloEndpoint",
            "initiateSLO",
            "listSSOProviders",
            "getSSOProvider",
            "updateSSOProvider",
            "deleteSSOProvider",
            "requestDomainVerification",
            "verifyDomain",
        ],
        "two-factor" => &[
            "generateTOTP",
            "getTOTPURI",
            "verifyTOTP",
            "sendTwoFactorOTP",
            "verifyTwoFactorOTP",
            "verifyBackupCode",
            "generateBackupCodes",
            "viewBackupCodes",
            "enableTwoFactor",
            "disableTwoFactor",
        ],
        "stripe" => &[
            "stripeWebhook",
            "upgradeSubscription",
            "cancelSubscription",
            "restoreSubscription",
            "listActiveSubscriptions",
            "subscriptionSuccess",
            "createBillingPortal",
        ],
        _ => &[],
    }
}

pub(super) fn key_for_name(published: &[&'static str], name: &str) -> Option<&'static str> {
    published.iter().copied().find(|&key| key == name)
}

pub(super) fn key_for_route(
    published: &[&'static str],
    route: &AuthRoute,
    definitions: &[EndpointDefinition],
) -> Option<&'static str> {
    if published.is_empty() {
        return None;
    }
    let definitions = || {
        definitions.iter().filter_map(|definition| {
            key_for_name(published, definition.name).map(|key| (key, definition))
        })
    };
    key_for_name(published, &route.operation_id)
        .or_else(|| {
            definitions().find_map(|(key, definition)| {
                (definition.operation_id == route.operation_id).then_some(key)
            })
        })
        .or_else(|| {
            // A configured route can share its path with another endpoint in
            // the same plugin. Use the native operation to distinguish them.
            published
                .iter()
                .copied()
                .find(|key| native_operation_matches(&route.operation_id, key))
        })
        .or_else(|| {
            definitions().find_map(|(key, definition)| {
                let same_path = definition.path.as_deref() == Some(route.path.as_str())
                    || (route.context_path.is_some() && definition.path == route.context_path);
                (same_path && definition.method == route.method).then_some(key)
            })
        })
}

fn native_operation_matches(operation: &str, key: &str) -> bool {
    operation
        .bytes()
        .filter(|&byte| byte != b'_')
        .map(|byte| byte.to_ascii_lowercase())
        .eq(key.bytes().map(|byte| byte.to_ascii_lowercase()))
}
