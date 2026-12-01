//! HTTP lifecycle checks for SCIM integration tests.

use alibi_core::utils::javascript::encode_uri_component;
use alibi_core::{AuthError, AuthResult};
use reqwest::{Client, Method, Response, header};
use serde::Serialize;
use serde_json::{Value, json};

const MEDIA_TYPE: &str = "application/scim+json";
const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

/// A verified boundary in the SCIM lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScimLifecycleCheckpoint {
    GroupCreated,
    FailedAddRolledBack,
    MemberAdded,
    OktaMemberRemoved,
    EntraMemberRemoved,
    MemberRestored,
    UserDeactivated,
    UserReactivated,
    PopulatedUserDeleted,
    UserReprovisioned,
    ReprovisionedMemberAdded,
    PopulatedGroupDeleted,
    LifecycleComplete,
}

#[async_trait::async_trait]
pub trait ScimCheckpointObserver: Send + Sync {
    /// Observe application or database state after a verified HTTP boundary.
    async fn observe(&self, checkpoint: ScimLifecycleCheckpoint) -> AuthResult<()>;
}

/// Test harness controls for rejecting one Group membership mutation.
pub trait ScimProjectionFailure: Send + Sync {
    fn enable(&self);
    fn disable(&self);
}

/// Connection and optional observations for a SCIM lifecycle against a real HTTP listener.
pub struct ScimLifecycleOptions<'a> {
    /// Origin and optional prefix preceding `/api/auth` on a live HTTP listener.
    pub base_url: &'a str,
    /// Bearer credential for the SCIM connection under test.
    pub token: &'a str,
    /// Unique prefix for the fixture's usernames and external IDs.
    pub test_id: &'a str,
    /// Trigger and verify rollback around the first membership update.
    pub projection_failure: Option<&'a dyn ScimProjectionFailure>,
    /// Observe external state after verified HTTP boundaries.
    pub on_checkpoint: Option<&'a dyn ScimCheckpointObserver>,
}

/// Identifiers and original resource locations from a completed lifecycle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimLifecycleResult {
    pub user_id: String,
    pub group_id: String,
    pub reprovisioned_user_id: String,
    pub user_location: String,
    pub group_location: String,
}

/// Run the provider-shaped SCIM User and Group lifecycle over HTTP.
pub async fn run_scim_lifecycle(
    options: ScimLifecycleOptions<'_>,
) -> AuthResult<ScimLifecycleResult> {
    use ScimLifecycleCheckpoint::{
        EntraMemberRemoved, FailedAddRolledBack, GroupCreated, LifecycleComplete, MemberAdded,
        MemberRestored, OktaMemberRemoved, PopulatedGroupDeleted, PopulatedUserDeleted,
        ReprovisionedMemberAdded, UserDeactivated, UserReactivated, UserReprovisioned,
    };
    let scim = ScimClient {
        base_url: format!(
            "{}/api/auth/scim/v2",
            options
                .base_url
                .strip_suffix('/')
                .unwrap_or(options.base_url)
        ),
        token: options.token,
        http: Client::builder().build().map_err(transport_error)?,
    };
    let observer = options.on_checkpoint;
    let checkpoint = |checkpoint| async move {
        if let Some(observer) = observer {
            observer.observe(checkpoint).await?;
        }
        Ok::<(), AuthError>(())
    };
    let user_name = format!("{}.user@example.com", options.test_id);
    let email = format!("{}.primary@example.com", options.test_id);
    let user_external = format!("{}-directory-user", options.test_id);
    let group_external = format!("{}-finance-admins", options.test_id);
    let filter = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("filter", &format!("userName eq \"{user_name}\""))
        .finish();
    let user_list = format!("/Users?{filter}");
    let empty = json!({"totalResults":0,"Resources":[]});
    let user_body = |family_name, display_name| {
        json!({
            "schemas":[USER], "externalId":user_external, "userName":user_name,
            "name":{"formatted":display_name,"givenName":"Ada","familyName":family_name},
            "displayName":display_name, "active":true,
            "emails":[{"value":email,"type":"work","primary":true}],
        })
    };
    let initial_user = user_body("Lovelace", "Ada Lovelace");

    let unauthorized = scim.send(Method::GET, "/Users", None, false, 401).await?;
    check_header(
        unauthorized.headers(),
        header::WWW_AUTHENTICATE,
        "Bearer realm=\"SCIM\"",
    )?;
    _ = check_error(unauthorized, 401).await?;
    let discovery = scim
        .send(Method::GET, "/ServiceProviderConfig", None, false, 200)
        .await?;
    _ = check_body(discovery, &json!({
        "patch":{"supported":true}, "filter":{"supported":true},
        "meta":{"resourceType":"ServiceProviderConfig","location":scim.location("/ServiceProviderConfig")}
    })).await?;
    _ = scim
        .get(
            &user_list,
            &json!({"schemas":[LIST],"totalResults":0,"Resources":[]}),
        )
        .await?;

    let (created, headers) = scim.create("/Users", &initial_user).await?;
    let user_id = resource_id(&created)?.to_owned();
    let user_path = format!("/Users/{}", encode_uri_component(&user_id));
    let user_location = scim.location(&user_path);
    contains(
        "/Users",
        &created,
        &json!({
            "schemas":[USER], "externalId":user_external, "userName":user_name,
            "displayName":"Ada Lovelace", "active":true,
            "meta":{"resourceType":"User","location":user_location},
        }),
    )?;
    check_header(&headers, header::LOCATION, &user_location)?;
    check_header(&headers, header::CONTENT_LOCATION, &user_location)?;
    _ = scim
        .get(
            &user_list,
            &json!({"totalResults":1,"itemsPerPage":1,"Resources":[{"id":user_id}]}),
        )
        .await?;

    let replacement =
        json!({"id":user_id,"externalId":user_external,"displayName":"Ada Byron","active":true});
    _ = scim
        .json(
            Method::PUT,
            &user_path,
            Some(&user_body("Byron", "Ada Byron")),
            200,
            &replacement,
        )
        .await?;
    let replaced = scim.get(&user_path, &replacement).await?;
    _ = scim
        .patch(
            &user_path,
            json!({"op":"Replace","path":"displayName","value":"Ada Byron"}),
            &json!({"id":user_id,"displayName":"Ada Byron"}),
        )
        .await?;
    if scim.get(&user_path, &json!({})).await? != replaced {
        return Err(AuthError::internal(
            "SCIM no-op user patch changed the resource",
        ));
    }

    let (group, headers) = scim.create("/Groups", &json!({"schemas":[GROUP],"externalId":group_external,"displayName":"Finance administrators"})).await?;
    let group_id = resource_id(&group)?.to_owned();
    let group_path = format!("/Groups/{}", encode_uri_component(&group_id));
    let group_location = scim.location(&group_path);
    contains(
        "/Groups",
        &group,
        &json!({
            "schemas":[GROUP],"externalId":group_external,"displayName":"Finance administrators","members":[],
            "meta":{"resourceType":"Group","location":group_location}
        }),
    )?;
    check_header(&headers, header::LOCATION, &group_location)?;
    check_header(&headers, header::CONTENT_LOCATION, &group_location)?;
    checkpoint(GroupCreated).await?;

    let add_member = || json!({"op":"Add","path":"members","value":[{"value":user_id}]});
    let member_id = json!({"members":[{"value":user_id}]});
    let member_ref = json!({"members":[{"value":user_id,"$ref":user_location}]});
    let no_members = json!({"members":[]});
    if let Some(control) = options.projection_failure {
        control.enable();
        let guard = DisableProjectionFailure(control);
        let response = scim
            .send(
                Method::PATCH,
                &group_path,
                Some(&patch_body(add_member())),
                true,
                500,
            )
            .await;
        drop(guard);
        let response = response?;
        let body = check_error(response, 500).await?;
        if body
            != json!({"schemas":[ERROR],"status":"500","detail":"SCIM projection reconciliation failed"})
        {
            return Err(AuthError::internal(
                "SCIM failed membership addition returned an unexpected error",
            ));
        }
        _ = scim.get(&group_path, &no_members).await?;
        checkpoint(FailedAddRolledBack).await?;
    }
    _ = scim.patch(&group_path, add_member(), &member_id).await?;
    _ = scim
        .get(
            &group_path,
            &json!({"members":[{"value":user_id,"type":"User","$ref":user_location}]}),
        )
        .await?;
    checkpoint(MemberAdded).await?;

    _ = scim
        .patch(
            &group_path,
            json!({"op":"Remove","path":format!("members[value eq \"{user_id}\"]")}),
            &no_members,
        )
        .await?;
    _ = scim.get(&group_path, &no_members).await?;
    checkpoint(OktaMemberRemoved).await?;
    _ = scim.patch(&group_path, add_member(), &member_id).await?;
    _ = scim
        .patch(
            &group_path,
            json!({"op":"Remove","path":"members","value":[{"value":user_id}]}),
            &no_members,
        )
        .await?;
    _ = scim.get(&group_path, &no_members).await?;
    checkpoint(EntraMemberRemoved).await?;
    _ = scim
        .send(
            Method::PATCH,
            &group_path,
            Some(&patch_body(add_member())),
            true,
            200,
        )
        .await?;
    _ = scim.get(&group_path, &member_ref).await?;
    checkpoint(MemberRestored).await?;

    scim.set_active(&user_path, &user_id, false).await?;
    _ = scim.get(&group_path, &member_id).await?;
    checkpoint(UserDeactivated).await?;
    scim.set_active(&user_path, &user_id, true).await?;
    checkpoint(UserReactivated).await?;
    scim.delete(&user_path).await?;
    _ = scim.get(&group_path, &no_members).await?;
    checkpoint(PopulatedUserDeleted).await?;
    _ = scim.get(&user_list, &empty).await?;

    let (new_user, headers) = scim.create("/Users", &initial_user).await?;
    contains(
        "/Users",
        &new_user,
        &json!({"externalId":user_external,"userName":user_name,"active":true}),
    )?;
    let new_id = resource_id(&new_user)?.to_owned();
    if new_id == user_id {
        return Err(AuthError::internal(
            "SCIM reprovisioning reused the deleted user's ID",
        ));
    }
    let new_path = format!("/Users/{}", encode_uri_component(&new_id));
    let new_location = scim.location(&new_path);
    contains(
        "/Users",
        &new_user,
        &json!({"meta":{"location":new_location}}),
    )?;
    check_header(&headers, header::LOCATION, &new_location)?;
    checkpoint(UserReprovisioned).await?;
    _ = scim
        .send(
            Method::PATCH,
            &group_path,
            Some(&patch_body(
                json!({"op":"Add","path":"members","value":[{"value":new_id}]}),
            )),
            true,
            200,
        )
        .await?;
    _ = scim
        .get(
            &group_path,
            &json!({"members":[{"value":new_id,"$ref":new_location}]}),
        )
        .await?;
    checkpoint(ReprovisionedMemberAdded).await?;
    scim.delete(&group_path).await?;
    _ = scim
        .get(&new_path, &json!({"id":new_id,"active":true}))
        .await?;
    checkpoint(PopulatedGroupDeleted).await?;
    scim.delete(&new_path).await?;
    _ = scim.get(&user_list, &empty).await?;
    checkpoint(LifecycleComplete).await?;

    Ok(ScimLifecycleResult {
        user_id,
        group_id,
        reprovisioned_user_id: new_id,
        user_location,
        group_location,
    })
}

struct DisableProjectionFailure<'a>(&'a dyn ScimProjectionFailure);

impl Drop for DisableProjectionFailure<'_> {
    fn drop(&mut self) {
        self.0.disable();
    }
}

struct ScimClient<'a> {
    base_url: String,
    token: &'a str,
    http: Client,
}

impl ScimClient<'_> {
    fn location(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        authorized: bool,
        code: u16,
    ) -> AuthResult<Response> {
        let mut request = self
            .http
            .request(method.clone(), self.location(path))
            .header(header::ACCEPT, MEDIA_TYPE);
        if authorized {
            request = request.bearer_auth(self.token);
        }
        if let Some(body) = body {
            request = request.header(header::CONTENT_TYPE, MEDIA_TYPE).json(body);
        }
        let response = request.send().await.map_err(transport_error)?;
        if response.status().as_u16() != code {
            return Err(AuthError::internal(format!(
                "SCIM {method} {path} returned {} instead of {code}",
                response.status()
            )));
        }
        if code != 204
            && response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split(';').next())
                != Some(MEDIA_TYPE)
        {
            return Err(AuthError::internal(format!(
                "SCIM {method} {path} returned an unexpected content type"
            )));
        }
        Ok(response)
    }

    async fn json(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        code: u16,
        expected: &Value,
    ) -> AuthResult<Value> {
        check_body(self.send(method, path, body, true, code).await?, expected).await
    }

    async fn get(&self, path: &str, expected: &Value) -> AuthResult<Value> {
        self.json(Method::GET, path, None, 200, expected).await
    }

    async fn create(&self, path: &str, body: &Value) -> AuthResult<(Value, header::HeaderMap)> {
        let response = self.send(Method::POST, path, Some(body), true, 201).await?;
        let headers = response.headers().clone();
        let body = response.json().await.map_err(transport_error)?;
        Ok((body, headers))
    }

    async fn patch(&self, path: &str, operation: Value, expected: &Value) -> AuthResult<Value> {
        self.json(
            Method::PATCH,
            path,
            Some(&patch_body(operation)),
            200,
            expected,
        )
        .await
    }

    async fn set_active(&self, path: &str, id: &str, active: bool) -> AuthResult<()> {
        let expected = json!({"id":id,"active":active});
        _ = self
            .patch(
                path,
                json!({"op":"Replace","path":"active","value":active}),
                &expected,
            )
            .await?;
        _ = self.get(path, &expected).await?;
        Ok(())
    }

    async fn delete(&self, path: &str) -> AuthResult<()> {
        let response = self.send(Method::DELETE, path, None, true, 204).await?;
        if !response.bytes().await.map_err(transport_error)?.is_empty() {
            return Err(AuthError::internal(
                "SCIM delete returned a nonempty response",
            ));
        }
        let missing = self.send(Method::GET, path, None, true, 404).await?;
        _ = check_error(missing, 404).await?;
        Ok(())
    }
}

fn patch_body(operation: Value) -> Value {
    json!({"schemas":[PATCH],"Operations":[operation]})
}

fn resource_id(body: &Value) -> AuthResult<&str> {
    body.get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| AuthError::internal("SCIM resource has no string ID"))
}

fn check_header(
    headers: &header::HeaderMap,
    name: header::HeaderName,
    expected: &str,
) -> AuthResult<()> {
    if headers.get(&name).and_then(|value| value.to_str().ok()) == Some(expected) {
        Ok(())
    } else {
        Err(AuthError::internal(format!(
            "SCIM response returned an unexpected {name} header"
        )))
    }
}

async fn check_error(response: Response, status: u16) -> AuthResult<Value> {
    check_body(
        response,
        &json!({"schemas":[ERROR],"status":status.to_string()}),
    )
    .await
}

async fn check_body(response: Response, expected: &Value) -> AuthResult<Value> {
    let path = response.url().path().to_owned();
    let body = response.json().await.map_err(transport_error)?;
    contains(&path, &body, expected)?;
    Ok(body)
}

fn contains(path: &str, actual: &Value, expected: &Value) -> AuthResult<()> {
    if contains_value(actual, expected) {
        Ok(())
    } else {
        Err(AuthError::internal(format!(
            "SCIM {path} returned an unexpected body"
        )))
    }
}

fn contains_value(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Object(actual), Value::Object(expected)) => expected.iter().all(|(key, value)| {
            actual
                .get(key)
                .is_some_and(|actual| contains_value(actual, value))
        }),
        (Value::Array(actual), Value::Array(expected)) => {
            actual.len() == expected.len()
                && actual
                    .iter()
                    .zip(expected)
                    .all(|(actual, expected)| contains_value(actual, expected))
        }
        _ => actual == expected,
    }
}

fn transport_error(error: reqwest::Error) -> AuthError {
    AuthError::internal(format!(
        "SCIM lifecycle request failed: {}",
        error.without_url()
    ))
}
