use super::Binding;
use alibi::d1::{D1Binding, D1Result, D1Statement};
use alibi::middleware::RateLimitConfig;
use alibi::plugins::{
    EmailPasswordPlugin,
    organization::{OrganizationConfig, OrganizationPlugin, TeamsConfig},
};
use alibi::sqlx::{
    SqlxPool, SqlxStore, store::__private_test_support::bundled_schema::BundledSchema,
};
use alibi::store::SchemaMigrator;
use alibi::{Alibi, AuthConfig, AuthError, AuthRequest, AuthResult, HttpMethod};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc};

const BASE_URL: &str = "http://fixture.example.test";
const SECRET: &str = "local-d1-parity-signing-secret-for-both-runtimes";

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, Deserialize)]
struct Response {
    status: u16,
    body: Value,
    cookie: Option<String>,
}

impl Response {
    fn ok(self, operation: &str) -> Self {
        assert_eq!(self.status, 200, "{operation}: {}", self.body);
        self
    }

    fn field(&self, field: &str) -> TestResult<&str> {
        self.body[field]
            .as_str()
            .ok_or_else(|| format!("Missing {field} in {}", self.body).into())
    }

    fn cookie(&self) -> TestResult<&str> {
        self.cookie
            .as_deref()
            .ok_or_else(|| "Missing session cookie".into())
    }
}

#[tokio::test]
#[ignore = "requires pinned dependencies in tests/compat/fixtures/d1-host"]
async fn cloudflare_d1_matches_the_pinned_invitation_acceptance_and_retry() -> TestResult<()> {
    let binding = Arc::new(Binding::start()?);
    let result: TestResult<()> = async {
        let pool = SqlxPool::from_d1(binding.clone()).await?;
        let config = AuthConfig::new(SECRET).base_url(BASE_URL);
        let store = Arc::new(SqlxStore::<BundledSchema>::new(config.clone(), pool.clone()));
        store.migrate().await?;
        let auth = Alibi::<BundledSchema>::new(config)
            .store_arc(store)
            .plugin(EmailPasswordPlugin::new())
            .rate_limit(RateLimitConfig {
                enabled: false,
                ..RateLimitConfig::default()
            })
            .plugin(OrganizationPlugin::with_config(OrganizationConfig {
                teams: TeamsConfig {
                    enabled: true,
                    create_default_team: false,
                    maximum_members_per_team: Some(1.0),
                    ..TeamsConfig::default()
                },
                ..OrganizationConfig::default()
            }))
            .build().await?;

        let expected = observe(
            async |path, body, cookie| binding.request(json!({
                "operation": "organization-request",
                "request": { "method": if body.is_some() { "POST" } else { "GET" }, "path": path, "body": body, "cookie": cookie },
            })).await,
            async |statement| binding.request(json!({
                "operation": "organization-reference-state",
                "statements": [statement],
            })).await,
        ).await?;
        let actual = observe(
            async |path, body: Option<Value>, cookie: Option<&str>| {
                let url = url::Url::parse(&format!("{BASE_URL}/api/auth{path}"))
                    .map_err(|error| AuthError::internal(error.to_string()))?;
                let mut headers = HashMap::from([("origin".into(), BASE_URL.into())]);
                if body.is_some() {
                    _ = headers.insert("content-type".into(), "application/json".into());
                }
                if let Some(cookie) = cookie {
                    _ = headers.insert("cookie".into(), cookie.to_owned());
                }
                let mut request = AuthRequest::from_parts(
                    if body.is_some() { HttpMethod::Post } else { HttpMethod::Get },
                    url.path().to_owned(),
                    headers,
                    body.as_ref().map(serde_json::to_vec).transpose()?,
                    HashMap::new(),
                );
                request.set_query_pairs(url.query_pairs());
                let response = auth.handle_request(request.with_url(url)).await?;
                Ok(Response {
                    status: response.status,
                    body: if response.body.is_empty() { Value::Null } else { serde_json::from_slice(&response.body)? },
                    cookie: response.headers.get_all("set-cookie")
                        .find(|entry| entry.starts_with("better-auth.session_token="))
                        .and_then(|line| line.split(';').next())
                        .map(str::to_owned),
                })
            },
            async |statement| binding.query(statement).await,
        ).await?;
        assert_eq!(actual, expected);
        Ok(())
    }.await;
    let binding = Arc::try_unwrap(binding)
        .map_err(|_| AuthError::internal("D1 store still holds the fixture"))?;
    let cleanup = binding.finish().await;
    result?;
    cleanup?;
    Ok(())
}

async fn observe(
    call: impl AsyncFn(&str, Option<Value>, Option<&str>) -> AuthResult<Response>,
    query: impl AsyncFn(D1Statement) -> AuthResult<D1Result>,
) -> TestResult<Value> {
    let signup = async |name: &str, email: &str| {
        call(
            "/sign-up/email",
            Some(json!({
                "email": email, "name": name, "password": "local-password-12345"
            })),
            None,
        )
        .await
    };
    let owner = signup("Owner", "owner@example.test")
        .await?
        .ok("owner signup");
    let single = signup("Single", "single@example.test")
        .await?
        .ok("single signup");
    let multi = signup("Multi", "multi@example.test")
        .await?
        .ok("multi signup");
    let owner_cookie = owner.cookie()?;
    let org = call(
        "/organization/create",
        Some(json!({
            "name": "D1 Organization", "slug": "d1-organization",
        })),
        Some(owner_cookie),
    )
    .await?
    .ok("organization creation");
    let org_id = org.field("id")?;

    let create_team = async |name: &str| {
        call(
            "/organization/create-team",
            Some(json!({
                "name": name, "organizationId": org_id,
            })),
            Some(owner_cookie),
        )
        .await
    };
    let alpha = create_team("Alpha").await?.ok("Alpha creation");
    let beta = create_team("Beta").await?.ok("Beta creation");
    let alpha_id = alpha.field("id")?;
    let beta_id = beta.field("id")?;

    let invite = async |email: &str, team_ids: Value| {
        call(
            "/organization/invite-member",
            Some(json!({
                "email": email, "role": "member", "organizationId": org_id, "teamId": team_ids,
            })),
            Some(owner_cookie),
        )
        .await
    };
    let multi_invite = invite("multi@example.test", json!([beta_id, alpha_id]))
        .await?
        .ok("multi-team invitation");
    let single_invite = invite("single@example.test", json!(alpha_id))
        .await?
        .ok("single-team invitation");
    let accept = async |id: &str, cookie: &str| {
        call(
            "/organization/accept-invitation",
            Some(json!({ "invitationId": id })),
            Some(cookie),
        )
        .await
    };

    let single_id = single_invite.field("id")?;
    let single_cookie = single.cookie()?;
    let multi_id = multi_invite.field("id")?;
    let multi_cookie = multi.cookie()?;
    let admitted = accept(single_id, single_cookie)
        .await?
        .ok("single-team acceptance");
    assert_eq!(admitted.body["invitation"]["status"], json!("accepted"));
    assert_eq!(admitted.body["member"]["role"], json!("member"));
    let session = call("/get-session", None, Some(single_cookie))
        .await?
        .ok("single session");
    assert_eq!(session.body["session"]["activeTeamId"], json!(alpha_id));
    assert_eq!(
        session.body["session"]["activeOrganizationId"],
        json!(org_id)
    );
    let repeated = accept(single_id, single_cookie).await?;
    assert_eq!(repeated.status, 400, "{repeated:?}");
    assert_eq!(repeated.body["code"], json!("INVITATION_NOT_FOUND"));

    let denied = accept(multi_id, multi_cookie).await?;
    assert_eq!(denied.status, 403, "{denied:?}");
    assert_eq!(denied.body["code"], json!("TEAM_MEMBER_LIMIT_REACHED"));
    let state = async || {
        let statement = D1Statement::new(
            r#"SELECT "invitation"."status",
                (SELECT COUNT(*) FROM "member" WHERE "organizationId" = "invitation"."organizationId"
                    AND "userId" = "user"."id") AS "organizationMemberships",
                (SELECT COUNT(*) FROM "teamMember" WHERE "teamId" = ? AND "userId" = "user"."id") AS "alphaMemberships",
                (SELECT COUNT(*) FROM "teamMember" WHERE "teamId" = ? AND "userId" = "user"."id") AS "betaMemberships"
                FROM "invitation" JOIN "user" ON "user"."email" = "invitation"."email" WHERE "invitation"."id" = ?"#,
        ).bind([json!(alpha_id), json!(beta_id), json!(multi_id)]);
        Ok::<_, AuthError>(json!(query(statement).await?.results))
    };
    let before_retry = state().await?;
    assert_eq!(
        before_retry,
        json!([{
            "status": "pending", "organizationMemberships": 0, "alphaMemberships": 0, "betaMemberships": 1,
        }])
    );
    let single_user = single.body["user"]["id"]
        .as_str()
        .ok_or("Missing single user ID")?;
    _ = call(
        "/organization/remove-team-member",
        Some(json!({
            "teamId": alpha_id, "userId": single_user, "organizationId": org_id,
        })),
        Some(owner_cookie),
    )
    .await?
    .ok("free an Alpha seat");
    let retried = accept(multi_id, multi_cookie).await?.ok("multi-team retry");
    assert_eq!(retried.body["member"]["role"], json!("member"));
    let after_retry = state().await?;
    assert_eq!(
        after_retry,
        json!([{
            "status": "accepted", "organizationMemberships": 1, "alphaMemberships": 1, "betaMemberships": 1,
        }])
    );
    let session = call("/get-session", None, Some(multi_cookie))
        .await?
        .ok("multi session");
    assert!(session.body["session"]["activeTeamId"].is_null());
    assert_eq!(
        session.body["session"]["activeOrganizationId"],
        json!(org_id)
    );

    Ok(json!({
        "singleTeamAcceptanceCookie": admitted.cookie.is_some(),
        "multiTeamAcceptanceCookie": retried.cookie.is_some(),
        "repeatedAcceptance": repeated.body,
        "capacityDenial": denied.body,
        "beforeRetry": before_retry,
        "afterRetry": after_retry,
    }))
}
