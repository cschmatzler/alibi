//! Public SCIM discovery is available without credentials and through the server API.
#[path = "../../../support/session_policy_store.rs"]
mod policy_store;

use super::*;
use alibi::endpoint::EndpointOptions;
backend_tests!(
    scim_service_provider_config_exposes_reference_capabilities,
    scim_startup_requires_an_authentication_source,
    scim_discovery_sdk_headers_preserve_logical_response_marker,
    scim_resource_types_are_public_and_include_enterprise_user,
    scim_resource_type_lookup_matches_reference_errors,
    scim_schema_listing_exposes_complete_standard_attribute_contracts,
    scim_schema_lookup_decodes_ids_and_preserves_exact_errors
);
postgres_tests!(
    scim_startup_requires_an_authentication_source,
    scim_discovery_sdk_headers_preserve_logical_response_marker
);
#[tokio::test]
async fn scim_without_native_transactions_keeps_server_catalog_reads_available() -> TestResult {
    use alibi::plugins::{ScimPlugin, scim::ScimManagedConnectionOptions};

    let config = AuthConfig::new(SECRET).base_url(ORIGIN);
    let database = alibi::seaorm::Database::connect("sqlite::memory:").await?;
    alibi::seaorm::store::__private_test_support::migrator::run_migrations(&database).await?;
    let store = policy_store::PolicyStore {
        inner: Arc::new(alibi::seaorm::SeaOrmStore::new(config.clone(), database)),
        reject: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        rejected_reads: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    };
    let auth = AuthBuilder::<policy_store::Schema>::new(config)
        .store(store)
        .plugin(
            ScimPlugin::new().managed_connections(ScimManagedConnectionOptions::new(
                "native-scim-catalog-credential-hash-secret-32",
            )),
        )
        .build()
        .await?;
    let response = call(
        &auth,
        request("/scim/v2/ServiceProviderConfig", None, ""),
        501,
    )
    .await;
    let detail = "The scim plugin requires a database adapter with native transaction support.";
    assert_eq!(
        response.headers.get("content-type").unwrap(),
        "application/scim+json"
    );
    assert_eq!(
        body(&response),
        json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
            "status": "501",
            "detail": detail,
        })
    );
    let error = auth
        .dispatch_endpoint(
            ScimPlugin::service_provider_config_endpoint(),
            EndpointOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.error.status_code(), 501);
    let error = auth
        .dispatch_endpoint(
            ScimPlugin::decommission_connection_endpoint("workforce", Some("tenant-a"))?,
            EndpointOptions::default(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error.error, alibi::AuthError::Api { status:501, code:Some(code), .. }
        if code == "SCIM_REQUIRES_NATIVE_TRANSACTIONS")
    );
    let catalog = auth
        .dispatch_endpoint(
            ScimPlugin::list_managed_connections_endpoint("tenant-a")?,
            EndpointOptions::default(),
        )
        .await?
        .decode()?;
    assert_eq!(catalog, json!({"connections":[]}));
    Ok(())
}

async fn scim_startup_requires_an_authentication_source<B: Backend>(db: Db) -> TestResult {
    let (connection, _) = db.migrated::<B>(SECRET).await?;
    let result = builder::<B>(&connection)
        .plugin(alibi::plugins::ScimPlugin::new())
        .build()
        .await;
    assert!(
        matches!(result,Err(alibi::AuthError::Config(ref message)) if message=="The scim plugin requires a provisioning connection, bearer token verifier, or managed connection catalog.")
    );
    for plugin in [
        alibi::plugins::ScimPlugin::new().connections(super::scim_group_read::connections()),
        alibi::plugins::ScimPlugin::new().managed_connections(
            alibi::plugins::scim::ScimManagedConnectionOptions::new(
                "native-scim-catalog-credential-hash-secret-32",
            ),
        ),
    ] {
        let auth = builder::<B>(&connection).plugin(plugin).build().await?;
        let response = auth
            .dispatch_endpoint(
                alibi::plugins::ScimPlugin::resource_types_endpoint(),
                EndpointOptions::default(),
            )
            .await?
            .decode()?;
        assert_eq!(response["Resources"].as_array().unwrap().len(), 2);
    }
    B::close(connection).await
}

async fn scim_service_provider_config_exposes_reference_capabilities<B: Backend>(
    db: Db,
) -> TestResult {
    let (connection, _) = db.migrated::<B>(SECRET).await?;
    let auth = builder::<B>(&connection)
        .plugin(
            alibi::plugins::ScimPlugin::new().connections(super::scim_group_read::connections()),
        )
        .build()
        .await?;
    let response = call(
        &auth,
        request("/scim/v2/ServiceProviderConfig", None, ""),
        200,
    )
    .await;
    assert_eq!(
        response.headers.get("content-type").map(String::as_str),
        Some("application/scim+json")
    );
    let expected = json!({
        "schemas":["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch":{"supported":true}, "bulk":{"supported":false,"maxOperations":0,"maxPayloadSize":0},
        "filter":{"supported":true,"maxResults":100}, "changePassword":{"supported":false},
        "sort":{"supported":false},"etag":{"supported":false},
        "authenticationSchemes":[{"name":"OAuth Bearer Token","description":"Authentication using a bearer token in the Authorization header.","specUri":"https://www.rfc-editor.org/info/rfc6750","type":"oauthbearertoken","primary":true}],
        "meta":{"resourceType":"ServiceProviderConfig","location":format!("{ORIGIN}/api/auth/scim/v2/ServiceProviderConfig")}
    });
    assert_eq!(body(&response), expected);
    let output = auth
        .dispatch_endpoint(
            alibi::plugins::ScimPlugin::service_provider_config_endpoint(),
            EndpointOptions::default(),
        )
        .await?;
    assert_eq!(
        output.value(),
        &alibi::utils::json::parse_value(&expected.to_string())?
    );
    Ok(())
}

async fn scim_resource_types_are_public_and_include_enterprise_user<B: Backend>(
    db: Db,
) -> TestResult {
    let (connection, _) = db.migrated::<B>(SECRET).await?;
    let auth = builder::<B>(&connection)
        .plugin(
            alibi::plugins::ScimPlugin::new().connections(super::scim_group_read::connections()),
        )
        .build()
        .await?;
    let response = call(&auth, request("/scim/v2/ResourceTypes", None, ""), 200).await;
    assert_eq!(
        response.headers.get("content-type").map(String::as_str),
        Some("application/scim+json")
    );
    let expected = json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":2,"startIndex":1,"itemsPerPage":2,"Resources":[
        {"schemas":["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],"id":"User","name":"User","endpoint":"/Users","description":"User Account","schema":"urn:ietf:params:scim:schemas:core:2.0:User","schemaExtensions":[{"schema":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User","required":false}],"meta":{"resourceType":"ResourceType","location":format!("{ORIGIN}/api/auth/scim/v2/ResourceTypes/User")}},
        {"schemas":["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],"id":"Group","name":"Group","endpoint":"/Groups","description":"Group","schema":"urn:ietf:params:scim:schemas:core:2.0:Group","meta":{"resourceType":"ResourceType","location":format!("{ORIGIN}/api/auth/scim/v2/ResourceTypes/Group")}}
    ]});
    assert_eq!(body(&response), expected);
    let output = auth
        .dispatch_endpoint(
            alibi::plugins::ScimPlugin::resource_types_endpoint(),
            EndpointOptions::default(),
        )
        .await?;
    assert_eq!(
        output.value(),
        &alibi::utils::json::parse_value(&expected.to_string())?
    );
    Ok(())
}

async fn scim_resource_type_lookup_matches_reference_errors<B: Backend>(db: Db) -> TestResult {
    let (connection, _) = db.migrated::<B>(SECRET).await?;
    let auth = builder::<B>(&connection)
        .plugin(
            alibi::plugins::ScimPlugin::new().connections(super::scim_group_read::connections()),
        )
        .build()
        .await?;
    let group = json!({"schemas":["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],"id":"Group","name":"Group","endpoint":"/Groups","description":"Group","schema":"urn:ietf:params:scim:schemas:core:2.0:Group","meta":{"resourceType":"ResourceType","location":format!("{ORIGIN}/api/auth/scim/v2/ResourceTypes/Group")}});
    let response = call(
        &auth,
        request("/scim/v2/ResourceTypes/Group", None, ""),
        200,
    )
    .await;
    assert_eq!(body(&response), group);
    assert_eq!(
        response.headers.get("content-type").map(String::as_str),
        Some("application/scim+json")
    );
    let endpoint = |id: &str| alibi::plugins::ScimPlugin::resource_type_endpoint(id);
    let direct = auth
        .dispatch_endpoint(endpoint("Group")?, EndpointOptions::default())
        .await?;
    assert_eq!(
        direct.value(),
        &alibi::utils::json::parse_value(&group.to_string())?
    );
    let encoded = call(
        &auth,
        request("/scim/v2/ResourceTypes/%55ser", None, ""),
        404,
    )
    .await;
    assert_eq!(
        body(&encoded),
        json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"404","detail":"Resource type not found"})
    );
    for id in ["group", "Unknown", "%47roup"] {
        let error = auth
            .dispatch_endpoint(endpoint(id)?, EndpointOptions::default())
            .await
            .unwrap_err();
        assert_eq!(error.error.status_code(), 404);
        let expected = json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"404","detail":"Resource type not found"});
        assert_eq!(
            error.body.as_deref(),
            Some(&alibi::utils::json::parse_value(&expected.to_string())?)
        );
        if id != "%47roup" {
            let response = call(
                &auth,
                request(&format!("/scim/v2/ResourceTypes/{id}"), None, ""),
                404,
            )
            .await;
            assert_eq!(body(&response), expected);
            assert_eq!(
                response.headers.get("content-type").map(String::as_str),
                Some("application/scim+json")
            );
        }
    }
    Ok(())
}

async fn scim_schema_listing_exposes_complete_standard_attribute_contracts<B: Backend>(
    db: Db,
) -> TestResult {
    let (connection, _) = db.migrated::<B>(SECRET).await?;
    let auth = builder::<B>(&connection)
        .plugin(
            alibi::plugins::ScimPlugin::new().connections(super::scim_group_read::connections()),
        )
        .build()
        .await?;
    let response = call(&auth, request("/scim/v2/Schemas", None, ""), 200).await;
    assert_eq!(
        response.headers.get("content-type").map(String::as_str),
        Some("application/scim+json")
    );
    let document = body(&response);
    assert_eq!(
        document["schemas"],
        json!(["urn:ietf:params:scim:api:messages:2.0:ListResponse"])
    );
    assert_eq!(document["totalResults"], 3);
    assert_eq!(document["itemsPerPage"], 3);
    assert_eq!(document["startIndex"], 1);
    let resources = document["Resources"].as_array().unwrap();
    assert_eq!(resources.len(), 3);
    for (schema, id, names) in [
        (
            &resources[0],
            "urn:ietf:params:scim:schemas:core:2.0:User",
            vec![
                "userName",
                "displayName",
                "active",
                "name",
                "emails",
                "title",
                "userType",
                "preferredLanguage",
                "locale",
                "timezone",
                "phoneNumbers",
                "addresses",
                "roles",
                "entitlements",
            ],
        ),
        (
            &resources[1],
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
            vec![
                "employeeNumber",
                "costCenter",
                "organization",
                "division",
                "department",
                "manager",
            ],
        ),
        (
            &resources[2],
            "urn:ietf:params:scim:schemas:core:2.0:Group",
            vec!["displayName", "members"],
        ),
    ] {
        assert_eq!(schema["id"], id);
        assert_eq!(
            schema["schemas"],
            json!(["urn:ietf:params:scim:schemas:core:2.0:Schema"])
        );
        assert_eq!(
            schema["meta"],
            json!({"resourceType":"Schema","location":format!("{ORIGIN}/api/auth/scim/v2/Schemas/{id}")})
        );
        assert_eq!(
            schema["attributes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|attribute| attribute["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            names
        );
    }
    assert_eq!(resources[0]["attributes"][0]["required"], true);
    assert_eq!(resources[0]["attributes"][0]["uniqueness"], "server");
    let manager = &resources[1]["attributes"][5];
    assert_eq!(manager["type"], "complex");
    assert_eq!(
        manager["subAttributes"][1]["referenceTypes"],
        json!(["User"])
    );
    assert_eq!(manager["subAttributes"][2]["mutability"], "readOnly");
    let members = &resources[2]["attributes"][1];
    assert_eq!(members["multiValued"], true);
    assert_eq!(members["subAttributes"][0]["required"], true);
    assert_eq!(members["subAttributes"][0]["mutability"], "immutable");
    assert_eq!(
        members["subAttributes"][3]["canonicalValues"],
        json!(["User"])
    );
    let output = auth
        .dispatch_endpoint(
            alibi::plugins::ScimPlugin::schemas_endpoint(),
            EndpointOptions::default(),
        )
        .await?;
    assert_eq!(
        output.value(),
        &alibi::utils::json::parse_value(&document.to_string())?
    );
    Ok(())
}

async fn scim_schema_lookup_decodes_ids_and_preserves_exact_errors<B: Backend>(
    db: Db,
) -> TestResult {
    let (connection, _) = db.migrated::<B>(SECRET).await?;
    let auth = builder::<B>(&connection)
        .plugin(
            alibi::plugins::ScimPlugin::new().connections(super::scim_group_read::connections()),
        )
        .build()
        .await?;
    let endpoint = |id: &str| alibi::plugins::ScimPlugin::schema_endpoint(id);
    for (id, name, count) in [
        ("urn:ietf:params:scim:schemas:core:2.0:User", "User", 14),
        (
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
            "EnterpriseUser",
            6,
        ),
        ("urn:ietf:params:scim:schemas:core:2.0:Group", "Group", 2),
    ] {
        for parameter in [id.to_owned(), id.replace(':', "%3A")] {
            let response = call(
                &auth,
                request(&format!("/scim/v2/Schemas/{parameter}"), None, ""),
                200,
            )
            .await;
            assert_eq!(
                response.headers.get("content-type").map(String::as_str),
                Some("application/scim+json")
            );
            let schema = body(&response);
            assert_eq!(schema["id"], id);
            assert_eq!(schema["name"], name);
            assert_eq!(
                schema["schemas"],
                json!(["urn:ietf:params:scim:schemas:core:2.0:Schema"])
            );
            assert_eq!(schema["attributes"].as_array().unwrap().len(), count);
            assert_eq!(
                schema["meta"],
                json!({"resourceType":"Schema","location":format!("{ORIGIN}/api/auth/scim/v2/Schemas/{id}")})
            );
            let direct = auth
                .dispatch_endpoint(endpoint(&parameter)?, EndpointOptions::default())
                .await?;
            assert_eq!(
                direct.value(),
                &alibi::utils::json::parse_value(&schema.to_string())?
            );
        }
    }
    for id in [
        "Unknown",
        "urn:ietf:params:scim:schemas:core:2.0:user",
        "%ZZ",
        "%2575rn:ietf:params:scim:schemas:core:2.0:User",
    ] {
        let expected = json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"404","detail":"Schema not found"});
        let response = call(
            &auth,
            request(&format!("/scim/v2/Schemas/{id}"), None, ""),
            404,
        )
        .await;
        assert_eq!(body(&response), expected);
        assert_eq!(
            response.headers.get("content-type").map(String::as_str),
            Some("application/scim+json")
        );
        let error = auth
            .dispatch_endpoint(endpoint(id)?, EndpointOptions::default())
            .await
            .unwrap_err();
        assert_eq!(error.error.status_code(), 404);
        assert_eq!(
            error.body.as_deref(),
            Some(&alibi::utils::json::parse_value(&expected.to_string())?)
        );
    }
    Ok(())
}

async fn scim_discovery_sdk_headers_preserve_logical_response_marker<B: Backend>(
    db: Db,
) -> TestResult {
    use alibi::plugins::ScimPlugin;
    let (connection, _) = db.migrated::<B>(SECRET).await?;
    let auth = builder::<B>(&connection)
        .plugin(ScimPlugin::new().connections(super::scim_group_read::connections()))
        .build()
        .await?;
    let schema = "urn:ietf:params:scim:schemas:core:2.0:User";
    for (endpoint, path) in [
        (
            ScimPlugin::service_provider_config_endpoint(),
            "/scim/v2/ServiceProviderConfig".to_owned(),
        ),
        (
            ScimPlugin::resource_types_endpoint(),
            "/scim/v2/ResourceTypes".to_owned(),
        ),
        (
            ScimPlugin::schemas_endpoint(),
            "/scim/v2/Schemas".to_owned(),
        ),
        (
            ScimPlugin::resource_type_endpoint("User")?,
            "/scim/v2/ResourceTypes/User".to_owned(),
        ),
        (
            ScimPlugin::schema_endpoint(schema)?,
            format!("/scim/v2/Schemas/{schema}"),
        ),
    ] {
        let output = auth
            .dispatch_endpoint(endpoint, EndpointOptions::default())
            .await?;
        assert!(
            output.headers().get("content-type").is_none(),
            "logical headers must not force the HTTP media type"
        );
        assert_eq!(
            output
                .headers()
                .get("x-better-auth-scim-response")
                .map(String::as_str),
            Some("1")
        );
        let wire = output.into_response()?;
        assert_eq!(
            wire.headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(
            wire.headers
                .get("x-better-auth-scim-response")
                .map(String::as_str),
            Some("1")
        );
        let http = call(&auth, request(&path, None, ""), 200).await;
        assert_eq!(
            http.headers.get("content-type").map(String::as_str),
            Some("application/scim+json")
        );
        assert!(!http.headers.contains_key("x-better-auth-scim-response"));
        assert_eq!(body(&http), body(&wire));
    }
    for endpoint in [
        ScimPlugin::schema_endpoint("unknown")?,
        ScimPlugin::resource_type_endpoint("unknown")?,
    ] {
        let error = auth
            .dispatch_endpoint(endpoint, EndpointOptions::default())
            .await
            .unwrap_err();
        assert_eq!(error.error.status_code(), 404);
        let mut response = alibi::endpoint::EndpointResponse::error(error.error);
        if let Some(body) = error.body {
            response = response.with_error_body(*body);
        }
        if let Some(headers) = error.headers {
            response.merge_headers(headers);
        }
        let wire = response.to_response()?;
        assert_eq!(
            wire.headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(
            wire.headers
                .get("x-better-auth-scim-response")
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(body(&wire)["status"], "404");
    }
    B::close(connection).await
}
