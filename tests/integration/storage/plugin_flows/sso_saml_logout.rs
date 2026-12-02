//! Logout starts from a real SAML login and retires its actual local session.
use super::saml_idp as idp;
use super::*;
use alibi::endpoint::{EndpointOptions, ServerEndpoint};
use alibi::plugins::{SsoConfig, SsoPlugin};
use alibi::{
    AuthVerification,
    store::{SessionStore, VerificationStore},
};
use base64::Engine as _;
use std::io::Read as _;
backend_tests!(
    sso_logout_uses_acs_session_index_and_retires_session,
    sso_logout_uses_nameid_and_session_index_after_refresh,
    sso_logout_falls_back_to_the_linked_nameid,
    sso_idp_logout_retires_only_the_refreshed_session_after_the_initial_expiry,
    sso_logout_response_retires_proof_and_rejects_external_relay,
    sso_idp_logout_matches_session_index_before_retiring_session,
    sso_logout_required_signature_preserves_proof_until_trusted_completion,
    sso_saml_rollover_accepts_later_trusted_certificate_for_login_and_logout,
    sso_idp_logout_requires_trusted_signature_before_session_retirement,
    sso_idp_logout_http_form_accepts_external_origin_and_retires_matching_session,
    sso_logout_redirect_ignores_optional_signature_and_retires_real_proof,
    sso_logout_optional_xml_signature_does_not_override_disabled_response_check,
    sso_idp_logout_optional_xml_signature_does_not_override_disabled_request_check,
    sso_logout_custom_sp_metadata_drives_request_issuer_and_nameid_format,
    sso_idp_logout_custom_sp_metadata_drives_response_issuer,
    sso_logout_idp_xml_uses_xml_service_and_trusted_signature,
    sso_idp_logout_xml_uses_xml_service_and_trusted_signature,
    sso_local_signout_api_retires_tracking_without_touching_other_sessions,
    sso_local_signout_http_retires_tracking_without_touching_other_sessions,
    sso_local_signout_disabled_slo_preserves_tracking
);
postgres_tests!(
    sso_logout_uses_nameid_and_session_index_after_refresh,
    sso_logout_falls_back_to_the_linked_nameid,
    sso_idp_logout_retires_only_the_refreshed_session_after_the_initial_expiry
);
async fn sso_logout_uses_acs_session_index_and_retires_session<B: Backend>(db: Db) -> TestResult {
    logout_flow::<B>(db, LogoutCase::Initiation).await
}
async fn sso_logout_uses_nameid_and_session_index_after_refresh<B: Backend>(db: Db) -> TestResult {
    logout_flow::<B>(db, LogoutCase::Refreshed).await
}
async fn sso_logout_falls_back_to_the_linked_nameid<B: Backend>(db: Db) -> TestResult {
    logout_flow::<B>(db, LogoutCase::MissingTracking).await
}
async fn sso_idp_logout_retires_only_the_refreshed_session_after_the_initial_expiry<B: Backend>(
    db: Db,
) -> TestResult {
    idp_logout_flow::<B>(db, IdpLogoutCase::Refreshed).await
}
async fn sso_logout_response_retires_proof_and_rejects_external_relay<B: Backend>(
    db: Db,
) -> TestResult {
    logout_flow::<B>(db, LogoutCase::Post).await
}
async fn sso_logout_required_signature_preserves_proof_until_trusted_completion<B: Backend>(
    db: Db,
) -> TestResult {
    logout_flow::<B>(db, LogoutCase::RequiredSignature).await
}
async fn sso_saml_rollover_accepts_later_trusted_certificate_for_login_and_logout<B: Backend>(
    db: Db,
) -> TestResult {
    logout_flow::<B>(db, LogoutCase::Rollover).await
}
async fn sso_logout_redirect_ignores_optional_signature_and_retires_real_proof<B: Backend>(
    db: Db,
) -> TestResult {
    logout_flow::<B>(db, LogoutCase::Redirect).await
}
async fn sso_logout_optional_xml_signature_does_not_override_disabled_response_check<B: Backend>(
    db: Db,
) -> TestResult {
    logout_flow::<B>(db, LogoutCase::OptionalSignature).await
}
async fn sso_logout_custom_sp_metadata_drives_request_issuer_and_nameid_format<B: Backend>(
    db: Db,
) -> TestResult {
    logout_flow::<B>(db, LogoutCase::CustomMetadata).await
}
async fn sso_logout_idp_xml_uses_xml_service_and_trusted_signature<B: Backend>(
    db: Db,
) -> TestResult {
    logout_flow::<B>(db, LogoutCase::IdpXml).await
}
async fn sso_local_signout_api_retires_tracking_without_touching_other_sessions<B: Backend>(
    db: Db,
) -> TestResult {
    logout_flow::<B>(db, LogoutCase::LocalApi).await
}
async fn sso_local_signout_http_retires_tracking_without_touching_other_sessions<B: Backend>(
    db: Db,
) -> TestResult {
    logout_flow::<B>(db, LogoutCase::LocalHttp).await
}
async fn sso_local_signout_disabled_slo_preserves_tracking<B: Backend>(db: Db) -> TestResult {
    logout_flow::<B>(db, LogoutCase::LocalDisabled).await
}
#[derive(Clone, Copy)]
enum LogoutCase {
    LocalApi,
    LocalHttp,
    LocalDisabled,
    Initiation,
    Refreshed,
    MissingTracking,
    Post,
    RequiredSignature,
    Rollover,
    Redirect,
    OptionalSignature,
    CustomMetadata,
    IdpXml,
}
async fn logout_flow<B: Backend>(db: Db, case: LogoutCase) -> TestResult {
    let complete = !matches!(
        case,
        LogoutCase::Initiation | LogoutCase::Refreshed | LogoutCase::MissingTracking
    );
    let signed = matches!(
        case,
        LogoutCase::RequiredSignature | LogoutCase::Rollover | LogoutCase::IdpXml
    );
    let rollover = matches!(case, LogoutCase::Rollover);
    let (connection, store) = db.migrated::<B>(SECRET).await?;
    let auth = super::auth_probe::fast_builder::<B>(&connection)
        .plugin(SsoPlugin::with_config(SsoConfig {
            saml_enable_single_logout: true,
            saml_want_logout_response_signed: signed,
            ..Default::default()
        }))
        .build()
        .await?;
    let owner = signup(&auth, "saml-logout-owner@example.test").await;
    let cert = include_str!("../../../compat/fixtures/salesforce-transport/leaf.pem");
    let certs = if rollover {
        json!([
            include_str!("../../../compat/fixtures/passkey-attestation/ca.pem"),
            cert
        ])
    } else {
        json!(cert)
    };
    let mut input = json!({"providerId":"logout-provider","issuer":"https://sp.example.test/entity","domain":"company.test","samlConfig":{"entryPoint":"https://idp.example.test/sso","cert":certs,"idpMetadata":{"entityID":"https://idp.example.test/entity","singleLogoutService":[{"Binding":"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect","Location":"https://idp.example.test/logout"}]},"wantAssertionsSigned":true}});
    if matches!(case, LogoutCase::CustomMetadata) {
        input["samlConfig"]["spMetadata"] = custom_sp_metadata("logout-provider");
    }
    if matches!(case, LogoutCase::IdpXml) {
        _ = input["samlConfig"].as_object_mut().unwrap().remove("cert");
        input["samlConfig"]["entryPoint"] = json!("https://unused.example.test/sso");
        input["samlConfig"]["idpMetadata"] = idp_xml_metadata(cert);
    }
    let created = Box::pin(auth.dispatch_endpoint(
        SsoPlugin::register_sso_provider_endpoint(&input)?,
        EndpointOptions {
            headers: Some([("cookie".into(), cookies(&owner))].into_iter().collect()),
            ..Default::default()
        },
    ))
    .await?
    .into_response()?;
    assert_eq!(created.status, 200);
    let started = Box::pin(auth.dispatch_endpoint(
        SsoPlugin::sign_in_sso_endpoint(
            &json!({"providerId":"logout-provider","callbackURL":format!("{ORIGIN}/complete")}),
        )?,
        EndpointOptions::default(),
    ))
    .await?
    .into_response()?;
    let email = "saml-logout-user@example.test";
    let name_id = if matches!(case, LogoutCase::Refreshed | LogoutCase::MissingTracking) {
        "opaque-directory-id"
    } else {
        email
    };
    let grant = idp::custom_grant(body(&started)["url"].as_str().unwrap(), email, |xml| {
        xml.replace(
            &format!(">{email}</saml:NameID>"),
            &format!(">{name_id}</saml:NameID>"),
        )
    })?;
    let completed = Box::pin(
        auth.dispatch_endpoint(
            ServerEndpoint::<Value>::new("sso", "acsEndpoint")
                .with_params(&json!({"providerId":"logout-provider"}))?
                .with_body(&grant)?,
            EndpointOptions::default(),
        ),
    )
    .await?
    .into_response()?;
    assert_eq!(completed.status, 302);
    assert_eq!(
        completed.headers.get("location").map(String::as_str),
        Some(format!("{ORIGIN}/complete").as_str())
    );
    let cookie = cookies(&completed);
    let session = call(&auth, request("/get-session", None, &cookie), 200).await;
    assert_eq!(body(&session)["user"]["email"], email);
    let session = body(&session)["session"].clone();
    let lookup = format!("saml-session-by-id:{}", session["id"].as_str().unwrap());
    let key = format!("saml-session:logout-provider:{name_id}");
    let stored = store
        .get_latest_verification_by_identifier(&key)
        .await?
        .ok_or("SAML session record missing")?;
    let value: Value = serde_json::from_str(stored.value())?;
    assert_eq!(value["sessionId"], session["id"]);
    assert_eq!(value["sessionToken"], session["token"]);
    assert_eq!(value["sessionIndex"], "session-index");
    assert_eq!(value["nameID"], name_id);
    assert_eq!(
        store
            .get_latest_verification_by_identifier(&lookup)
            .await?
            .unwrap()
            .value(),
        key
    );
    if matches!(case, LogoutCase::Refreshed) {
        let initial_expiry = chrono::Utc::now() + chrono::Duration::minutes(2);
        store
            .update_session_expiry(session["token"].as_str().unwrap(), initial_expiry)
            .await?;
        for identifier in [&key, &lookup] {
            _ = store
                .update_verification_by_identifier(
                    identifier,
                    alibi::UpdateVerification {
                        additional_fields: Default::default(),
                        expires_at: Some(initial_expiry),
                        ..Default::default()
                    },
                )
                .await?;
        }
        let refreshed = call(&auth, request("/get-session", None, &cookie), 200).await;
        let expires_at = chrono::DateTime::parse_from_rfc3339(
            body(&refreshed)["session"]["expiresAt"].as_str().unwrap(),
        )?;
        for identifier in [&key, &lookup] {
            let row = store
                .get_latest_verification_by_identifier(identifier)
                .await?
                .unwrap();
            assert_eq!(row.expires_at().timestamp_millis(), expires_at.timestamp_millis());
        }
    } else if matches!(case, LogoutCase::MissingTracking) {
        store.delete_verifications_by_identifier(&key).await?;
        store.delete_verifications_by_identifier(&lookup).await?;
    }
    if matches!(
        case,
        LogoutCase::LocalApi | LogoutCase::LocalHttp | LogoutCase::LocalDisabled
    ) {
        let disabled = if matches!(case, LogoutCase::LocalDisabled) {
            Some(
                super::auth_probe::fast_builder::<B>(&connection)
                    .plugin(SsoPlugin::new())
                    .build()
                    .await?,
            )
        } else {
            None
        };
        let signout_auth = disabled.as_ref().unwrap_or(&auth);
        let signed_out = if matches!(case, LogoutCase::LocalHttp) {
            call(
                signout_auth,
                request("/sign-out", Some(json!({})), &cookie),
                200,
            )
            .await
        } else {
            Box::pin(
                signout_auth.dispatch_endpoint(
                    ServerEndpoint::<Value>::new("session-management", "signOut")
                        .with_body(&json!({}))?,
                    EndpointOptions {
                        headers: Some([("cookie".into(), cookie.clone())].into_iter().collect()),
                        ..Default::default()
                    },
                ),
            )
            .await?
            .into_response()?
        };
        assert_eq!(signed_out.status, 200);
        assert_eq!(body(&signed_out), json!({"success":true}));
        let tracking = store.get_latest_verification_by_identifier(&key).await?;
        let reverse = store.get_latest_verification_by_identifier(&lookup).await?;
        if matches!(case, LogoutCase::LocalDisabled) {
            assert_eq!(tracking.unwrap().value(), stored.value());
            assert_eq!(reverse.unwrap().value(), key);
        } else {
            assert!(tracking.is_none());
            assert!(reverse.is_none());
        }
        let retired = call(&auth, request("/get-session", None, &cookie), 200).await;
        assert_eq!(body(&retired), Value::Null);
        let retained = call(&auth, request("/get-session", None, &cookies(&owner)), 200).await;
        assert_eq!(
            body(&retained)["user"]["email"],
            "saml-logout-owner@example.test"
        );
        return B::close(connection).await;
    }
    let before = chrono::Utc::now();
    let output = Box::pin(
        auth.dispatch_endpoint(
            ServerEndpoint::<Value>::new("sso", "initiateSLO")
                .with_params(&json!({"providerId":"logout-provider"}))?
                .with_body(&json!({"callbackURL":format!("{ORIGIN}/logged-out")}))?,
            EndpointOptions {
                headers: Some([("cookie".into(), cookie.clone())].into_iter().collect()),
                ..Default::default()
            },
        ),
    )
    .await?
    .into_response()?;
    let after = chrono::Utc::now();
    assert_eq!(output.status, 302);
    let url = url::Url::parse(output.headers.get("location").unwrap())?;
    assert_eq!(
        url.origin().ascii_serialization(),
        "https://idp.example.test"
    );
    assert_eq!(url.path(), "/logout");
    let query = url
        .query_pairs()
        .into_owned()
        .collect::<std::collections::HashMap<_, _>>();
    assert!(!query.contains_key("RelayState"));
    let bytes = base64::engine::general_purpose::STANDARD.decode(&query["SAMLRequest"])?;
    let mut xml = String::new();
    _ = flate2::read::DeflateDecoder::new(bytes.as_slice()).read_to_string(&mut xml)?;
    let doc = bergshamra::xml::uppsala::parse(&xml)?;
    let root = doc.document_element().unwrap();
    assert_eq!(doc.element(root).unwrap().name.local_name, "LogoutRequest");
    assert_eq!(
        doc.get_attribute(root, "Destination"),
        Some("https://idp.example.test/logout")
    );
    assert_eq!(doc.get_attribute(root, "Version"), Some("2.0"));
    let find = |name: &str| {
        doc.descendants(root)
            .into_iter()
            .find(|node| {
                doc.element(*node)
                    .is_some_and(|element| element.name.local_name == name)
            })
    };
    assert_eq!(
        find("NameID").and_then(|node| doc.element_text(node)),
        Some(name_id)
    );
    assert_eq!(
        find("SessionIndex").and_then(|node| doc.element_text(node)),
        (!matches!(case, LogoutCase::MissingTracking)).then_some("session-index")
    );
    assert_eq!(
        find("Issuer").and_then(|node| doc.element_text(node)),
        Some(if matches!(case, LogoutCase::CustomMetadata) {
            "https://sp.example.test/from-xml"
        } else {
            "https://sp.example.test/entity"
        })
    );
    assert_eq!(
        doc.get_attribute(find("NameID").unwrap(), "Format"),
        Some(if matches!(case, LogoutCase::CustomMetadata) {
            "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
        } else {
            "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
        })
    );
    let id = doc.get_attribute(root, "ID").unwrap();
    _ = uuid::Uuid::parse_str(id.strip_prefix('_').unwrap())?;
    let issue =
        chrono::DateTime::parse_from_rfc3339(doc.get_attribute(root, "IssueInstant").unwrap())?;
    assert!(
        issue.timestamp_millis() >= before.timestamp_millis()
            && issue.timestamp_millis() <= after.timestamp_millis()
    );
    let proof = store
        .get_latest_verification_by_identifier(&format!("saml-logout-request:{id}"))
        .await?
        .ok_or("Logout proof missing")?;
    assert_eq!(proof.value(), "logout-provider");
    assert!(
        proof.expires_at().timestamp_millis() >= before.timestamp_millis() + 300000
            && proof.expires_at().timestamp_millis() <= after.timestamp_millis() + 300000
    );
    assert!(
        store
            .get_latest_verification_by_identifier(&key)
            .await?
            .is_none()
    );
    assert!(
        store
            .get_latest_verification_by_identifier(&lookup)
            .await?
            .is_none()
    );
    let retired = call(&auth, request("/get-session", None, &cookie), 200).await;
    assert!(body(&retired).is_null());
    assert!(
        output
            .headers
            .get_all("set-cookie")
            .any(|cookie| cookie.starts_with("better-auth.session_token=")
                && cookie.contains("Max-Age=0"))
    );
    if complete {
        let response_xml = format!(
            r#"<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_idp-logout-response" Version="2.0" IssueInstant="{}" InResponseTo="{id}"><saml:Issuer>https://idp.example.test/entity</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:LogoutResponse>"#,
            chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        );
        let mut response = base64::engine::general_purpose::STANDARD.encode(&response_xml);
        if signed {
            for rejected_response in [response.clone(), idp::signed_logout(&response_xml, true)?] {
                let rejected = Box::pin(
                    auth.dispatch_endpoint(
                        ServerEndpoint::<Value>::new("sso", "sloEndpoint")
                            .with_params(&json!({"providerId":"logout-provider"}))?
                            .with_body(&json!({"SAMLResponse":rejected_response}))?,
                        EndpointOptions {
                            method: Some(HttpMethod::Post),
                            ..Default::default()
                        },
                    ),
                )
                .await
                .unwrap_err();
                assert_eq!(rejected.error.status_code(), 400);
                let retained = store
                    .get_latest_verification_by_identifier(&format!("saml-logout-request:{id}"))
                    .await?
                    .ok_or("Rejected signature consumed logout proof")?;
                assert_eq!(retained.value(), proof.value());
                assert_eq!(retained.expires_at(), proof.expires_at());
            }
            response = idp::signed_logout(&response_xml, false)?;
            use std::io::Write as _;
            let mut compressor =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            compressor.write_all(&base64::engine::general_purpose::STANDARD.decode(&response)?)?;
            let encoded = base64::engine::general_purpose::STANDARD.encode(compressor.finish()?);
            let mut callback =
                AuthRequest::new(HttpMethod::Get, "/sso/saml2/sp/slo/logout-provider");
            callback.set_query_pairs([
                ("SAMLResponse", encoded.as_str()),
                (
                    "SigAlg",
                    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
                ),
                ("Signature", "AA=="),
            ]);
            let rejected = call(&auth, callback, 400).await;
            assert_eq!(body(&rejected)["code"], "INVALID_LOGOUT_RESPONSE");
            let retained = store
                .get_latest_verification_by_identifier(&format!("saml-logout-request:{id}"))
                .await?
                .ok_or("Required Redirect signature consumed proof")?;
            assert_eq!(retained.value(), proof.value());
            assert_eq!(retained.expires_at(), proof.expires_at());
        }
        if matches!(case, LogoutCase::OptionalSignature) {
            response = idp::signed_logout(&response_xml, true)?;
        }
        if matches!(case, LogoutCase::Redirect) {
            use std::io::Write as _;
            let mut compressor =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            compressor.write_all(response_xml.as_bytes())?;
            let response = base64::engine::general_purpose::STANDARD.encode(compressor.finish()?);
            let query = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("SAMLResponse", response.as_str()),
                    ("RelayState", "https://attacker.example/steal"),
                    (
                        "SigAlg",
                        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
                    ),
                    ("Signature", "AA=="),
                ])
                .finish();
            let mut callback =
                AuthRequest::new(HttpMethod::Get, "/sso/saml2/sp/slo/logout-provider");
            callback.set_query_pairs(url::form_urlencoded::parse(query.as_bytes()).into_owned());
            _ = callback
                .headers
                .insert("origin".into(), "https://idp.example.test".into());
            let completed = call(&auth, callback.clone(), 302).await;
            assert_eq!(
                completed.headers.get("location").map(String::as_str),
                Some(ORIGIN)
            );
            assert!(
                store
                    .get_latest_verification_by_identifier(&format!("saml-logout-request:{id}"))
                    .await?
                    .is_none()
            );
            _ = call(&auth, callback, 302).await;
            return B::close(connection).await;
        }
        let endpoint = ServerEndpoint::<Value>::new("sso", "sloEndpoint")
            .with_params(&json!({"providerId":"logout-provider"}))?
            .with_body(
                &json!({"SAMLResponse":response,"RelayState":"https://attacker.example/steal"}),
            )?;
        let completed = Box::pin(auth.dispatch_endpoint(
            endpoint.clone(),
            EndpointOptions {
                method: Some(HttpMethod::Post),
                ..Default::default()
            },
        ))
        .await?
        .into_response()?;
        assert_eq!(completed.status, 302);
        assert_eq!(
            completed.headers.get("location").map(String::as_str),
            Some(ORIGIN)
        );
        assert!(
            store
                .get_latest_verification_by_identifier(&format!("saml-logout-request:{id}"))
                .await?
                .is_none()
        );
        let repeated = Box::pin(auth.dispatch_endpoint(
            endpoint,
            EndpointOptions {
                method: Some(HttpMethod::Post),
                ..Default::default()
            },
        ))
        .await?
        .into_response()?;
        assert_eq!(repeated.status, 302);
    }
    B::close(connection).await
}

async fn sso_idp_logout_matches_session_index_before_retiring_session<B: Backend>(
    db: Db,
) -> TestResult {
    idp_logout_flow::<B>(db, IdpLogoutCase::Unsigned).await
}
async fn sso_idp_logout_requires_trusted_signature_before_session_retirement<B: Backend>(
    db: Db,
) -> TestResult {
    idp_logout_flow::<B>(db, IdpLogoutCase::RequiredSignature).await
}
async fn sso_idp_logout_http_form_accepts_external_origin_and_retires_matching_session<
    B: Backend,
>(
    db: Db,
) -> TestResult {
    idp_logout_flow::<B>(db, IdpLogoutCase::Http).await
}
async fn sso_idp_logout_optional_xml_signature_does_not_override_disabled_request_check<
    B: Backend,
>(
    db: Db,
) -> TestResult {
    idp_logout_flow::<B>(db, IdpLogoutCase::OptionalSignature).await
}
async fn sso_idp_logout_custom_sp_metadata_drives_response_issuer<B: Backend>(
    db: Db,
) -> TestResult {
    idp_logout_flow::<B>(db, IdpLogoutCase::CustomMetadata).await
}
async fn sso_idp_logout_xml_uses_xml_service_and_trusted_signature<B: Backend>(
    db: Db,
) -> TestResult {
    idp_logout_flow::<B>(db, IdpLogoutCase::IdpXml).await
}
#[derive(Clone, Copy)]
enum IdpLogoutCase {
    Unsigned,
    Refreshed,
    RequiredSignature,
    Http,
    OptionalSignature,
    CustomMetadata,
    IdpXml,
}
async fn idp_logout_flow<B: Backend>(db: Db, case: IdpLogoutCase) -> TestResult {
    let signed = matches!(
        case,
        IdpLogoutCase::RequiredSignature | IdpLogoutCase::IdpXml
    );
    let http = matches!(
        case,
        IdpLogoutCase::Http
            | IdpLogoutCase::OptionalSignature
            | IdpLogoutCase::CustomMetadata
            | IdpLogoutCase::IdpXml
    );
    let (connection, store) = db.migrated::<B>(SECRET).await?;
    let auth = super::auth_probe::fast_builder::<B>(&connection)
        .plugin(SsoPlugin::with_config(SsoConfig {
            saml_enable_single_logout: true,
            saml_want_logout_request_signed: signed,
            ..Default::default()
        }))
        .build()
        .await?;
    let owner = signup(&auth, "idp-logout-owner@example.test").await;
    let cert = include_str!("../../../compat/fixtures/salesforce-transport/leaf.pem");
    let mut input = json!({"providerId":"idp-logout-provider","issuer":"https://sp.example.test/entity","domain":"company.test","samlConfig":{"entryPoint":"https://idp.example.test/sso","cert":cert,"idpMetadata":{"entityID":"https://idp.example.test/entity","singleLogoutService":[{"Binding":"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST","Location":"https://idp.example.test/logout-post"}]},"wantAssertionsSigned":true}});
    if matches!(case, IdpLogoutCase::CustomMetadata) {
        input["samlConfig"]["spMetadata"] = custom_sp_metadata("idp-logout-provider");
    }
    if matches!(case, IdpLogoutCase::IdpXml) {
        _ = input["samlConfig"].as_object_mut().unwrap().remove("cert");
        input["samlConfig"]["entryPoint"] = json!("https://unused.example.test/sso");
        input["samlConfig"]["idpMetadata"] = idp_xml_metadata(cert);
    }
    let created = Box::pin(auth.dispatch_endpoint(
        SsoPlugin::register_sso_provider_endpoint(&input)?,
        EndpointOptions {
            headers: Some([("cookie".into(), cookies(&owner))].into_iter().collect()),
            ..Default::default()
        },
    ))
    .await?
    .into_response()?;
    assert_eq!(created.status, 200);
    for matching in [true, false] {
        let email = if matching {
            "matched-logout@example.test"
        } else {
            "mismatched-logout@example.test"
        };
        let started=Box::pin(auth.dispatch_endpoint(SsoPlugin::sign_in_sso_endpoint(&json!({"providerId":"idp-logout-provider","callbackURL":format!("{ORIGIN}/complete")}))?,EndpointOptions::default())).await?.into_response()?;
        let grant = idp::grant(body(&started)["url"].as_str().unwrap(), email, false)?;
        let completed = Box::pin(
            auth.dispatch_endpoint(
                ServerEndpoint::<Value>::new("sso", "acsEndpoint")
                    .with_params(&json!({"providerId":"idp-logout-provider"}))?
                    .with_body(&grant)?,
                EndpointOptions::default(),
            ),
        )
        .await?
        .into_response()?;
        assert_eq!(completed.status, 302);
        let cookie = cookies(&completed);
        let session =
            body(&call(&auth, request("/get-session", None, &cookie), 200).await)["session"]
                .clone();
        if matching && matches!(case, IdpLogoutCase::Refreshed) {
            let session_id = session["id"].as_str().unwrap();
            let key = format!("saml-session:idp-logout-provider:{email}");
            let lookup = format!("saml-session-by-id:{session_id}");
            let now = chrono::Utc::now();
            let initial_expiry = now + chrono::Duration::minutes(2);
            store
                .update_session_expiry(session["token"].as_str().unwrap(), initial_expiry)
                .await?;
            for identifier in [&key, &lookup] {
                _ = store
                    .update_verification_by_identifier(
                        identifier,
                        alibi::UpdateVerification {
                            additional_fields: Default::default(),
                            expires_at: Some(initial_expiry),
                            ..Default::default()
                        },
                    )
                    .await?;
            }
            // Put more than one page of newer sessions ahead of the one being refreshed.
            let mut siblings = Vec::new();
            for index in 0..101 {
                let record = store
                    .create_verification_record(
                        alibi::verification::VerificationCreation {
                            additional_fields: Default::default(),
                            id: None,
                            identifier: key.clone(),
                            value: json!({"sessionId":format!("newer-{index}"),"nameID":email})
                                .to_string(),
                            expires_at: initial_expiry,
                            created_at: now + chrono::Duration::seconds(1),
                            updated_at: now,
                        },
                        alibi::verification::VerificationPublication {
                            store_in_database: true,
                            secondary_storage: None,
                            cache_key: String::new(),
                        },
                    )
                    .await?
                    .unwrap();
                siblings.push(record.id().unwrap().to_owned());
            }
            let _ = call(&auth, request("/get-session", None, &cookie), 200).await;
            let rows = store.list_verifications_by_identifier(&key, 102, 0).await?;
            assert_eq!(rows.len(), 102);
            for row in &rows {
                if siblings.iter().any(|id| id == row.id().as_ref()) {
                    assert_eq!(
                        row.expires_at().timestamp_millis(),
                        initial_expiry.timestamp_millis()
                    );
                } else {
                    assert!(row.expires_at() > initial_expiry);
                }
            }
            // Reproduce the expiry sweep at the original deadline without waiting.
            _ = db.execute(
                "DELETE FROM \"verification\" WHERE \"expiresAt\" <= (SELECT \"expiresAt\" FROM \"verification\" WHERE \"id\" = $1)",
                &[&siblings[0]],
            ).await?;
            let retained = store
                .get_latest_verification_by_identifier(&key)
                .await?
                .unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(retained.value())?["sessionId"],
                session_id
            );
        }
        let request_id = if matching {
            "_idp-matching-request"
        } else {
            "_idp-mismatched-request"
        };
        let index = if matching {
            "session-index"
        } else {
            "another-session"
        };
        let xml = format!(
            r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{request_id}" Version="2.0" IssueInstant="{}"><saml:Issuer>https://idp.example.test/entity</saml:Issuer><saml:NameID>{email}</saml:NameID><samlp:SessionIndex>{index}</samlp:SessionIndex></samlp:LogoutRequest>"#,
            chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        );
        let mut encoded = base64::engine::general_purpose::STANDARD.encode(&xml);
        if signed {
            let key = format!("saml-session:idp-logout-provider:{email}");
            let tracking = store
                .get_latest_verification_by_identifier(&key)
                .await?
                .ok_or("Missing real SAML session")?;
            for rejected_data in [encoded.clone(), idp::signed_logout(&xml, true)?] {
                let rejected = Box::pin(
                    auth.dispatch_endpoint(
                        ServerEndpoint::<Value>::new("sso", "sloEndpoint")
                            .with_params(&json!({"providerId":"idp-logout-provider"}))?
                            .with_body(&json!({"SAMLRequest":rejected_data}))?,
                        EndpointOptions {
                            method: Some(HttpMethod::Post),
                            ..Default::default()
                        },
                    ),
                )
                .await
                .unwrap_err();
                assert_eq!(rejected.error.status_code(), 400);
                let retained = store
                    .get_latest_verification_by_identifier(&key)
                    .await?
                    .ok_or("Rejected signature retired SAML tracking")?;
                assert_eq!(retained.value(), tracking.value());
                assert_eq!(retained.expires_at(), tracking.expires_at());
                assert_eq!(
                    body(&call(&auth, request("/get-session", None, &cookie), 200).await)["session"]
                        ["id"],
                    session["id"]
                );
            }
            encoded = idp::signed_logout(&xml, false)?;
        }
        if matches!(case, IdpLogoutCase::OptionalSignature) {
            encoded = idp::signed_logout(&xml, true)?;
        }
        let output = if http {
            let mut incoming =
                AuthRequest::new(HttpMethod::Post, "/sso/saml2/sp/slo/idp-logout-provider");
            incoming.headers.extend([
                ("origin".into(), "https://idp.example.test".into()),
                (
                    "content-type".into(),
                    "application/x-www-form-urlencoded".into(),
                ),
            ]);
            incoming.body = Some(
                url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("SAMLRequest", &encoded)
                    .append_pair("RelayState", "opaque-relay")
                    .finish()
                    .into_bytes(),
            );
            Box::pin(auth.handle_request(incoming)).await?
        } else {
            let endpoint = ServerEndpoint::<Value>::new("sso", "sloEndpoint")
                .with_params(&json!({"providerId":"idp-logout-provider"}))?
                .with_body(&json!({"SAMLRequest":encoded,"RelayState":"opaque-relay"}))?;
            Box::pin(auth.dispatch_endpoint(
                endpoint,
                EndpointOptions {
                    method: Some(HttpMethod::Post),
                    ..Default::default()
                },
            ))
            .await?
            .into_response()?
        };
        assert_eq!(output.status, 200);
        assert_eq!(
            output.headers.get("content-type").map(String::as_str),
            Some("text/html")
        );
        let html = std::str::from_utf8(&output.body)?;
        assert!(html.contains("action=\"https://idp.example.test/logout-post\""));
        assert!(html.contains("name=\"RelayState\" value=\"opaque-relay\""));
        let encoded = html
            .split("name=\"SAMLResponse\" value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let xml = String::from_utf8(base64::engine::general_purpose::STANDARD.decode(encoded)?)?;
        let doc = bergshamra::xml::uppsala::parse(&xml)?;
        let root = doc.document_element().unwrap();
        assert_eq!(doc.get_attribute(root, "InResponseTo"), Some(request_id));
        let issuer = doc
            .children(root)
            .into_iter()
            .find(|node| {
                doc.element(*node).is_some_and(|element| {
                    element
                        .name
                        .matches(Some("urn:oasis:names:tc:SAML:2.0:assertion"), "Issuer")
                })
            })
            .unwrap();
        assert_eq!(
            doc.text_content_deep(issuer),
            if matches!(case, IdpLogoutCase::CustomMetadata) {
                "https://sp.example.test/from-xml"
            } else {
                "https://sp.example.test/entity"
            }
        );
        assert_eq!(
            doc.get_attribute(root, "Destination"),
            Some("https://idp.example.test/logout-post")
        );
        let current = call(&auth, request("/get-session", None, &cookie), 200).await;
        assert_eq!(body(&current).is_null(), matching);
        assert!(
            store
                .get_latest_verification_by_identifier(&format!(
                    "saml-session:idp-logout-provider:{email}"
                ))
                .await?
                .is_none()
        );
        assert_eq!(
            store
                .get_latest_verification_by_identifier(&format!(
                    "saml-session-by-id:{}",
                    session["id"].as_str().unwrap()
                ))
                .await?
                .is_none(),
            matching
        );
    }
    B::close(connection).await
}

fn custom_sp_metadata(provider: &str) -> Value {
    json!({"entityID":"https://sp.example.test/unused", "metadata":format!(r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.test/from-xml"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAssertionsSigned="true" AuthnRequestsSigned="false"><md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat><md:AssertionConsumerService index="0" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{ORIGIN}/api/auth/sso/saml2/sp/acs/{provider}"/></md:SPSSODescriptor></md:EntityDescriptor>"#)})
}

fn idp_xml_metadata(cert: &str) -> Value {
    let certificate = cert
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>();
    json!({"entityID":"https://unused.example.test/entity","metadata":format!(r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.test/entity"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAuthnRequestsSigned="false"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{certificate}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/logout"/><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.test/logout-post"/></md:IDPSSODescriptor></md:EntityDescriptor>"#)})
}
