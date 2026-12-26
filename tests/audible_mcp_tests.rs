use audible_mcp::auth::{
    AuthData, Authenticator, build_client_id, build_oauth_session, extract_authorization_code,
    resolve_auth_config, save_profile_to_config,
};
use audible_mcp::client::{AudibleClient, CatalogQuery, LibraryQuery, format_book, ms_to_hms};
use audible_mcp::crypto::{
    decrypt_auth_json, encrypt_auth_json, load_rsa_private_key, sign_request_at,
};
use audible_mcp::locale::Locale;
use audible_mcp::server::AudibleMcpServer;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, ReadResourceRequestParams};
use rsa::RsaPrivateKey;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::pkcs1v15::VerifyingKey;
use rsa::signature::Verifier;
use serde_json::{Value, json};
use sha2::Sha256;
use wiremock::matchers::{header_exists, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn generate_test_rsa_pem() -> (RsaPrivateKey, String) {
    let mut rng = rand::thread_rng();
    let key = RsaPrivateKey::new(&mut rng, 1024).expect("generate test RSA key");
    let pem = key
        .to_pkcs1_pem(rsa::pkcs8::LineEnding::LF)
        .expect("encode PKCS1 PEM")
        .to_string();
    (key, pem)
}

fn make_test_authenticator(pem: &str) -> Authenticator {
    let data = AuthData {
        adp_token: "test-adp-token-123".into(),
        device_private_key: pem.into(),
        access_token: Some("test-access-token".into()),
        refresh_token: Some("test-refresh-token".into()),
        expires: Some(9_999_999_999.0),
        website_cookies: Default::default(),
        store_authentication_cookie: None,
        device_info: None,
        customer_info: None,
        locale_code: Some("us".into()),
        with_username: false,
        activation_bytes: None,
    };
    Authenticator::from_auth_data(data, Some("us")).expect("valid authenticator")
}

#[test]
fn test_adp_rsa_sha256_signing_and_verification() {
    let (key, pem) = generate_test_rsa_pem();
    let loaded = load_rsa_private_key(&pem).expect("load PKCS1 PEM");
    let headers = sign_request_at(
        "GET",
        "/1.0/library?num_results=50",
        "",
        "adp-tok-xyz",
        &loaded,
        "2026-12-27T03:00:00Z",
    )
    .expect("sign request");

    assert_eq!(headers.x_adp_token, "adp-tok-xyz");
    assert_eq!(headers.x_adp_alg, "SHA256withRSA:1.0");
    let (sig_b64, ts) = headers
        .x_adp_signature
        .split_once(':')
        .expect("sig:timestamp format");
    assert_eq!(ts, "2026-12-27T03:00:00Z");

    let sig_bytes = B64.decode(sig_b64).expect("valid base64 signature");
    let sig = rsa::pkcs1v15::Signature::try_from(sig_bytes.as_slice()).expect("valid RSA sig");
    let verifying_key = VerifyingKey::<Sha256>::new(key.to_public_key());
    let expected_payload = "GET\n/1.0/library?num_results=50\n2026-12-27T03:00:00Z\n\nadp-tok-xyz";
    verifying_key
        .verify(expected_payload.as_bytes(), &sig)
        .expect("RSA-SHA256 signature must verify");
}

#[test]
fn test_encrypted_auth_json_roundtrip_and_wrong_password() {
    let plaintext = r#"{"adp_token":"abc","device_private_key":"key","locale_code":"us"}"#;
    let env = encrypt_auth_json(plaintext, "super-secret-pass").expect("encrypt");
    assert!(!env.salt.is_empty());
    assert!(!env.iv.is_empty());
    assert!(!env.ciphertext.is_empty());

    let decrypted = decrypt_auth_json(&env, "super-secret-pass").expect("decrypt");
    assert_eq!(decrypted, plaintext);

    let err = decrypt_auth_json(&env, "wrong-password").unwrap_err();
    assert!(
        err.to_string().contains("Failed to decrypt"),
        "unexpected error: {err}"
    );
}

#[test]
fn test_auth_file_save_and_load_encrypted_and_plain() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_, pem) = generate_test_rsa_pem();
    let auth = make_test_authenticator(&pem);

    let plain_path = dir.path().join("plain.json");
    auth.save_to_file(&plain_path, None).expect("save plain");
    let loaded_plain = Authenticator::from_file(&plain_path, None, None).expect("load plain");
    assert_eq!(loaded_plain.data.adp_token, "test-adp-token-123");
    assert_eq!(loaded_plain.locale.country_code, "us");

    let enc_path = dir.path().join("enc.json");
    auth.save_to_file(&enc_path, Some("my-pass"))
        .expect("save encrypted");
    assert!(Authenticator::from_file(&enc_path, None, None).is_err());
    let loaded_enc =
        Authenticator::from_file(&enc_path, Some("my-pass"), None).expect("load encrypted");
    assert_eq!(loaded_enc.data.adp_token, "test-adp-token-123");
}

#[test]
fn test_config_toml_profile_save_and_resolve() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_, pem) = generate_test_rsa_pem();
    let auth = make_test_authenticator(&pem);
    let auth_path = dir.path().join("work.json");
    auth.save_to_file(&auth_path, None).expect("save auth");

    let cfg_path = save_profile_to_config(dir.path(), "work", &auth_path, "uk", true)
        .expect("save config.toml");
    assert!(cfg_path.is_file());

    // Use AUDIBLE_CONFIG_DIR to test resolution without touching real ~/.audible
    unsafe {
        std::env::set_var("AUDIBLE_CONFIG_DIR", dir.path());
        std::env::remove_var("AUDIBLE_AUTH_FILE");
        std::env::remove_var("AUDIBLE_PROFILE");
        std::env::remove_var("AUDIBLE_LOCALE");
    }
    let resolved = resolve_auth_config(None).expect("resolve primary profile");
    assert_eq!(resolved.profile.as_deref(), Some("work"));
    assert_eq!(resolved.locale.as_deref(), Some("uk"));
    assert_eq!(resolved.auth_file, auth_path);
}

#[test]
fn test_oauth_pkce_session_and_code_extraction() {
    let locale = Locale::from_country_code("us").unwrap();
    let session = build_oauth_session(
        locale,
        Some("1234567890ABCDEF1234567890ABCDEF".into()),
        false,
    )
    .expect("build oauth session");
    assert!(
        session
            .oauth_url
            .starts_with("https://www.amazon.com/ap/signin?")
    );
    assert!(
        session
            .oauth_url
            .contains("openid.oa2.code_challenge_method=S256")
    );
    assert!(session.oauth_url.contains("amzn_audible_ios_us"));

    let redirect = "https://www.amazon.com/ap/maplanding?openid.oa2.authorization_code=AN_AUTH_CODE_12345&foo=bar";
    let code = extract_authorization_code(redirect).expect("extract code");
    assert_eq!(code, "AN_AUTH_CODE_12345");

    let cid = build_client_id("ABC");
    assert!(!cid.is_empty());
}

#[test]
fn test_format_book_and_ms_to_hms() {
    assert_eq!(ms_to_hms(Some(3_661_000)), Some("1:01:01".into()));
    assert_eq!(ms_to_hms(Some(125_000)), Some("02:05".into()));
    assert_eq!(ms_to_hms(None), None);

    let raw = json!({
        "asin": "B001",
        "title": "Project Hail Mary",
        "authors": [{"name": "Andy Weir"}],
        "narrators": [{"name": "Ray Porter"}],
        "runtime_length_min": 970,
        "is_finished": true,
        "percent_complete": 100.0,
        "rating": {"overall_distribution": {"display_average_rating": 4.9, "num_ratings": 120000}},
        "category_ladders": [{"ladder": [{"name": "Sci-Fi"}]}]
    });
    let pos =
        json!({"position_ms": 3_661_000, "last_updated": "2026-05-01T12:00:00Z", "status": "Sync"});
    let formatted = format_book(&raw, false, Some(&pos));
    assert_eq!(formatted["asin"], "B001");
    assert_eq!(formatted["authors"], json!(["Andy Weir"]));
    assert_eq!(formatted["rating"], 4.9);
    assert_eq!(formatted["last_position"]["position_hms"], "1:01:01");
}

#[tokio::test]
async fn test_audible_client_http_endpoints_with_wiremock() {
    let mock_server = MockServer::start().await;
    let (_, pem) = generate_test_rsa_pem();
    let auth = make_test_authenticator(&pem);
    let client = AudibleClient::from_authenticator(auth, None)
        .expect("client")
        .with_base_urls(mock_server.uri(), format!("{}/sidecar", mock_server.uri()));

    // Mock library endpoint
    Mock::given(method("GET"))
        .and(path("/1.0/library"))
        .and(header_exists("x-adp-token"))
        .and(header_exists("x-adp-signature"))
        .and(header_exists("x-adp-alg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [
                {
                    "asin": "B001",
                    "title": "Project Hail Mary",
                    "authors": [{"name": "Andy Weir"}],
                    "narrators": [{"name": "Ray Porter"}],
                    "is_finished": true,
                    "percent_complete": 100.0,
                    "purchase_date": "2025-01-10T10:00:00Z"
                },
                {
                    "asin": "B002",
                    "title": "Dune",
                    "authors": [{"name": "Frank Herbert"}],
                    "narrators": [{"name": "Scott Brick"}],
                    "series": [{"title": "Dune Chronicles", "sequence": "1"}],
                    "is_finished": false,
                    "percent_complete": 42.5,
                    "purchase_date": "2026-02-01T12:00:00Z"
                }
            ]
        })))
        .mount(&mock_server)
        .await;

    // Mock last positions endpoint
    Mock::given(method("GET"))
        .and(path("/1.0/annotations/lastpositions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "asin_last_position_heard_annots": [
                {
                    "asin": "B002",
                    "last_position_heard": {
                        "position_ms": 12_345_000,
                        "last_updated": "2026-12-26T18:00:00Z",
                        "status": "Sync"
                    }
                }
            ]
        })))
        .mount(&mock_server)
        .await;

    // Mock listening stats endpoint
    Mock::given(method("GET"))
        .and(path("/1.0/stats/aggregates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_listening_stats": {"total_listening_time_ms": 98_765_000}
        })))
        .mount(&mock_server)
        .await;

    // Mock catalog search endpoint
    Mock::given(method("GET"))
        .and(path("/1.0/catalog/products"))
        .and(query_param("keywords", "sanderson"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_results": 1,
            "products": [{"asin": "B999", "title": "The Way of Kings", "authors": [{"name": "Brandon Sanderson"}]}]
        })))
        .mount(&mock_server)
        .await;

    // Mock sidecar annotations endpoint
    Mock::given(method("GET"))
        .and(path("/sidecar"))
        .and(query_param("key", "B002"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "payload": {
                "records": [
                    {
                        "type": "audible.bookmark",
                        "startPosition": "60000",
                        "text": "Fear is the mind-killer."
                    }
                ],
                "lastPositionHeard": {"position": "12345000", "status": "Sync"}
            }
        })))
        .mount(&mock_server)
        .await;

    // 1. Library filtering
    let lib = client
        .get_library(&LibraryQuery {
            status: Some("in_progress".into()),
            ..Default::default()
        })
        .await
        .expect("get_library");
    assert_eq!(lib["total_library"], 2);
    assert_eq!(lib["total_matching"], 1);
    assert_eq!(lib["items"][0]["asin"], "B002");

    // 2. Listening history merges last positions and sorts most recent first
    let history = client
        .get_listening_history("listened", 10)
        .await
        .expect("get_listening_history");
    assert_eq!(history["items"][0]["asin"], "B002");
    assert_eq!(
        history["items"][0]["last_position"]["position_ms"],
        12_345_000
    );

    // 3. Stats
    let stats = client
        .get_listening_stats(30, 12, None)
        .await
        .expect("get_listening_stats");
    assert_eq!(
        stats["total_listening_stats"]["total_listening_time_ms"],
        98_765_000
    );

    // 4. Catalog search
    let cat = client
        .search_catalog(&CatalogQuery {
            keywords: Some("sanderson".into()),
            ..Default::default()
        })
        .await
        .expect("search_catalog");
    assert_eq!(cat["items"][0]["asin"], "B999");

    // 5. Bookmarks/annotations via Sidecar
    let ann = client
        .get_book_annotations("B002")
        .await
        .expect("get_book_annotations");
    assert_eq!(ann["count"], 1);
    assert_eq!(ann["annotations"][0]["text"], "Fear is the mind-killer.");
    assert_eq!(ann["annotations"][0]["start_hms"], "01:00");
}

#[tokio::test]
async fn test_mcp_protocol_server_roundtrip_tools_and_resources() {
    let mock_server = MockServer::start().await;
    let (_, pem) = generate_test_rsa_pem();
    let auth = make_test_authenticator(&pem);
    let fixed_client = AudibleClient::from_authenticator(auth, None)
        .expect("client")
        .with_base_urls(mock_server.uri(), format!("{}/sidecar", mock_server.uri()));

    Mock::given(method("GET"))
        .and(path("/1.0/library"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [
                {"asin": "B001", "title": "Book One", "is_finished": true, "percent_complete": 100.0},
                {"asin": "B002", "title": "Book Two", "is_finished": false, "percent_complete": 50.0},
                {"asin": "B003", "title": "Book Three", "is_finished": false, "percent_complete": 0.0}
            ]
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/1.0/stats/aggregates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_listening_stats": {"total_listening_time_ms": 42_000}
        })))
        .mount(&mock_server)
        .await;

    let server = AudibleMcpServer::with_client(fixed_client);
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);

    let server_handle = tokio::spawn(async move {
        let running = server.serve(server_io).await.expect("serve");
        let _ = running.waiting().await;
    });

    let client = ().serve(client_io).await.expect("connect MCP client");

    // 1. Verify all 26 tools are exposed
    let tools = client.list_all_tools().await.expect("list_all_tools");
    let tool_names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(
        tool_names.len(),
        26,
        "expected 26 tools, got {}: {:?}",
        tool_names.len(),
        tool_names
    );
    for expected in [
        "list_profiles",
        "get_account_info",
        "get_library",
        "get_book_details",
        "get_book_chapters",
        "get_book_annotations",
        "mark_book_finished",
        "update_last_position",
        "get_listening_history",
        "get_last_positions",
        "get_listening_stats",
        "get_badges",
        "search_catalog",
        "get_similar_books",
        "get_recommendations",
        "get_product_reviews",
        "get_categories",
        "get_wishlist",
        "add_to_wishlist",
        "remove_from_wishlist",
        "list_collections",
        "get_collection_items",
        "create_collection",
        "add_to_collection",
        "remove_from_collection",
        "audible_api_request",
    ] {
        assert!(tool_names.contains(&expected), "missing tool {expected}");
    }

    // 2. Verify resources
    let resources = client
        .list_all_resources()
        .await
        .expect("list_all_resources");
    let uris: Vec<&str> = resources.iter().map(|r| r.uri.as_str()).collect();
    assert!(uris.contains(&"audible://profiles"));
    assert!(uris.contains(&"audible://library/summary"));

    // 3. Read library summary resource
    let summary_res = client
        .read_resource(ReadResourceRequestParams::new("audible://library/summary"))
        .await
        .expect("read summary resource");
    let summary_json: Value = match &summary_res.contents[0] {
        rmcp::model::ResourceContents::TextResourceContents { text, .. } => {
            serde_json::from_str(text).expect("valid json")
        }
        other => panic!("expected text resource, got {other:?}"),
    };
    assert_eq!(summary_json["total_books"], 3);
    assert_eq!(summary_json["finished"], 1);
    assert_eq!(summary_json["in_progress"], 1);
    assert_eq!(summary_json["unstarted"], 1);

    // 4. Call tool get_listening_stats over MCP
    let call = client
        .call_tool(
            CallToolRequestParams::new("get_listening_stats").with_arguments(
                json!({"daily_interval_duration": 7, "monthly_interval_duration": 3})
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .expect("call get_listening_stats");
    assert_ne!(call.is_error, Some(true));
    let text = call.content[0]
        .as_text()
        .expect("text content block")
        .text
        .as_str();
    let payload: Value = serde_json::from_str(text).expect("json payload");
    assert_eq!(
        payload["total_listening_stats"]["total_listening_time_ms"],
        42_000
    );

    client.cancel().await.expect("cancel client");
    server_handle.abort();
}
