use aes::Aes128;
use audible_mcp::audiobook::{
    AudioFormat, DecryptKey, ffmpeg_args, validate_bitrate, validate_output_args,
};
use audible_mcp::auth::{
    AuthData, Authenticator, build_client_id, build_oauth_session, convert_auth_file,
    extract_authorization_code, load_config_file, remove_profile_from_config, resolve_auth_config,
    save_profile_to_config,
};
use audible_mcp::client::{
    AudibleClient, CatalogQuery, LibraryQuery, WhispersyncSyncRequest, find_chapter_for_position,
    format_book, is_purchasing_api_request, ms_to_hms, parse_hms_to_ms, validate_no_traversal,
    validate_path_segment, validate_raw_api_path,
};
use audible_mcp::crypto::{
    AuthFileFormat, decrypt_adrm_voucher, decrypt_auth_bytes, decrypt_auth_json,
    detect_auth_file_format, encrypt_auth_bytes, encrypt_auth_json, extract_activation_bytes,
    load_rsa_private_key, sign_request_at,
};
use audible_mcp::locale::Locale;
use audible_mcp::player::{AudioPlayerHandle, validate_drm_free_audio_path};
use audible_mcp::server::{
    AudibleMcpServer, HttpRouterConfig, MAX_HTTP_BODY_BYTES, build_http_router,
    build_http_router_with_config, constant_time_eq, is_loopback_host, validate_host_header,
    validate_http_bind_security, validate_origin_header,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, GetPromptRequestParams, ReadResourceRequestParams};
use rsa::RsaPrivateKey;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::pkcs1v15::VerifyingKey;
use rsa::signature::Verifier;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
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
    let us = dir.path().join("audible.json");
    auth.save_to_file(&us, None).unwrap();
    save_profile_to_config(dir.path(), "personal", &us, "us", false).unwrap();
    assert_eq!(
        resolve_auth_config(Some("personal"))
            .unwrap()
            .locale
            .as_deref(),
        Some("us")
    );
    assert_eq!(
        resolve_auth_config(None).unwrap().profile.as_deref(),
        Some("work")
    );
    std::fs::remove_file(cfg_path).unwrap();
    assert!(resolve_auth_config(Some("unknown")).is_err());
    assert_eq!(resolve_auth_config(None).unwrap().auth_file, us);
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
fn test_book_preview_links() {
    let url = "https://samples.audible.com/example.mp3";
    let book = |raw| format_book(&raw, false, None);
    assert_eq!(
        book(json!({"sample_url": url, "is_preview_enabled": true}))["sample_url"],
        url
    );
    assert_eq!(book(json!({"sample_url": url}))["sample_url"], url);
    for raw in [
        json!({}),
        json!({"sample_url": null}),
        json!({"sample_url": "https://"}),
        json!({"sample_url": "http://example.com/sample.mp3"}),
        json!({"sample_url": url, "is_preview_enabled": false}),
    ] {
        assert!(book(raw).get("sample_url").is_none());
    }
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
            "products": [{"asin": "B999", "sample_url": "https://samples.audible.com/book.mp3", "title": "The Way of Kings", "authors": [{"name": "Brandon Sanderson"}]}]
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
    assert_eq!(
        cat["items"][0]["sample_url"],
        "https://samples.audible.com/book.mp3"
    );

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

    // 1. Verify all 64 tools are exposed in eager mode (purchasing tools removed)
    let tools = client.list_all_tools().await.expect("list_all_tools");
    let tool_names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(
        tool_names.len(),
        64,
        "expected 64 tools, got {}: {:?}",
        tool_names.len(),
        tool_names
    );
    for tool in &tools {
        let ann = tool
            .annotations
            .as_ref()
            .unwrap_or_else(|| panic!("tool {} missing ToolAnnotations", tool.name));
        assert!(
            ann.read_only_hint.is_some(),
            "tool {} missing read_only_hint",
            tool.name
        );
        assert!(
            ann.destructive_hint.is_some(),
            "tool {} missing destructive_hint",
            tool.name
        );
        assert!(
            ann.idempotent_hint.is_some(),
            "tool {} missing idempotent_hint",
            tool.name
        );
        assert!(
            ann.open_world_hint.is_some(),
            "tool {} missing open_world_hint",
            tool.name
        );
    }
    assert!(
        !tool_names.contains(&"add_to_library"),
        "add_to_library must not be exposed in MCP"
    );
    for expected in [
        "list_profiles",
        "get_account_info",
        "get_credits",
        "get_orders",
        "get_membership_info",
        "get_user_profile",
        "refresh_auth_tokens",
        "get_library",
        "edit_books",
        "download_book",
        "download_audiobook",
        "remove_from_library",
        "get_book_details",
        "get_book_chapters",
        "get_book_annotations",
        "search_annotations",
        "create_book_annotation",
        "delete_book_annotation",
        "get_podcast_episodes",
        "get_companion_pdf",
        "get_content_license",
        "get_activation_bytes",
        "mark_book_finished",
        "update_last_position",
        "get_whispersync_position",
        "sync_whispersync_position",
        "get_all_whispersync_positions",
        "export_annotations_markdown",
        "download_companion_pdf",
        "download_cover",
        "player_play",
        "player_pause",
        "player_resume",
        "player_stop",
        "player_seek",
        "player_set_speed",
        "player_set_volume",
        "player_status",
        "get_listening_history",
        "get_last_positions",
        "get_listening_stats",
        "get_badges",
        "search_catalog",
        "get_catalog_product",
        "get_series_books",
        "get_series_progress",
        "get_bestsellers",
        "get_new_releases",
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
        "update_collection",
        "delete_collection",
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
    assert!(uris.contains(&"audible://whispersync"));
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

    let invoke = |name: &'static str, args: Value| {
        client.call_tool(
            CallToolRequestParams::new(name).with_arguments(args.as_object().unwrap().clone()),
        )
    };
    let result = invoke("get_library", json!({"query":"b002","refresh":true}))
        .await
        .unwrap();
    let page: Value = serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(page["total_matching"], 1);
    assert_eq!(page["items"][0]["asin"], "B002");

    Mock::given(method("POST"))
        .and(path("/1.0/stats/status/finished"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(2)
        .mount(&mock_server)
        .await;
    for ids in [
        json!(["B001", "../invalid"]),
        json!(["B001", "B001"]),
        json!([]),
    ] {
        assert!(
            invoke("edit_books", json!({"action":"mark_finished","asins":ids}))
                .await
                .is_err()
        );
    }
    let edited = invoke(
        "edit_books",
        json!({"action":"mark_finished","asins":["B001","B002"]}),
    )
    .await
    .unwrap();
    let report: Value = serde_json::from_str(&edited.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(
        report["results"],
        json!([{"asin":"B001","ok":true},{"asin":"B002","ok":true}])
    );

    let temp = tempfile::tempdir().unwrap();
    let dest = temp.path().join("book.aaxc");
    for (asin, status, asset) in [
        ("B001", "Granted", "audio"),
        ("B002", "Denied", "audio"),
        ("B003", "Granted", "bad"),
    ] {
        Mock::given(method("POST")).and(path(format!("/1.0/content/{asin}/licenserequest")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"content_license":{
                "status_code":status,"license_response":"sensitive",
                "content_metadata":{"content_url":{"offline_url":format!("{}/{asset}?token=private",mock_server.uri())}}
            }}))).mount(&mock_server).await;
    }
    Mock::given(method("GET"))
        .and(path("/audio"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"protected audio".to_vec()))
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/bad"))
        .respond_with(ResponseTemplate::new(403).set_body_string("private"))
        .mount(&mock_server)
        .await;
    let link = invoke("download_book", json!({"asin":"B001"}))
        .await
        .unwrap();
    let link: Value = serde_json::from_str(&link.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(
        link["download_url"],
        format!("{}/audio?token=private", mock_server.uri())
    );
    assert!(!link.to_string().contains("sensitive"));
    for asin in ["B002", "B003"] {
        let err = invoke("download_book", json!({"asin":asin,"output_path":dest}))
            .await
            .unwrap_err();
        assert!(!err.to_string().contains("private"));
        assert!(!dest.exists());
    }
    let saved = invoke("download_book", json!({"asin":"B001","output_path":dest}))
        .await
        .unwrap();
    assert!(!saved.content[0].as_text().unwrap().text.contains("private"));
    assert_eq!(std::fs::read(&dest).unwrap(), b"protected audio");
    assert!(
        invoke("download_book", json!({"asin":"B001","output_path":dest}))
            .await
            .is_err()
    );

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

#[test]
fn test_bytes_encryption_and_format_detection_and_conversion() {
    let plaintext = r#"{"adp_token":"tok","device_private_key":"pem","locale_code":"us"}"#;
    let encrypted = encrypt_auth_bytes(plaintext, "bytes-pass").expect("encrypt bytes");
    assert_eq!(
        detect_auth_file_format(&encrypted).unwrap(),
        AuthFileFormat::BytesEncrypted
    );
    let decrypted = decrypt_auth_bytes(&encrypted, "bytes-pass").expect("decrypt bytes");
    assert_eq!(decrypted, plaintext);
    assert!(decrypt_auth_bytes(&encrypted, "wrong-pass").is_err());

    // Test full file conversion pipeline: plaintext -> json_encrypted -> bytes_encrypted -> plaintext
    let dir = tempfile::tempdir().expect("tempdir");
    let (_, pem) = generate_test_rsa_pem();
    let auth = make_test_authenticator(&pem);

    let p_plain = dir.path().join("plain.json");
    let p_json_enc = dir.path().join("json_enc.json");
    let p_bytes_enc = dir.path().join("bytes_enc.bin");
    let p_roundtrip = dir.path().join("roundtrip.json");

    auth.save_to_file(&p_plain, None).expect("save plain");
    let (_, from1, to1) = convert_auth_file(
        &p_plain,
        None,
        AuthFileFormat::JsonEncrypted,
        Some("pw1"),
        Some(&p_json_enc),
    )
    .expect("plain -> json_enc");
    assert_eq!(from1, AuthFileFormat::Plaintext);
    assert_eq!(to1, AuthFileFormat::JsonEncrypted);

    let (_, from2, to2) = convert_auth_file(
        &p_json_enc,
        Some("pw1"),
        AuthFileFormat::BytesEncrypted,
        Some("pw2"),
        Some(&p_bytes_enc),
    )
    .expect("json_enc -> bytes_enc");
    assert_eq!(from2, AuthFileFormat::JsonEncrypted);
    assert_eq!(to2, AuthFileFormat::BytesEncrypted);

    let loaded_bytes =
        Authenticator::from_file(&p_bytes_enc, Some("pw2"), None).expect("load bytes encrypted");
    assert_eq!(loaded_bytes.file_format, AuthFileFormat::BytesEncrypted);
    assert_eq!(loaded_bytes.data.adp_token, "test-adp-token-123");

    let (_, from3, to3) = convert_auth_file(
        &p_bytes_enc,
        Some("pw2"),
        AuthFileFormat::Plaintext,
        None,
        Some(&p_roundtrip),
    )
    .expect("bytes_enc -> plain");
    assert_eq!(from3, AuthFileFormat::BytesEncrypted);
    assert_eq!(to3, AuthFileFormat::Plaintext);

    let loaded_rt = Authenticator::from_file(&p_roundtrip, None, None).expect("load roundtrip");
    assert_eq!(loaded_rt.file_format, AuthFileFormat::Plaintext);
    assert_eq!(loaded_rt.data.adp_token, "test-adp-token-123");
}

#[test]
fn test_remove_profile_from_config_promotes_next_primary() {
    let dir = tempfile::tempdir().expect("tempdir");
    let p1 = dir.path().join("first.json");
    let p2 = dir.path().join("second.json");
    std::fs::write(&p1, "{}").unwrap();
    std::fs::write(&p2, "{}").unwrap();

    save_profile_to_config(dir.path(), "first", &p1, "us", true).unwrap();
    save_profile_to_config(dir.path(), "second", &p2, "uk", false).unwrap();

    let removed = remove_profile_from_config(dir.path(), "first").unwrap();
    assert!(removed);
    let cfg = load_config_file(dir.path()).unwrap();
    assert!(!cfg.profile.contains_key("first"));
    assert!(cfg.profile.contains_key("second"));
    assert_eq!(
        cfg.app.get("primary_profile").and_then(|v| v.as_str()),
        Some("second")
    );
}

#[test]
fn test_extract_authorization_code_sanitizes_quotes_and_whitespace() {
    let pasted = "  \"https://www.amazon.com/ap/maplanding?openid.oa2.authorization_code=CODE_XYZ_99&state=1\" \n";
    let code = extract_authorization_code(pasted).expect("extract code");
    assert_eq!(code, "CODE_XYZ_99");
}

#[test]
fn test_extract_activation_bytes_and_adrm_voucher_decryption() {
    // 1. Valid activation blob: contains "group_id" + >= 0x238 bytes with 4-byte LE tail
    let mut blob = vec![0u8; 0x300];
    blob[10..18].copy_from_slice(b"group_id");
    let tail_start = blob.len() - 0x238;
    // 0x1a2b3c4d in little-endian => [0x4d, 0x3c, 0x2b, 0x1a]
    blob[tail_start..tail_start + 4].copy_from_slice(&0x1a2b3c4du32.to_le_bytes());
    let hex = extract_activation_bytes(&blob).expect("extract activation bytes");
    assert_eq!(hex, "1a2b3c4d");

    // 2. BAD_LOGIN error detection
    assert!(extract_activation_bytes(b"BAD_LOGIN something").is_err());
    assert!(extract_activation_bytes(b"Whoops error").is_err());
    assert!(extract_activation_bytes(b"group_id_too_short").is_err());

    // 3. ADRM voucher AES-128-CBC decryption
    let device_type = "A2CZJGKL2JJUM";
    let device_serial = "SERIAL1234567890";
    let customer_id = "amzn1.account.TESTCUST";
    let asin = "B00TESTASIN";

    let mut hash_input = String::new();
    hash_input.push_str(device_type);
    hash_input.push_str(device_serial);
    hash_input.push_str(customer_id);
    hash_input.push_str(asin);
    let digest = Sha256::digest(hash_input.as_bytes());
    let key = &digest[0..16];
    let iv = &digest[16..32];

    let voucher_json =
        r#"{"key":"00112233445566778899aabbccddeeff","iv":"ffeeddccbbaa99887766554433221100"}"#;
    let mut padded = voucher_json.as_bytes().to_vec();
    // Pad to 16-byte boundary with trailing null bytes (matching Audible's no-padding CBC format)
    let rem = padded.len() % 16;
    if rem != 0 {
        padded.resize(padded.len() + (16 - rem), 0u8);
    }
    let mut buf = padded.clone();
    let enc_len = cbc::Encryptor::<Aes128>::new_from_slices(key, iv)
        .unwrap()
        .encrypt_padded_mut::<NoPadding>(&mut buf, padded.len())
        .unwrap()
        .len();
    let voucher_b64 = B64.encode(&buf[..enc_len]);

    let decrypted =
        decrypt_adrm_voucher(&voucher_b64, device_type, device_serial, customer_id, asin)
            .expect("decrypt ADRM voucher");
    assert_eq!(decrypted["key"], "00112233445566778899aabbccddeeff");
    assert_eq!(decrypted["iv"], "ffeeddccbbaa99887766554433221100");
}

#[tokio::test]
async fn test_extended_audible_api_endpoints_with_wiremock() {
    let mock_server = MockServer::start().await;
    let (_, pem) = generate_test_rsa_pem();
    let mut auth = make_test_authenticator(&pem);
    auth.data.device_info = Some(json!({
        "device_type": "A2CZJGKL2JJUM",
        "device_serial_number": "SERIAL1234567890"
    }));
    auth.data.customer_info = Some(json!({
        "user_id": "amzn1.account.TESTCUST"
    }));
    let client = AudibleClient::from_authenticator(auth, None)
        .expect("client")
        .with_base_urls(mock_server.uri(), format!("{}/sidecar", mock_server.uri()))
        .with_extra_base_urls(Some(mock_server.uri()), Some(mock_server.uri()));

    // Add / remove library
    Mock::given(method("POST"))
        .and(path("/1.0/library/item"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "added"})))
        .mount(&mock_server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/1.0/library/B001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "deleted"})))
        .mount(&mock_server)
        .await;

    // Companion PDF
    Mock::given(method("GET"))
        .and(path("/1.0/library/B001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "item": {
                "asin": "B001",
                "title": "PDF Book",
                "pdf_url": "https://example.com/companion.pdf"
            }
        })))
        .mount(&mock_server)
        .await;

    // Content license with encrypted ADRM voucher
    let digest = Sha256::digest(b"A2CZJGKL2JJUMSERIAL1234567890amzn1.account.TESTCUSTB001");
    let mut vbuf = br#"{"key":"deadbeef","iv":"cafebabe"}"#.to_vec();
    let rem = vbuf.len() % 16;
    if rem != 0 {
        vbuf.resize(vbuf.len() + (16 - rem), 0);
    }
    let vlen = vbuf.len();
    cbc::Encryptor::<Aes128>::new_from_slices(&digest[..16], &digest[16..32])
        .unwrap()
        .encrypt_padded_mut::<NoPadding>(&mut vbuf, vlen)
        .unwrap();
    let voucher_b64 = B64.encode(&vbuf);

    Mock::given(method("POST"))
        .and(path("/1.0/content/B001/licenserequest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "content_license": {
                "asin": "B001",
                "license_response": voucher_b64
            }
        })))
        .mount(&mock_server)
        .await;

    // Activation bytes
    let mut act_blob = vec![0u8; 0x300];
    act_blob[0..8].copy_from_slice(b"group_id");
    let tail_start = act_blob.len() - 0x238;
    act_blob[tail_start..tail_start + 4].copy_from_slice(&0xabcdef01u32.to_le_bytes());
    Mock::given(method("GET"))
        .and(path("/license/token"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(act_blob))
        .mount(&mock_server)
        .await;

    // Credits & Orders & User Profile
    Mock::given(method("GET"))
        .and(path("/1.0/account/credits"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"credits": 2})))
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/1.0/account/information"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"subscription_details": {"plan": "Gold"}})),
        )
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/1.0/customer/orders"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"orders": [{"id": "O1"}]})))
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/profile"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"name": "Listener"})))
        .mount(&mock_server)
        .await;

    // Update & delete collection
    Mock::given(method("PUT"))
        .and(path("/1.0/collections/col-1"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"id": "col-1", "name": "Renamed"})),
        )
        .mount(&mock_server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/1.0/collections/col-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"deleted": true})))
        .mount(&mock_server)
        .await;

    // Series books
    Mock::given(method("GET"))
        .and(path("/1.0/catalog/products/SER1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "product": {
                "asin": "SER1",
                "title": "Epic Series",
                "relationships": [
                    {"relationship_type": "series", "asin": "BK2", "sequence": "2"},
                    {"relationship_type": "series", "asin": "BK1", "sequence": "1"}
                ]
            }
        })))
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/1.0/catalog/products"))
        .and(query_param("asins", "BK2,BK1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "products": [
                {"asin": "BK2", "title": "Book Two"},
                {"asin": "BK1", "title": "Book One"}
            ]
        })))
        .mount(&mock_server)
        .await;

    // Execute assertions: purchasing/non-AYCL add_to_library is disabled by default
    assert!(
        client.add_to_library("B001", false).await.is_err(),
        "non-AYCL add_to_library must fail when purchasing is disabled by default"
    );
    assert!(
        client
            .raw_api_request("orders/checkout", "POST", None, None)
            .await
            .is_err(),
        "purchasing POST raw_api_request must fail when purchasing is disabled by default"
    );
    assert!(!client.purchasing_enabled());
    assert!(
        client
            .raw_api_request("unlisted", "POST", None, None)
            .await
            .is_err()
    );
    #[cfg(feature = "purchasing")]
    {
        let purchasing_client = client.clone().with_purchasing_enabled(true);
        assert_eq!(
            purchasing_client
                .add_to_library("B001", false)
                .await
                .unwrap()["added"],
            true
        );
    }
    assert_eq!(
        client.remove_from_library("B001").await.unwrap()["removed"],
        true
    );

    let pdf = client.get_companion_pdf("B001").await.unwrap();
    assert_eq!(pdf["has_pdf"], true);
    assert_eq!(pdf["pdf_url"], "https://example.com/companion.pdf");

    let lic = client
        .get_content_license("B001", "High", "Adrm", true)
        .await
        .unwrap();
    assert_eq!(lic["decrypted_voucher"]["key"], "deadbeef");
    assert_eq!(lic["decrypted_voucher"]["iv"], "cafebabe");

    let act1 = client.get_activation_bytes(false, false).await.unwrap();
    assert_eq!(act1["activation_bytes"], "abcdef01");
    assert_eq!(act1["cached"], false);
    // Second call returns cached value without hitting network
    let act2 = client.get_activation_bytes(false, false).await.unwrap();
    assert_eq!(act2["activation_bytes"], "abcdef01");
    assert_eq!(act2["cached"], true);

    let credits = client.get_credits().await.unwrap();
    assert_eq!(credits["credits"]["credits"], 2);
    assert_eq!(
        client.get_orders(10).await.unwrap()["orders"][0]["id"],
        "O1"
    );
    assert_eq!(client.get_user_profile().await.unwrap()["name"], "Listener");

    assert_eq!(
        client
            .update_collection("col-1", Some("Renamed"), None)
            .await
            .unwrap()["name"],
        "Renamed"
    );
    assert_eq!(
        client.delete_collection("col-1").await.unwrap()["deleted"],
        true
    );

    let series = client.get_series_books("SER1", 50).await.unwrap();
    assert_eq!(series["series_title"], "Epic Series");
    assert_eq!(series["books"][0]["asin"], "BK1");
    assert_eq!(series["books"][1]["asin"], "BK2");
}

#[tokio::test]
async fn test_mcp_lazy_mode_meta_tools_and_zero_startup_io() {
    // Verify lazy client cache starts empty (no auth I/O at startup)
    let default_server = AudibleMcpServer::new().with_lazy(true);
    assert!(default_server.is_lazy());
    assert_eq!(default_server.cached_client_count(), 0);

    let mock_server = MockServer::start().await;
    let (_, pem) = generate_test_rsa_pem();
    let auth = make_test_authenticator(&pem);
    let fixed_client = AudibleClient::from_authenticator(auth, None)
        .expect("client")
        .with_base_urls(mock_server.uri(), format!("{}/sidecar", mock_server.uri()));

    Mock::given(method("GET"))
        .and(path("/1.0/stats/aggregates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_listening_stats": {"total_listening_time_ms": 77_000}
        })))
        .mount(&mock_server)
        .await;

    let server = AudibleMcpServer::with_client(fixed_client).with_lazy(true);
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let server_handle = tokio::spawn(async move {
        let running = server.serve(server_io).await.expect("serve");
        let _ = running.waiting().await;
    });

    let client = ().serve(client_io).await.expect("connect MCP client");

    // 1. Lazy mode exposes ONLY 3 lightweight meta-tools
    let tools = client.list_all_tools().await.expect("list_all_tools");
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(names, vec!["search_tools", "describe_tool", "call_tool"]);

    // 2. search_tools finds matching Audible tools (single & multi-word tokenized search)
    let search_res = client
        .call_tool(
            CallToolRequestParams::new("search_tools").with_arguments(
                json!({"query": "series progress"})
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .expect("search_tools");
    let search_json: Value =
        serde_json::from_str(search_res.content[0].as_text().unwrap().text.as_str()).unwrap();
    assert_eq!(search_json["total_tools"], 64);
    assert!(
        search_json["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "get_series_progress" && t["read_only"] == true)
    );

    // 3. describe_tool returns full JSON schema for a specific tool
    let desc_res = client
        .call_tool(
            CallToolRequestParams::new("describe_tool").with_arguments(
                json!({"name": "get_listening_stats"})
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .expect("describe_tool");
    let desc_json: Value =
        serde_json::from_str(desc_res.content[0].as_text().unwrap().text.as_str()).unwrap();
    assert_eq!(desc_json["name"], "get_listening_stats");
    assert!(desc_json["input_schema"].is_object());

    // 4. call_tool invokes any underlying Audible tool dynamically
    let call_res = client
        .call_tool(
            CallToolRequestParams::new("call_tool").with_arguments(
                json!({
                    "name": "get_listening_stats",
                    "arguments": {"daily_interval_duration": 7}
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .expect("call_tool");
    let call_json: Value =
        serde_json::from_str(call_res.content[0].as_text().unwrap().text.as_str()).unwrap();
    assert_eq!(
        call_json["total_listening_stats"]["total_listening_time_ms"],
        77_000
    );

    client.cancel().await.expect("cancel");
    server_handle.abort();
}

#[tokio::test]
async fn test_http_transport_health_bearer_auth_and_mcp_initialize() {
    let server = AudibleMcpServer::new().with_lazy(true);
    let router = build_http_router(server, Some("test-bearer-secret".into()));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().unwrap();
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let http = reqwest::Client::new();

    // 1. /health does not require auth
    let health = http
        .get(format!("http://{addr}/health"))
        .send()
        .await
        .expect("GET /health");
    assert_eq!(health.status(), 200);
    let health_json: Value = health.json().await.unwrap();
    assert_eq!(health_json["status"], "ok");
    assert_eq!(health_json["lazy"], true);

    // 2. /mcp rejects missing or wrong bearer token
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "test-http-client", "version": "1.0.0"}
        }
    });
    let unauth = http
        .post(format!("http://{addr}/mcp"))
        .header("Accept", "application/json, text/event-stream")
        .json(&init_body)
        .send()
        .await
        .expect("POST /mcp unauth");
    assert_eq!(unauth.status(), 401);

    // 3. /mcp succeeds with valid Bearer token
    let authed = http
        .post(format!("http://{addr}/mcp"))
        .header("Authorization", "Bearer test-bearer-secret")
        .header("Accept", "application/json, text/event-stream")
        .json(&init_body)
        .send()
        .await
        .expect("POST /mcp authed");
    assert_eq!(authed.status(), 200);
    let body_text = authed.text().await.unwrap();
    assert!(
        body_text.contains("audible-mcp"),
        "expected initialize response containing server name, got: {body_text}"
    );

    srv_handle.abort();
}

#[test]
fn test_parse_hms_and_chapter_resolution() {
    assert_eq!(parse_hms_to_ms("90").unwrap(), 90_000);
    assert_eq!(parse_hms_to_ms("1:05").unwrap(), 65_000);
    assert_eq!(parse_hms_to_ms("1:01:01").unwrap(), 3_661_000);
    assert_eq!(parse_hms_to_ms("0:02:30.5").unwrap(), 150_500);
    assert!(parse_hms_to_ms("").is_err());
    assert!(parse_hms_to_ms("-5:00").is_err());
    assert!(parse_hms_to_ms("1:2:3:4").is_err());

    let chapters = vec![
        json!({"title": "Intro", "start_offset_ms": 0, "length_ms": 60_000}),
        json!({"title": "Chapter 1", "start_offset_ms": 60_000, "length_ms": 300_000}),
        json!({"title": "Chapter 2", "start_offset_ms": 360_000, "length_ms": 240_000}),
    ];
    let ch = find_chapter_for_position(&chapters, 125_000).expect("chapter match");
    assert_eq!(ch["chapter_index"], 1);
    assert_eq!(ch["chapter_number"], 2);
    assert_eq!(ch["title"], "Chapter 1");
    assert_eq!(ch["offset_in_chapter_ms"], 65_000);
    assert_eq!(ch["offset_in_chapter_hms"], "01:05");
    assert_eq!(ch["remaining_in_chapter_ms"], 235_000);
}

#[tokio::test]
async fn test_whispersync_get_sync_batch_markdown_and_non_drm_downloads() {
    let mock_server = MockServer::start().await;
    let (_, pem) = generate_test_rsa_pem();
    let auth = make_test_authenticator(&pem);
    let client = AudibleClient::from_authenticator(auth, None)
        .expect("client")
        .with_base_urls(mock_server.uri(), format!("{}/sidecar", mock_server.uri()));

    // 1. Mock lastpositions (GET + PUT)
    Mock::given(method("GET"))
        .and(path("/1.0/annotations/lastpositions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "asin_last_position_heard_annots": [
                {
                    "asin": "B001",
                    "last_position_heard": {
                        "position_ms": 180_000,
                        "last_updated": "2026-12-27T10:00:00Z",
                        "status": "Sync"
                    }
                }
            ]
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/1.0/lastpositions/B001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "asin": "B001",
            "status": "Synced"
        })))
        .mount(&mock_server)
        .await;

    // 2. Mock content metadata (ACR + chapters)
    Mock::given(method("GET"))
        .and(path("/1.0/content/B001/metadata"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "content_metadata": {
                "content_reference": {"acr": "CR!TEST_ACR_123"},
                "last_position_heard": {
                    "position_ms": 180_000,
                    "last_updated": "2026-12-27T10:00:00Z",
                    "status": "Sync"
                },
                "chapter_info": {
                    "runtime_length_ms": 600_000,
                    "chapters": [
                        {"title": "Opening", "start_offset_ms": 0, "length_ms": 60_000},
                        {"title": "Chapter 1", "start_offset_ms": 60_000, "length_ms": 300_000},
                        {"title": "Chapter 2", "start_offset_ms": 360_000, "length_ms": 240_000}
                    ]
                }
            }
        })))
        .mount(&mock_server)
        .await;

    // 3. Mock Sidecar annotations
    Mock::given(method("GET"))
        .and(path("/sidecar"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "payload": {
                "lastPositionHeard": {"position": "180000", "status": "Sync"},
                "records": [
                    {
                        "type": "audible.note",
                        "startPosition": "120000",
                        "text": "Key quote here"
                    }
                ]
            }
        })))
        .mount(&mock_server)
        .await;

    // 4. Mock library + book details + companion PDF + cover image
    Mock::given(method("GET"))
        .and(path("/1.0/library"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [
                {
                    "asin": "B001",
                    "title": "Syncable Book",
                    "authors": [{"name": "Jane Author"}],
                    "runtime_length_min": 10,
                    "is_finished": false,
                    "percent_complete": 30.0
                }
            ]
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/1.0/library/B001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "item": {
                "asin": "B001",
                "title": "Syncable Book",
                "authors": [{"name": "Jane Author"}],
                "pdf_url": format!("{}/files/guide.pdf", mock_server.uri()),
                "product_images": {"500": format!("{}/files/cover.jpg", mock_server.uri())}
            }
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/files/guide.pdf"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"%PDF-1.4 sample".to_vec()))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/files/cover.jpg"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/jpeg")
                .set_body_bytes(vec![0xFF, 0xD8, 0xFF, 0xE0]),
        )
        .mount(&mock_server)
        .await;

    // A. Full Whispersync position read
    let pos = client.get_whispersync_position("B001").await.unwrap();
    assert_eq!(pos["position_ms"], 180_000);
    assert_eq!(pos["position_hms"], "03:00");
    assert_eq!(pos["acr"], "CR!TEST_ACR_123");
    assert_eq!(pos["percent_complete"], 30.0);
    assert_eq!(pos["current_chapter"]["title"], "Chapter 1");
    assert_eq!(pos["current_chapter"]["offset_in_chapter_ms"], 120_000);

    // B. Furthest strategy when local (1:00) is behind cloud (3:00) -> pull_recommended
    let behind = client
        .sync_whispersync_position(&WhispersyncSyncRequest {
            asin: "B001".into(),
            position_hms: Some("01:00".into()),
            strategy: "furthest".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(behind["action"], "pull_recommended");
    assert_eq!(behind["delta_ms"], 120_000);

    // C. Chapter-aware push (Chapter index 2 + 00:30 = 360_000 + 30_000 = 390_000ms)
    let pushed = client
        .sync_whispersync_position(&WhispersyncSyncRequest {
            asin: "B001".into(),
            chapter_index: Some(2),
            offset_in_chapter_hms: Some("00:30".into()),
            strategy: "furthest".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(pushed["action"], "pushed");
    assert_eq!(pushed["position_ms"], 390_000);
    assert_eq!(pushed["position_hms"], "06:30");
    assert_eq!(pushed["acr"], "CR!TEST_ACR_123");
    assert_eq!(pushed["current_chapter"]["title"], "Chapter 2");

    // D. Batch export all Whispersync positions
    let batch = client
        .get_all_whispersync_positions("in_progress", 50)
        .await
        .unwrap();
    assert_eq!(batch["returned"], 1);
    assert_eq!(batch["positions"][0]["asin"], "B001");
    assert_eq!(batch["positions"][0]["position_ms"], 180_000);

    // E. Markdown annotations export
    let md = client.export_annotations_markdown("B001").await.unwrap();
    assert_eq!(md["annotation_count"], 1);
    let md_text = md["markdown"].as_str().unwrap();
    assert!(md_text.contains("# Syncable Book"));
    assert!(md_text.contains("Chapter 1"));
    assert!(md_text.contains("Key quote here"));

    // F. Non-DRM companion PDF & cover downloads
    let dir = tempfile::tempdir().unwrap();
    let pdf_path = dir.path().join("guide.pdf");
    let pdf_res = client
        .download_companion_pdf("B001", &pdf_path)
        .await
        .unwrap();
    assert_eq!(pdf_res["bytes_written"], 15);
    assert_eq!(std::fs::read(&pdf_path).unwrap(), b"%PDF-1.4 sample");

    let cover_path = dir.path().join("cover.jpg");
    let cover_res = client.download_cover("B001", &cover_path).await.unwrap();
    assert_eq!(cover_res["bytes_written"], 4);
    assert_eq!(cover_res["content_type"], "image/jpeg");
    assert_eq!(
        std::fs::read(&cover_path).unwrap(),
        vec![0xFF, 0xD8, 0xFF, 0xE0]
    );
}

#[tokio::test]
async fn test_sidecar_create_and_delete_book_annotations() {
    let mock_server = MockServer::start().await;
    let (_, pem) = generate_test_rsa_pem();
    let auth = make_test_authenticator(&pem);
    let client = AudibleClient::from_authenticator(auth, None)
        .expect("client")
        .with_base_urls(mock_server.uri(), format!("{}/sidecar", mock_server.uri()));

    // GET existing sidecar annotations
    Mock::given(method("GET"))
        .and(path("/sidecar"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "payload": {
                "records": [
                    {
                        "type": "audible.bookmark",
                        "startPosition": "60000"
                    },
                    {
                        "type": "audible.note",
                        "startPosition": "120000",
                        "text": "Existing note"
                    }
                ]
            }
        })))
        .mount(&mock_server)
        .await;

    // POST updated sidecar annotations
    Mock::given(method("POST"))
        .and(path("/sidecar"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "Synced"
        })))
        .mount(&mock_server)
        .await;

    // Create a new note at 240_000 ms (04:00)
    let created = client
        .create_book_annotation("B001", 240_000, None, "note", Some("Great chapter!"))
        .await
        .unwrap();
    assert_eq!(created["created"]["type"], "audible.note");
    assert_eq!(created["created"]["start_position_ms"], 240_000);
    assert_eq!(created["created"]["start_hms"], "04:00");
    assert_eq!(created["created"]["text"], "Great chapter!");
    assert_eq!(created["total_annotations"], 3);

    // Delete the existing bookmark at 60_000 ms
    let deleted = client
        .delete_book_annotation("B001", 60_000, Some("bookmark"))
        .await
        .unwrap();
    assert_eq!(deleted["deleted_count"], 1);
    assert_eq!(deleted["remaining_annotations"], 1);

    // Deleting a non-existent position returns an error
    assert!(
        client
            .delete_book_annotation("B001", 999_999, None)
            .await
            .is_err()
    );
}

#[test]
fn test_local_player_path_validation_and_idle_status() {
    let dir = tempfile::tempdir().unwrap();

    // Missing file rejected
    assert!(validate_drm_free_audio_path(&dir.path().join("missing.mp3")).is_err());

    // DRM-protected Audible files rejected
    let aax = dir.path().join("book.aax");
    std::fs::write(&aax, b"fake").unwrap();
    let err = validate_drm_free_audio_path(&aax).unwrap_err().to_string();
    assert!(err.contains("DRM-protected"), "unexpected error: {err}");

    let aaxc = dir.path().join("book.aaxc");
    std::fs::write(&aaxc, b"fake").unwrap();
    assert!(validate_drm_free_audio_path(&aaxc).is_err());

    // Unsupported extension rejected
    let txt = dir.path().join("notes.txt");
    std::fs::write(&txt, b"hello").unwrap();
    assert!(validate_drm_free_audio_path(&txt).is_err());

    // Standard DRM-free extensions accepted
    for ext in ["mp3", "m4a", "m4b", "flac", "wav", "ogg"] {
        let f = dir.path().join(format!("sample.{ext}"));
        std::fs::write(&f, b"data").unwrap();
        assert!(validate_drm_free_audio_path(&f).is_ok());
    }

    // Idle status requires zero audio hardware initialization
    let player = AudioPlayerHandle::new();
    let status = player.status().unwrap();
    assert_eq!(status.state, "idle");
    assert_eq!(status.position_ms, 0);
}

#[tokio::test]
async fn test_build_url_and_raw_api_request_ssrf_rejection() {
    let mock_server = MockServer::start().await;
    let evil_server = MockServer::start().await;
    let (_, pem) = generate_test_rsa_pem();
    let auth = make_test_authenticator(&pem);
    let client = AudibleClient::from_authenticator(auth, None)
        .expect("client")
        .with_base_urls(mock_server.uri(), format!("{}/sidecar", mock_server.uri()));

    // Evil server must never receive any request (no ADP credential leak)
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"leaked": true})))
        .expect(0)
        .mount(&evil_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/1.0/library"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": []})))
        .mount(&mock_server)
        .await;

    let evil_url = format!("{}/steal", evil_server.uri());
    Mock::given(method("GET"))
        .and(path("/1.0/redirect"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", evil_url.as_str()))
        .expect(1)
        .mount(&mock_server)
        .await;
    assert!(
        client
            .raw_api_request("redirect", "GET", None, None)
            .await
            .is_err()
    );

    let malicious_paths = vec![
        evil_url.as_str(),
        "http://evil.example.com/1.0/library",
        "https://evil.example.com/1.0/library",
        "HTTP://evil.example.com/1.0/library",
        "file:///etc/passwd",
        "ftp://evil.example.com/x",
        "//evil.example.com/1.0/library",
        "\\\\evil.example.com\\share",
        "/1.0/@evil.example.com/library",
        "/1.0/library/../../admin",
        "/1.0/library/%2e%2e/admin",
        "/1.0/library\r\nX-Injected: 1",
        "/1.0/library\nfoo",
        "/1.0/library\0bar",
        "/1.0/library#fragment",
        "",
        "   ",
        "/",
    ];

    for bad in malicious_paths {
        assert!(
            client.build_url(bad, &[]).is_err(),
            "build_url should reject malicious path: {bad:?}"
        );
        assert!(
            client
                .raw_api_request(bad, "GET", None, None)
                .await
                .is_err(),
            "raw_api_request should reject malicious path: {bad:?}"
        );
    }

    // Valid relative paths succeed against the configured Audible API base URL
    assert!(client.build_url("/1.0/library", &[]).is_ok());
    assert!(client.build_url("1.0/library", &[]).is_ok());
    assert!(client.build_url("library", &[]).is_ok());
    let ok = client
        .raw_api_request("/1.0/library", "GET", None, None)
        .await
        .expect("valid relative path should succeed");
    assert_eq!(ok["items"], json!([]));
}

#[test]
fn test_path_traversal_and_http_allowed_dir_restrictions() {
    let dir = tempfile::tempdir().unwrap();
    let allowed = dir.path().join("allowed");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&allowed).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    // Direct traversal & null bytes always blocked
    assert!(validate_no_traversal(std::path::Path::new("../secret.pdf")).is_err());
    assert!(validate_no_traversal(std::path::Path::new("/tmp/a/../b")).is_err());
    assert!(validate_no_traversal(std::path::Path::new("/tmp/bad\0file.pdf")).is_err());
    assert!(validate_no_traversal(std::path::Path::new("")).is_err());

    // HTTP mode without allowed_dir denies all file-system tool paths
    let http_no_dir = AudibleMcpServer::new().with_http_mode(true);
    assert!(
        http_no_dir
            .resolve_mcp_path(&allowed.join("cover.jpg").to_string_lossy(), false)
            .is_err()
    );

    // HTTP mode with allowed_dir permits files inside allowed_dir and rejects outside/traversal
    let http_with_dir = AudibleMcpServer::new()
        .with_http_mode(true)
        .with_allowed_dir(Some(allowed.clone()));
    let inside_target = http_with_dir
        .resolve_mcp_path("nested/cover.jpg", false)
        .expect("relative path inside allowed_dir should succeed");
    assert!(inside_target.starts_with(std::fs::canonicalize(&allowed).unwrap()));

    assert!(
        http_with_dir
            .resolve_mcp_path(&outside.join("escape.jpg").to_string_lossy(), false)
            .is_err(),
        "absolute path outside allowed_dir must be rejected"
    );
    assert!(
        http_with_dir
            .resolve_mcp_path("../outside/escape.jpg", false)
            .is_err(),
        "traversal out of allowed_dir must be rejected"
    );

    // Existing file read check inside allowed_dir
    let audio_file = allowed.join("book.mp3");
    std::fs::write(&audio_file, b"mp3").unwrap();
    assert!(http_with_dir.resolve_mcp_path("book.mp3", true).is_ok());

    #[cfg(unix)]
    {
        let secret = outside.join("secret.mp3");
        std::fs::write(&secret, b"secret").unwrap();
        let link = allowed.join("link.mp3");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        assert!(
            http_with_dir
                .resolve_mcp_path(&link.to_string_lossy(), true)
                .is_err(),
            "symlink escaping allowed_dir must be rejected for reads"
        );
        assert!(
            http_with_dir
                .resolve_mcp_path(&link.to_string_lossy(), false)
                .is_err(),
            "symlink target must be rejected for writes"
        );
    }

    // Stdio mode still blocks `..` traversal while allowing normal absolute paths
    let stdio_srv = AudibleMcpServer::new();
    assert!(stdio_srv.resolve_mcp_path("../escape.pdf", false).is_err());
    assert!(
        stdio_srv
            .resolve_mcp_path(&outside.join("ok.pdf").to_string_lossy(), false)
            .is_ok()
    );
}

#[test]
fn test_constant_time_auth_origin_host_and_non_loopback_bind_guard() {
    assert!(constant_time_eq("secret-token-123", "secret-token-123"));
    assert!(!constant_time_eq("secret-token-123", "secret-token-124"));
    assert!(!constant_time_eq("short", "much-longer-token"));

    assert!(is_loopback_host("127.0.0.1"));
    assert!(is_loopback_host("127.0.0.1:8000"));
    assert!(is_loopback_host("localhost"));
    assert!(is_loopback_host("localhost:8000"));
    assert!(is_loopback_host("::1"));
    assert!(is_loopback_host("[::1]:8000"));
    assert!(!is_loopback_host("0.0.0.0"));
    assert!(!is_loopback_host("192.168.1.10"));
    assert!(!is_loopback_host("evil.example.com"));

    // Non-loopback bind guard
    assert!(validate_http_bind_security("127.0.0.1", false, false).is_ok());
    assert!(validate_http_bind_security("localhost", false, false).is_ok());
    assert!(validate_http_bind_security("::1", false, false).is_ok());
    assert!(validate_http_bind_security("0.0.0.0", false, false).is_err());
    assert!(validate_http_bind_security("192.168.1.5", false, false).is_err());
    assert!(validate_http_bind_security("0.0.0.0", true, false).is_ok());
    assert!(validate_http_bind_security("0.0.0.0", false, true).is_ok());

    // Origin validation
    assert!(validate_origin_header(None, &[]));
    assert!(validate_origin_header(Some("http://localhost:3000"), &[]));
    assert!(validate_origin_header(Some("http://127.0.0.1:8000"), &[]));
    assert!(validate_origin_header(Some("http://[::1]:5173"), &[]));
    assert!(!validate_origin_header(
        Some("https://evil.example.com"),
        &[]
    ));
    assert!(!validate_origin_header(Some("null"), &[]));
    assert!(!validate_origin_header(Some("javascript:alert(1)"), &[]));
    assert!(validate_origin_header(
        Some("https://app.example.com"),
        &["https://app.example.com".to_string()]
    ));

    // Host validation
    assert!(validate_host_header(Some("127.0.0.1:8000"), &[]));
    assert!(validate_host_header(Some("localhost:8000"), &[]));
    assert!(!validate_host_header(Some("evil.example.com"), &[]));
    assert!(!validate_host_header(None, &[]));
    assert!(validate_host_header(
        Some("mcp.internal:8000"),
        &["mcp.internal".to_string()]
    ));
}

#[tokio::test]
async fn test_http_transport_origin_host_api_key_and_body_limit() {
    let server = AudibleMcpServer::new().with_lazy(true);
    let router = build_http_router_with_config(
        server,
        HttpRouterConfig {
            bearer_token: Some("my-secret-key".into()),
            allowed_origins: vec!["https://trusted.example.com".into()],
            allowed_hosts: vec!["mcp.trusted.local".into()],
            cancellation_token: None,
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_handle = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let http = reqwest::Client::new();
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "test-http-client", "version": "1.0.0" }
        }
    });

    // 1. Disallowed Origin rejected with 403
    let bad_origin = http
        .post(format!("http://{addr}/mcp"))
        .header("Origin", "https://evil.example.com")
        .header("Authorization", "Bearer my-secret-key")
        .header("Accept", "application/json, text/event-stream")
        .json(&init_body)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), 403);

    // 2. Disallowed Host rejected with 403 (DNS-rebinding defense)
    let bad_host = http
        .post(format!("http://{addr}/mcp"))
        .header("Host", "rebind.evil.example")
        .header("Authorization", "Bearer my-secret-key")
        .header("Accept", "application/json, text/event-stream")
        .json(&init_body)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_host.status(), 403);

    // 3. Allowed Origin + X-API-Key succeeds
    let ok_origin = http
        .post(format!("http://{addr}/mcp"))
        .header("Origin", "https://trusted.example.com")
        .header("X-API-Key", "my-secret-key")
        .header("Accept", "application/json, text/event-stream")
        .json(&init_body)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_origin.status(), 200);

    // 4. Oversized body (> MAX_HTTP_BODY_BYTES) rejected with 413
    let huge_body = vec![b'a'; MAX_HTTP_BODY_BYTES + 1024];
    let too_large = http
        .post(format!("http://{addr}/mcp"))
        .header("Authorization", "Bearer my-secret-key")
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .body(huge_body)
        .send()
        .await
        .unwrap();
    assert_eq!(too_large.status(), 413);

    srv_handle.abort();
}

#[tokio::test]
async fn test_mcp_tools_expose_annotations() {
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let server = AudibleMcpServer::new();
    let server_handle = tokio::spawn(async move {
        let running = server.serve(server_io).await.expect("serve");
        let _ = running.waiting().await;
    });
    let client = ().serve(client_io).await.expect("connect MCP client");
    let tools = client.list_all_tools().await.expect("list_all_tools");
    assert_eq!(tools.len(), 64);

    // Every tool should carry ToolAnnotations
    for tool in &tools {
        assert!(
            tool.annotations.is_some(),
            "tool '{}' is missing ToolAnnotations",
            tool.name
        );
    }

    let get_lib = tools.iter().find(|t| t.name == "get_library").unwrap();
    let get_lib_ann = get_lib.annotations.as_ref().unwrap();
    assert_eq!(get_lib_ann.read_only_hint, Some(true));
    assert_eq!(get_lib_ann.destructive_hint, Some(false));

    let del_col = tools
        .iter()
        .find(|t| t.name == "delete_collection")
        .unwrap();
    let del_col_ann = del_col.annotations.as_ref().unwrap();
    assert_eq!(del_col_ann.read_only_hint, Some(false));
    assert_eq!(del_col_ann.destructive_hint, Some(true));

    client.cancel().await.expect("cancel");
    server_handle.abort();
}

#[test]
fn test_security_validations_and_helpers() {
    // 2. Path segment validation (ASIN / collection_id)
    assert_eq!(
        validate_path_segment("B002V5BI6O", "asin").unwrap(),
        "B002V5BI6O"
    );
    assert!(validate_path_segment("", "asin").is_err());
    assert!(validate_path_segment("../checkout", "asin").is_err());
    assert!(validate_path_segment("B001/../../orders", "asin").is_err());
    assert!(validate_path_segment("B001?foo=bar", "asin").is_err());
    assert!(validate_path_segment("B001#frag", "asin").is_err());
    assert!(validate_path_segment("B001%2fcheckout", "asin").is_err());
    assert!(validate_path_segment("B001%2e%2e", "asin").is_err());

    // 3. Raw API path validation & purchasing blocklist hardening
    assert_eq!(validate_raw_api_path("1.0/library").unwrap(), "1.0/library");
    assert!(validate_raw_api_path("https://evil.example/steal").is_err());
    assert!(validate_raw_api_path("//evil.example/steal").is_err());
    assert!(validate_raw_api_path("1.0/library/../orders").is_err());
    assert!(validate_raw_api_path("1.0/library/%2e%2e/orders").is_err());
    assert!(validate_raw_api_path("1.0/library\\orders").is_err());
    assert!(validate_raw_api_path("1.0/library#fragment").is_err());

    assert!(is_purchasing_api_request("POST", "/1.0/checkout"));
    assert!(is_purchasing_api_request("POST", "/1.0/%63heckout"));
    assert!(is_purchasing_api_request("POST", "/1.0/library/item/"));
    assert!(is_purchasing_api_request("PUT", "/1.0/billing/plan"));
    assert!(!is_purchasing_api_request("GET", "/1.0/orders"));

    // 4. SSRF protection on asset download URLs
    let (_, pem) = generate_test_rsa_pem();
    let auth = make_test_authenticator(&pem);
    let client = AudibleClient::from_authenticator(auth, None).unwrap();

    assert!(
        client
            .validate_asset_download_url("https://m.media-amazon.com/images/I/cover.jpg")
            .is_ok()
    );
    // Reject HTTP (non-HTTPS) external URLs
    assert!(
        client
            .validate_asset_download_url("http://m.media-amazon.com/images/I/cover.jpg")
            .is_err()
    );
    // Reject loopback, private networks, link-local cloud metadata, and internal domains
    for forbidden in [
        "https://127.0.0.1/secret",
        "https://localhost/secret",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/internal",
        "https://192.168.1.1/admin",
        "https://172.16.0.1/admin",
        "https://100.64.0.1/cgnat",
        "https://[::1]/secret",
        "https://[fe80::1]/secret",
        "https://metadata.internal/token",
        "https://service.local/secret",
        "https://user:pass@m.media-amazon.com/cover.jpg",
    ] {
        assert!(
            client.validate_asset_download_url(forbidden).is_err(),
            "expected SSRF rejection for {forbidden}"
        );
    }

    // 5. Locale aliases & millisecond token expiry normalization
    assert_eq!(Locale::from_country_code("gb").unwrap().country_code, "uk");
    assert_eq!(
        Locale::from_country_code("co.uk").unwrap().country_code,
        "uk"
    );
    assert_eq!(
        Locale::from_domain("https://api.audible.co.uk/1.0")
            .unwrap()
            .country_code,
        "uk"
    );

    let mut ms_auth = make_test_authenticator(&pem);
    // Future timestamp in milliseconds (year ~2099 = 4_102_444_800_000 ms)
    ms_auth.data.expires = Some(4_102_444_800_000.0);
    assert!(
        !ms_auth.is_access_token_expired(),
        "future millisecond timestamp must not be treated as expired"
    );
    // Past timestamp in milliseconds (year 2020 = 1_577_836_800_000 ms)
    ms_auth.data.expires = Some(1_577_836_800_000.0);
    assert!(
        ms_auth.is_access_token_expired(),
        "past millisecond timestamp must be treated as expired"
    );

    // 6. Atomic config file permissions on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let auth_p = dir.path().join("default.json");
        std::fs::write(&auth_p, "{}").unwrap();
        let cfg_p = save_profile_to_config(dir.path(), "default", &auth_p, "us", true).unwrap();
        let mode = std::fs::metadata(&cfg_p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "config.toml must have 0600 permissions");
    }
}

#[tokio::test]
async fn test_search_annotations_series_progress_retries_and_cache() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mock_server = MockServer::start().await;
    let (_, pem) = generate_test_rsa_pem();
    let auth = make_test_authenticator(&pem);
    let client = AudibleClient::from_authenticator(auth, None)
        .expect("client")
        .with_base_urls(mock_server.uri(), format!("{}/sidecar", mock_server.uri()));

    // First GET /1.0/library returns transient 503 with Retry-After: 0, then succeeds!
    let lib_calls = Arc::new(AtomicUsize::new(0));
    let lib_calls_responder = Arc::clone(&lib_calls);
    Mock::given(method("GET"))
        .and(path("/1.0/library"))
        .respond_with(move |_req: &wiremock::Request| {
            let n = lib_calls_responder.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                ResponseTemplate::new(503).insert_header("Retry-After", "0")
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "items": [
                        {
                            "asin": "BK1",
                            "title": "Dune",
                            "authors": [{"name": "Frank Herbert"}],
                            "is_finished": true,
                            "percent_complete": 100.0,
                            "purchase_date": "2026-01-01T00:00:00Z"
                        },
                        {
                            "asin": "BK2",
                            "title": "Dune Messiah",
                            "authors": [{"name": "Frank Herbert"}],
                            "is_finished": false,
                            "percent_complete": 45.0,
                            "purchase_date": "2026-02-01T00:00:00Z"
                        }
                    ]
                }))
            }
        })
        .mount(&mock_server)
        .await;

    // Sidecar annotations for BK1 and BK2
    Mock::given(method("GET"))
        .and(path("/sidecar"))
        .and(query_param("key", "BK1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "payload": {
                "records": [
                    {
                        "type": "audible.note",
                        "startPosition": "90000",
                        "text": "Fear is the mind-killer."
                    }
                ]
            }
        })))
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/sidecar"))
        .and(query_param("key", "BK2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "payload": {
                "records": [
                    {
                        "type": "audible.bookmark",
                        "startPosition": "180000"
                    }
                ]
            }
        })))
        .mount(&mock_server)
        .await;

    // Series metadata + child products (BK1 finished, BK2 in_progress, BK3 missing!)
    Mock::given(method("GET"))
        .and(path("/1.0/catalog/products/SER_DUNE"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "product": {
                "asin": "SER_DUNE",
                "title": "Dune Chronicles",
                "relationships": [
                    {"relationship_type": "series", "relationship_to_product": "child", "asin": "BK1", "sequence": "1"},
                    {"relationship_type": "series", "relationship_to_product": "child", "asin": "BK2", "sequence": "2"},
                    {"relationship_type": "series", "relationship_to_product": "child", "asin": "BK3", "sequence": "3"}
                ]
            }
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/1.0/catalog/products"))
        .and(query_param("asins", "BK1,BK2,BK3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "products": [
                {"asin": "BK1", "title": "Dune"},
                {"asin": "BK2", "title": "Dune Messiah"},
                {"asin": "BK3", "title": "Children of Dune"}
            ]
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/1.0/annotations/lastpositions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "asin_last_position_heard_annots": [
                {
                    "asin": "BK2",
                    "last_position_heard": {
                        "position_ms": 540_000,
                        "last_updated": "2026-12-27T10:00:00Z",
                        "status": "Sync"
                    }
                }
            ]
        })))
        .mount(&mock_server)
        .await;

    // 1. search_annotations retries after the initial 503, caches the library, and matches notes
    let notes = client
        .search_annotations(Some("mind-killer"), None, "started", Some("note"), 20)
        .await
        .expect("search_annotations");
    assert_eq!(notes["total_matches"], 1);
    assert_eq!(notes["matches"][0]["asin"], "BK1");
    assert_eq!(notes["matches"][0]["book_title"], "Dune");
    assert_eq!(notes["matches"][0]["text"], "Fear is the mind-killer.");
    // 1 initial 503 + 1 retry = 2 calls
    assert_eq!(lib_calls.load(Ordering::SeqCst), 2);

    // 2. get_series_progress reuses the warm 30s library cache (no extra /1.0/library request!)
    let progress = client
        .get_series_progress("SER_DUNE", 50)
        .await
        .expect("get_series_progress");
    assert_eq!(
        lib_calls.load(Ordering::SeqCst),
        2,
        "expected library cache hit"
    );
    assert_eq!(progress["series_title"], "Dune Chronicles");
    assert_eq!(progress["total_in_series"], 3);
    assert_eq!(progress["owned_count"], 2);
    assert_eq!(progress["finished_count"], 1);
    assert_eq!(progress["in_progress_count"], 1);
    assert_eq!(progress["missing_count"], 1);
    assert_eq!(progress["next_up"]["asin"], "BK2");
    assert_eq!(progress["next_up"]["progress_status"], "in_progress");
    assert_eq!(
        progress["books"][1]["last_position"]["position_ms"],
        540_000
    );
    assert_eq!(progress["books"][2]["progress_status"], "not_owned");

    // 3. Library mutations invalidate the library cache
    Mock::given(method("POST"))
        .and(path("/1.0/stats/status/finished"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
        .mount(&mock_server)
        .await;
    client.mark_book_finished("BK2", true).await.unwrap();
    let _ = client.get_library(&LibraryQuery::default()).await.unwrap();
    assert_eq!(
        lib_calls.load(Ordering::SeqCst),
        3,
        "expected cache invalidation after mark_book_finished"
    );
    let by_title = LibraryQuery {
        sort_by: "Title".into(),
        ..Default::default()
    };
    client.get_library(&by_title).await.unwrap();
    client.get_library(&by_title).await.unwrap();
    client.get_library(&LibraryQuery::default()).await.unwrap();
    assert_eq!(
        lib_calls.load(Ordering::SeqCst),
        5,
        "only the latest sort order is cached"
    );
}

#[tokio::test]
async fn test_mcp_resource_templates_prompts_and_invalid_params_errors() {
    let mock_server = MockServer::start().await;
    let (_, pem) = generate_test_rsa_pem();
    let auth = make_test_authenticator(&pem);
    let fixed_client = AudibleClient::from_authenticator(auth, None)
        .expect("client")
        .with_base_urls(mock_server.uri(), format!("{}/sidecar", mock_server.uri()));

    Mock::given(method("GET"))
        .and(path("/1.0/library/B001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "item": {
                "asin": "B001",
                "title": "Project Hail Mary",
                "authors": [{"name": "Andy Weir"}]
            }
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/1.0/content/B001/metadata"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "content_metadata": {
                "content_reference": {"acr": "ACR_PHM"},
                "chapter_info": {
                    "runtime_length_ms": 600_000,
                    "chapters": [
                        {"title": "Chapter 1", "start_offset_ms": 0, "length_ms": 300_000},
                        {"title": "Chapter 2", "start_offset_ms": 300_000, "length_ms": 300_000}
                    ]
                }
            }
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/sidecar"))
        .and(query_param("key", "B001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "payload": {
                "records": [
                    {
                        "type": "audible.note",
                        "startPosition": "310000",
                        "text": "Amaze! Amaze! Amaze!"
                    }
                ]
            }
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/1.0/library"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [
                {"asin": "B001", "title": "Project Hail Mary", "is_finished": true, "percent_complete": 100.0}
            ]
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/1.0/catalog/products/SER1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "product": {
                "asin": "SER1",
                "title": "Weir Sci-Fi",
                "relationships": [
                    {"relationship_type": "series", "relationship_to_product": "child", "asin": "B001", "sequence": "1"}
                ]
            }
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/1.0/catalog/products"))
        .and(query_param("asins", "B001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "products": [{"asin": "B001", "title": "Project Hail Mary"}]
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/1.0/annotations/lastpositions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "asin_last_position_heard_annots": []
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

    // 1. Verify MCP Resource Templates
    let templates = client
        .list_all_resource_templates()
        .await
        .expect("list_all_resource_templates");
    let uris: Vec<&str> = templates.iter().map(|t| t.uri_template.as_str()).collect();
    assert_eq!(
        uris,
        vec![
            "audible://book/{asin}",
            "audible://book/{asin}/chapters",
            "audible://book/{asin}/annotations",
            "audible://book/{asin}/notes.md",
            "audible://series/{asin}/progress",
        ]
    );

    // Read dynamic templated resources
    let notes_res = client
        .read_resource(ReadResourceRequestParams::new(
            "audible://book/B001/notes.md",
        ))
        .await
        .expect("read notes.md resource");
    let notes_md = match &notes_res.contents[0] {
        rmcp::model::ResourceContents::TextResourceContents { text, .. } => text.clone(),
        other => panic!("expected markdown text, got {other:?}"),
    };
    assert!(notes_md.contains("# Project Hail Mary"));
    assert!(notes_md.contains("Chapter 2"));
    assert!(notes_md.contains("Amaze! Amaze! Amaze!"));

    let chapters_res = client
        .read_resource(ReadResourceRequestParams::new(
            "audible://book/B001/chapters",
        ))
        .await
        .expect("read chapters resource");
    let chapters_txt = match &chapters_res.contents[0] {
        rmcp::model::ResourceContents::TextResourceContents { text, .. } => text,
        other => panic!("expected chapters json, got {other:?}"),
    };
    let chapters_json: Value = serde_json::from_str(chapters_txt).unwrap();
    assert_eq!(chapters_json["chapter_count"], 2);

    let series_res = client
        .read_resource(ReadResourceRequestParams::new(
            "audible://series/SER1/progress",
        ))
        .await
        .expect("read series progress resource");
    let series_txt = match &series_res.contents[0] {
        rmcp::model::ResourceContents::TextResourceContents { text, .. } => text,
        other => panic!("expected series json, got {other:?}"),
    };
    let series_json: Value = serde_json::from_str(series_txt).unwrap();
    assert_eq!(series_json["finished_count"], 1);
    assert_eq!(series_json["series_completion_percent"], 100.0);

    // 2. Verify MCP Prompts
    let prompts = client.list_all_prompts().await.expect("list_all_prompts");
    let prompt_names: Vec<&str> = prompts.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        prompt_names,
        vec![
            "continue_listening",
            "study_notes",
            "series_roadmap",
            "next_listen",
        ]
    );

    let study_prompt = client
        .get_prompt(
            GetPromptRequestParams::new("study_notes").with_arguments(
                json!({"asin": "B001", "focus": "Astrophage"})
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .expect("get study_notes prompt");
    assert_eq!(study_prompt.messages.len(), 1);

    // Missing required argument ('asin') returns INVALID_PARAMS
    assert!(
        client
            .get_prompt(GetPromptRequestParams::new("study_notes"))
            .await
            .is_err()
    );

    // 3. Invalid tool parameter (e.g. traversal ASIN) maps to MCP INVALID_PARAMS (-32602)
    let bad_call = client
        .call_tool(
            CallToolRequestParams::new("get_book_details")
                .with_arguments(json!({"asin": "../checkout"}).as_object().unwrap().clone()),
        )
        .await;
    let err = bad_call.expect_err("traversal ASIN must fail");
    assert!(
        format!("{err:?}").contains("-32602") || format!("{err}").contains("path separators"),
        "expected INVALID_PARAMS (-32602), got: {err:?}"
    );

    client.cancel().await.expect("cancel");
    server_handle.abort();
}

#[test]
fn test_audiobook_format_bitrate_and_ffmpeg_arguments() {
    assert_eq!(AudioFormat::parse("MP3").unwrap(), AudioFormat::Mp3);
    assert_eq!(AudioFormat::parse(" .m4b ").unwrap(), AudioFormat::M4b);
    assert_eq!(
        AudioFormat::from_output_path(std::path::Path::new("book.flac")),
        Some(AudioFormat::Flac)
    );
    assert!(AudioFormat::parse("exe").is_err());

    assert_eq!(
        validate_bitrate(AudioFormat::Mp3, None).unwrap().as_deref(),
        Some("128k")
    );
    assert_eq!(
        validate_bitrate(AudioFormat::Opus, Some("192k"))
            .unwrap()
            .as_deref(),
        Some("192k")
    );
    assert_eq!(
        validate_bitrate(AudioFormat::Ogg, Some("160"))
            .unwrap()
            .as_deref(),
        Some("160k")
    );
    assert!(validate_bitrate(AudioFormat::Flac, None).unwrap().is_none());
    assert!(validate_bitrate(AudioFormat::Mp3, Some("999k")).is_err());
    assert!(validate_bitrate(AudioFormat::Mp3, Some("128;rm")).is_err());
    assert!(validate_bitrate(AudioFormat::Flac, Some("128k")).is_err());

    let key_hex = "00112233445566778899aabbccddeeff";
    let iv_hex = "ffeeddccbbaa99887766554433221100";
    let key = DecryptKey::audible(key_hex, &iv_hex.to_ascii_uppercase()).unwrap();
    assert!(DecryptKey::audible("deadbeef", "cafebabe").is_err());
    assert!(DecryptKey::audible("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", iv_hex).is_err());

    let args = ffmpeg_args(
        std::path::Path::new("input.aaxc"),
        std::path::Path::new("output.mp3"),
        &key,
        AudioFormat::Mp3,
        Some("192k"),
    )
    .unwrap();
    let args: Vec<String> = args
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-audible_key" && w[1] == key_hex)
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-audible_iv" && w[1] == iv_hex)
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-c:a" && w[1] == "libmp3lame")
    );
    assert!(args.windows(2).any(|w| w[0] == "-b:a" && w[1] == "192k"));
    assert_eq!(args.last().map(String::as_str), Some("output.mp3"));
    assert!(
        args.iter().position(|a| a == "-audible_key").unwrap()
            < args.iter().position(|a| a == "-i").unwrap()
    );

    let activation = DecryptKey::activation_bytes("ABCDEF01").unwrap();
    assert_eq!(activation, DecryptKey::ActivationBytes("abcdef01".into()));
    assert!(DecryptKey::activation_bytes("not-hex!").is_err());
    let args = ffmpeg_args(
        std::path::Path::new("input.aax"),
        std::path::Path::new("output.m4b"),
        &activation,
        AudioFormat::M4b,
        None,
    )
    .unwrap();
    let args: Vec<String> = args
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-activation_bytes" && w[1] == "abcdef01")
    );
    assert!(args.windows(2).any(|w| w[0] == "-c:a" && w[1] == "copy"));
    let validate: Vec<String> = validate_output_args(std::path::Path::new("output.m4b"))
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(validate.contains(&"-xerror".to_string()));
    assert!(validate.windows(2).any(|w| w[0] == "-t" && w[1] == "10"));
    assert!(validate.windows(2).any(|w| w[0] == "-f" && w[1] == "null"));
    assert_eq!(validate.last().map(String::as_str), Some("-"));
}

#[cfg(unix)]
#[tokio::test]
async fn test_download_audiobook_decrypts_converts_and_keeps_secrets_private() {
    use std::os::unix::fs::PermissionsExt;

    let mock_server = MockServer::start().await;
    let (_, pem) = generate_test_rsa_pem();
    let mut auth = make_test_authenticator(&pem);
    auth.data.device_info = Some(json!({
        "device_type": "A2CZJGKL2JJUM",
        "device_serial_number": "SERIAL1234567890"
    }));
    auth.data.customer_info = Some(json!({
        "user_id": "amzn1.account.TESTCUST"
    }));
    let client = AudibleClient::from_authenticator(auth, None)
        .expect("client")
        .with_base_urls(mock_server.uri(), format!("{}/sidecar", mock_server.uri()))
        .with_extra_base_urls(Some(mock_server.uri()), Some(mock_server.uri()));

    let tmp = tempfile::tempdir().unwrap();
    let args_file = tmp.path().join("ffmpeg-args.txt");
    let fake_ffmpeg = tmp.path().join("fake-ffmpeg.sh");
    std::fs::write(
        &fake_ffmpeg,
        format!(
            "#!/bin/sh\nfor last; do :; done\nif [ \"$last\" = \"-\" ]; then exit 0; fi\nfor a in \"$@\"; do\n  if [ \"$a\" = \"libvorbis\" ]; then\n    echo \"Unknown encoder 'libvorbis'\" >&2\n    exit 1\n  fi\ndone\nprintf '%s\\n' \"$@\" > '{}'\nprintf 'converted audio' > \"$last\"\n",
            args_file.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake_ffmpeg, std::fs::Permissions::from_mode(0o755)).unwrap();
    struct EnvRestore(Option<std::ffi::OsString>);
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            unsafe {
                match &self.0 {
                    Some(value) => std::env::set_var("AUDIBLE_FFMPEG", value),
                    None => std::env::remove_var("AUDIBLE_FFMPEG"),
                }
            }
        }
    }
    let _env_restore = EnvRestore(std::env::var_os("AUDIBLE_FFMPEG"));
    unsafe { std::env::set_var("AUDIBLE_FFMPEG", &fake_ffmpeg) };

    // ADRM / AAXC license with encrypted voucher
    let voucher_key = "00112233445566778899aabbccddeeff";
    let voucher_iv = "ffeeddccbbaa99887766554433221100";
    let digest = Sha256::digest(b"A2CZJGKL2JJUMSERIAL1234567890amzn1.account.TESTCUSTB100");
    let mut vbuf = format!(r#"{{"key":"{voucher_key}","iv":"{voucher_iv}"}}"#).into_bytes();
    let rem = vbuf.len() % 16;
    if rem != 0 {
        vbuf.resize(vbuf.len() + (16 - rem), 0);
    }
    let vlen = vbuf.len();
    cbc::Encryptor::<Aes128>::new_from_slices(&digest[..16], &digest[16..32])
        .unwrap()
        .encrypt_padded_mut::<NoPadding>(&mut vbuf, vlen)
        .unwrap();
    let voucher_b64 = B64.encode(&vbuf);
    Mock::given(method("POST"))
        .and(path("/1.0/content/B100/licenserequest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "content_license": {
                "asin": "B100",
                "status_code": "Granted",
                "license_response": voucher_b64,
                "content_metadata": {
                    "content_url": {"offline_url": format!("{}/audio-B100?token=private", mock_server.uri())},
                    "content_reference": {"content_size_in_bytes": 17}
                }
            }
        })))
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/audio-B100"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"encrypted payload".to_vec()))
        .expect(1)
        .mount(&mock_server)
        .await;

    // Legacy MPEG / AAX license plus activation bytes
    Mock::given(method("POST"))
        .and(path("/1.0/content/B200/licenserequest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "content_license": {
                "asin": "B200",
                "status_code": "Granted",
                "content_metadata": {
                    "content_url": {"offline_url": format!("{}/audio-B200?token=legacy", mock_server.uri())},
                    "content_reference": {"content_size_in_bytes": 13}
                }
            }
        })))
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/audio-B200"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"encrypted aax".to_vec()))
        .expect(1)
        .mount(&mock_server)
        .await;
    let mut act_blob = vec![0u8; 0x300];
    act_blob[0..8].copy_from_slice(b"group_id");
    let tail_start = act_blob.len() - 0x238;
    act_blob[tail_start..tail_start + 4].copy_from_slice(&0xabcdef01u32.to_le_bytes());
    Mock::given(method("GET"))
        .and(path("/license/token"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(act_blob))
        .expect(1)
        .mount(&mock_server)
        .await;

    let server = AudibleMcpServer::with_client(client);
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let server_handle = tokio::spawn(async move {
        let running = server.serve(server_io).await.expect("serve");
        let _ = running.waiting().await;
    });
    let mcp = ().serve(client_io).await.expect("connect MCP client");
    let invoke = |name: &'static str, args: Value| {
        mcp.call_tool(
            CallToolRequestParams::new(name).with_arguments(args.as_object().unwrap().clone()),
        )
    };

    let dest = tmp.path().join("book.mp3");
    let res = invoke(
        "download_audiobook",
        json!({"asin": "B100", "output_path": dest, "format": "mp3", "bitrate": "192k"}),
    )
    .await
    .unwrap();
    let txt = res.content[0].as_text().unwrap().text.clone();
    assert!(!txt.contains(voucher_key));
    assert!(!txt.contains(voucher_iv));
    assert!(!txt.contains("private"));
    assert!(!txt.contains("token"));
    let out: Value = serde_json::from_str(&txt).unwrap();
    assert_eq!(out["asin"], "B100");
    assert_eq!(out["drm_type"], "Adrm");
    assert_eq!(out["format"], "mp3");
    assert_eq!(out["bitrate"], "192k");
    assert_eq!(out["quality"], "High");
    assert_eq!(out["bytes_written"], 15);
    assert_eq!(
        std::fs::read(&dest).unwrap(),
        b"converted audio",
        "fake ffmpeg output must be moved to output_path"
    );
    let ffmpeg_args = std::fs::read_to_string(&args_file).unwrap();
    let args: Vec<&str> = ffmpeg_args.lines().collect();
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-audible_key" && w[1] == voucher_key)
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-audible_iv" && w[1] == voucher_iv)
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-i" && w[1].ends_with("input.aaxc"))
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-c:a" && w[1] == "libmp3lame")
    );
    assert!(args.windows(2).any(|w| w[0] == "-b:a" && w[1] == "192k"));
    assert!(args.last().unwrap().ends_with("output.mp3"));

    // Existing destination is never overwritten (and is rejected before downloading)
    let err = invoke(
        "download_audiobook",
        json!({"asin": "B100", "output_path": dest}),
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("already exists") || format!("{err:?}").contains("already exists")
    );
    assert_eq!(std::fs::read(&dest).unwrap(), b"converted audio");

    // Invalid format fails before creating output
    let bad_dest = tmp.path().join("bad.exe");
    assert!(
        invoke(
            "download_audiobook",
            json!({"asin": "B100", "output_path": bad_dest, "format": "exe"}),
        )
        .await
        .is_err()
    );
    assert!(!bad_dest.exists());

    // Format inference requires a supported extension, and explicit formats must match it
    let txt_dest = tmp.path().join("book.txt");
    assert!(
        invoke(
            "download_audiobook",
            json!({"asin": "B100", "output_path": txt_dest}),
        )
        .await
        .is_err()
    );
    assert!(!txt_dest.exists());
    let mismatch_dest = tmp.path().join("mismatch.m4b");
    assert!(
        invoke(
            "download_audiobook",
            json!({"asin": "B100", "output_path": mismatch_dest, "format": "mp3"}),
        )
        .await
        .is_err()
    );
    assert!(!mismatch_dest.exists());

    // Directory-style paths and dangling symlinks are rejected without overwriting
    let dir_dest = format!("{}/newdir/", tmp.path().display());
    assert!(
        invoke(
            "download_audiobook",
            json!({"asin": "B100", "output_path": dir_dest, "format": "mp3"}),
        )
        .await
        .is_err()
    );
    let link_dest = tmp.path().join("dangling.mp3");
    std::os::unix::fs::symlink(tmp.path().join("missing-target"), &link_dest).unwrap();
    assert!(
        invoke(
            "download_audiobook",
            json!({"asin": "B100", "output_path": link_dest}),
        )
        .await
        .is_err()
    );
    assert!(
        std::fs::symlink_metadata(&link_dest)
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // Legacy AAX path uses activation bytes and stream-copy into M4B
    let dest_m4b = tmp.path().join("legacy.m4b");
    let res = invoke(
        "download_audiobook",
        json!({"asin": "B200", "output_path": dest_m4b, "format": "m4b", "drm_type": "Mpeg"}),
    )
    .await
    .unwrap();
    let out: Value = serde_json::from_str(&res.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(out["asin"], "B200");
    assert_eq!(out["drm_type"], "Mpeg");
    assert_eq!(out["format"], "m4b");
    assert!(out["bitrate"].is_null());
    assert_eq!(std::fs::read(&dest_m4b).unwrap(), b"converted audio");
    let ffmpeg_args = std::fs::read_to_string(&args_file).unwrap();
    let args: Vec<&str> = ffmpeg_args.lines().collect();
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-activation_bytes" && w[1] == "abcdef01")
    );
    assert!(!args.contains(&"-audible_key"));
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-i" && w[1].ends_with("input.aax"))
    );
    assert!(args.windows(2).any(|w| w[0] == "-c:a" && w[1] == "copy"));

    // Auto mode falls back to MPEG when an ADRM voucher is malformed
    let digest = Sha256::digest(b"A2CZJGKL2JJUMSERIAL1234567890amzn1.account.TESTCUSTB300");
    let mut vbuf = br#"{"iv":"ffeeddccbbaa99887766554433221100"}"#.to_vec();
    let rem = vbuf.len() % 16;
    if rem != 0 {
        vbuf.resize(vbuf.len() + (16 - rem), 0);
    }
    let vlen = vbuf.len();
    cbc::Encryptor::<Aes128>::new_from_slices(&digest[..16], &digest[16..32])
        .unwrap()
        .encrypt_padded_mut::<NoPadding>(&mut vbuf, vlen)
        .unwrap();
    let malformed_voucher_b64 = B64.encode(&vbuf);
    let mock_uri = mock_server.uri();
    Mock::given(method("POST"))
        .and(path("/1.0/content/B300/licenserequest"))
        .respond_with(move |req: &wiremock::Request| {
            let body = String::from_utf8_lossy(&req.body);
            if body.contains(r#""drm_type":"Adrm""#) {
                ResponseTemplate::new(200).set_body_json(json!({
                    "content_license": {
                        "asin": "B300",
                        "status_code": "Granted",
                        "license_response": malformed_voucher_b64,
                        "content_metadata": {}
                    }
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "content_license": {
                        "asin": "B300",
                        "status_code": "Granted",
                        "content_metadata": {
                            "content_url": {"offline_url": format!("{mock_uri}/audio-B300")},
                            "content_reference": {"content_size_in_bytes": 14}
                        }
                    }
                }))
            }
        })
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/audio-B300"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"encrypted data".to_vec()))
        .expect(1)
        .mount(&mock_server)
        .await;
    let dest_auto = tmp.path().join("auto.flac");
    let res = invoke(
        "download_audiobook",
        json!({"asin": "B300", "output_path": dest_auto}),
    )
    .await
    .unwrap();
    let out: Value = serde_json::from_str(&res.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(out["drm_type"], "Mpeg");
    assert_eq!(out["format"], "flac");
    assert_eq!(std::fs::read(&dest_auto).unwrap(), b"converted audio");
    let ffmpeg_args = std::fs::read_to_string(&args_file).unwrap();
    let args: Vec<&str> = ffmpeg_args.lines().collect();
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-activation_bytes" && w[1] == "abcdef01")
    );
    assert!(args.windows(2).any(|w| w[0] == "-c:a" && w[1] == "flac"));
    assert!(!args.contains(&"-audible_key"));

    // Auto mode falls back after a valid ADRM license lacks an offline URL, and
    // OGG falls back to ffmpeg's built-in Vorbis encoder when libvorbis is absent.
    let digest = Sha256::digest(b"A2CZJGKL2JJUMSERIAL1234567890amzn1.account.TESTCUSTB400");
    let mut vbuf = format!(r#"{{"key":"{voucher_key}","iv":"{voucher_iv}"}}"#).into_bytes();
    let rem = vbuf.len() % 16;
    if rem != 0 {
        vbuf.resize(vbuf.len() + (16 - rem), 0);
    }
    let vlen = vbuf.len();
    cbc::Encryptor::<Aes128>::new_from_slices(&digest[..16], &digest[16..32])
        .unwrap()
        .encrypt_padded_mut::<NoPadding>(&mut vbuf, vlen)
        .unwrap();
    let missing_url_voucher_b64 = B64.encode(&vbuf);
    let mock_uri = mock_server.uri();
    Mock::given(method("POST"))
        .and(path("/1.0/content/B400/licenserequest"))
        .respond_with(move |req: &wiremock::Request| {
            let body = String::from_utf8_lossy(&req.body);
            if body.contains(r#""drm_type":"Adrm""#) {
                ResponseTemplate::new(200).set_body_json(json!({
                    "content_license": {
                        "asin": "B400",
                        "status_code": "Granted",
                        "license_response": missing_url_voucher_b64,
                        "content_metadata": {}
                    }
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "content_license": {
                        "asin": "B400",
                        "status_code": "Granted",
                        "content_metadata": {
                            "content_url": {"offline_url": format!("{mock_uri}/audio-B400")},
                            "content_reference": {"content_size_in_bytes": 14}
                        }
                    }
                }))
            }
        })
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/audio-B400"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"encrypted data".to_vec()))
        .expect(1)
        .mount(&mock_server)
        .await;
    let dest_ogg = tmp.path().join("fallback.ogg");
    let res = invoke(
        "download_audiobook",
        json!({"asin": "B400", "output_path": dest_ogg}),
    )
    .await
    .unwrap();
    let out: Value = serde_json::from_str(&res.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(out["drm_type"], "Mpeg");
    assert_eq!(out["format"], "ogg");
    assert_eq!(std::fs::read(&dest_ogg).unwrap(), b"converted audio");
    let ffmpeg_args = std::fs::read_to_string(&args_file).unwrap();
    let args: Vec<&str> = ffmpeg_args.lines().collect();
    assert!(args.windows(2).any(|w| w[0] == "-c:a" && w[1] == "vorbis"));
    assert!(args.windows(2).any(|w| w[0] == "-strict" && w[1] == "-2"));
    assert!(args.windows(2).any(|w| w[0] == "-ac" && w[1] == "2"));
    assert!(!args.contains(&"libvorbis"));
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-activation_bytes" && w[1] == "abcdef01")
    );

    mcp.cancel().await.expect("cancel");
    server_handle.abort();
}
