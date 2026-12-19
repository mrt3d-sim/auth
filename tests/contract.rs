//! Every endpoint and status code of `../platform/contracts/auth/openapi.yaml`, with real answers, and its fixtures.

mod common;

use std::{collections::BTreeSet, fs, path::PathBuf};

use auth::keys::Verifier;
use axum::http::Method;
use common::{Answer, Browser, RIGHT, TestDb, required, router, unreachable_pool};
use serde_json::{Value, json};

/// `None` (skip) without `platform`, unless `AUTH_REQUIRE_PLATFORM=1`.
fn contract(file: &str) -> Option<String> {
    let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../platform/contracts/auth");
    let file = folder.join(file);
    if !file.exists() && !required("AUTH_REQUIRE_PLATFORM") {
        eprintln!("skipped: {} not found", file.display());
        return None;
    }
    Some(fs::read_to_string(file).unwrap())
}

/// Validates status, media type, body and headers; returns the key of what it checked.
fn check(contract: &Value, method: &str, path: &str, answer: &Answer) -> String {
    let key = format!("{method} {path} {}", answer.status);
    let responses = &contract["paths"][path][method]["responses"];
    let mut declared = &responses[answer.status.to_string()];
    if let Some(reference) = declared["$ref"].as_str() {
        declared = contract.pointer(&reference[1..]).unwrap();
    }
    assert!(declared.is_object(), "{key} is not in the contract");
    if let Some(content) = declared["content"].as_object() {
        let media_type = answer.header("content-type").split(';').next().unwrap();
        let schema = &content
            .get(media_type)
            .unwrap_or_else(|| panic!("{key}: {media_type}"))["schema"];
        let mut schema = schema.as_object().unwrap().clone();
        schema.insert("components".into(), contract["components"].clone());
        let validator = jsonschema::draft202012::new(&schema.into()).unwrap();
        let body = match media_type {
            "application/json" => answer.json(),
            _ => json!(answer.text),
        };
        validator
            .validate(&body)
            .unwrap_or_else(|e| panic!("{key}: {e}"));
        if media_type == "application/json" {
            assert!(!validator.is_valid(&json!({ "unknown": 1 })), "{key}");
        }
    } else {
        assert_eq!(answer.text, "", "{key}");
    }
    for (name, _) in declared["headers"].as_object().into_iter().flatten() {
        assert!(!answer.header(name).is_empty(), "{key}: {name}");
    }
    assert!((1..=64).contains(&answer.header("x-request-id").len()));
    key
}

#[tokio::test]
async fn answers_match_the_contract() {
    let Some(contract) = contract("openapi.yaml") else {
        return;
    };
    let contract: Value = {
        // The key set has a member `y`, which old YAML reads as a boolean.
        let options = serde_saphyr::options! { strict_booleans: true };
        serde_saphyr::from_str_with_options(&contract, options).unwrap()
    };
    let Some((db, pool)) = TestDb::with_accounts("contract").await else {
        return;
    };
    let app = router(&pool);
    let mut visitor = Browser::new(&app);
    let mut offline = Browser::new(&router(&unreachable_pool()));
    let mut done = BTreeSet::new();

    for path in ["/healthz", "/readyz", "/.well-known/jwks.json", "/sign-in"] {
        let answer = visitor.get(path).await;
        assert_eq!(answer.status, 200, "{path}");
        done.insert(check(&contract, "get", path, &answer));
    }
    done.insert(check(
        &contract,
        "get",
        "/readyz",
        &offline.get("/readyz").await,
    ));

    const SESSION: &str = "/v1/session";
    const REFRESH: &str = "/v1/session/refresh";
    let answer = visitor.get(SESSION).await;
    done.insert(check(&contract, "get", SESSION, &answer));
    assert_eq!(answer.json()["state"], "signed_out");
    for (login, admin_url) in [
        ("otto", Value::Null),
        ("olga", json!("http://localhost:8082/admin")),
    ] {
        let mut browser = Browser::new(&app);
        browser.sign_in(login, RIGHT).await.location();
        let answer = browser.get("/sign-in").await;
        done.insert(check(&contract, "get", "/sign-in", &answer));
        let answer = browser.get(SESSION).await;
        check(&contract, "get", SESSION, &answer);
        assert_eq!(answer.json()["state"], "signed_in");
        assert_eq!(answer.json()["user"]["admin_url"], admin_url);
        browser.cookies.remove("mrt3d_access").unwrap();
        let answer = browser.get(SESSION).await;
        check(&contract, "get", SESSION, &answer);
        assert_eq!(answer.json()["state"], "expired");
    }

    // A real session while the database is away.
    let mut browser = Browser::new(&app);
    browser.sign_in("otto", RIGHT).await.location();
    pool.close().await;
    let answer = browser.get(SESSION).await;
    done.insert(check(&contract, "get", SESSION, &answer));
    let answer = browser.post(REFRESH, &[]).await;
    done.insert(check(&contract, "post", REFRESH, &answer));

    let pool = db.pool().await;
    let app = router(&pool);
    let mut browser = Browser::new(&app);
    let answer = browser.post(REFRESH, &[]).await;
    assert_eq!(answer.json()["reason"], "session_ended");
    done.insert(check(&contract, "post", REFRESH, &answer));
    browser.sign_in("otto", RIGHT).await.location();
    let answer = browser.post(REFRESH, &[]).await;
    done.insert(check(&contract, "post", REFRESH, &answer));

    const RESUME: &str = "/v1/session/resume";
    let answer = browser.get(RESUME).await;
    done.insert(check(&contract, "get", RESUME, &answer));
    const SIGN_OUT: &str = "/v1/session/sign-out";
    let answer = browser.post(SIGN_OUT, &[]).await;
    done.insert(check(&contract, "post", SIGN_OUT, &answer));
    browser.origin = None;
    for path in [REFRESH, SIGN_OUT] {
        let answer = browser.post(path, &[]).await;
        assert_eq!(answer.json()["reason"], "origin");
        done.insert(check(&contract, "post", path, &answer));
    }

    let unknown = [
        ("cookie", "mrt3d_refresh=unknown"),
        ("origin", common::ORIGIN),
    ];
    let answer = loop {
        let answer = browser
            .send(Method::POST, REFRESH, &unknown, String::new())
            .await;
        if answer.status != 401 {
            break answer;
        }
    };
    assert_eq!(answer.json()["reason"], "limit");
    done.insert(check(&contract, "post", REFRESH, &answer));

    let declared: BTreeSet<_> = contract["paths"]
        .as_object()
        .unwrap()
        .iter()
        .flat_map(|(path, methods)| {
            let methods = methods.as_object().unwrap().iter();
            methods.map(move |(method, operation)| (path, method, operation))
        })
        .flat_map(|(path, method, operation)| {
            let statuses = operation["responses"].as_object().unwrap().keys();
            statuses.map(move |status| format!("{method} {path} {status}"))
        })
        .collect();
    assert_eq!(done, declared);
    db.drop().await;
}

/// `cms` and `api` test against the same file, so all three read a token the same way.
#[test]
fn the_fixture_tokens_are_accepted_and_refused_as_agreed() {
    let Some(set) = contract("fixtures/jwks.json") else {
        return;
    };
    let set: Value = serde_json::from_str(&set).unwrap();
    let fixture: Value = serde_json::from_str(&contract("fixtures/tokens.json").unwrap()).unwrap();
    let verifier = Verifier::new(&set, fixture["issuer"].as_str().unwrap()).unwrap();
    let tokens = fixture["tokens"].as_object().unwrap();
    assert!(tokens.len() >= 8);
    for (name, token) in tokens {
        let claims = verifier.verify(token["jwt"].as_str().unwrap());
        assert_eq!(json!(claims.is_some()), token["accept"], "{name}");
    }
    let good = verifier.verify(tokens["good"]["jwt"].as_str().unwrap());
    assert_eq!(serde_json::to_value(good).unwrap(), fixture["claims"]);
}

/// The key id of the fixture was made by another program from the same rule.
#[tokio::test]
async fn the_key_id_is_the_thumbprint_of_rfc_7638() {
    let mut browser = Browser::new(&router(&unreachable_pool()));
    let answer = browser.get("/.well-known/jwks.json").await;
    assert_eq!(answer.header("cache-control"), "public, max-age=300");
    let thumbprint = |key: &Value| {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use sha2::{Digest, Sha256};
        let (x, y) = (key["x"].as_str().unwrap(), key["y"].as_str().unwrap());
        let text = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        json!(URL_SAFE_NO_PAD.encode(Sha256::digest(text)))
    };
    let set = answer.json();
    assert_eq!(set["keys"].as_array().unwrap().len(), 1);
    assert_eq!(thumbprint(&set["keys"][0]), set["keys"][0]["kid"]);
    if let Some(fixture) = contract("fixtures/jwks.json") {
        let fixture: Value = serde_json::from_str(&fixture).unwrap();
        assert_eq!(thumbprint(&fixture["keys"][0]), fixture["keys"][0]["kid"]);
    }
}

/// `cms` compiles the same file, so both speak of the same messages.
#[test]
fn the_copy_of_the_proto_is_the_one_of_platform() {
    const FILE: &str = "proto/mrt3d/auth/v1/auth.proto";
    let Some(original) = contract(FILE) else {
        return;
    };
    let copy = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join(FILE);
    let copy = fs::read_to_string(copy).unwrap();
    assert!(copy == original, "run `pnpm sync:upstream` in e2e");
}
