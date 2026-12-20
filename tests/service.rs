//! Health, the real process, and its log.

mod common;

use std::{
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    process::Command,
    time::{Duration, Instant},
};

use auth::proto::{CheckPermissionRequest, access_service_client::AccessServiceClient};
use common::{
    Browser, Log, RIGHT, TestDb, app_with_patience, program, router, texts, unreachable_pool,
};
use serde_json::{Value, json};
use sqlx::{ConnectOptions, PgPool};
use tonic::{Code, transport::Channel};

#[tokio::test]
async fn readyz_follows_the_database() {
    let Some(db) = TestDb::create("readyz").await else {
        return;
    };
    let mut browser = Browser::new(&router(&db.pool().await));
    let up = json!({ "status": "ready", "checks": { "postgres": "ok" } });
    let down = json!({ "status": "not_ready", "checks": { "postgres": "fail" } });

    let answer = browser.get("/readyz").await;
    assert_eq!((answer.status, answer.json()), (200, up.clone()));
    db.admin_sql("ALTER DATABASE {} ALLOW_CONNECTIONS false")
        .await;
    db.admin_sql("DO $$ BEGIN PERFORM pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{}'; END $$")
        .await;
    let answer = browser.get("/readyz").await;
    assert_eq!((answer.status, answer.json()), (503, down));
    assert_eq!(browser.get("/healthz").await.status, 200);
    db.admin_sql("ALTER DATABASE {} ALLOW_CONNECTIONS true")
        .await;
    let answer = browser.get("/readyz").await;
    assert_eq!((answer.status, answer.json()), (200, up));
    db.drop().await;
}

#[tokio::test]
async fn nothing_hangs_with_the_database() {
    // Accepts connections but never answers.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let dsn = format!("postgres://auth@{}/auth", silent.local_addr().unwrap());
    let pool = PgPool::connect_lazy(&dsn).unwrap();
    let mut browser = Browser::new(&auth::router(app_with_patience(&pool, &[], 1)));
    let start = Instant::now();
    assert_eq!(browser.get("/readyz").await.status, 503);
    assert!(start.elapsed() < Duration::from_secs(10));
    let start = Instant::now();
    assert_eq!(browser.sign_in("otto", RIGHT).await.status, 503);
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[tokio::test]
async fn log_lines_have_the_shared_fields_and_the_request_id() {
    let (log, _guard) = Log::start();
    tracing::info!(level = "mine", error = "cause", count = 3, "started");
    let line = log.take().remove(0);
    let keys: Vec<_> = line.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["count", "err", "level", "msg", "service", "ts"]);
    assert_eq!(line["level"], "INFO");
    assert_eq!(line["service"], "auth");
    assert_eq!(line["err"], "cause");

    let mut browser = Browser::new(&router(&unreachable_pool()));
    // The audit log keeps the id, so a browser does not choose it.
    for sent in ["web-42_a.B", "two words", ""] {
        let headers = [("x-request-id", sent)];
        let answer = browser
            .send(axum::http::Method::GET, "/readyz", &headers, String::new())
            .await;
        assert_eq!(answer.status, 503);
        let id = answer.header("x-request-id");
        assert!(id.len() == 16 && id != sent, "{sent:?} became {id}");
        let lines = log.take();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["level"], "ERROR");
        assert_eq!(lines[0]["request_id"], id);
    }
}

#[tokio::test]
async fn sign_in_lines_name_accounts_by_id_and_hold_nothing_secret() {
    let Some((db, pool)) = TestDb::with_accounts("log").await else {
        return;
    };
    let id = texts(
        &pool,
        "SELECT id::text FROM auth.users WHERE login = 'otto'",
    )
    .await;
    let id = Some(id[0].as_str());
    let app = router(&pool);
    let (log, _guard) = Log::start();
    for (login, password, user, outcome) in [
        ("otto", RIGHT, id, "signed_in"),
        ("otto", "wrong", id, "credentials"),
        // The password in the first field.
        ("hunter2", "x", None, "credentials"),
        ("otto", "wrong", id, "credentials"),
        ("otto", "wrong", id, "credentials"),
        ("otto", "wrong", id, "credentials"),
        ("otto", "wrong", id, "credentials"),
        ("otto", "wrong", id, "limit"),
    ] {
        let answer = Browser::new(&app).sign_in(login, password).await;
        // `take` looks for the password.
        let lines = log.take();
        assert_eq!(lines.len(), 1, "{lines:?}");
        let line = &lines[0];
        assert_eq!(line["request_id"], answer.header("x-request-id"));
        assert_eq!(
            (line["user"].as_str(), &line["outcome"]),
            (user, &json!(outcome))
        );
        for cookie in answer.set_cookies() {
            let value = cookie.split(['=', ';']).nth(1).unwrap();
            assert!(!line.to_string().contains(value));
        }
    }
    db.drop().await;
}

#[test]
fn process_fails_without_a_valid_setting_and_does_not_print_it() {
    for (dsn, message) in [
        ("", "AUTH_POSTGRES_DSN is not set"),
        (
            "postgres://u:hunter2@db:port/x",
            "not a valid PostgreSQL URL",
        ),
    ] {
        let output = program(dsn).output().unwrap();
        let log = String::from_utf8(output.stdout).unwrap();
        assert!(!output.status.success());
        assert!(log.contains(message), "{log}");
        assert!(!log.contains("hunter2"), "{log}");
    }
    let output = program("").arg("sreve").output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8(output.stderr).unwrap().contains("usage"));
}

/// Decision 243: a hosted service never signs with a key that goes away with its container.
#[tokio::test]
async fn without_a_key_it_serves_only_for_development() {
    const NONE: &str = "there is no signing key: set AUTH_SIGNING_KEY";
    const DSN: &str = "postgres://auth@127.0.0.1:1/auth";
    let file = env::temp_dir().join(format!("auth-service-key-{}", std::process::id()));
    let _ = fs::remove_file(&file);
    for (mode, text, message) in [
        ("", None, NONE),
        ("false", None, NONE),
        ("1", None, "AUTH_DEV_MODE must be true or false"),
        // Half a key is none.
        ("", Some("AAAA"), NONE),
    ] {
        if let Some(text) = text {
            fs::write(&file, text).unwrap();
        }
        let mut process = program(DSN);
        process
            .env("AUTH_DEV_MODE", mode)
            .env("AUTH_KEY_FILE", &file);
        let output = process.output().unwrap();
        let log = String::from_utf8(output.stdout).unwrap();
        assert!(
            !output.status.success() && log.contains(message),
            "{mode:?}: {log}"
        );
        // Nothing was made.
        assert_eq!(fs::read_to_string(&file).ok().as_deref(), text);
    }

    // A file that was there before the start is a key like any other.
    let Some(db) = TestDb::create("service_key").await else {
        return;
    };
    let key = program("").args(["key", "generate"]).output().unwrap();
    fs::write(&file, &key.stdout).unwrap();
    let mut process = program(db.options.to_url_lossy().as_ref())
        .env("AUTH_KEY_FILE", &file)
        .spawn()
        .unwrap();
    let lines = BufReader::new(process.stdout.take().unwrap()).lines();
    let log: Vec<_> = lines
        .map(Result::unwrap)
        .take_while(|line| !line.contains(r#""listening""#))
        .collect();
    let listens = process.try_wait().unwrap().is_none();
    process.kill().unwrap();
    process.wait().unwrap();
    fs::remove_file(&file).unwrap();
    assert!(listens && !log.concat().contains("WARN"), "{log:?}");
    db.drop().await;
}

#[tokio::test]
async fn process_migrates_serves_and_stops_on_sigterm() {
    let Some(db) = TestDb::create("process").await else {
        return;
    };
    let dsn = format!("{}&hint=hunter2", db.options.to_url_lossy());
    let mut process = program(&dsn).env("AUTH_DEV_MODE", "true").spawn().unwrap();
    let mut lines = BufReader::new(process.stdout.take().unwrap()).lines();
    let mut log = Vec::new();
    let addr = loop {
        let line = lines
            .next()
            .expect("auth stopped before it listened")
            .unwrap();
        let entry: Value = serde_json::from_str(&line).expect("a log line is JSON");
        assert_eq!(entry["service"], "auth", "{line}");
        log.push(line);
        if entry["msg"] == "listening" {
            break entry["addr"].as_str().unwrap().to_owned();
        }
    };
    // `cms` connects to the second port.
    let grpc = log.iter().find(|line| line.contains("gRPC")).unwrap();
    let grpc: Value = serde_json::from_str(grpc).unwrap();
    let channel = Channel::from_shared(format!("http://{}", grpc["addr"].as_str().unwrap()));
    let channel = channel.unwrap().connect().await.unwrap();
    let mut client = AccessServiceClient::new(channel);
    let refused = client.check_permission(CheckPermissionRequest::default());
    let refused = refused.await.unwrap_err();
    assert_eq!(refused.code(), Code::Unauthenticated);
    assert_eq!(
        refused.metadata().get("x-reason").unwrap(),
        "unauthenticated"
    );

    let warnings: Vec<_> = log.iter().filter(|line| line.contains("WARN")).collect();
    assert_eq!(warnings.len(), 1, "{log:?}");
    assert!(warnings[0].contains("AUTH_SIGNING_KEY is not set"));

    // Never finishes its request; it must not block the shutdown.
    let mut stuck = TcpStream::connect(&addr).unwrap();
    stuck.write_all(b"GET /healthz").unwrap();
    // The second one has an allowance for each client, so it needs the address of the peer.
    for (path, status) in [("/readyz", "200 OK"), ("/setup/unknown", "404")] {
        let mut stream = TcpStream::connect(&addr).unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: auth\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        let expected = format!("HTTP/1.1 {status}");
        assert!(response.starts_with(&expected), "{response}");
    }

    let kill = format!("kill -TERM {}", process.id());
    let killed = Command::new("sh").args(["-c", &kill]).status().unwrap();
    assert!(killed.success());
    let start = Instant::now();
    assert!(process.wait().unwrap().success());
    assert!(start.elapsed() < Duration::from_secs(8));
    log.extend(lines.map(Result::unwrap));
    assert!(log.last().unwrap().contains("stopped"), "{log:?}");
    assert!(!log.concat().contains("hunter2"), "{log:?}");
    db.drop().await;
}
