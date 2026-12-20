//! What other services hear about a change to an account, and that nothing waits for RabbitMQ.

mod common;

use std::{env, io::Write, process::Stdio, time::Duration, time::Instant};

use auth::{
    App, accounts,
    proto::{
        DeleteUserRequest, DisableUserRequest, EnableUserRequest, RevokeUserSessionsRequest,
        RolePermissionChange, SetUserRolesRequest, UpdateRolePermissionsRequest,
        role_service_client::RoleServiceClient, user_service_client::UserServiceClient,
    },
};
use axum::Router;
use common::{
    Browser, Log, ORIGIN, RIGHT, TestDb, app, openapi, program, provider::Provider, required, run,
    texts,
};
use lapin::{
    Channel, Connection, ConnectionProperties, ExchangeKind,
    options::{BasicGetOptions, ExchangeDeclareOptions, QueueBindOptions, QueueDeclareOptions},
    types::FieldTable,
};
use serde_json::Value;
use sqlx::{ConnectOptions, PgPool};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tonic::Request;

/// RabbitMQ, or `None` (skip) without one, unless `AUTH_REQUIRE_INFRA=1`.
fn broker() -> Option<String> {
    let url = env::var("AUTH_TEST_AMQP_URL").ok();
    if url.is_none() {
        assert!(!required("AUTH_REQUIRE_INFRA"), "AUTH_TEST_AMQP_URL unset");
        eprintln!("skipped: AUTH_TEST_AMQP_URL is not set");
    }
    // `lapin` reads an address that ends in a slash as one without a virtual host.
    url.map(|url| url.trim_end_matches('/').to_owned())
}

/// What api and cms do: a queue of their own for `user.*`.
struct Consumer {
    _connection: Connection,
    channel: Channel,
    queue: String,
}

impl Consumer {
    async fn start(url: &str) -> Self {
        let connection = Connection::connect(url, ConnectionProperties::default())
            .await
            .unwrap();
        let channel = connection.create_channel().await.unwrap();
        // As the contract says it; RabbitMQ refuses a second declaration that differs.
        let exchange = ExchangeDeclareOptions {
            durable: true,
            ..Default::default()
        };
        channel
            .exchange_declare(
                "mrt3d.auth".into(),
                ExchangeKind::Topic,
                exchange,
                FieldTable::default(),
            )
            .await
            .unwrap();
        let own = QueueDeclareOptions {
            exclusive: true,
            auto_delete: true,
            ..Default::default()
        };
        let queue = channel
            .queue_declare("".into(), own, FieldTable::default())
            .await
            .unwrap();
        let queue = queue.name().to_string();
        channel
            .queue_bind(
                queue.as_str().into(),
                "mrt3d.auth".into(),
                "user.*".into(),
                QueueBindOptions::default(),
                FieldTable::default(),
            )
            .await
            .unwrap();
        Self {
            _connection: connection,
            channel,
            queue,
        }
    }

    /// The events about these accounts until `count` came, as routing key and payload.
    async fn take(&self, users: &[&str], count: usize) -> Vec<(String, Value)> {
        let mut found = Vec::new();
        let start = Instant::now();
        while found.len() < count && start.elapsed() < Duration::from_secs(10) {
            let options = BasicGetOptions { no_ack: true };
            let Some(message) = self
                .channel
                .basic_get(self.queue.as_str().into(), options)
                .await
                .unwrap()
            else {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            };
            let payload: Value = serde_json::from_slice(&message.delivery.data).unwrap();
            // Other tests publish to the same exchange.
            if users.contains(&payload["user_id"].as_str().unwrap()) {
                found.push((message.delivery.routing_key.to_string(), payload));
            }
        }
        assert_eq!(found.len(), count, "{found:?}");
        found
    }
}

/// `olga`, who changes the others.
struct Owner {
    users: UserServiceClient<Router>,
    roles: RoleServiceClient<Router>,
    token: String,
}

impl Owner {
    async fn of(app: &App) -> Self {
        let (person, session, ends) = accounts::for_token(&app.pool, "olga").await.unwrap();
        let service = auth::grpc(app.clone());
        Self {
            users: UserServiceClient::new(service.clone()),
            roles: RoleServiceClient::new(service),
            token: format!("Bearer {}", app.keys.sign(&person, session, ends).unwrap()),
        }
    }

    fn with<T>(&self, message: T) -> Request<T> {
        let mut request = Request::new(message);
        let metadata = request.metadata_mut();
        metadata.insert("authorization", self.token.parse().unwrap());
        metadata.insert("x-request-id", "events-test".parse().unwrap());
        request
    }

    async fn set_roles(&mut self, user_id: &str, roles: &[&str]) {
        let message = SetUserRolesRequest {
            user_id: user_id.into(),
            role_codes: roles.iter().map(|role| role.to_string()).collect(),
        };
        let request = self.with(message);
        self.users.set_user_roles(request).await.unwrap();
    }
}

async fn id_of(pool: &PgPool, login: &str) -> String {
    let sql = format!("SELECT id::text FROM auth.users WHERE login = '{login}'");
    texts(pool, &sql).await.remove(0)
}

#[tokio::test]
async fn every_change_of_rights_is_told_once_per_account() {
    let Some(url) = broker() else { return };
    let Some(contract) = openapi() else { return };
    let Some((db, pool)) = TestDb::with_accounts("events").await else {
        return;
    };
    let consumer = Consumer::start(&url).await;
    let (log, _guard) = Log::start();
    let app = app(&pool, &[("AUTH_AMQP_URL", &url)]);
    log.wait_for("connected to RabbitMQ").await;
    let mut owner = Owner::of(&app).await;
    let (edi, otto) = (id_of(&pool, "edi").await, id_of(&pool, "otto").await);
    let both = [&*edi, &*otto];

    owner.set_roles(&edi, &["editor", "operator"]).await;
    // The same again changes nothing, so nobody is told.
    owner.set_roles(&edi, &["editor", "operator"]).await;
    // Two roles of one account and one of another: one event for each account.
    let changes = ["editor", "operator"].map(|role| RolePermissionChange {
        role_code: role.into(),
        add_permission_codes: vec!["audit.view".into()],
        remove_permission_codes: vec![],
    });
    let request = owner.with(UpdateRolePermissionsRequest {
        changes: changes.into(),
    });
    owner.roles.update_role_permissions(request).await.unwrap();
    let mut browser = Browser::new(&auth::router(app.clone()));
    browser.sign_in("edi", RIGHT).await;
    let fields = [
        ("current", RIGHT),
        ("password", "hunter2 and more of it"),
        ("again", "hunter2 and more of it"),
    ];
    browser
        .post("/account/credentials", &fields)
        .await
        .location();
    let request = owner.with(DisableUserRequest {
        user_id: edi.clone(),
    });
    owner.users.disable_user(request).await.unwrap();
    let request = owner.with(EnableUserRequest {
        user_id: edi.clone(),
    });
    owner.users.enable_user(request).await.unwrap();
    let request = owner.with(DeleteUserRequest {
        user_id: edi.clone(),
    });
    owner.users.delete_user(request).await.unwrap();

    let events = consumer.take(&both, 6).await;
    let told: Vec<_> = events
        .iter()
        .map(|(key, payload)| {
            (
                &**key,
                payload["user_id"].as_str().unwrap(),
                payload["security_version"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(told[0], ("user.roles_changed", &*edi, 2));
    let mut matrix = told[1..3].to_vec();
    matrix.sort_by_key(|(_, _, version)| *version);
    assert_eq!(
        matrix,
        [
            ("user.roles_changed", &*otto, 2),
            ("user.roles_changed", &*edi, 3)
        ]
    );
    assert_eq!(
        told[3..],
        [
            ("user.credentials_changed", &*edi, 4),
            ("user.disabled", &*edi, 5),
            ("user.deleted", &*edi, 7)
        ]
    );

    let schema = event_schema(&contract);
    for (key, payload) in &events {
        schema
            .validate(payload)
            .unwrap_or_else(|e| panic!("{payload}: {e}"));
        assert_eq!(payload["type"], **key);
        // The browser of this test sends no id of its own.
        if key != "user.credentials_changed" {
            assert_eq!(payload["request_id"], "events-test");
        }
    }
    log.take();
    db.drop().await;
}

fn event_schema(contract: &Value) -> jsonschema::Validator {
    let mut schema = contract["components"]["schemas"]["UserEvent"].clone();
    schema["components"] = contract["components"].clone();
    jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&schema)
        .unwrap()
}

/// On the account page, with a link (as from an administrator and from `/forgot`), with Google and on the command line.
#[tokio::test]
async fn every_change_of_credentials_is_told_and_its_browser_goes_on() {
    let Some(url) = broker() else { return };
    let Some(contract) = openapi() else { return };
    let Some((db, pool)) = TestDb::with_accounts("events_credentials").await else {
        return;
    };
    const NEW: &str = "hunter2 and more of it";
    let schema = event_schema(&contract);
    let consumer = Consumer::start(&url).await;
    let provider = Provider::start().await;
    let (log, _guard) = Log::start();
    let app = provider.app(&pool, &[("AUTH_AMQP_URL", &url)]);
    log.wait_for("connected to RabbitMQ").await;
    let edi = id_of(&pool, "edi").await;
    let mut browser = Browser::new(&auth::router(app.clone()));
    browser.sign_in("edi", RIGHT).await.location();

    // One event for each change, also where two things change at once, and the token of the browser is as new.
    let told = async |browser: &mut Browser, version: i32| {
        let (key, payload) = consumer.take(&[&edi], 1).await.remove(0);
        assert_eq!(key, "user.credentials_changed");
        assert!(schema.is_valid(&payload), "{payload}");
        assert_eq!(payload["security_version"], version);
        let claims = app.keys.verifier.verify(browser.cookie("mrt3d_access"));
        assert_eq!(claims.unwrap().ver, version);
        assert_eq!(browser.state().await, "signed_in");
    };
    let new_link = async |by: &str| {
        let code = uuid::Uuid::new_v4().simple().to_string();
        let sql = format!(
            "INSERT INTO auth.setup_links (code_hash, user_id, created_by, expires_at)
             SELECT sha256('{code}'), '{edi}', {by}, now() + interval '1 hour'"
        );
        run(&pool, &sql).await.unwrap();
        code
    };

    let fields = [("current", RIGHT), ("password", NEW), ("again", NEW)];
    browser
        .post("/account/credentials", &fields)
        .await
        .location();
    told(&mut browser, 2).await;

    let fields = [("intent", "link"), ("current", NEW)];
    let to = browser.post("/google/start", &fields).await;
    let back = provider.approve(to.location(), "sub-of-edi", "e@example.org");
    let renew = browser.get(&back).await.location().to_owned();
    browser.get(&renew).await.location();
    told(&mut browser, 3).await;

    let answer = browser.post("/account/google/unlink", &fields[1..]).await;
    browser.get(answer.location()).await.location();
    told(&mut browser, 4).await;

    let olga = "(SELECT id FROM auth.users WHERE login = 'olga')";
    for (by, version) in [(olga, 5), ("NULL", 6)] {
        let path = format!("/setup/{}", new_link(by).await);
        let fields = [("password", NEW), ("again", NEW)];
        browser.post(&path, &fields).await.location();
        told(&mut browser, version).await;
    }
    let code = new_link("NULL").await;
    let to = browser
        .post("/google/start", &[("intent", "setup"), ("code", &code)])
        .await;
    let back = provider.approve(to.location(), "sub-of-edi", "e@example.org");
    let to = browser.get(&back).await.location().to_owned();
    assert!(!to.starts_with(ORIGIN) && !to.contains("problem"), "{to}");
    told(&mut browser, 7).await;

    let mut process = program(db.options.to_url_lossy().as_ref())
        .args(["user", "set-credentials", "--login", "edi"])
        .env("AUTH_AMQP_URL", &url)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let input = process.stdin.take().unwrap().write_all(NEW.as_bytes());
    input.unwrap();
    let output = process.wait_with_output().unwrap();
    let out = String::from_utf8(output.stdout).unwrap();
    assert!(out.contains("services were told"), "{out}");
    let (key, payload) = consumer.take(&[&edi], 1).await.remove(0);
    assert_eq!(key, "user.credentials_changed");
    assert!(schema.is_valid(&payload), "{payload}");
    assert_eq!(payload["security_version"], 8);
    assert_eq!(browser.state().await, "signed_out");
    log.take();
    db.drop().await;
}

/// From outside: by an administrator, from another browser, and because a refresh token came back. Plain signing out tells
/// nobody, and a browser that stays signed in goes on.
#[tokio::test]
async fn sessions_that_end_from_outside_are_told() {
    let Some(url) = broker() else { return };
    let Some(contract) = openapi() else { return };
    let Some((db, pool)) = TestDb::with_accounts("events_sessions").await else {
        return;
    };
    let schema = event_schema(&contract);
    let consumer = Consumer::start(&url).await;
    let (log, _guard) = Log::start();
    let app = app(&pool, &[("AUTH_AMQP_URL", &url)]);
    log.wait_for("connected to RabbitMQ").await;
    let edi = id_of(&pool, "edi").await;
    let mut owner = Owner::of(&app).await;
    let browser = async || {
        let mut browser = Browser::new(&auth::router(app.clone()));
        browser.sign_in("edi", RIGHT).await.location();
        browser
    };
    let session = |browser: &Browser| {
        let claims = app.keys.verifier.verify(browser.cookie("mrt3d_access"));
        claims.unwrap().sid.to_string()
    };
    let told = async |version: i32| {
        let (key, payload) = consumer.take(&[&edi], 1).await.remove(0);
        assert_eq!(key, "user.sessions_ended");
        assert!(schema.is_valid(&payload), "{payload}");
        assert_eq!(payload["security_version"], version);
        let stored = "SELECT security_version::text FROM auth.users WHERE login = 'edi'";
        assert_eq!(texts(&pool, stored).await, [version.to_string()]);
    };
    let revoke = |session_id: String| RevokeUserSessionsRequest {
        user_id: edi.clone(),
        session_id,
    };

    let (mut laptop, mut phone, mut gone) = (browser().await, browser().await, browser().await);
    gone.post("/v1/session/sign-out", &[]).await.location();

    // One session, and then the same again, which ends nothing.
    for ended in [1, 0] {
        let request = owner.with(revoke(session(&phone)));
        let answer = owner.users.revoke_user_sessions(request).await.unwrap();
        assert_eq!(answer.into_inner().revoked, ended);
    }
    told(2).await;
    assert_eq!(phone.state().await, "signed_out");
    assert_eq!(laptop.state().await, "expired");
    assert_eq!(laptop.refresh().await, 204);
    assert_eq!(laptop.state().await, "signed_in");

    // On the account page. This browser comes back with a token of the new version.
    let mut phone = browser().await;
    let to = laptop.post("/account/sessions", &[]).await;
    let to = laptop.get(to.location()).await.location().to_owned();
    assert_eq!(to, format!("{ORIGIN}/account?done=sessions"));
    told(3).await;
    assert_eq!(laptop.state().await, "signed_in");
    assert_eq!(phone.state().await, "signed_out");

    // A copy of a token that was used a while ago.
    let mut copies = [laptop.clone(), laptop.clone()];
    let mut phone = browser().await;
    assert_eq!(laptop.refresh().await, 204);
    run(
        &pool,
        "UPDATE auth.refresh_tokens SET used_at = used_at - interval '11 seconds'",
    )
    .await
    .unwrap();
    let [first, second] = &mut copies;
    assert_eq!(tokio::join!(first.refresh(), second.refresh()), (401, 401));
    told(4).await;
    assert_eq!(laptop.state().await, "signed_out");
    assert_eq!(phone.refresh().await, 204);
    assert_eq!(phone.state().await, "signed_in");

    let request = owner.with(revoke(String::new()));
    owner.users.revoke_user_sessions(request).await.unwrap();
    told(5).await;
    assert_eq!(phone.state().await, "signed_out");
    log.take();
    db.drop().await;
}

/// Forwards to the broker, so that a test can take it away without harm to the others.
fn wire(listener: TcpListener, broker: &str) -> JoinHandle<()> {
    let broker = broker
        .split('@')
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_owned();
    tokio::spawn(async move {
        // Dropped with this task, and the connections with it.
        let mut open = tokio::task::JoinSet::new();
        loop {
            let (mut near, _) = listener.accept().await.unwrap();
            let broker = broker.clone();
            open.spawn(async move {
                let mut far = TcpStream::connect(broker).await.unwrap();
                let _ = copy_bidirectional(&mut near, &mut far).await;
            });
        }
    })
}

#[tokio::test]
async fn without_rabbitmq_everything_works_and_events_come_back_with_it() {
    let Some(url) = broker() else { return };
    let Some((db, pool)) = TestDb::with_accounts("events_down").await else {
        return;
    };
    let address = {
        let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
        free.local_addr().unwrap()
    };
    let (log, _guard) = Log::start();
    let here = format!("amqp://guest:guest@{address}/");
    let app = app(&pool, &[("AUTH_AMQP_URL", &here)]);
    const DOWN: &str = "RabbitMQ is not there; events are lost until it is";
    log.wait_for(DOWN).await;
    let mut owner = Owner::of(&app).await;
    let edi = id_of(&pool, "edi").await;
    let start = Instant::now();
    owner.set_roles(&edi, &["viewer"]).await;
    assert!(start.elapsed() < Duration::from_secs(1));
    tokio::time::sleep(Duration::from_secs(6)).await;

    let consumer = Consumer::start(&url).await;
    let running = wire(TcpListener::bind(address).await.unwrap(), &url);
    log.wait_for("connected to RabbitMQ").await;
    let lines = log.take();
    let downs = lines.iter().filter(|line| line["msg"] == DOWN);
    assert_eq!(downs.count(), 1, "{lines:?}");
    assert!(!format!("{lines:?}").contains("guest"), "{lines:?}");
    owner.set_roles(&edi, &["operator"]).await;
    assert_eq!(consumer.take(&[&edi], 1).await[0].1["security_version"], 3);

    // It goes away and comes back while the service runs.
    running.abort();
    let _ = running.await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    owner.set_roles(&edi, &["viewer"]).await;
    log.wait_for(DOWN).await;
    let _running = wire(TcpListener::bind(address).await.unwrap(), &url);
    log.wait_for("connected to RabbitMQ").await;
    owner.set_roles(&edi, &["operator"]).await;
    assert_eq!(consumer.take(&[&edi], 1).await[0].1["security_version"], 5);
    db.drop().await;
}
