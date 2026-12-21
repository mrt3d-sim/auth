#![allow(dead_code)] // Every test file uses another part of this one.

pub mod provider;

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::Write,
    net::{SocketAddr, TcpListener},
    path::PathBuf,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

use auth::{
    App,
    accounts::{self, NewAccount},
    config::Config,
    keys::{Keys, SigningKey, generate},
};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use serde_json::Value;
use sqlx::{
    AssertSqlSafe, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use tower::ServiceExt;
use url::form_urlencoded;

pub const ORIGIN: &str = "http://localhost:8083";
pub const DASHBOARD: &str = "http://localhost:5173";
/// Made up for the tests; `Log` refuses a line that has "hunter2".
pub const RIGHT: &str = "correct hunter2 battery";

pub fn config(variables: &[(&str, &str)]) -> Config {
    Config::new(|name| match name {
        "AUTH_POSTGRES_DSN" => Some("postgres://auth@unused/auth".into()),
        _ => variables
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.to_string()),
    })
    .unwrap_or_else(|error| panic!("{error}"))
}

pub fn router(pool: &PgPool) -> Router {
    router_with(pool, &[])
}

pub fn router_with(pool: &PgPool, variables: &[(&str, &str)]) -> Router {
    auth::router(app(pool, variables))
}

/// Waits long for the database and the other servers, because on a busy computer all of them are slow, and the limits of
/// the service would fail tests that are about something else.
pub fn app(pool: &PgPool, variables: &[(&str, &str)]) -> App {
    app_with_patience(pool, variables, 100)
}

/// With 1 it waits as long as the service does.
pub fn app_with_patience(pool: &PgPool, variables: &[(&str, &str)], patience: u32) -> App {
    let config = config(variables);
    let key = SigningKey::parse(&generate().unwrap()).unwrap();
    let keys = Keys::new(key, None, &config.public_origin).unwrap();
    let mut app = App::new(pool.clone(), config, keys, patience);
    // Two names in one slot of the limiter share an allowance, with a chance of 1 in 1024 for each pair.
    let names = ["olga", "edi", "otto", "nobody", "hunter2"];
    while BTreeSet::from(names.map(|name| app.limiter.slot(name))).len() < names.len() {
        app.limiter = Default::default();
    }
    app
}

/// A fresh database on the server of `AUTH_TEST_POSTGRES_DSN`, so a test never touches existing data.
pub struct TestDb {
    admin: PgPool,
    name: String,
    pub options: PgConnectOptions,
}

impl TestDb {
    /// `None` (skip) without a server, unless `AUTH_REQUIRE_INFRA=1`.
    pub async fn create(test: &str) -> Option<Self> {
        let Ok(dsn) = env::var("AUTH_TEST_POSTGRES_DSN") else {
            assert!(
                !required("AUTH_REQUIRE_INFRA"),
                "AUTH_TEST_POSTGRES_DSN unset"
            );
            eprintln!("skipped: AUTH_TEST_POSTGRES_DSN is not set");
            return None;
        };
        let admin_options: PgConnectOptions = dsn.parse().unwrap();
        let name = format!("auth_test_{test}");
        let db = Self {
            admin: PgPool::connect_with(admin_options.clone()).await.unwrap(),
            options: admin_options.database(&name),
            name,
        };
        db.admin_sql("DROP DATABASE IF EXISTS {} WITH (FORCE)")
            .await;
        db.admin_sql("CREATE DATABASE {}").await;
        Some(db)
    }

    /// With the tables, and the accounts `olga` (owner), `edi` (editor) and `otto` (operator).
    pub async fn with_accounts(test: &str) -> Option<(Self, PgPool)> {
        let db = Self::create(test).await?;
        let pool = db.pool().await;
        auth::migrate(&pool).await.unwrap();
        for (login, role) in [("olga", "owner"), ("edi", "editor"), ("otto", "operator")] {
            add(&pool, login, &[role]).await.unwrap();
        }
        Some((db, pool))
    }

    pub async fn admin_sql(&self, sql: &str) {
        run(&self.admin, &sql.replace("{}", &self.name))
            .await
            .unwrap();
    }

    pub async fn pool(&self) -> PgPool {
        let patient = PgPoolOptions::new().acquire_timeout(Duration::from_secs(300));
        patient.connect_with(self.options.clone()).await.unwrap()
    }

    pub async fn drop(self) {
        self.admin_sql("DROP DATABASE {} WITH (FORCE)").await;
    }
}

pub async fn add(pool: &PgPool, login: &str, roles: &[&str]) -> Result<String, String> {
    let new = NewAccount {
        login,
        display_name: "",
        email: None,
        roles,
    };
    accounts::create(pool, new, RIGHT.into()).await
}

pub async fn run(pool: &PgPool, sql: &str) -> Result<u64, sqlx::Error> {
    let done = sqlx::query(AssertSqlSafe(sql.to_owned()))
        .execute(pool)
        .await?;
    Ok(done.rows_affected())
}

/// The first column of every row, as text.
pub async fn texts(pool: &PgPool, sql: &str) -> Vec<String> {
    sqlx::query_scalar(AssertSqlSafe(sql.to_owned()))
        .fetch_all(pool)
        .await
        .unwrap()
}

/// Comes back when a connection to this database waits for a lock.
pub async fn until_one_waits(pool: &PgPool) {
    let waiting = "SELECT 'x' FROM pg_stat_activity
        WHERE datname = current_database() AND wait_event_type = 'Lock'";
    let until = async {
        while texts(pool, waiting).await.is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let waited = tokio::time::timeout(Duration::from_secs(60), until).await;
    waited.expect("nobody waits for a lock");
}

/// A file of the contract. `None` (skip) without `platform`, unless `AUTH_REQUIRE_PLATFORM=1`.
pub fn contract(file: &str) -> Option<String> {
    let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../platform/contracts/auth");
    let file = folder.join(file);
    if !file.exists() && !required("AUTH_REQUIRE_PLATFORM") {
        eprintln!("skipped: {} not found", file.display());
        return None;
    }
    Some(fs::read_to_string(file).unwrap())
}

pub fn openapi() -> Option<Value> {
    // The key set has a member `y`, which old YAML reads as a boolean.
    let options = serde_saphyr::options! { strict_booleans: true };
    Some(serde_saphyr::from_str_with_options(&contract("openapi.yaml")?, options).unwrap())
}

pub fn required(variable: &str) -> bool {
    env::var(variable).is_ok_and(|v| v == "1")
}

/// A pool whose server refuses every connection. Without the limit SQLx tries again for 30 s.
pub fn unreachable_pool() -> PgPool {
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let pool = PgPoolOptions::new().acquire_timeout(Duration::from_secs(1));
    pool.connect_lazy(&format!("postgres://auth@{closed}/auth"))
        .unwrap()
}

pub struct Answer {
    pub status: u16,
    pub headers: HeaderMap,
    pub text: String,
}

impl Answer {
    pub fn header(&self, name: &str) -> &str {
        let value = self.headers.get(name);
        value.map_or("", |value| value.to_str().unwrap())
    }
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap()
    }
    pub fn set_cookies(&self) -> Vec<&str> {
        let values = self.headers.get_all(header::SET_COOKIE).iter();
        values.map(|value| value.to_str().unwrap()).collect()
    }
    pub fn location(&self) -> &str {
        assert_eq!(self.status, StatusCode::SEE_OTHER, "{}", self.text);
        self.header("location")
    }
}

/// Keeps cookies as a browser does: by name, and sent only below their path.
#[derive(Clone)]
pub struct Browser {
    pub app: Router,
    pub cookies: BTreeMap<String, (String, String)>,
    /// Of every POST.
    pub origin: Option<String>,
    /// Where the connection comes from.
    pub peer: SocketAddr,
}

impl Browser {
    pub fn new(app: &Router) -> Self {
        Self {
            app: app.clone(),
            cookies: BTreeMap::new(),
            origin: Some(ORIGIN.into()),
            peer: ([192, 0, 2, 1], 50_000).into(),
        }
    }

    pub fn cookie(&self, name: &str) -> &str {
        self.cookies.get(name).map_or("", |(value, _)| value)
    }

    pub async fn send(
        &mut self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: impl Into<Body>,
    ) -> Answer {
        let peer = ConnectInfo(self.peer);
        let mut request = Request::builder().method(&method).uri(path).extension(peer);
        let sent: Vec<_> = self
            .cookies
            .iter()
            .filter(|(_, (_, below))| path.starts_with(below.as_str()))
            .map(|(name, (value, _))| format!("{name}={value}"))
            .collect();
        if !sent.is_empty() {
            request = request.header(header::COOKIE, sent.join("; "));
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        if method != Method::GET
            && let Some(origin) = &self.origin
        {
            request = request.header(header::ORIGIN, origin);
        }
        let request = request.body(body.into()).unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let answer = Answer {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            text: {
                let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
                String::from_utf8_lossy(&bytes).into_owned()
            },
        };
        for cookie in answer.set_cookies() {
            let (name, value) = cookie.split(';').next().unwrap().split_once('=').unwrap();
            let path = cookie.split("; Path=").nth(1).unwrap();
            let path = path.split(';').next().unwrap();
            if cookie.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies
                    .insert(name.into(), (value.into(), path.into()));
            }
        }
        answer
    }

    pub async fn get(&mut self, path: &str) -> Answer {
        self.send(Method::GET, path, &[], String::new()).await
    }

    pub async fn post(&mut self, path: &str, fields: &[(&str, &str)]) -> Answer {
        let body = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        let form = [("content-type", "application/x-www-form-urlencoded")];
        self.send(Method::POST, path, &form, body).await
    }

    pub async fn sign_in(&mut self, login: &str, password: &str) -> Answer {
        let fields = [("login", login), ("password", password)];
        self.post("/sign-in", &fields).await
    }

    /// The `state` of `GET /v1/session`.
    pub async fn state(&mut self) -> String {
        let answer = self.get("/v1/session").await;
        assert_eq!(answer.status, 200);
        answer.json()["state"].as_str().unwrap().into()
    }

    pub async fn refresh(&mut self) -> u16 {
        self.post("/v1/session/refresh", &[]).await.status
    }
}

/// What was logged. No line may have the text "hunter2".
#[derive(Clone, Default)]
pub struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    /// Receives the log of this thread until the guard is dropped.
    pub fn start() -> (Self, tracing::subscriber::DefaultGuard) {
        // With one subscriber only, tracing caches "nobody listens" for a line
        // that another thread without a subscriber reaches first.
        static LISTENS: std::sync::Once = std::sync::Once::new();
        LISTENS.call_once(|| {
            let all = tracing_subscriber::fmt().with_writer(std::io::sink);
            tracing::subscriber::set_global_default(all.finish()).unwrap();
        });
        let log = Self::default();
        let writer = log.clone();
        let guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .event_format(auth::log::JsonLines)
                .with_writer(move || writer.clone())
                .finish(),
        );
        (log, guard)
    }

    /// Waits until a line has this message.
    pub async fn wait_for(&self, message: &str) {
        for _ in 0..1200 {
            if String::from_utf8_lossy(&self.0.lock().unwrap()).contains(message) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("nobody logged: {message}");
    }

    /// The lines written since the last call.
    pub fn take(&self) -> Vec<Value> {
        let bytes = std::mem::take(&mut *self.0.lock().unwrap());
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains("hunter2"), "{text}");
        text.lines()
            .map(|line| serde_json::from_str(line).expect("a log line is JSON"))
            .collect()
    }
}

/// The real program, listening on a free port when it serves.
pub fn program(dsn: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_auth"));
    command
        .env("AUTH_POSTGRES_DSN", dsn)
        .env("AUTH_ADDR", "127.0.0.1:0")
        .env("AUTH_GRPC_ADDR", "127.0.0.1:0")
        .env_remove("AUTH_SIGNING_KEY")
        .env_remove("AUTH_KEY_FILE")
        .env_remove("AUTH_DEV_MODE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}
