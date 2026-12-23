//! The router and what its handlers share.

use std::{cell::Cell, pin::pin, sync::Arc, time::Duration};

use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
use sqlx::{PgPool, SqlSafeStr, migrate::MigrateError};
use tokio::time::timeout;
use tonic::{Status, service::Routes};

use crate::{
    access::{Reason, Refusal},
    account_page::{self, CONFIRM},
    assets, avatars,
    config::Config,
    cookies::{self, Prefs},
    events::Events,
    google::Google,
    google_pages::{self, CALLBACK},
    keys::Keys,
    limit::{Limiter, Step},
    link_pages::{
        INVITATION, SETUP, accept, forgot, forgot_page, invitation_page, set_up, setup_page,
    },
    log, pages,
    proto::{
        access_service_server::AccessServiceServer, audit_service_server::AuditServiceServer,
        invitation_service_server::InvitationServiceServer, role_service_server::RoleServiceServer,
        user_service_server::UserServiceServer,
    },
    session_api,
};

/// A request never waits longer for the database.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(2);

/// Runs the embedded migrations. The database is shared, so SQLx's own table lives in `auth` too.
pub async fn migrate(pool: &PgPool) -> Result<(), MigrateError> {
    let mut migrator = sqlx::migrate!();
    migrator.dangerous_set_table_name("auth._sqlx_migrations");
    let there = sqlx::query_scalar("SELECT to_regnamespace('auth') IS NOT NULL");
    if there.fetch_one(pool).await? {
        // Version 1 only makes the schema, and PostgreSQL refuses even `IF NOT EXISTS` to a role that may make none.
        // The checksum stays that of the file.
        for migration in migrator.migrations.to_mut() {
            if migration.version == 1 {
                migration.sql = "".into_sql_str();
            }
        }
    } else {
        migrator.create_schema("auth");
    }
    migrator.run(pool).await
}

#[derive(Clone)]
pub struct App {
    pub pool: PgPool,
    pub config: Arc<Config>,
    pub keys: Arc<Keys>,
    pub limiter: Arc<Limiter>,
    pub events: Events,
    /// `None`: there is no button, and the routes do not exist.
    pub google: Option<Arc<Google>>,
    /// How many times longer than usual to wait for the database and other servers. 1, and more in tests, which a busy
    /// computer must not fail.
    pub patience: u32,
}

impl App {
    pub fn new(pool: PgPool, mut config: Config, keys: Keys, patience: u32) -> Self {
        let events = Events::start(config.amqp.take(), patience);
        let callback = config.page(CALLBACK);
        let google = config.google.take();
        Self {
            pool,
            config: Arc::new(config),
            keys: Arc::new(keys),
            limiter: Arc::new(Limiter::default()),
            events,
            google: google.map(|client| Arc::new(Google::new(client, callback, patience))),
            patience,
        }
    }
}

/// The gRPC interface. The same kind of router as for HTTP.
pub fn grpc(app: App) -> Router {
    // No message of the contract comes near this.
    const LARGEST: usize = 64 * 1024;
    macro_rules! service {
        ($server:ident) => {
            $server::new(app.clone()).max_decoding_message_size(LARGEST)
        };
    }
    Routes::new(service!(AccessServiceServer))
        .add_service(service!(UserServiceServer))
        .add_service(service!(RoleServiceServer))
        .add_service(service!(InvitationServiceServer))
        .add_service(service!(AuditServiceServer))
        .into_axum_router()
        .layer(middleware::from_fn_with_state(app, grpc_in_time))
        .layer(middleware::from_fn(log::given_request_id))
}

tokio::task_local! {
    /// Whether this call is done with the database and waits for the mail server, which has a limit of its own.
    pub static MAILS: Cell<bool>;
}

/// Middleware: no call waits longer for the database than a page does.
async fn grpc_in_time(State(app): State<App>, request: Request, next: Next) -> Response {
    let in_time = async {
        let mut answer = pin!(next.run(request));
        match timeout(ANSWER_TIMEOUT * app.patience, &mut answer).await {
            Ok(answer) => answer,
            Err(_) if MAILS.with(Cell::get) => answer.await,
            Err(_) => {
                tracing::error!(error = "no answer in time", "a gRPC call was given up");
                Status::unavailable("the database does not answer").into_http()
            }
        }
    };
    MAILS.scope(Cell::new(false), in_time).await
}

pub fn router(app: App) -> Router {
    // The only routes that a script of another app may call.
    let for_scripts = Router::new()
        .route("/v1/session", get(session_api::session))
        .route("/v1/session/refresh", post(session_api::refresh))
        .route_layer(middleware::from_fn_with_state(
            app.clone(),
            session_api::allow_apps,
        ));
    // Around the whole route, so that a refused request costs nothing else.
    let limited = |step| {
        middleware::from_fn_with_state(app.clone(), move |state, client, visitor, request, next| {
            pages::limited(step, state, client, visitor, request, next)
        })
    };
    let with_google = app.google.clone().map_or_else(Router::new, |google| {
        Router::new()
            .route(
                "/google/start",
                post(google_pages::start).layer(limited(Step::ToGoogle)),
            )
            .route(
                CALLBACK,
                get(google_pages::callback).layer(limited(Step::FromGoogle)),
            )
            .route("/account/google/unlink", post(google_pages::unlink))
            .layer(Extension(google))
    });
    Router::new()
        .route("/", get(Redirect::to("/sign-in")))
        .route("/sign-in", get(pages::sign_in_page).post(pages::sign_in))
        .route("/signed-out", get(pages::signed_out))
        .route(
            INVITATION,
            get(invitation_page).post(accept).layer(limited(Step::Link)),
        )
        .route(
            SETUP,
            get(setup_page).post(set_up).layer(limited(Step::Link)),
        )
        .route("/forgot", get(forgot_page).post(forgot))
        .route("/account", get(account_page::page))
        .route("/account/name", post(account_page::rename))
        .route("/account/email", post(account_page::change_email))
        .route("/account/email/cancel", post(account_page::cancel_email))
        .route(
            CONFIRM,
            get(account_page::confirm_page)
                .post(account_page::confirm)
                .layer(limited(Step::Link)),
        )
        .route("/account/credentials", post(account_page::change))
        .route("/account/sessions", post(account_page::end_others))
        .route("/account/commit-email", post(account_page::commit_email))
        .route(
            "/account/avatar",
            post(account_page::upload).layer(DefaultBodyLimit::max(avatars::LARGEST + 64 * 1024)),
        )
        .route("/account/avatar/remove", post(account_page::remove_avatar))
        .route("/v1/session/resume", get(session_api::resume))
        .route("/v1/session/sign-out", post(session_api::sign_out))
        .merge(with_google)
        .fallback(pages::not_found)
        .layer(middleware::from_fn_with_state(app.clone(), keep_prefs))
        // From here on no pages, and nothing is kept.
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/.well-known/jwks.json", get(session_api::key_set))
        .route("/assets/{name}", get(assets::asset))
        .route("/avatars/{file}", get(avatars::serve))
        .merge(for_scripts)
        .layer(DefaultBodyLimit::max(8 * 1024))
        .layer(middleware::from_fn_with_state(app.clone(), known_origin))
        .layer(middleware::from_fn(safe_headers))
        .with_state(app)
        .layer(middleware::from_fn(log::own_request_id))
}

/// Middleware: the theme and the language that an address names are kept with every answer, also with a redirect, which
/// leads to an address without them (decision 582).
async fn keep_prefs(State(app): State<App>, request: Request, next: Next) -> Response {
    let query = request.uri().query().unwrap_or_default();
    let named = Prefs::named(query) != Prefs::default();
    let prefs = Prefs::of(query, request.headers());
    let mut response = next.run(request).await;
    if named {
        cookies::set_prefs(&mut response, &app.config, &prefs);
    }
    response
}

/// Middleware: a request that can change something must come from a page of this service or of an app.
async fn known_origin(State(app): State<App>, request: Request, next: Next) -> Response {
    let reads = matches!(*request.method(), Method::GET | Method::HEAD);
    let config = &app.config;
    let origin = request.headers().get(header::ORIGIN);
    let known = origin.is_some_and(|origin| {
        let mut all = config.allowed_origins.iter().chain([&config.public_origin]);
        all.any(|known| *origin == **known)
    });
    if reads || known {
        return next.run(request).await;
    }
    if request.uri().path().starts_with("/v1/") {
        return refusal(
            StatusCode::FORBIDDEN,
            "origin",
            "this origin may not call auth",
        );
    }
    pages::foreign_origin(&app, request.headers())
}

/// Middleware: nothing is kept by a browser or on the way unless the handler says so.
async fn safe_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// `ErrorBody` of the contract.
pub fn refusal(status: StatusCode, reason: &str, message: &str) -> Response {
    let body = json!({ "reason": reason, "message": message });
    (status, Json(body)).into_response()
}

async fn healthz() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn readyz(State(app): State<App>) -> (StatusCode, Json<Value>) {
    let (code, status, postgres) =
        match app.answer(sqlx::query("SELECT 1").execute(&app.pool)).await {
            Some(_) => (StatusCode::OK, "ready", "ok"),
            None => (StatusCode::SERVICE_UNAVAILABLE, "not_ready", "fail"),
        };
    (
        code,
        Json(json!({ "status": status, "checks": { "postgres": postgres } })),
    )
}

impl App {
    /// The result of a query, or `None` (the cause is logged) when the database fails or is too slow.
    pub async fn answer<T>(
        &self,
        query: impl Future<Output = Result<T, sqlx::Error>>,
    ) -> Option<T> {
        let limit = ANSWER_TIMEOUT * self.patience;
        let error = match timeout(limit, query).await {
            Ok(Ok(value)) => return Some(value),
            Ok(Err(error)) => error.to_string(),
            Err(_) => format!("no answer within {limit:?}"),
        };
        tracing::error!(error, "the database does not answer");
        None
    }

    /// The same for work that a rule may refuse.
    pub async fn judged<T>(
        &self,
        work: impl Future<Output = Result<T, Refusal>>,
    ) -> Option<Result<T, Reason>> {
        self.answer(async {
            match work.await {
                Ok(value) => Ok(Ok(value)),
                Err(Refusal::Rule(reason)) => Ok(Err(reason)),
                Err(Refusal::Database(error)) => Err(error),
            }
        })
        .await
    }
}
