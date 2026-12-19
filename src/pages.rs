//! The pages, rendered from `templates/`. Every action is a form or a link, so they work without JavaScript.

use std::convert::Infallible;

use askama::Template;
use axum::{
    Form,
    extract::{FromRequestParts, State, rejection::FormRejection},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header, request::Parts},
    response::{Html, IntoResponse, Redirect, Response},
};
use serde::Deserialize;
use serde_json::json;
use url::{Url, form_urlencoded};
use uuid::Uuid;

use crate::{
    App, accounts, answer, audit, cookies, hash,
    i18n::{self, Lang},
    icons,
    limit::Taken,
    return_to,
    session::{self, hex, sha256},
    session_api::{Visit, address, start_page, with_session},
};

/// Runs before any style; `base.html` has it inline.
const HEAD_SCRIPT: &str = include_str!("head.js");

/// What the address and the cookies say about the person in front of the page.
#[derive(Default)]
pub struct Visitor {
    lang: Lang,
    /// The address names the language, so the answer keeps it.
    chosen: bool,
    /// Checked.
    pub return_to: Option<Url>,
    problem: Option<&'static str>,
}

impl Visitor {
    fn new(app: &App, query: &str, headers: &HeaderMap) -> Self {
        let mut visitor = Self::default();
        if let Some(lang) = cookies::read(headers, cookies::LANG).and_then(Lang::parse) {
            visitor.lang = lang;
        }
        for (name, value) in form_urlencoded::parse(query.as_bytes()) {
            match &*name {
                "lang" => {
                    if let Some(lang) = Lang::parse(&value) {
                        (visitor.lang, visitor.chosen) = (lang, true);
                    }
                }
                "return_to" => {
                    visitor.return_to = return_to::checked(&value, &app.config.allowed_origins);
                }
                "problem" => {
                    let known = ["limit", "ended"];
                    visitor.problem = known.into_iter().find(|known| *known == value);
                }
                _ => {}
            }
        }
        visitor
    }

    fn return_to(&self) -> Option<&str> {
        self.return_to.as_ref().map(Url::as_str)
    }
}

impl FromRequestParts<App> for Visitor {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> Result<Self, Infallible> {
        let query = parts.uri.query().unwrap_or_default();
        Ok(Self::new(app, query, &parts.headers))
    }
}

/// What `base.html` needs.
struct Frame {
    lang: Lang,
    nonce: String,
    /// A key of the catalogs.
    title: String,
    /// This page in the other language, for a browser without JavaScript.
    other_lang: String,
}

impl Frame {
    /// Written into the head once per language, because a script changes the title with the language.
    fn title_in(&self, lang: &Lang) -> String {
        format!("{} · MRT3D Sim", i18n::t(&self.title, *lang))
    }
}

fn render<T: Template>(
    app: &App,
    visitor: &Visitor,
    status: StatusCode,
    title: &str,
    page: impl FnOnce(Frame) -> T,
) -> Response {
    let nonce = Uuid::new_v4().simple().to_string();
    let parameters = [
        ("lang", Some(visitor.lang.other().code())),
        ("return_to", visitor.return_to()),
    ];
    let page = page(Frame {
        lang: visitor.lang,
        nonce: nonce.clone(),
        title: title.into(),
        other_lang: address("", &parameters),
    });
    let html = match page.render() {
        Ok(html) => html,
        Err(error) => {
            tracing::error!(%error, "cannot render a page");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    // A browser checks every redirect after a form, so the apps are in `form-action` (decision 235).
    let apps = app.config.allowed_origins.join(" ");
    let policy = format!(
        "default-src 'none'; script-src 'self' 'nonce-{nonce}'; style-src 'self'; font-src 'self'; \
         img-src 'self'; form-action 'self' {apps}; frame-ancestors 'none'; base-uri 'none'"
    );
    let mut response = (status, Html(html)).into_response();
    let mut set = |name: HeaderName, value: &str| {
        let value = HeaderValue::from_str(value).expect("the nonce and the origins are ASCII");
        response.headers_mut().insert(name, value);
    };
    set(header::CONTENT_SECURITY_POLICY, &policy);
    // With less, a browser sends `Origin: null` with a form, and the origin check refuses it.
    set(header::REFERRER_POLICY, "strict-origin");
    if visitor.chosen {
        cookies::set_lang(&mut response, &app.config, visitor.lang.code());
    }
    response
}

#[derive(Template)]
#[template(path = "sign_in.html")]
struct SignIn<'a> {
    frame: Frame,
    return_to: Option<&'a str>,
    login: &'a str,
    problem: Option<&'a str>,
}

fn show_sign_in(
    app: &App,
    visitor: &Visitor,
    status: StatusCode,
    login: &str,
    problem: Option<&str>,
) -> Response {
    render(app, visitor, status, "sign_in.title", |frame| SignIn {
        frame,
        return_to: visitor.return_to(),
        login,
        problem,
    })
}

pub async fn sign_in_page(
    State(app): State<App>,
    visitor: Visitor,
    headers: HeaderMap,
) -> Response {
    let return_to = visitor.return_to();
    match Visit::of(&app, &headers).await {
        None => unavailable(&app, &visitor),
        Some(Visit::SignedIn(person, _)) => {
            let start = start_page(&app, &person).as_str();
            Redirect::to(return_to.unwrap_or(start)).into_response()
        }
        // Once only: with a problem, the browser comes from there.
        Some(Visit::Renewable) if visitor.problem.is_none() => {
            let resume = address("/v1/session/resume", &[("return_to", return_to)]);
            Redirect::to(&resume).into_response()
        }
        Some(_) => show_sign_in(&app, &visitor, StatusCode::OK, "", visitor.problem),
    }
}

/// Not `Debug`: people also type the password into the first field.
#[derive(Deserialize)]
pub struct Credentials {
    login: String,
    password: String,
    return_to: Option<String>,
}

#[derive(sqlx::FromRow)]
struct Account {
    id: Uuid,
    credential_hash: Option<String>,
}

impl Account {
    /// Cannot be made without the stored hash, and changes with the password.
    fn device(&self) -> Option<String> {
        let hash = self.credential_hash.as_ref()?;
        Some(hex(&sha256(&format!("mrt3d_device:{hash}"))))
    }
}

pub async fn sign_in(
    State(app): State<App>,
    mut visitor: Visitor,
    headers: HeaderMap,
    form: Result<Form<Credentials>, FormRejection>,
) -> Response {
    let sent = match form {
        Ok(Form(sent)) => sent,
        Err(error) => return failed(&app, &visitor, error.status(), "bad_form"),
    };
    let return_to = sent.return_to.as_deref().unwrap_or_default();
    visitor.return_to = return_to::checked(return_to, &app.config.allowed_origins);

    let login = accounts::normal_login(&sent.login);
    let account: Option<Account> = match &login {
        Some(login) => {
            let find = sqlx::query_as(
                "SELECT id, credential_hash FROM auth.users WHERE login = $1 AND status = 'active'",
            );
            match answer(find.bind(login).fetch_optional(&app.pool)).await {
                Some(account) => account,
                None => return unavailable(&app, &visitor),
            }
        }
        None => None,
    };
    // Only of an existing account, because the field can hold a mistyped password.
    let user = account.as_ref().map(|account| account.id);
    let log_user = user.map(|id| id.to_string());
    let log_user = log_user.as_deref();

    let login = login.unwrap_or_default();
    let device = account.as_ref().and_then(Account::device);
    let sent_device = cookies::read(&headers, cookies::device_name(&app.config));
    // Compared as hashes, so that the time it takes tells nothing about the right value.
    let known_device = device.is_some() && device.as_deref().map(sha256) == sent_device.map(sha256);
    if let Taken::No { first } = app.limiter.take(&login, known_device) {
        tracing::warn!(user = log_user, outcome = "limit", "sign-in refused");
        if first && answer(throttled(&app, log_user)).await.is_none() {
            return unavailable(&app, &visitor);
        }
        let status = StatusCode::TOO_MANY_REQUESTS;
        return show_sign_in(&app, &visitor, status, &sent.login, Some("limit"));
    }

    let stored = account.and_then(|account| account.credential_hash);
    let correct = hash::verify(sent.password, stored.clone()).await;
    let wrong = || {
        tracing::warn!(user = log_user, outcome = "credentials", "sign-in refused");
        let status = StatusCode::UNAUTHORIZED;
        show_sign_in(&app, &visitor, status, &sent.login, Some("credentials"))
    };
    let (Some(user), Some(stored), Some(device), true) = (user, stored, device, correct) else {
        return wrong();
    };

    let user_agent = headers.get(header::USER_AGENT);
    let user_agent = user_agent.and_then(|value| value.to_str().ok());
    let session = match answer(session::start(&app.pool, user, &stored, user_agent)).await {
        Some(Some(session)) => session,
        Some(None) => return wrong(),
        None => return unavailable(&app, &visitor),
    };
    app.limiter.give_back(&login, known_device);
    tracing::info!(user = log_user, outcome = "signed_in", "signed in");
    let start = start_page(&app, &session.person).as_str();
    let to = visitor.return_to().unwrap_or(start);
    let mut response = Redirect::to(to).into_response();
    cookies::set_device(&mut response, &app.config, &device);
    with_session(&app, &session, response).unwrap_or_else(|| internal(&app, &visitor))
}

/// Only the first refusal in a row, so that an attack cannot fill the audit log.
async fn throttled(app: &App, user: Option<&str>) -> Result<(), sqlx::Error> {
    let mut db = app.pool.acquire().await?;
    let target = user.map(|id| ("user", id));
    audit::record(&mut db, None, "session.throttled", target, json!({})).await
}

#[derive(Template)]
#[template(path = "signed_out.html")]
struct SignedOut<'a> {
    frame: Frame,
    back: &'a str,
    sign_in: String,
}

pub async fn signed_out(State(app): State<App>, visitor: Visitor) -> Response {
    let return_to = visitor.return_to();
    render(
        &app,
        &visitor,
        StatusCode::OK,
        "signed_out.title",
        |frame| SignedOut {
            frame,
            back: return_to.unwrap_or(app.config.home_url.as_str()),
            sign_in: address("/sign-in", &[("return_to", return_to)]),
        },
    )
}

/// A page that only says what went wrong and what to do: `error.<name>` in the catalogs.
#[derive(Template)]
#[template(path = "error.html")]
struct Failed {
    frame: Frame,
    /// A key of the catalogs.
    body: String,
    status: u16,
    sign_in: String,
}

fn failed(app: &App, visitor: &Visitor, status: StatusCode, name: &str) -> Response {
    let title = format!("error.{name}.title");
    render(app, visitor, status, &title, |frame| Failed {
        frame,
        body: format!("error.{name}.body"),
        status: status.as_u16(),
        sign_in: address("/sign-in", &[("return_to", visitor.return_to())]),
    })
}

pub async fn not_found(State(app): State<App>, visitor: Visitor) -> Response {
    failed(&app, &visitor, StatusCode::NOT_FOUND, "not_found")
}

pub fn foreign_origin(app: &App, headers: &HeaderMap) -> Response {
    let visitor = Visitor::new(app, "", headers);
    failed(app, &visitor, StatusCode::FORBIDDEN, "origin")
}

pub fn unavailable(app: &App, visitor: &Visitor) -> Response {
    let status = StatusCode::SERVICE_UNAVAILABLE;
    failed(app, visitor, status, "unavailable")
}

pub fn internal(app: &App, visitor: &Visitor) -> Response {
    let status = StatusCode::INTERNAL_SERVER_ERROR;
    failed(app, visitor, status, "internal")
}
