//! The pages, rendered from `templates/`. Every action is a form or a link, so they work without JavaScript.

use std::{convert::Infallible, time::Duration};

use askama::Template;
use axum::{
    Form,
    extract::{FromRequestParts, Request, State, rejection::FormRejection},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header, request::Parts},
    middleware::Next,
    response::{Html, IntoResponse, Redirect, Response},
};
use serde::Deserialize;
use serde_json::json;
use url::{Url, form_urlencoded};
use uuid::Uuid;

use crate::{
    App,
    accounts::{self, Person},
    audit,
    client::Client,
    cookies::{self, Prefs},
    hash,
    i18n::{self, Lang},
    icons,
    limit::{Step, Taken},
    session::{self, Session, hex, sha256},
    session_api::{Visit, address, claims, with_session},
};

/// Runs before any style; `base.html` has it inline.
pub const HEAD_SCRIPT: &str = include_str!("head.js");

/// What the address and the cookies say about the person in front of the page.
#[derive(Default)]
pub struct Visitor {
    lang: Lang,
    /// What counts now: the address, then the cookie. It goes on to the app (decision 144), whose own address may name
    /// an older choice when a browser asks for a page again.
    pub prefs: Prefs,
    /// Checked.
    pub return_to: Option<Url>,
    /// For the header only, as the access token says it: no page waits for the database to show a name.
    person: Option<Person>,
    pub problem: Option<&'static str>,
    /// What just worked, after a form.
    pub done: Option<&'static str>,
    /// A display name that a form could not save yet.
    pub name: Option<String>,
    /// The same for an address. Never from the query, where it would stay in the history of the browser.
    pub email: Option<String>,
    /// The same for the address of commits.
    pub commit_email: Option<String>,
}

impl Visitor {
    fn new(app: &App, query: &str, headers: &HeaderMap) -> Self {
        let prefs = Prefs::of(query, headers);
        let mut visitor = Self {
            lang: prefs.lang.unwrap_or_default(),
            prefs,
            person: claims(app, headers).map(Person::from),
            ..Self::default()
        };
        for (name, value) in form_urlencoded::parse(query.as_bytes()) {
            match &*name {
                "return_to" => visitor.return_to = app.config.return_to(&value),
                "problem" => {
                    let known = [
                        "limit",
                        "ended",
                        "renewed",
                        "name",
                        "google_again",
                        "google_cancelled",
                        "google_email",
                        "google_failed",
                        "google_last",
                        "google_second",
                        "google_taken",
                        "google_unknown",
                    ];
                    visitor.problem = known.into_iter().find(|known| *known == value);
                }
                "done" => {
                    let known = [
                        "sent",
                        "name",
                        "email",
                        "email_asked",
                        "email_cancelled",
                        "credentials",
                        "sessions",
                        "google_linked",
                        "google_unlinked",
                        "commit_email",
                        "avatar",
                        "avatar_removed",
                    ];
                    visitor.done = known.into_iter().find(|known| *known == value);
                }
                "name" => visitor.name = Some(value.into_owned()),
                _ => {}
            }
        }
        // An app that sent them, or a link without JavaScript that set the language, gets them back.
        if let Some(app_url) = &mut visitor.return_to
            && app_url.origin().ascii_serialization() != app.config.public_origin
        {
            visitor.prefs.add_to(app_url);
        }
        visitor
    }

    pub fn return_to(&self) -> Option<&str> {
        self.return_to.as_ref().map(Url::as_str)
    }

    /// Where a person goes who is signed in: back, or, when no app sent them, to their start page.
    pub fn onward(&self, app: &App, person: &Person) -> Url {
        self.return_to.clone().unwrap_or_else(|| {
            let mut start = if person.uses_admin() {
                app.config.admin_url.clone()
            } else {
                app.config.home_url.clone()
            };
            self.prefs.add_to(&mut start);
            start
        })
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
pub struct Frame {
    pub lang: Lang,
    /// Attributes of `<html>`, see `Prefs::marks`.
    pub marks: Vec<(String, String)>,
    pub nonce: String,
    /// A key of the catalogs.
    pub title: String,
    /// This page in the other language, for a browser without JavaScript.
    pub other_lang: String,
    /// Where the mark leads.
    pub landing: Url,
    pub admin: Url,
    pub account: String,
    pub return_to: Option<String>,
    /// Who is signed in. A page that knows it better than the access token sets it.
    pub person: Option<Person>,
    /// For everybody else. `None` on a page that signs in itself.
    pub sign_in: Option<String>,
}

impl Frame {
    /// Written into the head once per language, because a script changes the title with the language.
    pub fn title_in(&self, lang: &Lang) -> String {
        format!("{} · MRT3D Sim", i18n::t(&self.title, *lang))
    }
}

pub fn render<T: Template>(
    app: &App,
    visitor: &Visitor,
    status: StatusCode,
    title: &str,
    page: impl FnOnce(Frame) -> T,
) -> Response {
    let nonce = Uuid::new_v4().simple().to_string();
    let parameters = [
        ("lang", Some(visitor.lang.other().code())),
        ("done", visitor.done),
        ("return_to", visitor.return_to()),
    ];
    let page = page(Frame {
        lang: visitor.lang,
        marks: visitor.prefs.marks(),
        nonce: nonce.clone(),
        title: title.into(),
        other_lang: address("", &parameters),
        landing: app.config.landing_url.clone(),
        admin: app.config.admin_url.clone(),
        account: address("/account", &[("return_to", visitor.return_to())]),
        return_to: visitor.return_to().map(str::to_owned),
        person: visitor.person.clone(),
        sign_in: Some(address("/sign-in", &[("return_to", visitor.return_to())])),
    });
    let html = match page.render() {
        Ok(html) => html,
        Err(error) => {
            tracing::error!(%error, "cannot render a page");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    // A browser checks every redirect after a form, so the apps are in `form-action`, and Google (decision 235).
    let google = app.google.iter().map(|google| google.origin());
    let others = app.config.allowed_origins.iter().map(String::as_str);
    let others: Vec<_> = others.chain(google).collect();
    let others = others.join(" ");
    let policy = format!(
        "default-src 'none'; script-src 'self' 'nonce-{nonce}'; style-src 'self'; font-src 'self'; \
         img-src 'self'; form-action 'self' {others}; frame-ancestors 'none'; base-uri 'none'"
    );
    let mut response = (status, Html(html)).into_response();
    let mut set = |name: HeaderName, value: &str| {
        let value = HeaderValue::from_str(value).expect("the nonce and the origins are ASCII");
        response.headers_mut().insert(name, value);
    };
    set(header::CONTENT_SECURITY_POLICY, &policy);
    // With less, a browser sends `Origin: null` with a form, and the origin check refuses it.
    set(header::REFERRER_POLICY, "strict-origin");
    response
}

#[derive(Template)]
#[template(path = "sign_in.html")]
struct SignIn<'a> {
    frame: Frame,
    return_to: Option<&'a str>,
    login: &'a str,
    problem: Option<&'a str>,
    forgot: String,
    google: bool,
}

fn show_sign_in(
    app: &App,
    visitor: &Visitor,
    status: StatusCode,
    login: &str,
    problem: Option<&str>,
) -> Response {
    render(app, visitor, status, "sign_in.title", |frame| SignIn {
        frame: Frame {
            person: None,
            sign_in: None,
            ..frame
        },
        return_to: visitor.return_to(),
        login,
        problem,
        forgot: address("/forgot", &[("return_to", visitor.return_to())]),
        google: app.google.is_some(),
    })
}

pub async fn sign_in_page(
    State(app): State<App>,
    visitor: Visitor,
    headers: HeaderMap,
) -> Response {
    match Visit::of(&app, &headers).await {
        None => unavailable(&app, &visitor),
        Some(Visit::SignedIn(actor, _)) => {
            Redirect::to(visitor.onward(&app, &actor.person).as_str()).into_response()
        }
        // Once only: with a problem, the browser comes from there.
        Some(Visit::Renewable) if visitor.problem.is_none() => {
            let resume = address("/v1/session/resume", &[("return_to", visitor.return_to())]);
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

/// The value of the device cookie. Cannot be made without the stored hash, and changes with the password.
pub fn device(hash: &str) -> String {
    hex(&sha256(&format!("mrt3d_device:{hash}")))
}

/// What a browser says about itself.
pub fn user_agent(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::USER_AGENT);
    value.and_then(|value| value.to_str().ok())
}

/// Sends a person with a new session on: `to`, or where they came from, or their start page. `hash`: of the credentials
/// that were used, if any.
pub fn signed_in(
    app: &App,
    visitor: &Visitor,
    session: &Session,
    hash: Option<&str>,
    to: Option<&str>,
) -> Response {
    let onward = visitor.onward(app, &session.person);
    let mut response = Redirect::to(to.unwrap_or(onward.as_str())).into_response();
    if let Some(hash) = hash {
        cookies::set_device(&mut response, &app.config, &device(hash));
    }
    with_session(app, session, response).unwrap_or_else(|| internal(app, visitor))
}

pub async fn sign_in(
    State(app): State<App>,
    mut visitor: Visitor,
    client: Client,
    headers: HeaderMap,
    form: Result<Form<Credentials>, FormRejection>,
) -> Response {
    let sent = match form {
        Ok(Form(sent)) => sent,
        Err(error) => return failed(&app, &visitor, error.status(), "bad_form"),
    };
    visitor.return_to = sent.return_to.and_then(|text| app.config.return_to(&text));

    let login = accounts::normal_login(&sent.login);
    let account: Option<Account> = match &login {
        Some(login) => {
            let find = sqlx::query_as(
                "SELECT id, credential_hash FROM auth.users WHERE login = $1 AND status = 'active'",
            );
            match app.answer(find.bind(login).fetch_optional(&app.pool)).await {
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
    let right_device = account.as_ref().and_then(|account| {
        let hash = account.credential_hash.as_deref();
        hash.map(device)
    });
    let sent_device = cookies::read(&headers, cookies::device_name(&app.config));
    // Compared as hashes, so that the time it takes tells nothing about the right value.
    let known_device =
        right_device.is_some() && right_device.as_deref().map(sha256) == sent_device.map(sha256);
    if let Taken::No { first, wait } = app.limiter.take(&login, known_device, Some(client)) {
        tracing::warn!(user = log_user, outcome = "limit", "sign-in refused");
        if first && app.answer(throttled(&app, log_user)).await.is_none() {
            return unavailable(&app, &visitor);
        }
        let status = StatusCode::TOO_MANY_REQUESTS;
        let page = show_sign_in(&app, &visitor, status, &sent.login, Some("limit"));
        return retry_after(page, wait);
    }

    let stored = account.and_then(|account| account.credential_hash);
    let correct = hash::verify(sent.password, stored.clone()).await;
    let wrong = || {
        tracing::warn!(user = log_user, outcome = "credentials", "sign-in refused");
        let status = StatusCode::UNAUTHORIZED;
        show_sign_in(&app, &visitor, status, &sent.login, Some("credentials"))
    };
    let (Some(user), Some(stored), true) = (user, stored, correct) else {
        return wrong();
    };

    let agent = user_agent(&headers);
    let session = match app
        .answer(session::start(&app.pool, user, &stored, agent))
        .await
    {
        Some(Some(session)) => session,
        Some(None) => return wrong(),
        None => return unavailable(&app, &visitor),
    };
    app.limiter.give_back(&login, known_device, Some(client));
    tracing::info!(user = log_user, outcome = "signed_in", "signed in");
    signed_in(&app, &visitor, &session, Some(&stored), None)
}

/// Only the first refusal in a row, so that an attack cannot fill the audit log.
pub async fn throttled(app: &App, user: Option<&str>) -> Result<(), sqlx::Error> {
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
            // The cookies may still be there when somebody opens this page by its address.
            frame: Frame {
                person: None,
                sign_in: None,
                ..frame
            },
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

pub fn failed(app: &App, visitor: &Visitor, status: StatusCode, name: &str) -> Response {
    let title = format!("error.{name}.title");
    render(app, visitor, status, &title, |frame| Failed {
        frame,
        body: format!("error.{name}.body"),
        status: status.as_u16(),
        sign_in: address("/sign-in", &[("return_to", visitor.return_to())]),
    })
}

/// Tells a program what the page tells a person.
pub fn retry_after(mut response: Response, wait: Duration) -> Response {
    let seconds = wait.as_secs_f64().ceil() as u64;
    let headers = response.headers_mut();
    headers.insert(header::RETRY_AFTER, seconds.into());
    response
}

/// Middleware for a route with an allowance for each client.
pub async fn limited(
    step: Step,
    State(app): State<App>,
    client: Client,
    visitor: Visitor,
    request: Request,
    next: Next,
) -> Response {
    match app.limiter.take_step(step, client) {
        Taken::Yes => next.run(request).await,
        Taken::No { wait, .. } => {
            tracing::warn!(?step, outcome = "limit", "a request was refused");
            let status = StatusCode::TOO_MANY_REQUESTS;
            retry_after(failed(&app, &visitor, status, "limit"), wait)
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_head_script_knows_every_choice_of_the_panel() {
        let table = |script: &'static str, start: &str| -> Vec<&str> {
            let lines = script.lines().map(str::trim);
            let lines = lines.skip_while(|line| !line.starts_with(start)).skip(1);
            lines.take_while(|line| !line.starts_with('}')).collect()
        };
        let panel = table(
            include_str!("../public/a11y.js"),
            "export const CHOICES = {",
        );
        assert!(panel.len() > 5, "{panel:?}");
        assert_eq!(table(HEAD_SCRIPT, "const choices = {"), panel);
    }
}
