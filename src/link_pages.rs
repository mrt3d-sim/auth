//! The pages behind a link that works once, and the page that asks for one by mail. A line in the log names the route
//! and never the code.

use askama::Template;
use axum::{
    Form,
    extract::{Path, State, rejection::FormRejection},
    http::{HeaderMap, StatusCode},
    response::{Redirect, Response},
};
use serde::Deserialize;

use crate::{
    App,
    access::Reason,
    accounts::{
        self,
        links::{self, Found, Way},
    },
    client::Client,
    hash,
    i18n::{self, Lang},
    icons,
    limit::Taken,
    log::spawn,
    mail::{IN_THE_BACKGROUND, Letter},
    pages::{
        Frame, HEAD_SCRIPT, Visitor, failed, internal, render, retry_after, signed_in, unavailable,
        user_agent,
    },
    session::Session,
    session_api::address,
};

pub const INVITATION: &str = "/invitations/{code}";
pub const SETUP: &str = "/setup/{code}";

/// Not `Debug`: it has the new password.
#[derive(Deserialize)]
pub struct NewCredentials {
    /// Only on the page of an invitation.
    #[serde(default)]
    display_name: String,
    password: String,
    again: String,
}

#[derive(Template)]
#[template(path = "link.html")]
struct OpenLink<'a> {
    frame: Frame,
    /// `invitation` or `setup`, the start of the keys of the catalogs.
    kind: &'static str,
    login: &'a str,
    email: Option<&'a str>,
    display_name: &'a str,
    problem: Option<&'a str>,
    /// The code of the link, when the page has a button for Google.
    google: Option<&'a str>,
    /// Using the link takes another way in away, or can do so.
    other_way: bool,
}

fn show(
    app: &App,
    visitor: &Visitor,
    (kind, code): (&'static str, &str),
    found: &Found,
    status: StatusCode,
    display_name: &str,
    problem: Option<&str>,
) -> Response {
    render(app, visitor, status, &format!("{kind}.title"), |frame| {
        OpenLink {
            frame: Frame {
                sign_in: None,
                ..frame
            },
            kind,
            login: &found.login,
            email: found.email.as_deref(),
            display_name,
            problem,
            google: app.google.is_some().then_some(code),
            other_way: found.google_linked || (found.credentials_set && app.google.is_some()),
        }
    })
}

/// A link that does not work any more; each state has its own sentence.
fn over(app: &App, visitor: &Visitor, state: &str) -> Response {
    failed(app, visitor, StatusCode::GONE, &format!("link_{state}"))
}

async fn find(app: &App, kind: &str, code: &str) -> Option<Option<Found>> {
    let look = async {
        let mut db = app.pool.acquire().await?;
        match kind {
            "invitation" => links::invitation_by_code(&mut db, code).await,
            _ => links::setup_by_code(&mut db, code).await,
        }
    };
    app.answer(look).await
}

/// The link, or the page that says why there is none.
pub async fn still_open(
    app: &App,
    visitor: &Visitor,
    kind: &str,
    code: &str,
) -> Result<Found, Response> {
    match find(app, kind, code).await {
        None => Err(unavailable(app, visitor)),
        Some(None) => Err(failed(app, visitor, StatusCode::NOT_FOUND, "not_found")),
        Some(Some(found)) if found.state == "open" => Ok(found),
        Some(Some(found)) => Err(over(app, visitor, &found.state)),
    }
}

async fn open_page(app: App, visitor: Visitor, kind: &'static str, code: &str) -> Response {
    match still_open(&app, &visitor, kind, code).await {
        Ok(found) => {
            let name = visitor.name.as_deref().unwrap_or_default();
            let (link, status) = ((kind, code), StatusCode::OK);
            show(&app, &visitor, link, &found, status, name, visitor.problem)
        }
        Err(instead) => instead,
    }
}

pub async fn invitation_page(
    State(app): State<App>,
    visitor: Visitor,
    Path(code): Path<String>,
) -> Response {
    open_page(app, visitor, "invitation", &code).await
}

pub async fn setup_page(
    State(app): State<App>,
    visitor: Visitor,
    Path(code): Path<String>,
) -> Response {
    open_page(app, visitor, "setup", &code).await
}

/// What is wrong with new credentials, as a key of the catalogs.
pub fn problem_of(password: &str, again: &str) -> Option<&'static str> {
    if !accounts::fits(password) {
        Some("length")
    } else if password != again {
        Some("differ")
    } else {
        None
    }
}

type Sent = Result<Form<NewCredentials>, FormRejection>;

pub async fn accept(
    State(app): State<App>,
    visitor: Visitor,
    Path(code): Path<String>,
    headers: HeaderMap,
    form: Sent,
) -> Response {
    use_link(app, visitor, "invitation", &code, &headers, form).await
}

pub async fn set_up(
    State(app): State<App>,
    visitor: Visitor,
    Path(code): Path<String>,
    headers: HeaderMap,
    form: Sent,
) -> Response {
    use_link(app, visitor, "setup", &code, &headers, form).await
}

async fn use_link(
    app: App,
    visitor: Visitor,
    kind: &'static str,
    code: &str,
    headers: &HeaderMap,
    form: Sent,
) -> Response {
    let sent = match form {
        Ok(Form(sent)) => sent,
        Err(error) => return failed(&app, &visitor, error.status(), "bad_form"),
    };
    // Looked up first: an unknown code must not cost a hash.
    let found = match still_open(&app, &visitor, kind, code).await {
        Ok(found) => found,
        Err(instead) => return instead,
    };
    let wrong_name = kind == "invitation" && accounts::normal_name(&sent.display_name).is_none();
    let problem = wrong_name
        .then_some("name")
        .or_else(|| problem_of(&sent.password, &sent.again));
    if problem.is_some() {
        let status = StatusCode::UNPROCESSABLE_ENTITY;
        let name = &sent.display_name;
        return show(&app, &visitor, (kind, code), &found, status, name, problem);
    }
    let hash = match hash::create(sent.password).await {
        Ok(hash) => hash,
        Err(error) => {
            tracing::error!(error, "cannot hash");
            return internal(&app, &visitor);
        }
    };
    let agent = user_agent(headers);
    let way = Way::Credentials(&hash);
    let used: Option<Result<Option<Session>, Reason>> = match kind {
        "invitation" => {
            let name = &sent.display_name;
            app.judged(links::accept(&app.pool, code, name, way, agent))
                .await
        }
        _ => app.judged(links::set_up(&app, code, way, agent)).await,
    };
    let route = if kind == "invitation" {
        INVITATION
    } else {
        SETUP
    };
    match used {
        None => unavailable(&app, &visitor),
        Some(Ok(Some(session))) => {
            let user = session.person.id.to_string();
            tracing::info!(route, user, outcome = "used", "a link was used");
            signed_in(&app, &visitor, &session, Some(&hash), None)
        }
        // Something came in between since it was looked up.
        Some(refused) => match find(&app, kind, code).await {
            None => unavailable(&app, &visitor),
            Some(Some(found)) if found.state != "open" => over(&app, &visitor, &found.state),
            _ => {
                tracing::warn!(route, reason = ?refused.err(), "a link could not be used");
                over(&app, &visitor, "taken")
            }
        },
    }
}

#[derive(Template)]
#[template(path = "forgot.html")]
struct Forgot<'a> {
    frame: Frame,
    /// `form`, `sent` or `off`.
    state: &'static str,
    name: &'a str,
    return_to: Option<&'a str>,
    problem: Option<&'a str>,
    sign_in: String,
}

fn show_forgot(
    app: &App,
    visitor: &Visitor,
    status: StatusCode,
    name: &str,
    problem: Option<&str>,
) -> Response {
    let state = match visitor.done {
        Some("sent") => "sent",
        _ if app.config.mailer.is_none() => "off",
        _ => "form",
    };
    render(app, visitor, status, "forgot.title", |frame| Forgot {
        frame,
        state,
        name,
        return_to: visitor.return_to(),
        problem,
        sign_in: address("/sign-in", &[("return_to", visitor.return_to())]),
    })
}

pub async fn forgot_page(State(app): State<App>, visitor: Visitor) -> Response {
    show_forgot(&app, &visitor, StatusCode::OK, "", None)
}

#[derive(Deserialize)]
pub struct Forgotten {
    login: String,
    return_to: Option<String>,
}

/// The answer never tells whether there is such an account. What differs happens after the answer.
pub async fn forgot(
    State(app): State<App>,
    mut visitor: Visitor,
    client: Client,
    form: Result<Form<Forgotten>, FormRejection>,
) -> Response {
    let sent = match form {
        Ok(Form(sent)) => sent,
        Err(error) => return failed(&app, &visitor, error.status(), "bad_form"),
    };
    visitor.return_to = sent.return_to.and_then(|text| app.config.return_to(&text));
    if app.config.mailer.is_none() {
        return show_forgot(&app, &visitor, StatusCode::OK, "", None);
    }
    let name = sent.login.trim().to_lowercase();
    if let Taken::No { wait, .. } = app.limiter.take_link(&name, client) {
        let status = StatusCode::TOO_MANY_REQUESTS;
        let page = show_forgot(&app, &visitor, status, &sent.login, Some("links"));
        return retry_after(page, wait);
    }
    // PostgreSQL refuses this one character, which no account has.
    let name = name.replace('\0', "?");
    let Some(account) = app.answer(links::address_of(&app.pool, &name)).await else {
        return unavailable(&app, &visitor);
    };
    if let Some((user, login, email)) = account {
        let app = app.clone();
        spawn(async move {
            let Some(Some(link)) = app.answer(links::forgotten(&app.pool, user, &email)).await
            else {
                return;
            };
            let letter = Letter {
                kind: "setup",
                login: &login,
                link: &app.config.page(&format!("/setup/{}", link.code)),
                expires_at: link.expires_at,
            };
            if let Some(mailer) = &app.config.mailer {
                mailer.send(&email, &letter, IN_THE_BACKGROUND).await;
            }
        });
    }
    let parameters = [("done", Some("sent")), ("return_to", visitor.return_to())];
    axum::response::IntoResponse::into_response(Redirect::to(&address("/forgot", &parameters)))
}
