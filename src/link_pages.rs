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
        links::{self, Found},
    },
    answer, hash,
    i18n::{self, Lang},
    icons, judged,
    log::spawn,
    mail::{IN_THE_BACKGROUND, Letter},
    pages::{
        Frame, HEAD_SCRIPT, Visitor, failed, internal, not_found, render, signed_in, unavailable,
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
}

fn show(
    app: &App,
    visitor: &Visitor,
    kind: &'static str,
    found: &Found,
    status: StatusCode,
    display_name: &str,
    problem: Option<&str>,
) -> Response {
    render(app, visitor, status, &format!("{kind}.title"), |frame| {
        OpenLink {
            frame,
            kind,
            login: &found.login,
            email: found.email.as_deref(),
            display_name,
            problem,
        }
    })
}

/// A link that does not work any more; each state has its own sentence.
fn over(app: &App, visitor: &Visitor, state: &str) -> Response {
    failed(app, visitor, StatusCode::GONE, &format!("link_{state}"))
}

async fn find(app: &App, kind: &str, code: &str) -> Option<Option<Found>> {
    match kind {
        "invitation" => answer(links::invitation_by_code(&app.pool, code)).await,
        _ => answer(links::setup_by_code(&app.pool, code)).await,
    }
}

async fn open_page(app: App, visitor: Visitor, kind: &'static str, code: &str) -> Response {
    match find(&app, kind, code).await {
        None => unavailable(&app, &visitor),
        Some(None) => not_found(State(app), visitor).await,
        Some(Some(found)) if found.state == "open" => {
            show(&app, &visitor, kind, &found, StatusCode::OK, "", None)
        }
        Some(Some(found)) => over(&app, &visitor, &found.state),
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
    let found = match find(&app, kind, code).await {
        None => return unavailable(&app, &visitor),
        Some(None) => return not_found(State(app), visitor).await,
        Some(Some(found)) if found.state != "open" => return over(&app, &visitor, &found.state),
        Some(Some(found)) => found,
    };
    let wrong_name = kind == "invitation" && accounts::normal_name(&sent.display_name).is_none();
    let problem = wrong_name
        .then_some("name")
        .or_else(|| problem_of(&sent.password, &sent.again));
    if problem.is_some() {
        let status = StatusCode::UNPROCESSABLE_ENTITY;
        let name = &sent.display_name;
        return show(&app, &visitor, kind, &found, status, name, problem);
    }
    let hash = match hash::create(sent.password).await {
        Ok(hash) => hash,
        Err(error) => {
            tracing::error!(error, "cannot hash");
            return internal(&app, &visitor);
        }
    };
    let agent = user_agent(headers);
    let used: Option<Result<Option<Session>, Reason>> = match kind {
        "invitation" => {
            let name = &sent.display_name;
            judged(links::accept(&app.pool, code, name, &hash, agent)).await
        }
        _ => {
            let used = links::set_up(&app.pool, code, &hash, agent);
            answer(used).await.map(Ok)
        }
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
            signed_in(&app, &visitor, &session, &hash, None)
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
    if !app.limiter.take_link(&name) {
        let status = StatusCode::TOO_MANY_REQUESTS;
        return show_forgot(&app, &visitor, status, &sent.login, Some("links"));
    }
    // PostgreSQL refuses this one character, which no account has.
    let name = name.replace('\0', "?");
    let Some(account) = answer(links::address_of(&app.pool, &name)).await else {
        return unavailable(&app, &visitor);
    };
    if let Some((user, login, email)) = account {
        let app = app.clone();
        spawn(async move {
            let Some(link) = answer(links::forgotten(&app.pool, user)).await else {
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
