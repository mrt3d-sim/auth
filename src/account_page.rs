//! The page for one's own account: name, credentials and sessions. Everybody who can sign in may open it.

use askama::Template;
use axum::{
    Form,
    extract::{Multipart, Path, State, rejection::FormRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;

use crate::{
    App,
    access::{self, Actor, Reason},
    accounts::{
        self,
        email::{self, Waiting},
        links::Link,
        users,
    },
    avatars,
    client::Client,
    cookies, hash,
    i18n::{self, Lang},
    icons,
    limit::Taken,
    link_pages::problem_of,
    mail::{IN_A_CALL, Letter, jakarta},
    pages::{
        Frame, HEAD_SCRIPT, Visitor, device, failed, internal, render, retry_after, signed_in,
        throttled, unavailable, user_agent,
    },
    session::{self, Listed, Which, sha256},
    session_api::{Visit, address, start_page},
};

pub const CONFIRM: &str = "/account/confirm/{code}";

#[derive(Template)]
#[template(path = "account.html")]
struct Account<'a> {
    frame: Frame,
    user: &'a users::User,
    display_name: &'a str,
    email: &'a str,
    commit_email: &'a str,
    /// The file name below `/avatars/`.
    avatar: Option<&'a str>,
    /// May publish or restore in cms, whose commits name the person.
    publishes: bool,
    waiting: Option<&'a Waiting>,
    sessions: &'a [Listed],
    current: uuid::Uuid,
    return_to: Option<&'a str>,
    back: &'a str,
    done: Option<&'a str>,
    problem: Option<&'a str>,
    google: bool,
    /// An account without own credentials may choose them now.
    fresh: bool,
    /// This page, for the way through Google and back.
    again: String,
}

/// The browser and the system of a session, as well as a `User-Agent` tells. Names of products need no translation.
fn device_name(user_agent: Option<&str>) -> String {
    let text = user_agent.unwrap_or_default();
    let first = |names: &[(&str, &'static str)]| {
        let found = names.iter().find(|(part, _)| text.contains(part));
        found.map(|(_, name)| *name)
    };
    // In this order: Edge also says Chrome, and Chrome also says Safari.
    let browser = first(&[
        ("Edg", "Edge"),
        ("OPR/", "Opera"),
        ("Firefox/", "Firefox"),
        ("FxiOS/", "Firefox"),
        ("CriOS/", "Chrome"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
    ]);
    let system = first(&[
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Android", "Android"),
        ("Windows", "Windows"),
        ("Mac OS X", "macOS"),
        ("Linux", "Linux"),
    ]);
    let known: Vec<_> = [browser, system].into_iter().flatten().collect();
    match known.is_empty() {
        true => text.chars().take(40).collect(),
        false => known.join(" · "),
    }
}

/// `/account` with these parameters, and with where the person came from.
fn here(visitor: &Visitor, parameters: &[(&str, Option<&str>)]) -> String {
    at("/account", visitor, parameters)
}

fn at(page: &str, visitor: &Visitor, parameters: &[(&str, Option<&str>)]) -> String {
    let mut all = parameters.to_vec();
    all.push(("return_to", visitor.return_to()));
    address(page, &all)
}

/// The person, or the way to become signed in and come back. `form`: what a refused form leaves in the address.
pub async fn who(
    app: &App,
    visitor: &Visitor,
    headers: &HeaderMap,
    form: &[(&str, Option<&str>)],
) -> Result<Box<Actor>, Response> {
    who_at("/account", app, visitor, headers, form).await
}

/// The same on another page that a person may come back to.
async fn who_at(
    page: &str,
    app: &App,
    visitor: &Visitor,
    headers: &HeaderMap,
    form: &[(&str, Option<&str>)],
) -> Result<Box<Actor>, Response> {
    let (path, parameters) = match Visit::of(app, headers).await {
        None => return Err(unavailable(app, visitor)),
        Some(Visit::SignedIn(actor, _)) => return Ok(actor),
        Some(Visit::Renewable) => ("/v1/session/resume", form),
        Some(Visit::SignedOut) => ("/sign-in", &[][..]),
    };
    let back = app.config.page(&at(page, visitor, parameters));
    let to = address(path, &[("return_to", Some(&back))]);
    Err(Redirect::to(&to).into_response())
}

/// Back here by way of a new access token, because the change made the old one useless.
pub fn renewed(app: &App, visitor: &Visitor, done: &str) -> Response {
    let back = app.config.page(&here(visitor, &[("done", Some(done))]));
    let to = address("/v1/session/resume", &[("return_to", Some(&back))]);
    Redirect::to(&to).into_response()
}

async fn show(
    app: &App,
    visitor: &Visitor,
    actor: &Actor,
    status: StatusCode,
    typed_name: Option<&str>,
    problem: Option<&str>,
) -> Response {
    let read = async {
        let mut db = app.pool.acquire().await?;
        let id = actor.person.id;
        let user = users::get(&mut db, actor, &id.to_string()).await?;
        let fresh = session::fresh_from_google(&mut *db, actor.session).await?;
        let waiting = email::waiting(&mut *db, id, None).await?;
        let avatar = session::person_of(&mut *db, actor.session).await?;
        let avatar = avatar.and_then(|person| person.avatar);
        let sessions = session::list(&mut *db, id).await?;
        Ok((user, sessions, fresh, waiting, avatar))
    };
    let Some(Ok((user, sessions, fresh, waiting, avatar))) = app.judged(read).await else {
        return unavailable(app, visitor);
    };
    let start = start_page(app, &actor.person).as_str();
    render(app, visitor, status, "account.title", |frame| Account {
        // A refused form has another address, which a link cannot open.
        frame: Frame {
            other_lang: format!("/account{}", frame.other_lang),
            person: Some(user.person.clone()),
            ..frame
        },
        display_name: typed_name.unwrap_or(&user.person.display_name),
        email: visitor
            .email
            .as_deref()
            .or(waiting.as_ref().map(|waiting| &*waiting.email))
            .or(user.email.as_deref())
            .unwrap_or_default(),
        commit_email: visitor
            .commit_email
            .as_deref()
            .or(user.commit_email.as_deref())
            .unwrap_or_default(),
        avatar: avatar.as_deref(),
        publishes: ["releases.publish", "releases.restore"]
            .iter()
            .any(|right| user.person.permissions.iter().any(|held| held == right)),
        waiting: waiting.as_ref(),
        user: &user,
        sessions: &sessions,
        current: actor.session,
        return_to: visitor.return_to(),
        back: visitor.return_to().unwrap_or(start),
        done: visitor.done,
        problem,
        google: app.google.is_some(),
        fresh,
        again: app.config.page(&here(visitor, &[])),
    })
}

pub async fn page(State(app): State<App>, visitor: Visitor, headers: HeaderMap) -> Response {
    let actor = match who(&app, &visitor, &headers, &[]).await {
        Ok(actor) => actor,
        Err(elsewhere) => return elsewhere,
    };
    let typed = visitor.name.as_deref();
    show(
        &app,
        &visitor,
        &actor,
        StatusCode::OK,
        typed,
        visitor.problem,
    )
    .await
}

#[derive(Deserialize)]
pub struct Rename {
    display_name: String,
    return_to: Option<String>,
}

pub async fn rename(
    State(app): State<App>,
    mut visitor: Visitor,
    headers: HeaderMap,
    form: Result<Form<Rename>, FormRejection>,
) -> Response {
    let sent = match form {
        Ok(Form(sent)) => sent,
        Err(error) => return failed(&app, &visitor, error.status(), "bad_form"),
    };
    visitor.return_to = sent.return_to.and_then(|text| app.config.return_to(&text));
    let name = sent.display_name;
    let again = [("problem", Some("renewed")), ("name", Some(&*name))];
    let actor = match who(&app, &visitor, &headers, &again).await {
        Ok(actor) => actor,
        Err(elsewhere) => return elsewhere,
    };
    let rename = async {
        let mut change = access::Change::begin(&app, actor.session).await?;
        let id = actor.person.id.to_string();
        users::update(&mut change, &id, &name, None).await?;
        change.commit().await
    };
    match app.judged(rename).await {
        // The token has the name, too.
        Some(Ok(())) => renewed(&app, &visitor, "name"),
        Some(Err(Reason::InvalidDisplayName)) => {
            let status = StatusCode::UNPROCESSABLE_ENTITY;
            show(&app, &visitor, &actor, status, Some(&name), Some("name")).await
        }
        // The session ended in this moment; the page finds out.
        Some(Err(_)) => Redirect::to(&here(&visitor, &[])).into_response(),
        None => unavailable(&app, &visitor),
    }
}

/// Not `Debug`: it has both passwords.
#[derive(Deserialize)]
pub struct Change {
    /// Missing when the account has no credentials yet.
    #[serde(default)]
    current: String,
    password: String,
    again: String,
    return_to: Option<String>,
}

/// Asks whoever sits at an open session to show that the account is theirs, before its ways in change: with the
/// credentials of now, or, when it has none, with a sign-in through Google a moment ago. Returns the hash that was
/// checked, or the page with the problem.
pub async fn prove(
    app: &App,
    visitor: &Visitor,
    headers: &HeaderMap,
    actor: &Actor,
    current: String,
) -> Result<Option<String>, Response> {
    let refuse =
        async |status, problem| Err(show(app, visitor, actor, status, None, Some(problem)).await);
    let stored = sqlx::query_scalar("SELECT credential_hash FROM auth.users WHERE id = $1")
        .bind(actor.person.id);
    let Some(stored): Option<Option<String>> = app.answer(stored.fetch_one(&app.pool)).await else {
        return Err(unavailable(app, visitor));
    };
    let Some(hash) = &stored else {
        return match app
            .answer(session::fresh_from_google(&app.pool, actor.session))
            .await
        {
            None => Err(unavailable(app, visitor)),
            Some(false) => refuse(StatusCode::UNPROCESSABLE_ENTITY, "google_again").await,
            Some(true) => Ok(None),
        };
    };
    // The same allowance as on the sign-in page: an open session is no way to guess faster.
    let login = &actor.person.login;
    let sent_device = cookies::read(headers, cookies::device_name(&app.config));
    let known_device = Some(sha256(&device(hash))) == sent_device.map(sha256);
    let user = actor.person.id.to_string();
    if let Taken::No { first, wait } = app.limiter.take(login, known_device, None) {
        tracing::warn!(user, outcome = "limit", "change of a way in refused");
        if first && app.answer(throttled(app, Some(&user))).await.is_none() {
            return Err(unavailable(app, visitor));
        }
        let refused = refuse(StatusCode::TOO_MANY_REQUESTS, "limit").await;
        return refused.map_err(|page| retry_after(page, wait));
    }
    if !hash::verify(current, stored.clone()).await {
        tracing::warn!(user, outcome = "credentials", "change of a way in refused");
        return refuse(StatusCode::UNPROCESSABLE_ENTITY, "current").await;
    }
    app.limiter.give_back(login, known_device, None);
    Ok(stored)
}

pub async fn change(
    State(app): State<App>,
    mut visitor: Visitor,
    headers: HeaderMap,
    form: Result<Form<Change>, FormRejection>,
) -> Response {
    let sent = match form {
        Ok(Form(sent)) => sent,
        Err(error) => return failed(&app, &visitor, error.status(), "bad_form"),
    };
    visitor.return_to = sent.return_to.and_then(|text| app.config.return_to(&text));
    let again = [("problem", Some("renewed"))];
    let actor = match who(&app, &visitor, &headers, &again).await {
        Ok(actor) => actor,
        Err(elsewhere) => return elsewhere,
    };
    let refuse =
        async |status, problem| show(&app, &visitor, &actor, status, None, Some(problem)).await;
    if let Some(problem) = problem_of(&sent.password, &sent.again, &actor.person.login) {
        return refuse(StatusCode::UNPROCESSABLE_ENTITY, problem).await;
    }
    let stored = match prove(&app, &visitor, &headers, &actor, sent.current).await {
        Ok(stored) => stored,
        Err(refused) => return refused,
    };
    let hash = match hash::create(sent.password).await {
        Ok(hash) => hash,
        Err(error) => {
            tracing::error!(error, "cannot hash");
            return internal(&app, &visitor);
        }
    };
    let agent = user_agent(&headers);
    let changed =
        accounts::change_credentials(&app, actor.session, stored.as_deref(), &hash, agent);
    match app.judged(changed).await {
        Some(Ok(Some(session))) => {
            let to = here(&visitor, &[("done", Some("credentials"))]);
            signed_in(&app, &visitor, &session, Some(&hash), Some(&to))
        }
        Some(_) => Redirect::to(&here(&visitor, &[])).into_response(),
        None => unavailable(&app, &visitor),
    }
}

/// Not `Debug`: it has the credentials.
#[derive(Deserialize)]
pub struct NewEmail {
    email: String,
    #[serde(default)]
    current: String,
    return_to: Option<String>,
}

/// With proof, because the address is a way to new credentials. A new one waits for the link that goes there.
pub async fn change_email(
    State(app): State<App>,
    mut visitor: Visitor,
    client: Client,
    headers: HeaderMap,
    form: Result<Form<NewEmail>, FormRejection>,
) -> Response {
    let sent = match form {
        Ok(Form(sent)) => sent,
        Err(error) => return failed(&app, &visitor, error.status(), "bad_form"),
    };
    visitor.return_to = sent.return_to.and_then(|text| app.config.return_to(&text));
    let again = [("problem", Some("renewed"))];
    let actor = match who(&app, &visitor, &headers, &again).await {
        Ok(actor) => actor,
        Err(elsewhere) => return elsewhere,
    };
    visitor.email = Some(sent.email.clone());
    if let Err(refused) = prove(&app, &visitor, &headers, &actor, sent.current).await {
        return refused;
    }
    let id = actor.person.id.to_string();
    let change = async {
        let mut change = access::Change::begin(&app, actor.session).await?;
        let waits = match email::set_own(&mut change, &sent.email).await? {
            None => None,
            Some(new) => {
                // Its mailbox may belong to somebody who did not ask.
                if let Taken::No { wait, .. } = app.limiter.take_link(&id, client) {
                    return Ok(Err(wait));
                }
                let link = email::wait_for(&mut change, &new).await?;
                Some((new, link))
            }
        };
        change.commit().await?;
        Ok(Ok(waits))
    };
    let done = |what| Redirect::to(&here(&visitor, &[("done", Some(what))])).into_response();
    let (status, problem, wait) = match app.judged(change).await {
        None => return unavailable(&app, &visitor),
        Some(Ok(Ok(None))) => return done("email"),
        Some(Ok(Ok(Some((new, link))))) => {
            if mailed(&app, &new, &link).await {
                return done("email_asked");
            }
            if app
                .answer(email::not_sent(&app.pool, &link))
                .await
                .is_none()
            {
                return unavailable(&app, &visitor);
            }
            (StatusCode::SERVICE_UNAVAILABLE, "email_not_sent", None)
        }
        Some(Ok(Err(wait))) => (StatusCode::TOO_MANY_REQUESTS, "links", Some(wait)),
        Some(Err(Reason::InvalidEmail)) => (StatusCode::UNPROCESSABLE_ENTITY, "email", None),
        Some(Err(Reason::EmailTaken)) => (StatusCode::CONFLICT, "email_taken", None),
        // The session ended in this moment; the page finds out.
        Some(Err(_)) => return Redirect::to(&here(&visitor, &[])).into_response(),
    };
    let page = show(&app, &visitor, &actor, status, None, Some(problem)).await;
    match wait {
        Some(wait) => retry_after(page, wait),
        None => page,
    }
}

/// Whether the mail server took the link to a new address. It names no account, because the address may be a stranger's.
async fn mailed(app: &App, email: &str, link: &Link) -> bool {
    let Some(mailer) = &app.config.mailer else {
        tracing::warn!("no mail server is set, so no new address can be confirmed");
        return false;
    };
    let page = app.config.page(&CONFIRM.replace("{code}", &link.code));
    let letter = Letter {
        kind: "confirm",
        login: None,
        link: Some((&page, link.expires_at)),
    };
    mailer.send(email, &letter, IN_A_CALL * app.patience).await
}

/// Without proof: nothing that counts changes.
pub async fn cancel_email(
    State(app): State<App>,
    mut visitor: Visitor,
    headers: HeaderMap,
    form: Result<Form<Back>, FormRejection>,
) -> Response {
    let return_to = form.ok().and_then(|Form(form)| form.return_to);
    visitor.return_to = return_to.and_then(|text| app.config.return_to(&text));
    let again = [("problem", Some("renewed"))];
    let actor = match who(&app, &visitor, &headers, &again).await {
        Ok(actor) => actor,
        Err(elsewhere) => return elsewhere,
    };
    let cancel = async {
        let mut change = access::Change::begin(&app, actor.session).await?;
        email::forget(&mut change.db, actor.person.id).await?;
        change.commit().await
    };
    let done = match app.judged(cancel).await {
        Some(Ok(())) => Some("email_cancelled"),
        Some(Err(_)) => None,
        None => return unavailable(&app, &visitor),
    };
    Redirect::to(&here(&visitor, &[("done", done)])).into_response()
}

#[derive(Template)]
#[template(path = "confirm.html")]
struct Confirm<'a> {
    frame: Frame,
    login: &'a str,
    email: &'a str,
    problem: Option<&'a str>,
}

/// The person and the address that waits for this link. Only in a session of the same account: otherwise whoever has a
/// mistyped address could confirm it and then ask for new credentials. A link of another account looks like one that
/// never was.
async fn confirmable(
    app: &App,
    visitor: &Visitor,
    headers: &HeaderMap,
    code: &str,
    form: &[(&str, Option<&str>)],
) -> Result<(Box<Actor>, Waiting), Response> {
    let page = CONFIRM.replace("{code}", code);
    let actor = who_at(&page, app, visitor, headers, form).await?;
    let look = email::waiting(&app.pool, actor.person.id, Some(code));
    match app.answer(look).await {
        None => Err(unavailable(app, visitor)),
        Some(None) => Err(dead(app, visitor)),
        Some(Some(waiting)) => Ok((actor, waiting)),
    }
}

fn dead(app: &App, visitor: &Visitor) -> Response {
    failed(app, visitor, StatusCode::GONE, "link_address")
}

fn show_confirm(
    app: &App,
    visitor: &Visitor,
    (actor, waiting): &(Box<Actor>, Waiting),
    status: StatusCode,
    problem: Option<&str>,
) -> Response {
    render(app, visitor, status, "confirm.title", |frame| Confirm {
        frame,
        login: &actor.person.login,
        email: &waiting.email,
        problem,
    })
}

/// Changes nothing: programs that check messages open every link.
pub async fn confirm_page(
    State(app): State<App>,
    visitor: Visitor,
    Path(code): Path<String>,
    headers: HeaderMap,
) -> Response {
    match confirmable(&app, &visitor, &headers, &code, &[]).await {
        Ok(found) => show_confirm(&app, &visitor, &found, StatusCode::OK, visitor.problem),
        Err(instead) => instead,
    }
}

pub async fn confirm(
    State(app): State<App>,
    visitor: Visitor,
    Path(code): Path<String>,
    headers: HeaderMap,
) -> Response {
    let again = [("problem", Some("renewed"))];
    let found = match confirmable(&app, &visitor, &headers, &code, &again).await {
        Ok(found) => found,
        Err(instead) => return instead,
    };
    let confirm = async {
        let mut change = access::Change::begin(&app, found.0.session).await?;
        email::confirm(&mut change, &code).await?;
        change.commit().await
    };
    match app.judged(confirm).await {
        Some(Ok(())) => Redirect::to("/account?done=email").into_response(),
        Some(Err(Reason::EmailTaken)) => {
            let status = StatusCode::CONFLICT;
            show_confirm(&app, &visitor, &found, status, Some("email_taken"))
        }
        // Used, replaced or withdrawn in this moment, or the session ended.
        Some(Err(_)) => dead(&app, &visitor),
        None => unavailable(&app, &visitor),
    }
}

#[derive(Deserialize)]
pub struct Back {
    return_to: Option<String>,
}

/// Every session but the one of this browser.
pub async fn end_others(
    State(app): State<App>,
    mut visitor: Visitor,
    headers: HeaderMap,
    form: Result<Form<Back>, FormRejection>,
) -> Response {
    let return_to = form.ok().and_then(|Form(form)| form.return_to);
    visitor.return_to = return_to.and_then(|text| app.config.return_to(&text));
    let again = [("problem", Some("renewed"))];
    let actor = match who(&app, &visitor, &headers, &again).await {
        Ok(actor) => actor,
        Err(elsewhere) => return elsewhere,
    };
    let end = async {
        let mut change = access::Change::begin(&app, actor.session).await?;
        let others = Which::AllBut(actor.session);
        users::end_sessions(&mut change, actor.person.id, others).await?;
        change.commit().await
    };
    match app.judged(end).await {
        Some(Ok(())) => renewed(&app, &visitor, "sessions"),
        Some(Err(_)) => Redirect::to(&here(&visitor, &[])).into_response(),
        None => unavailable(&app, &visitor),
    }
}

#[derive(Deserialize)]
pub struct CommitEmail {
    commit_email: String,
    return_to: Option<String>,
}

/// Without proof: it is no way in, and only a GitHub noreply address is taken, so it names nobody's mailbox.
pub async fn commit_email(
    State(app): State<App>,
    mut visitor: Visitor,
    headers: HeaderMap,
    form: Result<Form<CommitEmail>, FormRejection>,
) -> Response {
    let sent = match form {
        Ok(Form(sent)) => sent,
        Err(error) => return failed(&app, &visitor, error.status(), "bad_form"),
    };
    visitor.return_to = sent.return_to.and_then(|text| app.config.return_to(&text));
    let again = [("problem", Some("renewed"))];
    let actor = match who(&app, &visitor, &headers, &again).await {
        Ok(actor) => actor,
        Err(elsewhere) => return elsewhere,
    };
    let Ok(email) = users::commit_email(&sent.commit_email) else {
        visitor.commit_email = Some(sent.commit_email);
        let status = StatusCode::UNPROCESSABLE_ENTITY;
        return show(&app, &visitor, &actor, status, None, Some("commit_email")).await;
    };
    let set = async {
        let mut change = access::Change::begin(&app, actor.session).await?;
        users::set_commit_email(&mut change, email.as_deref()).await?;
        change.commit().await
    };
    match app.judged(set).await {
        Some(Ok(())) => {
            Redirect::to(&here(&visitor, &[("done", Some("commit_email"))])).into_response()
        }
        Some(Err(_)) => Redirect::to(&here(&visitor, &[])).into_response(),
        None => unavailable(&app, &visitor),
    }
}

/// A form with a file. Not a change of a way in, so no proof and no ended session; the token of this browser is renewed
/// so that the apps show the new picture at once.
pub async fn upload(
    State(app): State<App>,
    mut visitor: Visitor,
    headers: HeaderMap,
    form: Result<Multipart, axum::extract::multipart::MultipartRejection>,
) -> Response {
    let Ok(mut form) = form else {
        return failed(&app, &visitor, StatusCode::BAD_REQUEST, "bad_form");
    };
    let mut file = None;
    loop {
        match form.next_field().await {
            Ok(None) => break,
            Ok(Some(field)) => match field.name() {
                Some("return_to") => {
                    let text = field.text().await.unwrap_or_default();
                    visitor.return_to = app.config.return_to(&text);
                }
                Some("avatar") => file = field.bytes().await.ok(),
                _ => {}
            },
            // Mostly a file over the limit of the route.
            Err(_) => {
                file = None;
                break;
            }
        }
    }
    let again = [("problem", Some("renewed"))];
    let actor = match who(&app, &visitor, &headers, &again).await {
        Ok(actor) => actor,
        Err(elsewhere) => return elsewhere,
    };
    let refuse = async |problem| {
        let status = StatusCode::UNPROCESSABLE_ENTITY;
        show(&app, &visitor, &actor, status, None, Some(problem)).await
    };
    let Some(file) = file else {
        return refuse("avatar").await;
    };
    let Ok(Some(image)) = tokio::task::spawn_blocking(move || avatars::reencode(&file)).await
    else {
        return refuse("avatar").await;
    };
    let set = async {
        let mut change = access::Change::begin(&app, actor.session).await?;
        avatars::set(&mut change.db, actor.person.id, "upload", &image).await?;
        change.commit().await
    };
    match app.judged(set).await {
        Some(Ok(())) => renewed(&app, &visitor, "avatar"),
        Some(Err(Reason::Google(problem))) => refuse(problem).await,
        Some(Err(_)) => Redirect::to(&here(&visitor, &[])).into_response(),
        None => unavailable(&app, &visitor),
    }
}

/// The uploaded picture. One from Google goes with the link.
pub async fn remove_avatar(
    State(app): State<App>,
    mut visitor: Visitor,
    headers: HeaderMap,
    form: Result<Form<Back>, FormRejection>,
) -> Response {
    let return_to = form.ok().and_then(|Form(form)| form.return_to);
    visitor.return_to = return_to.and_then(|text| app.config.return_to(&text));
    let again = [("problem", Some("renewed"))];
    let actor = match who(&app, &visitor, &headers, &again).await {
        Ok(actor) => actor,
        Err(elsewhere) => return elsewhere,
    };
    let remove = async {
        let mut change = access::Change::begin(&app, actor.session).await?;
        avatars::remove(&mut change.db, actor.person.id, "upload").await?;
        change.commit().await
    };
    match app.judged(remove).await {
        Some(Ok(())) => renewed(&app, &visitor, "avatar_removed"),
        Some(Err(_)) => Redirect::to(&here(&visitor, &[])).into_response(),
        None => unavailable(&app, &visitor),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devices_have_short_names() {
        const MAC: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko)";
        for (agent, name) in [
            (
                format!("{MAC} Chrome/143.0.0.0 Safari/537.36"),
                "Chrome · macOS",
            ),
            (
                format!("{MAC} Chrome/143.0.0.0 Safari/537.36 Edg/143.0"),
                "Edge · macOS",
            ),
            (
                format!("{MAC} Version/27.0 Safari/605.1.15"),
                "Safari · macOS",
            ),
            (
                "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0".into(),
                "Firefox · Linux",
            ),
            ("curl/8.7.1".into(), "curl/8.7.1"),
        ] {
            assert_eq!(device_name(Some(&agent)), name);
        }
        assert_eq!(device_name(None), "");
    }
}
