//! Sign-in with Google, and linking a Google account (decision 215). Google never makes an account: a person signs in
//! with one that is linked, and links it only with another key: the credentials of the account, an invitation or a
//! set-up link. An open session alone is none, because whoever stole one could stay. Google says who somebody is by
//! `sub`, the only thing that is stored.

use std::sync::Arc;

use axum::{
    Extension, Form,
    extract::{
        Query, State,
        rejection::{FormRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;

use crate::{
    App,
    access::{Reason, Refusal},
    account_page::{prove, renewed, who},
    accounts::{
        self, linked,
        links::{self, Way},
    },
    avatars, cookies,
    google::{Flow, Google, Intent, Proof},
    link_pages,
    pages::{Visitor, failed, internal, signed_in, unavailable, user_agent},
    session::Session,
    session_api::{Visit, address},
};

pub const CALLBACK: &str = "/google/callback";

/// A button on one of the pages. The page of a link sends its whole form, and nothing else of it is read. Not `Debug`:
/// it has the credentials.
#[derive(Deserialize)]
pub struct Start {
    intent: String,
    /// The credentials of now, only to link.
    #[serde(default)]
    current: String,
    return_to: Option<String>,
    #[serde(default)]
    code: String,
    #[serde(default)]
    display_name: String,
}

/// The page where the person pressed the button, with a problem.
fn page_of(intent: &Intent, visitor: &Visitor, problem: Option<&str>) -> String {
    let problem = ("problem", problem);
    let return_to = ("return_to", visitor.return_to());
    match intent {
        Intent::SignIn => address("/sign-in", &[problem, return_to]),
        Intent::Link(_) => address("/account", &[problem, return_to]),
        Intent::Setup { code } => address(&format!("/setup/{code}"), &[problem]),
        Intent::Invitation { code, display_name } => {
            let name = Some(&**display_name).filter(|name| !name.is_empty());
            let path = format!("/invitations/{code}");
            address(&path, &[problem, ("name", name)])
        }
    }
}

fn back(intent: &Intent, visitor: &Visitor, problem: &str) -> Response {
    Redirect::to(&page_of(intent, visitor, Some(problem))).into_response()
}

pub async fn start(
    State(app): State<App>,
    Extension(google): Extension<Arc<Google>>,
    mut visitor: Visitor,
    headers: HeaderMap,
    form: Result<Form<Start>, FormRejection>,
) -> Response {
    let sent = match form {
        Ok(Form(sent)) => sent,
        Err(error) => return failed(&app, &visitor, error.status(), "bad_form"),
    };
    visitor.return_to = sent.return_to.and_then(|text| app.config.return_to(&text));
    let intent = match &*sent.intent {
        "sign_in" => Intent::SignIn,
        "link" => {
            let again = [("problem", Some("renewed"))];
            let actor = match who(&app, &visitor, &headers, &again).await {
                Ok(actor) => actor,
                Err(elsewhere) => return elsewhere,
            };
            if let Err(refused) = prove(&app, &visitor, &headers, &actor, sent.current).await {
                return refused;
            }
            let (session, user) = (actor.session, actor.person.id);
            Intent::Link(Proof { session, user })
        }
        kind @ ("invitation" | "setup") => {
            if let Err(over) = link_pages::still_open(&app, &visitor, kind, &sent.code).await {
                return over;
            }
            let (code, display_name) = (sent.code, sent.display_name);
            match kind {
                "setup" => Intent::Setup { code },
                _ => Intent::Invitation { code, display_name },
            }
        }
        _ => return failed(&app, &visitor, StatusCode::UNPROCESSABLE_ENTITY, "bad_form"),
    };
    // Empty: the username, until the person changes it.
    if let Intent::Invitation { display_name, .. } = &intent
        && !display_name.trim().is_empty()
        && accounts::normal_name(display_name).is_none()
    {
        return back(&intent, &visitor, "name");
    }

    // A cookie has 4096 bytes. Reading an address can make it longer.
    let return_to = visitor.return_to().filter(|url| url.len() <= 2048);
    let flow = Flow::new(intent, return_to.map(str::to_owned));
    let to = match google.address(&flow).await {
        Ok(to) => to,
        Err(error) => {
            tracing::error!(error, "Google cannot be asked");
            return back(&flow.intent, &visitor, "google_failed");
        }
    };
    match google.seal(&flow) {
        Ok(cookie) => {
            let mut response = Redirect::to(&to).into_response();
            cookies::set_flow(&mut response, &app.config, &cookie);
            response
        }
        Err(error) => {
            tracing::error!(%error, "cannot start a sign-in with Google");
            internal(&app, &visitor)
        }
    }
}

fn expired(app: &App, visitor: &Visitor) -> Response {
    failed(app, visitor, StatusCode::BAD_REQUEST, "google_expired")
}

/// Not `Debug`: it has the code.
#[derive(Default, Deserialize)]
pub struct CameBack {
    #[serde(default)]
    state: String,
    code: Option<String>,
    error: Option<String>,
}

pub async fn callback(
    State(app): State<App>,
    Extension(google): Extension<Arc<Google>>,
    mut visitor: Visitor,
    headers: HeaderMap,
    query: Result<Query<CameBack>, QueryRejection>,
) -> Response {
    let sent = query.map(|Query(sent)| sent).unwrap_or_default();
    let cookie = cookies::read(&headers, cookies::flow_name(&app.config));
    let flow = cookie.and_then(|cookie| google.open(cookie, &sent.state));
    visitor.return_to = None;
    let mut response = match flow {
        Some(flow) => finish(&app, &google, visitor, &headers, flow, sent).await,
        None => {
            tracing::warn!("a sign-in with Google came back that does not belong to this browser");
            expired(&app, &visitor)
        }
    };
    cookies::clear_flow(&mut response, &app.config);
    response
}

async fn finish(
    app: &App,
    google: &Arc<Google>,
    mut visitor: Visitor,
    headers: &HeaderMap,
    flow: Flow,
    sent: CameBack,
) -> Response {
    // Checked again, at the moment when somebody is sent there.
    let return_to = flow.return_to.as_deref();
    visitor.return_to = return_to.and_then(|text| app.config.return_to(text));
    let back = |problem| back(&flow.intent, &visitor, problem);
    let found = match (sent.code, sent.error.as_deref()) {
        (_, Some("access_denied")) => return back("google_cancelled"),
        (Some(code), None) => google.identity(code, &flow).await,
        _ => Err("the provider sent an error and no code".into()),
    };
    let identity = match found {
        Ok(identity) => identity,
        Err(error) => {
            tracing::warn!(error, "a sign-in with Google failed");
            return back("google_failed");
        }
    };
    let pool = &app.pool;
    let sub = &*identity.sub;
    let agent = user_agent(headers);
    let way = Way::Google(&identity);
    // `None` inside: there is no such account, or the link is not open any more.
    let used: Option<Result<Option<Session>, Reason>> = match &flow.intent {
        Intent::SignIn => app.judged(linked::sign_in(pool, sub, agent)).await,
        Intent::Link(proof) => {
            let picture = identity.picture.clone();
            return link(app, google, &visitor, headers, *proof, sub, picture).await;
        }
        Intent::Invitation { code, display_name } => {
            let name = display_name.trim();
            app.judged(links::accept(pool, code, name, way, agent))
                .await
        }
        Intent::Setup { code } => app.judged(links::set_up(app, code, way, agent)).await,
    };
    match (used, &flow.intent) {
        (None, _) => unavailable(app, &visitor),
        (Some(Ok(Some(session))), _) => {
            let user = session.person.id.to_string();
            tracing::info!(user, outcome = "signed_in", "signed in with Google");
            refresh_picture(app, google, session.person.id, identity.picture.clone());
            signed_in(app, &visitor, &session, None, None)
        }
        (Some(Ok(None)), Intent::SignIn) => {
            tracing::warn!(outcome = "google_unknown", "sign-in refused");
            back("google_unknown")
        }
        (Some(Err(Reason::Google(problem))), _) => {
            tracing::warn!(outcome = problem, "a Google account was not linked");
            back(problem)
        }
        (Some(Err(Reason::LoginTaken | Reason::EmailTaken)), _) => {
            failed(app, &visitor, StatusCode::GONE, "link_taken")
        }
        // The page of the link says what became of it.
        (Some(refused), _) => {
            tracing::warn!(reason = ?refused.err(), "a link could not be used");
            Redirect::to(&page_of(&flow.intent, &visitor, None)).into_response()
        }
    }
}

/// In the background, so that a sign-in never waits for the picture or fails because of it. Google tells nobody of a
/// new picture, so each sign-in brings the one of now; a failure keeps the old one.
fn refresh_picture(app: &App, google: &Arc<Google>, user: uuid::Uuid, picture: Option<String>) {
    let Some(address) = picture else {
        return;
    };
    let (app, google) = (app.clone(), google.clone());
    tokio::spawn(async move {
        let id = user.to_string();
        let bytes = match google.picture(&address).await {
            Ok(bytes) => bytes,
            Err(error) => {
                return tracing::warn!(user = id, error, "the Google picture was not fetched");
            }
        };
        let image = tokio::task::spawn_blocking(move || avatars::reencode(&bytes)).await;
        let Ok(Some(image)) = image else {
            return tracing::warn!(
                user = id,
                "the Google picture is not a PNG, JPEG or WebP that can be read"
            );
        };
        let set = async {
            let mut tx = app.pool.begin().await?;
            let changed = avatars::set(&mut tx, user, "google", &image).await?;
            tx.commit().await?;
            Ok::<_, Refusal>(changed)
        };
        match app.judged(set).await {
            Some(Ok(true)) => tracing::info!(user = id, "a new picture from Google"),
            Some(Err(reason)) => {
                tracing::warn!(user = id, ?reason, "the Google picture was not kept")
            }
            _ => {}
        }
    });
}

/// To the account of the session that started it, which has to be the one of this browser still.
async fn link(
    app: &App,
    google: &Arc<Google>,
    visitor: &Visitor,
    headers: &HeaderMap,
    proof: Proof,
    sub: &str,
    picture: Option<String>,
) -> Response {
    let same = match Visit::of(app, headers).await {
        None => return unavailable(app, visitor),
        Some(Visit::SignedIn(actor, _)) => actor.session == proof.session,
        // The access token ran out on the way. Whether the session goes on, the database knows.
        Some(Visit::Renewable) => true,
        Some(Visit::SignedOut) => false,
    };
    let intent = Intent::Link(proof);
    if !same {
        return expired(app, visitor);
    }
    match app.judged(linked::link(app, proof, sub)).await {
        None => unavailable(app, visitor),
        Some(Ok(())) => {
            refresh_picture(app, google, proof.user, picture);
            renewed(app, visitor, "google_linked")
        }
        Some(Err(Reason::Google(problem))) => back(&intent, visitor, problem),
        // The session ended in this moment; the page finds out.
        Some(Err(_)) => Redirect::to(&page_of(&intent, visitor, None)).into_response(),
    }
}

/// Not `Debug`: it has the credentials.
#[derive(Deserialize)]
pub struct Unlink {
    #[serde(default)]
    current: String,
    return_to: Option<String>,
}

pub async fn unlink(
    State(app): State<App>,
    mut visitor: Visitor,
    headers: HeaderMap,
    form: Result<Form<Unlink>, FormRejection>,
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
    if let Err(refused) = prove(&app, &visitor, &headers, &actor, sent.current).await {
        return refused;
    }
    let (session, user) = (actor.session, actor.person.id);
    let intent = Intent::Link(Proof { session, user });
    match app.judged(linked::unlink(&app, session)).await {
        None => unavailable(&app, &visitor),
        Some(Ok(())) => renewed(&app, &visitor, "google_unlinked"),
        Some(Err(Reason::Google(problem))) => back(&intent, &visitor, problem),
        Some(Err(_)) => Redirect::to(&page_of(&intent, &visitor, None)).into_response(),
    }
}
