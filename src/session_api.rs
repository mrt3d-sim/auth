//! The endpoints of the contract that apps call or send a browser to.

use axum::{
    Form, Json,
    extract::{Request, State, rejection::FormRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;
use serde_json::json;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use url::{Url, form_urlencoded};

use crate::{
    App,
    access::Actor,
    accounts::Person,
    cookies,
    keys::Claims,
    pages::{self, Visitor},
    return_to,
    server::refusal,
    session::{self, Refreshed, Session},
};

/// Who sends a request.
pub enum Visit {
    SignedIn(Box<Actor>, OffsetDateTime),
    /// The access token is too old or unknown; a refresh may help.
    Renewable,
    SignedOut,
}

/// Of the first access token that is valid: one that somebody else set does not hide it.
pub fn claims(app: &App, headers: &HeaderMap) -> Option<Claims> {
    cookies::all(headers, cookies::ACCESS).find_map(|token| app.keys.verifier.verify(token))
}

impl Visit {
    /// `None`: the database does not answer.
    pub async fn of(app: &App, headers: &HeaderMap) -> Option<Self> {
        let Some(claims) = claims(app, headers) else {
            // On http a browser sends the refresh cookie only to `/v1/session` and below.
            let names = [cookies::ACCESS, cookies::refresh_name(&app.config)];
            let any = names
                .iter()
                .any(|name| cookies::read(headers, name).is_some());
            return Some(if any {
                Self::Renewable
            } else {
                Self::SignedOut
            });
        };
        let person = app
            .answer(session::person_of(&app.pool, claims.sid))
            .await?;
        Some(match person {
            None => Self::SignedOut,
            Some(person) if person.security_version != claims.ver => Self::Renewable,
            Some(person) => {
                let expires_at = OffsetDateTime::from_unix_timestamp(claims.exp);
                let expires_at = expires_at.unwrap_or(OffsetDateTime::UNIX_EPOCH);
                let session = claims.sid;
                Self::SignedIn(Box::new(Actor { person, session }), expires_at)
            }
        })
    }
}

/// Where a person goes who was sent by no app.
pub fn start_page<'a>(app: &'a App, person: &Person) -> &'a Url {
    if person.uses_admin() {
        &app.config.admin_url
    } else {
        &app.config.home_url
    }
}

/// `path` with the parameters that have a value.
pub fn address(path: &str, parameters: &[(&str, Option<&str>)]) -> String {
    let mut query = form_urlencoded::Serializer::new(String::new());
    for (name, value) in parameters {
        if let Some(value) = value {
            query.append_pair(name, value);
        }
    }
    match query.finish().as_str() {
        "" => path.into(),
        query => format!("{path}?{query}"),
    }
}

/// Middleware: CORS with cookies, for exactly the allowed origins.
pub async fn allow_apps(State(app): State<App>, request: Request, next: Next) -> Response {
    let origin = request.headers().get(header::ORIGIN).cloned();
    let allowed = origin.filter(|origin| {
        let mut all = app.config.allowed_origins.iter();
        all.any(|allowed| *origin == **allowed)
    });
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    if let Some(origin) = allowed {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
    }
    response
}

pub async fn key_set(State(app): State<App>) -> Response {
    let caching = [(header::CACHE_CONTROL, "public, max-age=300")];
    (caching, Json(&app.keys.set)).into_response()
}

pub async fn session(State(app): State<App>, headers: HeaderMap) -> Response {
    let signed_out = || Json(json!({ "state": "signed_out", "user": null })).into_response();
    match Visit::of(&app, &headers).await {
        None => unavailable(),
        Some(Visit::SignedOut) => signed_out(),
        Some(Visit::Renewable)
            if cookies::read(&headers, cookies::refresh_name(&app.config)).is_none() =>
        {
            signed_out()
        }
        Some(Visit::Renewable) => Json(json!({ "state": "expired", "user": null })).into_response(),
        Some(Visit::SignedIn(actor, expires_at)) => {
            let person = &actor.person;
            let admin_url = person.uses_admin().then(|| app.config.admin_url.as_str());
            let avatar_url = person
                .avatar
                .as_ref()
                .map(|file| app.config.page(&format!("/avatars/{file}")));
            Json(json!({
                "state": "signed_in",
                "user": {
                    "id": person.id,
                    "login": person.login,
                    "display_name": person.display_name,
                    "roles": person.shown_roles(),
                    "permissions": person.permissions,
                    "admin_url": admin_url,
                    "avatar_url": avatar_url,
                    "expires_at": expires_at.format(&Rfc3339).expect("a time of this century"),
                },
            }))
            .into_response()
        }
    }
}

fn unavailable() -> Response {
    let message = "the database does not answer";
    refusal(StatusCode::SERVICE_UNAVAILABLE, "unavailable", message)
}

/// Puts the cookies of a session into an answer. `None`: the token could not be signed.
pub fn with_session(app: &App, session: &Session, mut response: Response) -> Option<Response> {
    let access = app
        .keys
        .sign(&session.person, session.id, session.expires_at);
    match access {
        Ok(access) => {
            cookies::set_session(&mut response, &app.config, &access, session);
            Some(response)
        }
        Err(error) => {
            tracing::error!(%error, "cannot sign an access token");
            None
        }
    }
}

/// `None`: the database does not answer.
async fn exchange(app: &App, headers: &HeaderMap) -> Option<Refreshed> {
    match cookies::read(headers, cookies::refresh_name(&app.config)) {
        Some(token) => app.answer(session::refresh(app, token)).await,
        None => Some(Refreshed::Ended),
    }
}

pub async fn refresh(State(app): State<App>, headers: HeaderMap) -> Response {
    match exchange(&app, &headers).await {
        None => unavailable(),
        Some(Refreshed::Limited) => refusal(
            StatusCode::TOO_MANY_REQUESTS,
            "limit",
            "too many requests; try again shortly",
        ),
        Some(Refreshed::Ended) => {
            let status = StatusCode::UNAUTHORIZED;
            let mut response = refusal(status, "session_ended", "the session has ended");
            cookies::clear_session(&mut response, &app.config);
            response
        }
        Some(Refreshed::Yes(session)) => {
            let response = StatusCode::NO_CONTENT.into_response();
            with_session(&app, &session, response).unwrap_or_else(|| {
                let status = StatusCode::INTERNAL_SERVER_ERROR;
                refusal(status, "internal", "cannot sign an access token")
            })
        }
    }
}

pub async fn resume(State(app): State<App>, visitor: Visitor, headers: HeaderMap) -> Response {
    let return_to = visitor.return_to.as_ref().map(Url::as_str);
    let sign_in = |problem| {
        let parameters = [("problem", problem), ("return_to", return_to)];
        Redirect::to(&address("/sign-in", &parameters)).into_response()
    };
    match exchange(&app, &headers).await {
        None => pages::unavailable(&app, &visitor),
        Some(Refreshed::Limited) => sign_in(Some("limit")),
        Some(Refreshed::Ended) => {
            let had_one = [cookies::ACCESS, cookies::refresh_name(&app.config)]
                .iter()
                .any(|name| cookies::read(&headers, name).is_some());
            let mut response = sign_in(had_one.then_some("ended"));
            cookies::clear_session(&mut response, &app.config);
            response
        }
        Some(Refreshed::Yes(session)) => {
            let start = start_page(&app, &session.person).as_str();
            let response = Redirect::to(return_to.unwrap_or(start)).into_response();
            with_session(&app, &session, response)
                .unwrap_or_else(|| pages::internal(&app, &visitor))
        }
    }
}

#[derive(Deserialize)]
pub struct SignOut {
    return_to: Option<String>,
}

pub async fn sign_out(
    State(app): State<App>,
    visitor: Visitor,
    headers: HeaderMap,
    form: Result<Form<SignOut>, FormRejection>,
) -> Response {
    // Whatever the form says, the person wants to be signed out.
    let return_to = form.ok().and_then(|Form(form)| form.return_to);
    let return_to =
        return_to.and_then(|text| return_to::checked(&text, &app.config.allowed_origins));

    let session = claims(&app, &headers).map(|claims| claims.sid);
    let refresh = cookies::read(&headers, cookies::refresh_name(&app.config));
    let ended = session::end(&app.pool, session, refresh);
    if app.answer(ended).await.is_none() {
        return pages::unavailable(&app, &visitor);
    }
    let parameters = [("return_to", return_to.as_ref().map(Url::as_str))];
    let mut response = Redirect::to(&address("/signed-out", &parameters)).into_response();
    cookies::clear_session(&mut response, &app.config);
    response
}
