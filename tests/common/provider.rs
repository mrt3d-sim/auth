//! An OpenID provider that plays Google. It checks what Google checks, and can answer wrongly in every way that matters.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use auth::App;
use aws_lc_rs::{
    rand::SystemRandom,
    rsa::{KeyPair, KeySize},
    signature::{KeyPair as _, RSA_PKCS1_SHA256},
};
use axum::{
    Form, Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::OffsetDateTime;
use url::Url;

pub const CLIENT: &str = "mrt3d.apps.example.org";
/// `Log` refuses a line that has "hunter2", so nothing with it may be logged.
pub const KEY: &str = "hunter2-client-key";

pub type Change = fn(&mut Value);

struct Approved {
    nonce: String,
    challenge: String,
    redirect: String,
    claims: Value,
    change: Change,
}

struct Shared {
    issuer: String,
    key: Mutex<(String, KeyPair)>,
    codes: Mutex<HashMap<String, Approved>>,
    /// How the whole provider behaves: "", or one of the ways in `trouble`.
    trouble: Mutex<&'static str>,
}

#[derive(Clone)]
pub struct Provider(Arc<Shared>);

fn new_key(kid: &str) -> (String, KeyPair) {
    (kid.into(), KeyPair::generate(KeySize::Rsa2048).unwrap())
}

fn encode(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

impl Provider {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let provider = Self(Arc::new(Shared {
            issuer: format!("http://{}", listener.local_addr().unwrap()),
            key: Mutex::new(new_key("first")),
            codes: Mutex::default(),
            trouble: Mutex::new(""),
        }));
        let routes = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/keys", get(keys))
            .route("/token", post(token))
            .route("/picture.png", get(picture))
            .with_state(provider.clone());
        tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        provider
    }

    pub fn app(&self, pool: &PgPool, more: &[(&str, &str)]) -> App {
        super::app(pool, &self.settings(more))
    }

    pub fn settings<'a>(&'a self, more: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
        let mut variables = vec![
            ("AUTH_GOOGLE_CLIENT_ID", CLIENT),
            ("AUTH_GOOGLE_CLIENT_KEY", KEY),
            ("AUTH_GOOGLE_ISSUER", &self.0.issuer),
        ];
        variables.extend(more);
        variables
    }

    pub fn issuer(&self) -> &str {
        &self.0.issuer
    }

    pub fn trouble(&self, what: &'static str) {
        *self.0.trouble.lock().unwrap() = what;
    }

    pub fn change_key(&self, kid: &str) {
        *self.0.key.lock().unwrap() = new_key(kid);
    }

    /// A claim `picture` with the profile picture at the provider; `picture.png` is a PNG of 300 by 200 pixels.
    pub fn with_picture(claims: &mut Value) {
        let issuer = claims["iss"].as_str().unwrap();
        claims["picture"] = format!("{issuer}/picture.png").into();
    }

    /// The person `sub` agrees on the page at `address`. Returns where the browser goes then.
    pub fn approve(&self, address: &str, sub: &str, email: &str) -> String {
        self.approve_with(address, sub, email, |_| {})
    }

    /// The same, with other claims than true ones. A claim `sign` says how the token is signed.
    pub fn approve_with(&self, address: &str, sub: &str, email: &str, change: Change) -> String {
        let asked = asked(address);
        assert!(address.starts_with(&format!("{}/authorize?", self.0.issuer)));
        for (name, value) in [
            ("response_type", "code"),
            ("client_id", CLIENT),
            ("code_challenge_method", "S256"),
            ("scope", "openid email profile"),
            ("prompt", "select_account"),
        ] {
            assert_eq!(asked[name], value);
        }
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let approved = Approved {
            nonce: asked["nonce"].clone(),
            challenge: asked["code_challenge"].clone(),
            redirect: asked["redirect_uri"].clone(),
            claims: json!({
                "iss": self.0.issuer, "aud": CLIENT, "azp": CLIENT, "sub": sub, "email": email,
                "email_verified": true, "name": "hunter2", "iat": now, "exp": now + 3600,
            }),
            change,
        };
        let mut codes = self.0.codes.lock().unwrap();
        let code = format!("hunter2/{}", codes.len());
        codes.insert(code.clone(), approved);
        let mut back = Url::parse(&asked["redirect_uri"]).unwrap();
        back.query_pairs_mut()
            .append_pair("state", &asked["state"])
            .append_pair("code", &code);
        back[url::Position::BeforePath..].to_owned()
    }

    fn sign(&self, claims: &Value, how: &str) -> String {
        let key = self.0.key.lock().unwrap();
        let alg = if how == "none" { "none" } else { "RS256" };
        let header = json!({ "alg": alg, "kid": key.0, "typ": "JWT" });
        let text = format!(
            "{}.{}",
            encode(header.to_string()),
            encode(claims.to_string())
        );
        let other = (how == "other key").then(|| new_key("other").1);
        let signer = other.as_ref().unwrap_or(&key.1);
        let mut signature = vec![0; signer.public_modulus_len()];
        signer
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                text.as_bytes(),
                &mut signature,
            )
            .unwrap();
        if how == "none" {
            signature.clear();
        }
        format!("{text}.{}", encode(signature))
    }
}

/// The parameters of an address.
pub fn asked(address: &str) -> HashMap<String, String> {
    Url::parse(address)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

async fn discovery(State(Provider(provider)): State<Provider>) -> Response {
    let trouble = *provider.trouble.lock().unwrap();
    let issuer = &provider.issuer;
    let mut answer = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/keys"),
    });
    match trouble {
        "silent" => tokio::time::sleep(Duration::from_secs(60)).await,
        "error" => return StatusCode::BAD_GATEWAY.into_response(),
        "redirect" => return Redirect::to("/keys").into_response(),
        "huge" => answer["more"] = "x".repeat(70_000).into(),
        "other issuer" => answer["issuer"] = "https://accounts.example.org".into(),
        "other page" => answer["authorization_endpoint"] = "https://example.org/a".into(),
        "plain http" => answer["token_endpoint"] = "http://example.org/token".into(),
        "no json" => return "<html>".into_response(),
        _ => {}
    }
    Json(answer).into_response()
}

async fn keys(State(Provider(provider)): State<Provider>) -> Json<Value> {
    let key = provider.key.lock().unwrap();
    let public = key.1.public_key();
    Json(json!({ "keys": [{
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": key.0,
        "n": encode(public.modulus().big_endian_without_leading_zero()),
        "e": encode(public.exponent().big_endian_without_leading_zero()),
    }] }))
}

async fn token(
    State(provider): State<Provider>,
    Form(sent): Form<HashMap<String, String>>,
) -> Response {
    let refuse = |why: &str| {
        let body = json!({ "error": why, "error_description": "hunter2" });
        (StatusCode::BAD_REQUEST, Json(body)).into_response()
    };
    if *provider.0.trouble.lock().unwrap() == "refuses" {
        return refuse("invalid_grant");
    }
    let codes = provider.0.codes.lock().unwrap();
    let Some(approved) = codes.get(&sent["code"]) else {
        return refuse("invalid_grant");
    };
    // A wrong one here is a mistake of the service, so the test stops.
    assert_eq!(sent["grant_type"], "authorization_code");
    assert_eq!(
        (&*sent["client_id"], &*sent["client_secret"]),
        (CLIENT, KEY)
    );
    assert_eq!(sent["redirect_uri"], approved.redirect);
    let challenge = encode(Sha256::digest(&sent["code_verifier"]));
    assert_eq!(challenge, approved.challenge);
    assert!(sent["code_verifier"].len() >= 43);

    let mut claims = approved.claims.clone();
    claims["nonce"] = approved.nonce.clone().into();
    (approved.change)(&mut claims);
    let how = claims["sign"].as_str().unwrap_or_default().to_owned();
    let token = provider.sign(&claims, &how);
    Json(json!({ "id_token": token, "access_token": "hunter2", "expires_in": 3599 }))
        .into_response()
}

async fn picture() -> Response {
    let mut png = Vec::new();
    let picture = image::RgbImage::from_pixel(300, 200, image::Rgb([20, 120, 200]));
    picture
        .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
        .unwrap();
    ([(axum::http::header::CONTENT_TYPE, "image/png")], png).into_response()
}
