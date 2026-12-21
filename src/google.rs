//! The way to Google as an OpenID provider (authorization code with PKCE): its addresses and keys, the check of an ID
//! token, and the cookie that holds a sign-in together while the person is away. What it means is in `google_pages`.
//!
//! The HTTP client blocks, so everything that leaves this service runs in `away`. No error here quotes an answer.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
    errors::ErrorKind,
    jwk::{Jwk, JwkSet},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use time::OffsetDateTime;
use tokio::{sync::Semaphore, task::spawn_blocking, time::timeout};
use url::Url;
use uuid::Uuid;

use crate::{avatars, session::sha256};

/// For one request, and for all that one page waits for.
const ONE_REQUEST: Duration = Duration::from_secs(3);
const ONE_PAGE: Duration = Duration::from_secs(8);
/// The answers have 1 to 3 KiB.
const LARGEST: u64 = 64 * 1024;
/// After this the addresses and keys are read again, so that a key that was taken away stops counting.
const MAX_AGE: Duration = Duration::from_secs(60 * 60);
/// How long a person may stay at Google.
pub const FLOW_LIFE: Duration = Duration::from_secs(10 * 60);
/// Sign-ins that came back and may still be in their ten minutes. More than `limit.rs` lets leave for Google in twice that
/// time, so nobody can fill it.
const MANY_FLOWS: usize = 2_000;

/// At most this many requests wait for Google at the same time. Enough: each needs a flow of this service, one client gets
/// few of them (`limit.rs`), and Google answers in a fraction of a second.
static AWAY: Semaphore = Semaphore::const_new(4);

/// The client that the owner made in the Google console. Not `Debug`: it holds the key.
pub struct Client {
    pub id: String,
    pub key: String,
    /// An origin. Google; the tests have their own.
    pub issuer: String,
}

/// The person in front of this session has just shown that the account is theirs. Made only after `account_page::prove`.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct Proof {
    pub session: Uuid,
    pub user: Uuid,
}

/// What a person wants from Google.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Intent {
    SignIn,
    /// To this account. A link is a new way in, so an open session alone is not enough for it.
    Link(Proof),
    Invitation {
        code: String,
        display_name: String,
    },
    Setup {
        code: String,
    },
}

/// The content of the flow cookie. Not `Debug`: it has the PKCE verifier and perhaps the code of a link.
#[derive(Serialize, Deserialize)]
pub struct Flow {
    pub intent: Intent,
    pub return_to: Option<String>,
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    exp: i64,
}

impl Flow {
    pub fn new(intent: Intent, return_to: Option<String>) -> Self {
        // 244 random bits, in characters that PKCE allows.
        let random = || format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        Self {
            intent,
            return_to,
            state: random(),
            nonce: random(),
            verifier: random(),
            exp: (OffsetDateTime::now_utc() + FLOW_LIFE).unix_timestamp(),
        }
    }
}

/// Who came back from Google.
pub struct Identity {
    pub sub: String,
    /// Lower case, and only when Google says that it belongs to the person.
    pub email: Option<String>,
    /// The address of the profile picture (scope `profile`), not checked yet.
    pub picture: Option<String>,
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: Url,
    token_endpoint: Url,
    jwks_uri: Url,
}

struct Provider {
    authorize: Url,
    token: Url,
    keys: JwkSet,
    read_at: Instant,
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    /// An array is refused: Google sends one audience.
    #[serde(rename = "aud")]
    _aud: String,
    azp: Option<String>,
    iat: i64,
    nonce: Option<String>,
    email: Option<String>,
    #[serde(default)]
    email_verified: Value,
    picture: Option<String>,
}

pub struct Google {
    client: Client,
    /// Exactly as it is registered in the Google console.
    redirect: String,
    agent: ureq::Agent,
    provider: Mutex<Option<Arc<Provider>>>,
    /// Signs the flow cookie. Made at the start of the service: a restart ends the sign-ins that are under way.
    flow_key: Vec<u8>,
    used: Mutex<HashMap<String, Instant>>,
    one_page: Duration,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Plain http only on this machine.
pub fn is_safe(url: &Url) -> bool {
    let local = match url.host() {
        Some(url::Host::Domain(name)) => name == "localhost" || name.ends_with(".localhost"),
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    };
    url.scheme() == "https" || (url.scheme() == "http" && local)
}

impl Google {
    pub fn new(client: Client, redirect: String, patience: u32) -> Self {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(ONE_REQUEST * patience))
            .https_only(client.issuer.starts_with("https://"))
            .http_status_as_error(false)
            .max_redirects(0)
            .build();
        Self {
            client,
            redirect,
            agent: agent.into(),
            provider: Mutex::default(),
            flow_key: [Uuid::new_v4(), Uuid::new_v4()]
                .map(Uuid::into_bytes)
                .concat(),
            used: Mutex::default(),
            one_page: ONE_PAGE * patience,
        }
    }

    /// For `form-action`: a browser checks where a form is sent on to.
    pub fn origin(&self) -> &str {
        &self.client.issuer
    }

    /// The flow as the value of a cookie that nobody else can make or change.
    pub fn seal(&self, flow: &Flow) -> Result<String, jsonwebtoken::errors::Error> {
        let key = EncodingKey::from_secret(&self.flow_key)?;
        encode(&Header::new(Algorithm::HS256), flow, &key)
    }

    /// The flow of a cookie, once, and only with the `state` that came back with it.
    pub fn open(&self, cookie: &str, state: &str) -> Option<Flow> {
        let mut rules = Validation::new(Algorithm::HS256);
        rules.leeway = 0;
        let key = DecodingKey::from_secret(&self.flow_key).ok()?;
        let flow = decode::<Flow>(cookie, &key, &rules).ok()?.claims;
        let mut used = lock(&self.used);
        if flow.state != state || used.contains_key(state) {
            return None;
        }
        if used.len() >= MANY_FLOWS {
            used.retain(|_, at| at.elapsed() < FLOW_LIFE);
            if used.len() >= MANY_FLOWS {
                tracing::error!("too many sign-ins with Google came back; refusing more");
                return None;
            }
        }
        used.insert(state.to_owned(), Instant::now());
        Some(flow)
    }

    /// Where the browser goes with this flow.
    pub async fn address(self: &Arc<Self>, flow: &Flow) -> Result<String, String> {
        let provider = match self.known() {
            Some(provider) => provider,
            None => self.away(Self::read).await?,
        };
        let mut url = provider.authorize.clone();
        let challenge = URL_SAFE_NO_PAD.encode(sha256(&flow.verifier));
        url.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("client_id", &*self.client.id),
            ("redirect_uri", &*self.redirect),
            ("scope", "openid email profile"),
            ("state", &*flow.state),
            ("nonce", &*flow.nonce),
            ("code_challenge", &*challenge),
            ("code_challenge_method", "S256"),
            // Somebody with two Google accounts must be able to take the other one.
            ("prompt", "select_account"),
        ]);
        Ok(url.into())
    }

    /// Exchanges the code for an ID token and checks it.
    pub async fn identity(self: &Arc<Self>, code: String, flow: &Flow) -> Result<Identity, String> {
        let (verifier, nonce) = (flow.verifier.clone(), flow.nonce.clone());
        self.away(move |google| {
            let mut provider = match google.known() {
                Some(provider) => provider,
                None => google.read()?,
            };
            let token = google.exchange(&provider, &code, &verifier)?;
            let kid = decode_header(&token).ok().and_then(|header| header.kid);
            let kid = kid.ok_or("the ID token names no key")?;
            // The token came from Google itself, so an unknown key is a new one and not made up.
            if provider.keys.find(&kid).is_none() {
                provider = google.read()?;
            }
            let key = provider.keys.find(&kid).ok_or("the key is unknown")?;
            Ok(google.check(&token, key, &nonce)?)
        })
        .await
    }

    /// The bytes of a profile picture, from Google's picture host or from the provider itself, never from elsewhere.
    pub async fn picture(self: &Arc<Self>, address: &str) -> Result<Vec<u8>, String> {
        // Google sends a 96 px picture; the same address with `s256` is one of 256 px.
        let address = match address.strip_suffix("=s96-c") {
            Some(start) => format!("{start}=s256-c"),
            None => address.to_owned(),
        };
        let url = Url::parse(&address).map_err(|_| "the picture has no address")?;
        if !self.may_fetch(&url) {
            return Err("the picture is on another host".into());
        }
        self.away(move |google| {
            // No redirect: the agent follows none, so the picture cannot send this service elsewhere.
            let mut answer = google
                .agent
                .get(url.as_str())
                .call()
                .map_err(|error| format!("cannot fetch the picture: {error}"))?;
            if !answer.status().is_success() {
                return Err(format!("the picture answered {}", answer.status().as_u16()));
            }
            let body = answer
                .body_mut()
                .with_config()
                .limit(avatars::LARGEST as u64);
            body.read_to_vec()
                .map_err(|error| format!("cannot read the picture: {error}"))
        })
        .await
    }

    fn may_fetch(&self, url: &Url) -> bool {
        let google = url.scheme() == "https"
            && url.port().is_none()
            && matches!(url.host(), Some(url::Host::Domain(host)) if host.ends_with(".googleusercontent.com"));
        let provider = is_safe(url) && url.origin().ascii_serialization() == self.client.issuer;
        google || provider
    }

    /// Runs what waits for Google on a thread for that, with an end.
    async fn away<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl FnOnce(&Self) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        let google = self.clone();
        let run = async {
            let permit = AWAY.acquire().await.map_err(|error| error.to_string())?;
            let work = spawn_blocking(move || {
                let _permit = permit;
                work(&google)
            });
            work.await.map_err(|error| error.to_string())?
        };
        let late = |_| format!("no answer within {:?}", self.one_page);
        timeout(self.one_page, run).await.map_err(late)?
    }

    fn known(&self) -> Option<Arc<Provider>> {
        let provider = lock(&self.provider).clone();
        provider.filter(|provider| provider.read_at.elapsed() < MAX_AGE)
    }

    fn read(&self) -> Result<Arc<Provider>, String> {
        let issuer = &self.client.issuer;
        let address = format!("{issuer}/.well-known/openid-configuration");
        let found: Discovery = answer(self.agent.get(address).call())?;
        // Every address is one that this service sends something to, so all have to be as safe as the issuer.
        let all = [
            &found.authorization_endpoint,
            &found.token_endpoint,
            &found.jwks_uri,
        ];
        let pages = found.authorization_endpoint.origin().ascii_serialization();
        if found.issuer != *issuer || pages != *issuer || !all.into_iter().all(is_safe) {
            return Err("the provider describes another one".into());
        }
        let provider = Arc::new(Provider {
            authorize: found.authorization_endpoint,
            token: found.token_endpoint,
            keys: answer(self.agent.get(found.jwks_uri.as_str()).call())?,
            read_at: Instant::now(),
        });
        *lock(&self.provider) = Some(provider.clone());
        Ok(provider)
    }

    fn exchange(&self, provider: &Provider, code: &str, verifier: &str) -> Result<String, String> {
        #[derive(Deserialize)]
        struct Tokens {
            id_token: String,
        }
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &self.redirect),
            ("client_id", &self.client.id),
            ("client_secret", &self.client.key),
            ("code_verifier", verifier),
        ];
        let sent = self.agent.post(provider.token.as_str()).send_form(form);
        Ok(answer::<Tokens>(sent)?.id_token)
    }

    fn check(&self, token: &str, key: &Jwk, nonce: &str) -> Result<Identity, &'static str> {
        let Client { id, issuer, .. } = &self.client;
        let mut rules = Validation::new(Algorithm::RS256);
        // Google documents both ways to write itself.
        rules.set_issuer(&[issuer, issuer.trim_start_matches("https://")]);
        rules.set_audience(&[id]);
        rules.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        let key = DecodingKey::from_jwk(key).map_err(|_| "the key cannot be used")?;
        let claims = decode::<Claims>(token, &key, &rules)
            .map_err(|error| match error.kind() {
                ErrorKind::ExpiredSignature => "the ID token has expired",
                ErrorKind::InvalidAudience => "the ID token is for another client",
                ErrorKind::InvalidIssuer => "the ID token is from another issuer",
                ErrorKind::InvalidSignature => "the ID token has a wrong signature",
                _ => "the ID token cannot be read",
            })?
            .claims;
        let age = OffsetDateTime::now_utc().unix_timestamp() - claims.iat;
        if claims.azp.is_some_and(|client| client != *id) {
            return Err("the ID token is for another client");
        }
        if claims.nonce.as_deref() != Some(nonce) {
            return Err("the ID token is from another sign-in");
        }
        if !(-60..=FLOW_LIFE.as_secs() as i64).contains(&age) {
            return Err("the ID token was not made just now");
        }
        if !(1..=255).contains(&claims.sub.len()) {
            return Err("the ID token names nobody");
        }
        let email = claims.email.filter(|_| claims.email_verified == true);
        Ok(Identity {
            sub: claims.sub,
            email: email.map(|email| email.to_lowercase()),
            picture: claims.picture,
        })
    }
}

/// The JSON of a good answer.
fn answer<T: DeserializeOwned>(
    answer: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<T, String> {
    let mut answer = answer.map_err(|error| format!("cannot ask the provider: {error}"))?;
    let status = answer.status();
    let body = answer.body_mut().with_config().limit(LARGEST).read_to_vec();
    let body = body.map_err(|error| format!("cannot read the answer: {error}"))?;
    if !status.is_success() {
        // The word of OAuth for what is wrong, such as `invalid_client` after a typing error in the settings.
        let body: Value = serde_json::from_slice(&body).unwrap_or_default();
        let word = body["error"].as_str().unwrap_or_default();
        let is_word = word.len() <= 40 && word.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
        let word = if is_word { word } else { "" };
        return Err(format!("the provider answered {} {word}", status.as_u16()));
    }
    serde_json::from_slice(&body).map_err(|_| "the provider answered something else".into())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn google() -> Google {
        let client = Client {
            id: "id".into(),
            key: "key".into(),
            issuer: "http://localhost:1".into(),
        };
        Google::new(client, "http://localhost:8083/google/callback".into(), 1)
    }

    #[test]
    fn a_picture_only_from_google_or_the_provider() {
        let google = google();
        for (address, fetched) in [
            ("https://lh3.googleusercontent.com/a/x=s96-c", true),
            ("http://localhost:1/picture.png", true),
            ("http://lh3.googleusercontent.com/a/x", false),
            ("https://lh3.googleusercontent.com:8443/a/x", false),
            ("https://googleusercontent.com.example.org/a", false),
            ("https://evil.example.org/lh3.googleusercontent.com", false),
            ("http://localhost:2/picture.png", false),
            ("http://127.0.0.1:1/picture.png", false),
            ("file:///etc/passwd", false),
        ] {
            assert_eq!(
                google.may_fetch(&Url::parse(address).unwrap()),
                fetched,
                "{address}"
            );
        }
    }

    #[test]
    fn a_flow_cookie_works_once_for_ten_minutes_and_cannot_be_changed() {
        let google = google();
        let flow = Flow::new(Intent::SignIn, None);
        let cookie = google.seal(&flow).unwrap();
        assert!(google.open(&cookie, "another state").is_none());
        assert!(self::google().open(&cookie, &flow.state).is_none());

        // The same signature under another intent.
        let parts: Vec<_> = cookie.split('.').collect();
        let claims = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
        let claims = String::from_utf8(claims).unwrap();
        let link = format!(r#"{{"link":"{}"}}"#, Uuid::new_v4());
        let other = claims.replace(r#""sign_in""#, &link);
        assert_ne!(claims, other);
        for header in [
            parts[0],
            &URL_SAFE_NO_PAD.encode(r#"{"typ":"JWT","alg":"none"}"#),
        ] {
            for end in [parts[2], ""] {
                let forged = format!("{header}.{}.{end}", URL_SAFE_NO_PAD.encode(&other));
                assert!(google.open(&forged, &flow.state).is_none());
            }
        }

        assert!(google.open(&cookie, &flow.state).is_some());
        assert!(google.open(&cookie, &flow.state).is_none());

        let mut old = Flow::new(Intent::SignIn, None);
        old.exp -= FLOW_LIFE.as_secs() as i64 + 1;
        let cookie = google.seal(&old).unwrap();
        assert!(google.open(&cookie, &old.state).is_none());
    }

    #[test]
    fn a_flow_that_links_without_proof_is_none_even_with_our_signature() {
        let google = google();
        let (session, user) = (Uuid::new_v4(), Uuid::new_v4());
        let flow = Flow::new(Intent::Link(Proof { session, user }), None);
        let key = EncodingKey::from_secret(&google.flow_key).unwrap();
        for link in [
            json!(session),
            json!(null),
            json!({ "session": session }),
            json!({ "user": user }),
        ] {
            let mut claims = serde_json::to_value(&flow).unwrap();
            claims["intent"]["link"] = link;
            let cookie = encode(&Header::new(Algorithm::HS256), &claims, &key).unwrap();
            assert!(google.open(&cookie, &flow.state).is_none(), "{claims}");
        }
        let cookie = google.seal(&flow).unwrap();
        assert!(google.open(&cookie, &flow.state).is_some());
    }
}
