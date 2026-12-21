//! The signing key, the public key set, and access tokens (JWT, ES256, type `at+jwt`).

use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
    jwk::JwkSet,
};
use p256::{
    SecretKey,
    elliptic_curve::Generate,
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::accounts::Person;

const AUDIENCE: &str = "mrt3d-sim";
const TYPE: &str = "at+jwt";
const LIFETIME: Duration = Duration::minutes(10);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Claims {
    pub iss: String,
    pub aud: String,
    pub sub: Uuid,
    /// The session.
    pub sid: Uuid,
    /// `auth.users.security_version` when the token was made.
    pub ver: i32,
    pub login: String,
    /// Sorted.
    pub perms: Vec<String>,
    /// The display name and the role codes, only for a page that shows who is signed in. A token may lack them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<Vec<String>>,
    /// The file name of the picture below `/avatars/`, only to show it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pic: Option<String>,
    pub iat: i64,
    pub exp: i64,
}

/// As they were when the token was made: enough to say on a page who is signed in, and for nothing else.
impl From<Claims> for Person {
    fn from(claims: Claims) -> Self {
        Self {
            id: claims.sub,
            display_name: claims.name.unwrap_or_else(|| claims.login.clone()),
            login: claims.login,
            security_version: claims.ver,
            roles: claims.roles.unwrap_or_default(),
            permissions: claims.perms,
            avatar: claims.pic,
        }
    }
}

/// Not `Debug`: it holds the private key.
pub struct SigningKey {
    kid: String,
    jwk: Value,
    encoding: EncodingKey,
}

/// The value of `AUTH_SIGNING_KEY`: PKCS#8 as base64.
pub fn generate() -> Result<String, String> {
    let key = SecretKey::try_generate().map_err(|e| e.to_string())?;
    let der = key.to_pkcs8_der().map_err(|e| e.to_string())?;
    Ok(STANDARD.encode(der.as_bytes()))
}

/// The key in `file`, or a new one that is put there for the next start and for `auth token mint`.
pub fn kept(file: &Path) -> Result<String, String> {
    if let Some(key) = read_kept(file) {
        return Ok(key);
    }
    let key = generate()?;
    // Written beside and moved, so that the file never holds half a key.
    let new = file.with_extension("new");
    let _ = fs::remove_file(&new);
    let mut options = OpenOptions::new();
    let written = options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new)
        .and_then(|mut target| target.write_all(key.as_bytes()))
        .and_then(|()| fs::rename(&new, file));
    match written {
        Ok(()) => tracing::info!("AUTH_SIGNING_KEY is not set; made a key and kept it in a file"),
        Err(error) => tracing::warn!(
            %error,
            "AUTH_SIGNING_KEY is not set; made a key that lasts until the service stops"
        ),
    }
    Ok(key)
}

/// `None`: there is no usable key yet.
pub fn read_kept(file: &Path) -> Option<String> {
    // With the line end of `auth key generate > file`.
    let key = fs::read_to_string(file).ok()?.trim_end().to_owned();
    SigningKey::parse(&key).is_some().then_some(key)
}

impl SigningKey {
    pub fn parse(pkcs8: &str) -> Option<Self> {
        let der = STANDARD.decode(pkcs8).ok()?;
        let point = SecretKey::from_pkcs8_der(&der)
            .ok()?
            .public_key()
            .to_sec1_bytes();
        // Uncompressed SEC1: 0x04, then x and y, 32 bytes each.
        let x = URL_SAFE_NO_PAD.encode(&point[1..33]);
        let y = URL_SAFE_NO_PAD.encode(&point[33..65]);
        // RFC 7638: only the required members, in this order, without spaces.
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let kid = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical));
        let jwk = json!({ "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": kid, "x": x, "y": y });
        Some(Self {
            kid,
            jwk,
            encoding: EncodingKey::from_ec_der(&der),
        })
    }
}

/// Accepts and refuses exactly what `fixtures/tokens.json` of the contract says.
pub struct Verifier {
    keys: JwkSet,
    rules: Validation,
}

impl Verifier {
    pub fn new(set: &Value, issuer: &str) -> Result<Self, serde_json::Error> {
        let mut rules = Validation::new(Algorithm::ES256);
        // The same clock signs and checks.
        rules.leeway = 0;
        rules.set_issuer(&[issuer]);
        rules.set_audience(&[AUDIENCE]);
        rules.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        Ok(Self {
            keys: JwkSet::deserialize(set)?,
            rules,
        })
    }

    pub fn verify(&self, token: &str) -> Option<Claims> {
        let header = decode_header(token).ok()?;
        // The crate does not look at the type.
        if header.typ.as_deref() != Some(TYPE) {
            return None;
        }
        let key = DecodingKey::from_jwk(self.keys.find(&header.kid?)?).ok()?;
        let token = decode(token, &key, &self.rules).ok()?;
        Some(token.claims)
    }
}

/// Not `Debug`: it holds the private key.
pub struct Keys {
    signing: SigningKey,
    issuer: String,
    /// What `/.well-known/jwks.json` answers.
    pub set: Value,
    pub verifier: Verifier,
}

impl Keys {
    /// `previous` signs nothing more, but its tokens still count.
    pub fn new(
        signing: SigningKey,
        previous: Option<&SigningKey>,
        issuer: &str,
    ) -> Result<Self, serde_json::Error> {
        let previous = previous.filter(|key| key.kid != signing.kid);
        let keys: Vec<_> = std::iter::once(&signing)
            .chain(previous)
            .map(|key| &key.jwk)
            .collect();
        let set = json!({ "keys": keys });
        let verifier = Verifier::new(&set, issuer)?;
        Ok(Self {
            signing,
            issuer: issuer.into(),
            set,
            verifier,
        })
    }

    /// A token for 10 minutes, or until the session ends if that is sooner.
    pub fn sign(
        &self,
        person: &Person,
        session: Uuid,
        session_ends: OffsetDateTime,
    ) -> Result<String, jsonwebtoken::errors::Error> {
        let now = OffsetDateTime::now_utc();
        let mut header = Header::new(Algorithm::ES256);
        header.typ = Some(TYPE.into());
        header.kid = Some(self.signing.kid.clone());
        let claims = Claims {
            iss: self.issuer.clone(),
            aud: AUDIENCE.into(),
            sub: person.id,
            sid: session,
            ver: person.security_version,
            login: person.login.clone(),
            perms: person.permissions.clone(),
            name: Some(person.display_name.clone()),
            roles: Some(person.shown_roles().to_vec()),
            pic: person.avatar.clone(),
            iat: now.unix_timestamp(),
            exp: (now + LIFETIME).min(session_ends).unix_timestamp(),
        };
        encode(&header, &claims, &self.signing.encoding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUER: &str = "http://localhost:8083";

    fn person() -> Person {
        Person {
            id: Uuid::new_v4(),
            login: "sample".into(),
            display_name: "Sample".into(),
            security_version: 3,
            roles: vec!["operator".into()],
            permissions: vec!["sim.control".into()],
            avatar: Some("AAAAAAAAAAAAAAAAAAAAAA.jpg".into()),
        }
    }

    fn key() -> SigningKey {
        SigningKey::parse(&generate().unwrap()).unwrap()
    }

    #[test]
    fn a_key_survives_storage_and_nonsense_is_refused() {
        let stored = generate().unwrap();
        let (a, b) = (
            SigningKey::parse(&stored).unwrap(),
            SigningKey::parse(&stored).unwrap(),
        );
        assert_eq!(a.kid, b.kid);
        assert_ne!(a.kid, key().kid);
        for text in ["", "x", "AAAA", &stored[1..]] {
            assert!(SigningKey::parse(text).is_none());
        }
    }

    #[test]
    fn a_kept_key_stays_the_same_and_belongs_to_one_user() {
        use std::os::unix::fs::PermissionsExt;
        let file = std::env::temp_dir().join(format!("auth-key-{}", Uuid::new_v4()));
        assert_eq!(read_kept(&file), None);
        let key = kept(&file).unwrap();
        assert_eq!(read_kept(&file), Some(key.clone()));
        assert_eq!(kept(&file).unwrap(), key);
        fs::write(&file, format!("{key}\n")).unwrap();
        assert_eq!(read_kept(&file), Some(key.clone()));
        let mode = fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // Damaged, or nowhere to write: a new key, and the service still starts.
        fs::write(&file, "x").unwrap();
        assert_ne!(kept(&file).unwrap(), key);
        fs::remove_file(&file).unwrap();
        assert!(kept(Path::new("/nowhere/key")).is_ok());
    }

    /// The example of RFC 7638 is RSA; the fixture of the contract has an EC key with its `kid`.
    #[test]
    fn a_token_has_the_type_the_key_id_and_a_short_life() {
        let keys = Keys::new(key(), None, ISSUER).unwrap();
        let (person, session) = (person(), Uuid::new_v4());
        let now = OffsetDateTime::now_utc();
        let token = keys
            .sign(&person, session, now + Duration::days(7))
            .unwrap();
        let header = decode_header(&token).unwrap();
        assert_eq!(header.typ.as_deref(), Some("at+jwt"));
        assert_eq!(header.kid.unwrap(), keys.set["keys"][0]["kid"]);
        let claims = keys.verifier.verify(&token).unwrap();
        assert_eq!(
            (claims.sub, claims.sid, claims.ver),
            (person.id, session, 3)
        );
        assert_eq!(claims.exp - claims.iat, 600);
        assert_eq!(claims.name.as_deref(), Some("Sample"));
        assert_eq!(claims.roles.unwrap(), ["operator"]);
        assert_eq!(claims.pic.as_deref(), Some("AAAAAAAAAAAAAAAAAAAAAA.jpg"));

        // Never longer than the session.
        let token = keys
            .sign(&person, session, now + Duration::seconds(60))
            .unwrap();
        let claims = keys.verifier.verify(&token).unwrap();
        assert!((59..=60).contains(&(claims.exp - claims.iat)));
        let over = keys.sign(&person, session, now - Duration::seconds(1));
        assert!(keys.verifier.verify(&over.unwrap()).is_none());
    }

    #[test]
    fn a_key_change_overlaps() {
        let (old, new) = (generate().unwrap(), generate().unwrap());
        let parse = |text: &str| SigningKey::parse(text).unwrap();
        let ends = OffsetDateTime::now_utc() + Duration::days(1);
        let before = Keys::new(parse(&old), None, ISSUER).unwrap();
        let token = before.sign(&person(), Uuid::new_v4(), ends).unwrap();

        let during = Keys::new(parse(&new), Some(&parse(&old)), ISSUER).unwrap();
        assert_eq!(during.set["keys"].as_array().unwrap().len(), 2);
        assert!(during.verifier.verify(&token).is_some());
        let next = during.sign(&person(), Uuid::new_v4(), ends).unwrap();
        assert!(before.verifier.verify(&next).is_none());

        let after = Keys::new(parse(&new), Some(&parse(&new)), ISSUER).unwrap();
        assert_eq!(after.set["keys"].as_array().unwrap().len(), 1);
        assert!(after.verifier.verify(&token).is_none());
        assert!(after.verifier.verify(&next).is_some());
    }
}
