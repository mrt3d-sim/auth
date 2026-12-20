use std::{net::SocketAddr, path::PathBuf};

use axum::http::HeaderName;
use lapin::uri::AMQPUri;
use sqlx::postgres::PgConnectOptions;
use url::Url;

use crate::{
    events,
    google::{self, Client},
    keys::SigningKey,
    mail::Mailer,
    return_to,
};

/// Not `Debug` on purpose: the connection options hold the DSN, which must never reach a log. The same is true of the
/// signing keys.
pub struct Config {
    pub postgres: PgConnectOptions,
    pub addr: SocketAddr,
    /// Where `cms` reaches the gRPC interface.
    pub grpc_addr: SocketAddr,
    /// The origin of this service as a browser sees it, and the issuer in its tokens.
    pub public_origin: String,
    /// The apps: where a person may be sent back to, and whose pages may post here.
    pub allowed_origins: Vec<String>,
    /// The landing page of a person who may use the admin, and of everybody else.
    pub admin_url: Url,
    pub home_url: Url,
    /// Where the mark in the header leads.
    pub landing_url: Url,
    /// The domain that all apps share. `None`: the access cookie belongs to the host of this service.
    pub cookie_domain: Option<String>,
    /// `None`: in `key_file`, or only in `dev_mode` one that the service makes at start.
    pub signing_key: Option<SigningKey>,
    pub previous_key: Option<SigningKey>,
    /// `None`: no mail; links are handed over in another way.
    pub mailer: Option<Mailer>,
    /// `None`: no events.
    pub amqp: Option<AMQPUri>,
    /// `None`: no sign-in with Google.
    pub google: Option<Client>,
    /// Holds a key from a volume, or one that the service made, which then survives a restart. The image sets it.
    pub key_file: Option<PathBuf>,
    /// On a machine for development the service may make its own key (decision 243).
    pub dev_mode: bool,
    /// Where the reverse proxy writes the address of the client. `None`: the peer is the client.
    pub client_address_header: Option<HeaderName>,
}

impl Config {
    /// Reads the `AUTH_*` variables through `variable`; an empty value counts as unset.
    pub fn new(variable: impl Fn(&str) -> Option<String>) -> Result<Self, &'static str> {
        let value = |name| variable(name).filter(|v| !v.is_empty());
        let or = |name, default: &str| value(name).unwrap_or_else(|| default.into());

        let dsn = value("AUTH_POSTGRES_DSN").ok_or("AUTH_POSTGRES_DSN is not set")?;
        // SQLx accepts any URL scheme here, so a DSN of another database would pass.
        if !dsn.starts_with("postgres://") && !dsn.starts_with("postgresql://") {
            return Err("AUTH_POSTGRES_DSN must start with postgres:// or postgresql://");
        }
        let public_origin = or("AUTH_PUBLIC_ORIGIN", "http://localhost:8083");
        if !is_origin(&public_origin) {
            return Err("AUTH_PUBLIC_ORIGIN must be an origin like http://localhost:8083");
        }
        let safe = |origin: &str| Url::parse(origin).is_ok_and(|url| google::is_safe(&url));
        if !safe(&public_origin) {
            return Err("AUTH_PUBLIC_ORIGIN needs https, except on localhost");
        }
        let allowed_origins: Vec<_> = or(
            "AUTH_ALLOWED_ORIGINS",
            "http://localhost:8082,http://localhost:5173,http://localhost:5174",
        )
        .split(',')
        .map(|origin| origin.trim().to_owned())
        .collect();
        if !allowed_origins.iter().all(|origin| is_origin(origin)) {
            return Err(
                "AUTH_ALLOWED_ORIGINS must be origins like http://localhost:5173, separated by commas",
            );
        }
        if !allowed_origins.iter().all(|origin| safe(origin)) {
            return Err("AUTH_ALLOWED_ORIGINS need https, except on localhost");
        }
        let url = |name, default| return_to::checked(&or(name, default), &allowed_origins);
        let admin_url = url("AUTH_ADMIN_URL", "http://localhost:8082/admin")
            .ok_or("AUTH_ADMIN_URL must be a URL with an origin of AUTH_ALLOWED_ORIGINS")?;
        let home_url = url("AUTH_HOME_URL", "http://localhost:5173/")
            .ok_or("AUTH_HOME_URL must be a URL with an origin of AUTH_ALLOWED_ORIGINS")?;
        let landing_url = Url::parse(&or("AUTH_LANDING_URL", "http://localhost:4321/"))
            .ok()
            .filter(|url| matches!(url.scheme(), "http" | "https"))
            .ok_or("AUTH_LANDING_URL must be a URL like http://localhost:4321/")?;
        let cookie_domain = value("AUTH_COOKIE_DOMAIN");
        if let Some(domain) = &cookie_domain
            && !covers(domain, &public_origin)
        {
            return Err(
                "AUTH_COOKIE_DOMAIN must be a domain like example.org that AUTH_PUBLIC_ORIGIN is in",
            );
        }
        let key = |name| match value(name) {
            None => Some(None),
            Some(text) => SigningKey::parse(&text).map(Some),
        };
        let from = or("AUTH_MAIL_FROM", "mrt3d-sim@localhost");
        let from = from
            .parse()
            .map_err(|_| "AUTH_MAIL_FROM must be an e-mail address")?;
        let https = public_origin.starts_with("https://");
        let mailer = value("AUTH_SMTP_URL").map(|url| Mailer::new(&url, from, https));
        let mailer = mailer.transpose()?;
        let amqp = value("AUTH_AMQP_URL")
            .map(|url| {
                events::address(&url).ok_or("AUTH_AMQP_URL must be like amqp://rabbitmq:5672/")
            })
            .transpose()?;
        let issuer = or("AUTH_GOOGLE_ISSUER", "https://accounts.google.com");
        if !is_origin(&issuer) || !safe(&issuer) {
            return Err(
                "AUTH_GOOGLE_ISSUER must be an origin with https, or with http on localhost",
            );
        }
        let google = match (
            value("AUTH_GOOGLE_CLIENT_ID"),
            value("AUTH_GOOGLE_CLIENT_KEY"),
        ) {
            (Some(id), Some(key)) => Some(Client { id, key, issuer }),
            (None, None) => None,
            _ => {
                return Err(
                    "AUTH_GOOGLE_CLIENT_ID and AUTH_GOOGLE_CLIENT_KEY belong together: set both or none",
                );
            }
        };
        let dev_mode = match value("AUTH_DEV_MODE").as_deref() {
            None | Some("false") => false,
            Some("true") => true,
            Some(_) => return Err("AUTH_DEV_MODE must be true or false"),
        };
        let client_address_header = value("AUTH_CLIENT_ADDRESS_HEADER")
            .map(|name| name.parse())
            .transpose()
            .map_err(
                |_| "AUTH_CLIENT_ADDRESS_HEADER must be the name of a header like X-Real-IP",
            )?;
        let address = |name, default| or(name, default).parse().ok();
        Ok(Self {
            postgres: dsn
                .parse()
                .map_err(|_| "AUTH_POSTGRES_DSN is not a valid PostgreSQL URL")?,
            addr: address("AUTH_ADDR", "0.0.0.0:8083")
                .ok_or("AUTH_ADDR must be an IP address and a port, like 0.0.0.0:8083")?,
            grpc_addr: address("AUTH_GRPC_ADDR", "0.0.0.0:9083")
                .ok_or("AUTH_GRPC_ADDR must be an IP address and a port, like 0.0.0.0:9083")?,
            admin_url,
            home_url,
            landing_url,
            cookie_domain,
            signing_key: key("AUTH_SIGNING_KEY")
                .ok_or("AUTH_SIGNING_KEY must be a value that `auth key generate` printed")?,
            previous_key: key("AUTH_SIGNING_KEY_PREVIOUS").ok_or(
                "AUTH_SIGNING_KEY_PREVIOUS must be a value that `auth key generate` printed",
            )?,
            mailer,
            amqp,
            google,
            key_file: value("AUTH_KEY_FILE").map(PathBuf::from),
            dev_mode,
            client_address_header,
            public_origin,
            allowed_origins,
        })
    }

    /// Where a page may send a person back to: an app, the account page, or the link to confirm an address.
    pub fn return_to(&self, text: &str) -> Option<Url> {
        return_to::checked(text, &self.allowed_origins)
            .or_else(|| return_to::own_account(text, &self.public_origin))
    }

    /// A page of this service, as a link for somebody elsewhere.
    pub fn page(&self, path: &str) -> String {
        format!("{}{path}", self.public_origin)
    }

    pub fn https(&self) -> bool {
        self.public_origin.starts_with("https://")
    }
}

/// Exactly as a browser writes it in `Origin`, because it is compared as text.
fn is_origin(text: &str) -> bool {
    Url::parse(text).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && !text.contains('*')
            && url.origin().ascii_serialization() == text
    })
}

/// Whether a browser takes a cookie for `domain` from `origin`.
fn covers(domain: &str, origin: &str) -> bool {
    let host = origin.split("://").nth(1).unwrap_or_default();
    let host = host.split(':').next().unwrap_or_default();
    domain.contains('.')
        && !domain.starts_with('.')
        && host.parse::<std::net::IpAddr>().is_err()
        && (host == domain || host.ends_with(&format!(".{domain}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{Keys, generate};

    const DSN: &str = "postgres://mrt3d@db.example:5433/content?sslmode=disable";

    /// The config of a valid DSN and the given variables.
    fn config(variables: &[(&str, &str)]) -> Result<Config, &'static str> {
        Config::new(|name| {
            let dsn = ("AUTH_POSTGRES_DSN", DSN);
            let mut all = variables.iter().chain([&dsn]);
            all.find(|(key, _)| *key == name)
                .map(|(_, value)| value.to_string())
        })
    }

    #[test]
    fn unset_and_empty_values_have_defaults() {
        let names = [
            "AUTH_ADDR",
            "AUTH_GRPC_ADDR",
            "AUTH_PUBLIC_ORIGIN",
            "AUTH_ALLOWED_ORIGINS",
            "AUTH_ADMIN_URL",
            "AUTH_HOME_URL",
            "AUTH_LANDING_URL",
            "AUTH_COOKIE_DOMAIN",
            "AUTH_SIGNING_KEY",
            "AUTH_SIGNING_KEY_PREVIOUS",
            "AUTH_KEY_FILE",
            "AUTH_DEV_MODE",
            "AUTH_CLIENT_ADDRESS_HEADER",
            "AUTH_SMTP_URL",
            "AUTH_MAIL_FROM",
            "AUTH_AMQP_URL",
            "AUTH_GOOGLE_CLIENT_ID",
            "AUTH_GOOGLE_CLIENT_KEY",
            "AUTH_GOOGLE_ISSUER",
        ];
        for variables in [vec![], names.map(|name| (name, "")).to_vec()] {
            let config = config(&variables).ok().unwrap();
            assert_eq!(config.postgres.get_host(), "db.example");
            assert_eq!(config.addr.to_string(), "0.0.0.0:8083");
            assert_eq!(config.grpc_addr.to_string(), "0.0.0.0:9083");
            assert_eq!(config.public_origin, "http://localhost:8083");
            assert!(config.key_file.is_none() && config.mailer.is_none());
            assert!(config.amqp.is_none() && config.google.is_none());
            assert!(config.client_address_header.is_none());
            assert_eq!(
                config.allowed_origins,
                [
                    "http://localhost:8082",
                    "http://localhost:5173",
                    "http://localhost:5174"
                ]
            );
            assert_eq!(config.admin_url.as_str(), "http://localhost:8082/admin");
            assert_eq!(config.home_url.as_str(), "http://localhost:5173/");
            assert_eq!(config.landing_url.as_str(), "http://localhost:4321/");
            assert_eq!(config.cookie_domain, None);
            assert!(config.signing_key.is_none() && config.previous_key.is_none());
            assert!(!config.https() && !config.dev_mode);
        }
        assert_eq!(
            Config::new(|_| None).err(),
            Some("AUTH_POSTGRES_DSN is not set")
        );
    }

    #[test]
    fn hosted_values() {
        let key = generate().unwrap();
        let config = config(&[
            ("AUTH_PUBLIC_ORIGIN", "https://auth.example.org"),
            (
                "AUTH_ALLOWED_ORIGINS",
                "https://cms.example.org, https://app.example.org",
            ),
            ("AUTH_ADMIN_URL", "https://cms.example.org/admin"),
            ("AUTH_HOME_URL", "https://app.example.org"),
            ("AUTH_COOKIE_DOMAIN", "example.org"),
            ("AUTH_SIGNING_KEY", &key),
            ("AUTH_SIGNING_KEY_PREVIOUS", &key),
            ("AUTH_GOOGLE_CLIENT_ID", "id"),
            ("AUTH_GOOGLE_CLIENT_KEY", "key"),
        ])
        .unwrap_or_else(|error| panic!("{error}"));
        assert!(config.https());
        assert_eq!(config.allowed_origins[1], "https://app.example.org");
        assert_eq!(config.home_url.as_str(), "https://app.example.org/");
        assert!(config.signing_key.is_some() && config.previous_key.is_some());
        assert_eq!(config.google.unwrap().issuer, "https://accounts.google.com");
    }

    /// `Debug` would put the keys and the DSN into a log one day.
    #[test]
    fn what_holds_a_key_is_not_debug() {
        trait Fallback {
            const DEBUG: bool = false;
        }
        impl<T> Fallback for T {}
        struct Is<T>(std::marker::PhantomData<T>);
        impl<T: std::fmt::Debug> Is<T> {
            const DEBUG: bool = true;
        }
        const { assert!(Is::<String>::DEBUG) };
        const { assert!(!Is::<Config>::DEBUG) };
        const { assert!(!Is::<SigningKey>::DEBUG) };
        const { assert!(!Is::<Keys>::DEBUG) };
        const { assert!(!Is::<crate::session::Session>::DEBUG) };
        const { assert!(!Is::<crate::pages::Credentials>::DEBUG) };
        const { assert!(!Is::<crate::accounts::links::Link>::DEBUG) };
        const { assert!(!Is::<crate::link_pages::NewCredentials>::DEBUG) };
        const { assert!(!Is::<crate::account_page::Change>::DEBUG) };
        const { assert!(!Is::<Mailer>::DEBUG) };
        const { assert!(!Is::<Client>::DEBUG) };
        const { assert!(!Is::<crate::client::Client>::DEBUG) };
        const { assert!(!Is::<google::Google>::DEBUG) };
        const { assert!(!Is::<google::Flow>::DEBUG) };
        const { assert!(!Is::<google::Intent>::DEBUG) };
        const { assert!(!Is::<google::Identity>::DEBUG) };
        const { assert!(!Is::<crate::google_pages::CameBack>::DEBUG) };
        const { assert!(!Is::<crate::google_pages::Start>::DEBUG) };
        const { assert!(!Is::<crate::google_pages::Unlink>::DEBUG) };
    }

    #[test]
    fn rejects_invalid_values() {
        for (name, values) in [
            (
                "AUTH_POSTGRES_DSN",
                &[
                    "",
                    "localhost:5432",
                    "mysql://mrt3d@localhost/mrt3d",
                    "postgres://mrt3d@localhost:port/mrt3d",
                    "postgres://mrt3d@localhost/mrt3d?sslmode=maybe",
                ][..],
            ),
            (
                "AUTH_ADDR",
                &["8083", ":8083", "localhost:8083", "0.0.0.0:99999"],
            ),
            ("AUTH_GRPC_ADDR", &["9083", "localhost:9083"]),
            (
                "AUTH_PUBLIC_ORIGIN",
                &[
                    "*",
                    "http://localhost:8083/",
                    "localhost:8083",
                    "http://auth.example.org",
                    "http://192.0.2.1:8083",
                    "http://localhost.example.org",
                ],
            ),
            (
                "AUTH_ALLOWED_ORIGINS",
                &[
                    "*",
                    "null",
                    "localhost:5173",
                    "http://localhost:5173/",
                    "http://localhost:5173,",
                    "http://localhost:5173,*",
                    "http://*.example.org",
                    "HTTP://localhost:5173",
                    "http://Localhost:5173",
                    "http://example.org:80",
                    "https://example.org:443",
                    "http://u@example.org",
                    "http://example.org?a",
                    "ftp://example.org",
                    "http://app.example.org",
                    "https://app.example.org,http://cms.example.org",
                ],
            ),
            (
                "AUTH_ADMIN_URL",
                &["/admin", "http://localhost:9999/admin", "javascript:a"],
            ),
            ("AUTH_HOME_URL", &["home", "https://example.org/"]),
            ("AUTH_LANDING_URL", &["/", "localhost:4321", "javascript:a"]),
            (
                "AUTH_COOKIE_DOMAIN",
                &["localhost", ".example.org", "example.org", "a; Secure"],
            ),
            ("AUTH_SIGNING_KEY", &["x", "AAAA"]),
            ("AUTH_DEV_MODE", &["1", "yes", "TRUE", " true"]),
            ("AUTH_CLIENT_ADDRESS_HEADER", &["X Real IP", "X-Real-IP:"]),
            ("AUTH_AMQP_URL", &["amqps://mq:5671", "mq:5672"]),
            (
                "AUTH_SMTP_URL",
                &["mailpit:1025", "http://mailpit", "smtp://u:k@mailpit"],
            ),
            ("AUTH_MAIL_FROM", &["nobody", "a@b@c"]),
            ("AUTH_SIGNING_KEY_PREVIOUS", &["x"]),
            // One without the other.
            ("AUTH_GOOGLE_CLIENT_ID", &["id"]),
            (
                "AUTH_GOOGLE_ISSUER",
                &[
                    "accounts.google.com",
                    "http://accounts.google.com",
                    "http://localhost.example.org",
                    "http://localhost@example.org",
                    "https://accounts.google.com/",
                ],
            ),
        ] {
            for value in values {
                let error = config(&[(name, value)]).err();
                assert!(
                    error.is_some_and(|error| error.starts_with(name)),
                    "{value}: {error:?}"
                );
            }
        }
    }

    #[test]
    fn a_cookie_domain_is_a_parent_of_the_host() {
        for (domain, origin, good) in [
            ("example.org", "https://auth.example.org", true),
            ("example.org", "https://example.org:8443", true),
            ("ample.org", "https://example.org", false),
            ("0.0.1", "http://127.0.0.1:8083", false),
        ] {
            assert_eq!(covers(domain, origin), good, "{domain} {origin}");
        }
    }
}
