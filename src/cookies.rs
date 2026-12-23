//! The cookies of this service. The names that other apps use are in the contract.

use std::iter;

use axum::{
    http::{HeaderMap, HeaderValue, header},
    response::Response,
};
use url::{Url, form_urlencoded};

use crate::{
    config::Config, google::FLOW_LIFE, google_pages::CALLBACK, i18n::Lang, return_to,
    session::Session,
};

/// The access token; `api` and `cms` read it too.
pub const ACCESS: &str = "mrt3d_access";
/// Theme and language, which every app reads and writes (decision 580).
const PREFS: &str = "mrt3d_prefs";
const YEAR: u32 = 31_536_000;

/// Every value that came under this name. There can be several: another site below the same domain can set one, too.
pub fn all<'a>(headers: &'a HeaderMap, name: &'a str) -> impl Iterator<Item = &'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(move |(key, value)| *key == name && !value.is_empty())
        .map(|(_, value)| value)
}

pub fn read<'a>(headers: &'a HeaderMap, name: &'a str) -> Option<&'a str> {
    all(headers, name).next()
}

/// The theme and the language that somebody chose, in any app. What is unknown counts as not there.
#[derive(Default, PartialEq)]
pub struct Prefs {
    theme: Option<&'static str>,
    pub lang: Option<Lang>,
}

impl Prefs {
    /// The first known value of each. The cookie is written like the query of an address.
    fn first<'a>(texts: impl Iterator<Item = &'a str>) -> Self {
        let mut prefs = Self::default();
        for (name, value) in texts.flat_map(|text| form_urlencoded::parse(text.as_bytes())) {
            match &*name {
                "theme" if prefs.theme.is_none() => {
                    let known = ["light", "dark", "system"];
                    prefs.theme = known.into_iter().find(|known| *known == value);
                }
                "lang" if prefs.lang.is_none() => prefs.lang = Lang::parse(&value),
                _ => {}
            }
        }
        prefs
    }

    /// What an address names.
    pub fn named(query: &str) -> Self {
        Self::first(iter::once(query))
    }

    /// What counts: the address, then the cookie.
    pub fn of(query: &str, headers: &HeaderMap) -> Self {
        Self::first(iter::once(query).chain(all(headers, PREFS)))
    }

    fn pairs(&self) -> impl Iterator<Item = (&'static str, &'static str)> {
        let all = [("theme", self.theme), ("lang", self.lang.map(Lang::code))];
        all.into_iter()
            .filter_map(|(name, value)| Some((name, value?)))
    }

    /// For the address of another app.
    pub fn add_to(&self, url: &mut Url) {
        for (name, value) in self.pairs() {
            return_to::set(url, name, value);
        }
    }
}

/// `Secure` only over https: WebKit refuses the `__Host-` prefix on http://localhost (decision 235).
fn secure(config: &Config) -> &'static str {
    if config.https() { "; Secure" } else { "" }
}

/// Of the cookies that every app gets.
fn domain(config: &Config) -> String {
    let domain = config.cookie_domain.as_ref();
    domain.map_or_else(String::new, |domain| format!("; Domain={domain}"))
}

/// Exchanged for the next access token; see `session`. With the prefix no other site can set one of this name. Without
/// it the path is the narrowest.
fn refresh(config: &Config) -> (&'static str, &'static str) {
    if config.https() {
        ("__Host-mrt3d_refresh", "/")
    } else {
        ("mrt3d_refresh", "/v1/session")
    }
}

pub fn refresh_name(config: &Config) -> &'static str {
    refresh(config).0
}

/// Marks a browser that signed in before; see `limit`. It signs nobody in.
pub fn device_name(config: &Config) -> &'static str {
    if config.https() {
        "__Host-mrt3d_device"
    } else {
        "mrt3d_device"
    }
}

/// Holds a sign-in with Google together; see `google`. On http without the prefix, so with the narrowest path.
fn flow(config: &Config) -> (&'static str, &'static str) {
    if config.https() {
        ("__Host-mrt3d_google", "/")
    } else {
        ("mrt3d_google", CALLBACK)
    }
}

pub fn flow_name(config: &Config) -> &'static str {
    flow(config).0
}

/// `Lax`, because the person comes back from another site.
fn add_flow(response: &mut Response, config: &Config, value: &str, life: u64) {
    let ((name, path), secure) = (flow(config), secure(config));
    let cookie =
        format!("{name}={value}; Path={path}; HttpOnly; SameSite=Lax{secure}; Max-Age={life}");
    add(response, &cookie);
}

pub fn set_flow(response: &mut Response, config: &Config, value: &str) {
    add_flow(response, config, value, FLOW_LIFE.as_secs());
}

pub fn clear_flow(response: &mut Response, config: &Config) {
    add_flow(response, config, "", 0);
}

fn add(response: &mut Response, cookie: &str) {
    let value = HeaderValue::from_str(cookie).expect("names, tokens and domains are ASCII");
    response.headers_mut().append(header::SET_COOKIE, value);
}

/// Both last as long as the browser is open; the service decides when a session ends.
fn add_session(response: &mut Response, config: &Config, access: &str, token: &str, life: &str) {
    let common = format!("; HttpOnly; SameSite=Lax{}{life}", secure(config));
    let domain = domain(config);
    add(
        response,
        &format!("{ACCESS}={access}; Path=/{domain}{common}"),
    );
    let (name, path) = refresh(config);
    add(response, &format!("{name}={token}; Path={path}{common}"));
}

pub fn set_session(response: &mut Response, config: &Config, access: &str, session: &Session) {
    add_session(response, config, access, &session.refresh, "");
}

pub fn clear_session(response: &mut Response, config: &Config) {
    add_session(response, config, "", "", "; Max-Age=0");
}

pub fn set_device(response: &mut Response, config: &Config, value: &str) {
    let (name, secure) = (device_name(config), secure(config));
    let cookie = format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax{secure}; Max-Age={YEAR}");
    add(response, &cookie);
}

/// Not `HttpOnly`: the scripts of the pages read and write it too.
pub fn set_prefs(response: &mut Response, config: &Config, prefs: &Prefs) {
    let mut value = form_urlencoded::Serializer::new(String::new());
    let value = value.extend_pairs(prefs.pairs()).finish();
    let (domain, secure) = (domain(config), secure(config));
    let cookie = format!("{PREFS}={value}; Path=/{domain}; SameSite=Lax{secure}; Max-Age={YEAR}");
    add(response, &cookie);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_one_cookie_by_its_whole_name() {
        let mut headers = HeaderMap::new();
        assert_eq!(read(&headers, ACCESS), None);
        headers.append(
            header::COOKIE,
            "xmrt3d_access=1; mrt3d_access=".parse().unwrap(),
        );
        assert_eq!(read(&headers, ACCESS), None);
        headers.append(header::COOKIE, "a=b; mrt3d_access=2;c".parse().unwrap());
        assert_eq!(read(&headers, ACCESS), Some("2"));
    }

    #[test]
    fn the_first_known_theme_and_the_first_known_language_count() {
        for (query, cookies, expected) in [
            ("", "", ""),
            ("a=b", "theme=dark&lang=en", "theme=dark&lang=en"),
            // Each on its own: the address, then the cookie. The rest of the cookie goes.
            ("lang=en", "theme=dark&lang=id&a=b", "theme=dark&lang=en"),
            ("theme=light&theme=dark", "", "theme=light"),
            ("theme=sim&lang=fr", "lang=en", "lang=en"),
            ("lang", "theme=Dark&lang=EN", ""),
            // Another site below the same domain can set a second one.
            (
                "",
                "theme=neon&lang=; mrt3d_prefs=lang=en&theme=system",
                "theme=system&lang=en",
            ),
        ] {
            let mut headers = HeaderMap::new();
            let sent = format!("lang=en; {PREFS}={cookies}");
            headers.append(header::COOKIE, sent.parse().unwrap());
            let prefs = Prefs::of(query, &headers);
            let pairs = prefs.pairs().map(|(name, value)| format!("{name}={value}"));
            let found: Vec<_> = pairs.collect();
            assert_eq!(found.join("&"), expected, "{query} {cookies}");
        }
    }
}
