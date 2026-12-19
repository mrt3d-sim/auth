//! The cookies of this service. The names of the first two are in the contract.

use axum::{
    http::{HeaderMap, HeaderValue, header},
    response::Response,
};

use crate::{config::Config, google::FLOW_LIFE, google_pages::CALLBACK, session::Session};

/// The access token; `api` and `cms` read it too.
pub const ACCESS: &str = "mrt3d_access";
pub const LANG: &str = "lang";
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

/// `Secure` only over https: WebKit refuses the `__Host-` prefix on http://localhost (decision 235).
fn secure(config: &Config) -> &'static str {
    if config.https() { "; Secure" } else { "" }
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
    let domain = match &config.cookie_domain {
        Some(domain) => format!("; Domain={domain}"),
        None => String::new(),
    };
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

/// Not `HttpOnly`: the head script writes it too.
pub fn set_lang(response: &mut Response, config: &Config, lang: &str) {
    let secure = secure(config);
    add(
        response,
        &format!("{LANG}={lang}; Path=/; SameSite=Lax{secure}; Max-Age={YEAR}"),
    );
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
}
