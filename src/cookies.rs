//! The cookies of this service. The names that other apps use are in the contract.

use std::iter;

use axum::{
    http::{HeaderMap, HeaderValue, header},
    response::Response,
};
use url::{Url, form_urlencoded};

use crate::{
    assets::A11Y_CSS, config::Config, google::FLOW_LIFE, google_pages::CALLBACK, i18n::Lang,
    return_to, session::Session,
};

/// The access token; `api` and `cms` read it too.
pub const ACCESS: &str = "mrt3d_access";
/// Theme, language and choices that only other apps know. Every app reads and writes it (decision 580).
const PREFS: &str = "mrt3d_prefs";
const YEAR: u32 = 31_536_000;

/// Every value that came under this name. There can be several: another site below the same domain can set one, too.
pub fn all<'a>(headers: &'a HeaderMap, name: &'a str) -> impl Iterator<Item = &'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        // Each on its own: another site can set one with any byte in it, and that must not hide the rest.
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b';'))
        // ASCII blanks only: a browser lets any site set a name with `__Host-` behind another kind of blank.
        .filter_map(|pair| str::from_utf8(pair.trim_ascii()).ok()?.split_once('='))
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
    /// The choices in the cookie that only other apps know, so that writing it here loses none (decision 636).
    rest: Vec<(String, String)>,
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

    /// What counts: the address, then the cookie. The rest is from the cookie alone: no link may add to it.
    pub fn of(query: &str, headers: &HeaderMap) -> Self {
        let mut prefs = Self::first(iter::once(query).chain(all(headers, PREFS)));
        let pairs = all(headers, PREFS).flat_map(|text| form_urlencoded::parse(text.as_bytes()));
        for (name, value) in pairs {
            // Another site below the same domain can write anything into it.
            let fits = |text: &str, digits: bool| {
                let good = |byte: u8| byte.is_ascii_lowercase() || digits && byte.is_ascii_digit();
                (1..=16).contains(&text.len()) && text.bytes().all(good)
            };
            let new = !["theme", "lang"].contains(&&*name)
                && prefs.rest.iter().all(|(kept, _)| *kept != name);
            if new && fits(&name, false) && fits(&value, true) && prefs.rest.len() < 16 {
                prefs.rest.push((name.into_owned(), value.into_owned()));
            }
        }
        prefs
    }

    fn pairs(&self) -> impl Iterator<Item = (&'static str, &'static str)> {
        let all = [("theme", self.theme), ("lang", self.lang.map(Lang::code))];
        all.into_iter()
            .filter_map(|(name, value)| Some((name, value?)))
    }

    /// The accessibility choices of the cookie for `<html>`, where the head script marks them too: they count without
    /// JavaScript. Only what the style sheet knows changes something there.
    pub fn marks(&self) -> Vec<(String, String)> {
        let known = |(name, value): &&(String, String)| {
            A11Y_CSS.contains(&format!(r#"[data-{name}="{value}"]"#))
        };
        self.rest.iter().filter(known).cloned().collect()
    }

    /// For the address of another app.
    pub fn add_to(&self, url: &mut Url) {
        for (name, value) in self.pairs() {
            return_to::set(url, name, value);
        }
    }

    fn cookie(&self) -> String {
        let mut cookie = form_urlencoded::Serializer::new(String::new());
        cookie.extend_pairs(self.pairs());
        cookie.extend_pairs(&self.rest).finish()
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
    let (value, domain, secure) = (prefs.cookie(), domain(config), secure(config));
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
    fn a_cookie_with_other_letters_hides_only_itself() {
        // "café" in UTF-8 and in Latin-1, and a name that begins with a blank from Unicode.
        for other in [
            &b"other=caf\xc3\xa9"[..],
            b"other=caf\xe9",
            b"\xe2\x80\x80mrt3d_access=1",
        ] {
            let sent = [other, b"; mrt3d_access=2"].concat();
            let mut headers = HeaderMap::new();
            headers.append(header::COOKIE, HeaderValue::from_bytes(&sent).unwrap());
            assert_eq!(read(&headers, ACCESS), Some("2"));
        }
    }

    /// The cookie after a request with this address and these cookies.
    fn kept(query: &str, cookies: &str) -> String {
        let mut headers = HeaderMap::new();
        let sent = format!("lang=en; {PREFS}={cookies}");
        headers.append(header::COOKIE, sent.parse().unwrap());
        Prefs::of(query, &headers).cookie()
    }

    #[test]
    fn the_first_known_theme_and_the_first_known_language_count() {
        for (query, cookies, expected) in [
            ("", "", ""),
            ("a=b", "theme=dark&lang=en", "theme=dark&lang=en"),
            // Each on its own: the address, then the cookie. The rest of the cookie stays.
            (
                "lang=en",
                "theme=dark&lang=id&a=b",
                "theme=dark&lang=en&a=b",
            ),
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
            assert_eq!(kept(query, cookies), expected, "{query} {cookies}");
        }
    }

    #[test]
    fn choices_of_other_apps_stay_in_the_cookie() {
        let names: Vec<_> = ('a'..='z').map(|name| format!("{name}=1")).collect();
        let longest = format!("{}={}", "n".repeat(16), "9".repeat(16));
        for (query, cookies, expected) in [
            // Behind theme and language, in their own order, the first of each name, also from a second cookie.
            (
                "",
                "text=large&lang=en&view=text&text=larger; mrt3d_prefs=view=x&focus=strong&theme=dark",
                "theme=dark&lang=en&text=large&view=text&focus=strong",
            ),
            // An address adds none and changes none.
            (
                "motion=less&text=larger&lang=id",
                "text=large",
                "lang=id&text=large",
            ),
            // Never a second theme or language, known or not.
            ("theme=dark", "theme=light&theme=neon&lang=fr", "theme=dark"),
            ("", &longest, &longest),
            ("", &format!("{longest}9&n{longest}"), ""),
            (
                "",
                "=a&a=&b&C=c&d=D&e1=e&f=%0d&g=g%3Bh&i=i+j&k=k-l&m=%C3%A9&n=n",
                "n=n",
            ),
            ("", &names.join("&"), &names[..16].join("&")),
        ] {
            assert_eq!(kept(query, cookies), expected, "{query} {cookies}");
        }
    }
}
