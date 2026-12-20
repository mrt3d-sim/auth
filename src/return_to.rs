//! Where a person may be sent after a page of this service: only to one of the apps, so that a link to the sign-in
//! page cannot end on a foreign site. Of the pages of this service, a person comes back only to the account page and to
//! the one that confirms an address.

use url::Url;

const MAX_LENGTH: usize = 2048;

/// The address, written as a browser reads it, when its origin is one of `allowed`. Parsed and never compared as
/// text: `http://localhost:5173.example.org` and `http://localhost:5173@example.org` start like an allowed one.
pub fn checked(text: &str, allowed: &[String]) -> Option<Url> {
    if text.len() > MAX_LENGTH {
        return None;
    }
    let url = Url::parse(text).ok()?;
    let good = matches!(url.scheme(), "http" | "https")
        && url.username().is_empty()
        && url.password().is_none()
        && allowed.contains(&url.origin().ascii_serialization());
    good.then_some(url)
}

/// The account page of the service at `own`, with the app that a person came from, or the link to confirm an address.
pub fn own_account(text: &str, own: &str) -> Option<Url> {
    let url = checked(text, &[own.to_owned()])?;
    let code = url.path().strip_prefix("/account/confirm/");
    let confirms = code.is_some_and(|code| {
        !code.is_empty() && code.bytes().all(|byte| byte.is_ascii_alphanumeric())
    });
    (confirms || url.path() == "/account").then_some(url)
}

/// Sets one parameter of the query and leaves every other character of the address as it was.
pub fn set(url: &mut Url, name: &str, value: &str) {
    let others = url.query().unwrap_or_default().split('&');
    let others = others.filter(|pair| !pair.is_empty() && pair.split('=').next() != Some(name));
    let mut pairs: Vec<_> = others.map(str::to_owned).collect();
    pairs.push(format!("{name}={value}"));
    url.set_query(Some(&pairs.join("&")));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_parameter_changes_and_the_rest_stays() {
        for (before, after) in [
            ("http://a/", "http://a/?lang=en"),
            (
                "http://a/?b=%20+c&lang=id&d#/e?lang=id",
                "http://a/?b=%20+c&d&lang=en#/e?lang=id",
            ),
            ("http://a/?language=x", "http://a/?language=x&lang=en"),
        ] {
            let mut url = Url::parse(before).unwrap();
            set(&mut url, "lang", "en");
            assert_eq!(url.as_str(), after);
        }
    }

    #[test]
    fn only_the_account_page_of_this_service() {
        let own = "http://localhost:8083";
        for text in [
            "http://localhost:8083/account?return_to=a",
            "http://localhost:8083/account/confirm/0aZ9",
        ] {
            assert!(own_account(text, own).is_some(), "{text}");
        }
        for text in [
            "http://localhost:8083/account/confirm/",
            "http://localhost:8083/account/confirm/a/b",
            "http://localhost:8083/account/confirm/%2e%2e",
            "http://localhost:8083/account/confirm/../email",
            "http://localhost:5173/account/confirm/a",
            "http://example.org/account/confirm/a",
            "http://localhost:8083/",
            "http://localhost:8083/v1/session/resume",
            "http://localhost:8083/account/../sign-in",
            "http://localhost:5173/account",
        ] {
            assert!(own_account(text, own).is_none(), "{text}");
        }
    }

    #[test]
    fn only_addresses_of_the_apps() {
        let allowed = ["http://localhost:5173", "https://app.example.org"].map(String::from);
        for (text, url) in [
            ("http://localhost:5173", "http://localhost:5173/"),
            (
                "http://localhost:5173/a?b=c&d=%20#e",
                "http://localhost:5173/a?b=c&d=%20#e",
            ),
            ("HTTPS://APP.example.org:443/x", "https://app.example.org/x"),
            // A browser reads these the same way.
            ("http:\\\\localhost:5173\\a", "http://localhost:5173/a"),
            (
                "http://localhost:5173/\r\nSet-Cookie:a",
                "http://localhost:5173/Set-Cookie:a",
            ),
        ] {
            let found = checked(text, &allowed);
            assert_eq!(found.as_ref().map(Url::as_str), Some(url), "{text}");
        }
        for text in [
            "",
            "/admin",
            "//localhost:5173/",
            "localhost:5173",
            "http://localhost:5174/",
            "https://localhost:5173/",
            "http://localhost/",
            "http://localhost:5173.example.org/",
            "http://localhost:5173@example.org/",
            "http://a@localhost:5173/",
            "http://a:b@localhost:5173/",
            "http://example.org\\@localhost:5173/",
            "http://example.org/http://localhost:5173/",
            "https://app.example.org.example.com/",
            "javascript:alert(1)//http://localhost:5173",
            "blob:http://localhost:5173/a",
            "data:text/html,x",
            "file:///etc/hosts",
            &format!("http://localhost:5173/{}", "a".repeat(2048)),
        ] {
            assert!(checked(text, &allowed).is_none(), "{text}");
        }
    }
}
