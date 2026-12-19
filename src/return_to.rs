//! Where a person may be sent after a page of this service: only to one of the apps, so that a link to the sign-in
//! page cannot end on a foreign site.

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

#[cfg(test)]
mod tests {
    use super::*;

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
