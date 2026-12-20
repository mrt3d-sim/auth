//! The texts of the pages, from `id.json` and `en.json` beside this file. A page carries both languages and the style sheet
//! shows the one of `<html lang>`, so a switch in the browser needs no request and loses nothing that somebody typed.

use std::{collections::BTreeMap, fmt, sync::LazyLock};

use askama::filters::HtmlSafe;

type Catalog = BTreeMap<String, String>;

static CATALOGS: LazyLock<[Catalog; 2]> = LazyLock::new(|| {
    [include_str!("id.json"), include_str!("en.json")]
        .map(|json| serde_json::from_str(json).expect("the tests read both catalogs"))
});

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Lang {
    #[default]
    Id,
    En,
}

impl Lang {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "id" => Some(Self::Id),
            "en" => Some(Self::En),
            _ => None,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::Id => "id",
            Self::En => "en",
        }
    }

    pub fn other(self) -> Self {
        match self {
            Self::Id => Self::En,
            Self::En => Self::Id,
        }
    }
}

/// The plain text of a key in one language. An unknown key shows as itself; the tests look for those.
pub fn t(key: &str, lang: Lang) -> &str {
    let text = CATALOGS[lang as usize].get(key);
    text.map_or(key, String::as_str)
}

/// The text of a key in both languages, as HTML.
pub fn tr(key: impl Into<String>) -> Both {
    Both(key.into())
}

/// The name of a role that this service came with. `None`: somebody made it, and only its code is known here.
pub fn role(code: &str) -> Option<Both> {
    let key = format!("role.{code}");
    (t(&key, Lang::Id) != key).then_some(Both(key))
}

pub struct Both(String);

impl fmt::Display for Both {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for lang in [Lang::Id, Lang::En] {
            let (code, text) = (lang.code(), t(&self.0, lang));
            write!(f, r#"<span data-lang="{code}" lang="{code}">{text}</span>"#)?;
        }
        Ok(())
    }
}

/// The catalogs are part of the program, and a test refuses markup in them.
impl HtmlSafe for Both {}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    /// Every string literal of the sources and templates after `start`, up to its end or its first `{`.
    fn keys_after(start: &str) -> Vec<String> {
        let mut keys = Vec::new();
        for folder in ["src", "templates"] {
            let folder = format!("{}/{folder}", env!("CARGO_MANIFEST_DIR"));
            for file in fs::read_dir(folder).unwrap() {
                let file = file.unwrap().path();
                if file.is_dir() {
                    continue;
                }
                let source = fs::read_to_string(file).unwrap();
                for (i, _) in source.match_indices(start) {
                    // Not the end of another name, such as `assert(`.
                    if source[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_') {
                        continue;
                    }
                    let rest = &source[i + start.len()..];
                    let end = rest.find(['"', '{']).unwrap();
                    keys.push(rest[..end].to_owned());
                }
            }
        }
        keys
    }

    #[test]
    fn both_catalogs_have_the_same_keys_and_no_markup() {
        let [id, en] = &*CATALOGS;
        assert!(id.keys().eq(en.keys()));
        for (key, text) in id.iter().chain(en) {
            assert!(!text.trim().is_empty(), "{key}");
            assert!(!text.contains(['<', '>', '&', '"']), "{key}");
        }
    }

    #[test]
    fn every_key_in_the_code_exists_and_every_key_is_used() {
        let [id, _] = &*CATALOGS;
        let starts = ["t(\"", "tr(\"", "tr(format!(\""];
        let mut used: Vec<_> = starts.iter().flat_map(|start| keys_after(start)).collect();
        // The menu macro of `base.html` puts its whole keys together.
        used.retain(|key| !key.is_empty());
        used.extend(["lang.", "theme.", "role."].map(String::from));
        // The titles of the pages are fields, not calls.
        used.extend(["sign_in.title", "signed_out.title", "error."].map(String::from));
        used.extend(["forgot.title", "account.title", "confirm.title"].map(String::from));
        // The two kinds of links, in a page and in a message.
        used.extend(["invitation.", "setup.", "mail."].map(String::from));
        assert!(used.len() > 15, "{used:?}");
        let fits =
            |used: &str, key: &str| used == key || (used.ends_with('.') && key.starts_with(used));
        for used in &used {
            assert!(id.keys().any(|key| fits(used, key)), "{used} is missing");
        }
        let unused: Vec<_> = id
            .keys()
            .filter(|key| !used.iter().any(|used| fits(used, key)))
            .collect();
        assert!(unused.is_empty(), "not used: {unused:?}");
    }
}
