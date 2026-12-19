//! Pictures of the pages as HTML. Decorative: the word beside one, or the name of its button, carries the meaning.

use std::fmt;

use askama::filters::HtmlSafe;

pub struct Svg(String);

impl fmt::Display for Svg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Made of literals only.
impl HtmlSafe for Svg {}

/// Shapes from Lucide (ISC licence, https://lucide.dev/license), the icon set of the other apps.
pub fn icon(name: &str, size: u32) -> Svg {
    let shape = match name {
        "alert" => {
            r#"<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4M12 17h.01"/>"#
        }
        "check" => r#"<path d="M20 6 9 17l-5-5"/>"#,
        "light" => {
            r#"<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2m-7.07-17.07 1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>"#
        }
        "dark" => {
            r#"<path d="M20.985 12.486a9 9 0 1 1-9.473-9.472c.405-.022.617.46.402.803a6 6 0 0 0 8.268 8.268c.344-.215.825-.004.803.401"/>"#
        }
        "system" => {
            r#"<rect width="20" height="14" x="2" y="3" rx="2"/><path d="M8 21h8M12 17v4"/>"#
        }
        _ => r#"<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>"#,
    };
    Svg(format!(
        r#"<svg width="{size}" height="{size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{shape}</svg>"#
    ))
}

/// Emoji flags do not render on Windows. `scope` makes the id of the clip path unique in the page.
pub fn flag(lang: &str, scope: &str) -> Svg {
    let (view_box, shape) = match lang {
        "id" => (
            "0 0 3 2",
            r##"<rect width="3" height="1" fill="#CE1126"/><rect y="1" width="3" height="1" fill="#FFFFFF"/>"##.to_owned(),
        ),
        _ => (
            "0 0 60 30",
            format!(
                r##"<clipPath id="flag-{scope}"><path d="M30,15 h30 v15 z v15 h-30 z h-30 v-15 z v-15 h30 z"/></clipPath><rect width="60" height="30" fill="#012169"/><path d="M0,0 L60,30 M60,0 L0,30" stroke="#FFFFFF" stroke-width="6"/><path d="M0,0 L60,30 M60,0 L0,30" clip-path="url(#flag-{scope})" stroke="#C8102E" stroke-width="4"/><path d="M30,0 v30 M0,15 h60" stroke="#FFFFFF" stroke-width="10"/><path d="M30,0 v30 M0,15 h60" stroke="#C8102E" stroke-width="6"/>"##
            ),
        ),
    };
    Svg(format!(
        r#"<svg class="flag" viewBox="{view_box}" preserveAspectRatio="xMidYMid slice" aria-hidden="true">{shape}</svg>"#
    ))
}

/// A language has its flag, a theme its icon.
pub fn choice(value: &str, scope: &str) -> Svg {
    match value {
        "id" | "en" => flag(value, scope),
        _ => icon(value, 18),
    }
}
