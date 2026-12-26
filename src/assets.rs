//! The files of the pages, inside the program. Their names have no hash, so a browser asks each time whether it still
//! has the right one.

use std::{collections::HashMap, sync::LazyLock};

use axum::{
    extract::Path,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use sha2::{Digest, Sha256};

use crate::session::hex;

/// What the accessibility choices change, by attributes of `<html>`.
pub const A11Y_CSS: &str = include_str!("../public/a11y.css");

struct Asset {
    media_type: &'static str,
    bytes: &'static [u8],
    etag: String,
}

macro_rules! assets {
    ($($name:literal => $media_type:literal,)*) => {
        HashMap::from([$(($name, {
            let bytes: &[u8] = include_bytes!(concat!("../public/", $name));
            let etag = format!("\"{}\"", hex(&Sha256::digest(bytes)));
            Asset { media_type: $media_type, bytes, etag }
        }),)*])
    };
}

static ASSETS: LazyLock<HashMap<&str, Asset>> = LazyLock::new(|| {
    assets! {
        "app.css" => "text/css; charset=utf-8",
        "tokens.css" => "text/css; charset=utf-8",
        "a11y.css" => "text/css; charset=utf-8",
        "a11y.js" => "text/javascript; charset=utf-8",
        "menu.js" => "text/javascript; charset=utf-8",
        "favicon.svg" => "image/svg+xml",
        "logo-light.png" => "image/png",
        "logo-dark.png" => "image/png",
        "street-evening.webp" => "image/webp",
        "street-night.webp" => "image/webp",
        "archivo-latin-wdth-normal.woff2" => "font/woff2",
        "archivo-latin-ext-wdth-normal.woff2" => "font/woff2",
    }
});

pub async fn asset(Path(name): Path<String>, headers: HeaderMap) -> Response {
    let Some(asset) = ASSETS.get(name.as_str()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let caching = [
        (header::CACHE_CONTROL, "no-cache"),
        (header::ETAG, asset.etag.as_str()),
    ];
    let known = headers.get(header::IF_NONE_MATCH);
    if known.is_some_and(|known| *known == *asset.etag) {
        return (StatusCode::NOT_MODIFIED, caching).into_response();
    }
    let media_type = [(header::CONTENT_TYPE, asset.media_type)];
    (caching, media_type, asset.bytes).into_response()
}
