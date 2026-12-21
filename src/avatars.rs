//! Pictures of people: from Google or uploaded on `/account`, always re-encoded here and served under a random name, so
//! that no app loads anything from Google and a new picture is a new address.

use std::io::Cursor;

use axum::{
    extract::{Path, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use image::{
    DynamicImage, ImageDecoder, ImageFormat, ImageReader, Limits, Rgb, RgbImage,
    codecs::jpeg::JpegEncoder, imageops::FilterType,
};
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    App,
    access::{Reason, Refusal},
    audit,
    server::refusal,
};

/// Of an upload, and of what Google sends. Below the 2 MB that the proxy of the hosted stack lets through, so that a
/// person sees our answer and not the one of the proxy.
pub const LARGEST: usize = 1_500_000;
const SIDE: u32 = 256;
/// Against a small file that unpacks into a huge picture.
const MAX_SIDE: u32 = 8192;
const MAX_ALLOC: u64 = 128 * 1024 * 1024;

/// PNG, JPEG or WebP, as the bytes say: the centre square as a JPEG of at most `SIDE` pixels, without metadata. Blocks.
pub fn reencode(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() > LARGEST {
        return None;
    }
    let format = image::guess_format(bytes).ok()?;
    if !matches!(
        format,
        ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP
    ) {
        return None;
    }
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(MAX_ALLOC);
    reader.limits(limits);
    let mut decoder = reader.into_decoder().ok()?;
    // A phone writes how to turn the photo into its metadata, which does not stay.
    let orientation = decoder.orientation().ok()?;
    let mut picture = DynamicImage::from_decoder(decoder).ok()?;
    picture.apply_orientation(orientation);
    let side = picture.width().min(picture.height());
    let (x, y) = ((picture.width() - side) / 2, (picture.height() - side) / 2);
    let size = side.min(SIDE);
    let square = picture
        .crop_imm(x, y, side, side)
        .resize_exact(size, size, FilterType::Lanczos3)
        .to_rgba8();
    // JPEG has no transparency: what is transparent becomes white.
    let flat = RgbImage::from_fn(size, size, |x, y| {
        let [r, g, b, a] = square.get_pixel(x, y).0;
        let over = |c: u8| ((u32::from(c) * u32::from(a) + 255 * (255 - u32::from(a))) / 255) as u8;
        Rgb([over(r), over(g), over(b)])
    });
    let mut out = Vec::new();
    JpegEncoder::new_with_quality(&mut out, 85)
        .encode_image(&flat)
        .ok()?;
    Some(out)
}

/// Puts a re-encoded picture in place of the one from `source` (`google` or `upload`). False: it is that picture
/// already. A picture from Google needs a linked Google account, an upload needs none.
pub async fn set(
    db: &mut PgConnection,
    user: Uuid,
    source: &str,
    image: &[u8],
) -> Result<bool, Refusal> {
    let linked: Option<bool> = sqlx::query_scalar(
        "SELECT google_sub IS NOT NULL FROM auth.users WHERE id = $1 AND status = 'active' FOR UPDATE",
    )
    .bind(user)
    .fetch_optional(&mut *db)
    .await?;
    match (linked, source) {
        (None, _) => return Err(Reason::NotFound.into()),
        (Some(false), "google") => return Ok(false),
        (Some(true), "upload") => return Err(Reason::Google("avatar_google").into()),
        _ => {}
    }
    let same: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM auth.avatars WHERE user_id = $1 AND source = $2 AND image = $3)",
    )
    .bind(user)
    .bind(source)
    .bind(image)
    .fetch_one(&mut *db)
    .await?;
    if same {
        return Ok(false);
    }
    sqlx::query("DELETE FROM auth.avatars WHERE user_id = $1 AND source = $2")
        .bind(user)
        .bind(source)
        .execute(&mut *db)
        .await?;
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|error| sqlx::Error::Io(error.into()))?;
    sqlx::query("INSERT INTO auth.avatars (id, user_id, source, image) VALUES ($1, $2, $3, $4)")
        .bind(BASE64_URL_SAFE_NO_PAD.encode(id))
        .bind(user)
        .bind(source)
        .bind(image)
        .execute(&mut *db)
        .await?;
    record(db, user, "user.avatar_set", source).await?;
    Ok(true)
}

/// False: there was none from `source`.
pub async fn remove(db: &mut PgConnection, user: Uuid, source: &str) -> Result<bool, sqlx::Error> {
    let removed = sqlx::query("DELETE FROM auth.avatars WHERE user_id = $1 AND source = $2")
        .bind(user)
        .bind(source)
        .execute(&mut *db)
        .await?
        .rows_affected();
    if removed > 0 {
        record(db, user, "user.avatar_removed", source).await?;
    }
    Ok(removed > 0)
}

async fn record(
    db: &mut PgConnection,
    user: Uuid,
    action: &str,
    source: &str,
) -> Result<(), sqlx::Error> {
    let target = user.to_string();
    let target = Some(("user", target.as_str()));
    audit::record(db, Some(user), action, target, json!({ "source": source })).await
}

/// `GET /avatars/{file}`. The name never shows another picture, so a browser keeps it for a year.
pub async fn serve(State(app): State<App>, Path(file): Path<String>) -> Response {
    let id = file.strip_suffix(".jpg").filter(|id| {
        id.len() == 22
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    let Some(id) = id else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let image = sqlx::query_scalar("SELECT image FROM auth.avatars WHERE id = $1").bind(id);
    match app.answer(image.fetch_optional(&app.pool)).await {
        None => refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "the database does not answer",
        ),
        Some(None) => StatusCode::NOT_FOUND.into_response(),
        Some(Some::<Vec<u8>>(image)) => (
            [
                (header::CONTENT_TYPE, "image/jpeg"),
                (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
            ],
            image,
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageEncoder, RgbaImage, codecs::png::PngEncoder};

    fn png(width: u32, height: u32) -> Vec<u8> {
        let picture = RgbaImage::from_fn(width, height, |x, _| {
            // Left half red, right half transparent.
            if x < width / 2 {
                image::Rgba([255, 0, 0, 255])
            } else {
                image::Rgba([0, 0, 0, 0])
            }
        });
        let mut out = Vec::new();
        PngEncoder::new(&mut out)
            .write_image(&picture, width, height, image::ExtendedColorType::Rgba8)
            .unwrap();
        out
    }

    fn decoded(jpeg: &[u8]) -> DynamicImage {
        assert_eq!(image::guess_format(jpeg).unwrap(), ImageFormat::Jpeg);
        image::load_from_memory(jpeg).unwrap()
    }

    #[test]
    fn a_picture_becomes_a_small_square_jpeg() {
        let wide = decoded(&reencode(&png(1000, 400)).unwrap());
        assert_eq!((wide.width(), wide.height()), (256, 256));
        // The centre square of a picture that is red on the left half: red on the left, white on the right.
        let rgb = wide.to_rgb8();
        assert!(rgb.get_pixel(10, 128).0[1] < 60 && rgb.get_pixel(245, 128).0[1] > 200);
        let small = decoded(&reencode(&png(40, 90)).unwrap());
        assert_eq!((small.width(), small.height()), (40, 40));
    }

    #[test]
    fn only_png_jpeg_and_webp_as_the_bytes_say() {
        let gif = b"GIF89a\x01\x00\x01\x00\x00\x00\x00;";
        for bytes in [
            &b""[..],
            b"not a picture",
            gif,
            b"<svg xmlns='http://www.w3.org/2000/svg'/>",
        ] {
            assert!(reencode(bytes).is_none());
        }
        let mut cut = png(64, 64);
        cut.truncate(cut.len() / 2);
        assert!(reencode(&cut).is_none());
        assert!(reencode(&vec![0; LARGEST + 1]).is_none());
    }

    /// A PNG whose header claims another size: the decoder must refuse it before it unpacks anything.
    fn claims_size(width: u32, height: u32) -> Vec<u8> {
        let mut bytes = png(2, 2);
        // The signature takes 8 bytes, the length and the type of IHDR 8 more.
        bytes[16..20].copy_from_slice(&width.to_be_bytes());
        bytes[20..24].copy_from_slice(&height.to_be_bytes());
        let crc = bytes[12..29].iter().fold(!0u32, |mut crc, &byte| {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
            crc
        });
        bytes[29..33].copy_from_slice(&(!crc).to_be_bytes());
        bytes
    }

    #[test]
    fn a_small_file_that_unpacks_into_a_huge_picture_is_refused() {
        assert!(reencode(&claims_size(2, 2)).is_some());
        // Too wide, and 256 MB in memory.
        for (width, height) in [(10_000, 1), (8000, 8000)] {
            assert!(reencode(&claims_size(width, height)).is_none());
        }
    }
}
