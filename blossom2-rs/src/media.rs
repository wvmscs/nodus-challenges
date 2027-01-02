// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! The type of a file (BUD-01): the server keeps the type given at the deposit and gives
//! it back with the file. It serves the file itself, with requests of byte ranges (a
//! video player on iOS needs them).
//!
//! A type that a browser can run as a page (HTML, SVG, XML…) would open as a page of the
//! server's domain. So the server gives back only the types of [`SERVED`]; any other
//! type goes out as `application/octet-stream`. Each file also carries
//! `X-Content-Type-Options: nosniff`: the browser does not guess another type.

use std::path::Path;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, HeaderValue};
use axum::response::{IntoResponse, Response};
use tower::ServiceExt as _;
use tower_http::services::ServeFile;

/// The type of a file the server cannot say.
pub const UNKNOWN: &str = "application/octet-stream";

/// The types the server gives back. None of them runs a script in a browser.
pub const SERVED: [&str; 16] = [
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/avif",
    "image/heic",
    "video/mp4",
    "video/quicktime",
    "video/webm",
    "audio/mpeg",
    "audio/mp4",
    "audio/ogg",
    "audio/webm",
    "application/pdf",
    "text/plain",
    UNKNOWN,
];

/// The type a client gave (`Content-Type`), cleaned: lower case, without parameters,
/// `type/subtype` of at most 100 characters. `None`: no type, or `application/octet-stream`.
pub fn given(value: Option<&HeaderValue>) -> Option<String> {
    let t = value?
        .to_str()
        .ok()?
        .split(';')
        .next()?
        .trim()
        .to_ascii_lowercase();
    let token = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
    };
    let (a, b) = t.split_once('/')?;
    (t.len() <= 100 && token(a) && token(b) && t != UNKNOWN).then_some(t)
}

/// The type found in the first bytes of a file; [`UNKNOWN`] when none fits. For the
/// ISO base media files (`ftyp` in bytes 4 to 7), the brand in bytes 8 to 11 decides:
/// AVIF, HEIC, M4A, QuickTime and MP4 all start the same way.
pub fn sniff(data: &[u8]) -> &'static str {
    let at = |from: usize, bytes: &[u8]| data.get(from..from + bytes.len()) == Some(bytes);
    if at(4, b"ftyp") {
        return match data.get(8..12).unwrap_or_default() {
            b"avif" | b"avis" => "image/avif",
            b"heic" | b"heix" | b"mif1" => "image/heic",
            b"M4A " => "audio/mp4",
            b"qt  " => "video/quicktime",
            b"isom" | b"iso2" | b"mp41" | b"mp42" | b"avc1" | b"dash" => "video/mp4",
            _ => UNKNOWN,
        };
    }
    if at(0, b"\x89PNG") {
        "image/png"
    } else if at(0, b"\xFF\xD8\xFF") {
        "image/jpeg"
    } else if at(0, b"GIF8") {
        "image/gif"
    } else if at(0, b"RIFF") && at(8, b"WEBP") {
        "image/webp"
    } else if at(0, b"%PDF") {
        "application/pdf"
    } else if at(0, b"\x1A\x45\xDF\xA3") {
        "video/webm"
    } else if at(0, b"ID3") {
        "audio/mpeg"
    } else if at(0, b"OggS") {
        "audio/ogg"
    } else {
        UNKNOWN
    }
}

/// The first bytes of a file on disk (enough for [`sniff`]).
pub fn head(path: &Path) -> Vec<u8> {
    use std::io::Read as _;
    let mut buf = vec![0; 16];
    let n = std::fs::File::open(path)
        .and_then(|mut f| f.read(&mut buf))
        .unwrap_or(0);
    buf.truncate(n);
    buf
}

/// The type the server gives back for a kept type: the type itself if it is in
/// [`SERVED`], else [`UNKNOWN`].
pub fn served(kept: &str) -> &'static str {
    SERVED
        .iter()
        .find(|t| **t == kept)
        .copied()
        .unwrap_or(UNKNOWN)
}

/// `GET` or `HEAD` of the file at `path`, with its type: the whole file (200), a byte
/// range (206), « not modified » (304) or « range not satisfiable » (416).
pub async fn serve(path: &Path, kind: &'static str, req: Request) -> Response {
    let mut r = match ServeFile::new(path).oneshot(req).await {
        Ok(r) => r.map(Body::new),
        Err(never) => match never {},
    };
    let h = r.headers_mut();
    if h.contains_key(header::CONTENT_TYPE) {
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    }
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    r.into_response()
}
