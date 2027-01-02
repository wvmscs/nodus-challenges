// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! The rules of B2 in front of blossom-rs: the test vectors of the specification.

use axum::body::Body;
use axum::http::Request;
use blossom_rs::auth::{auth_header_value, build_blossom_auth, Signer};
use blossom_rs::BlossomSigner;
use tower::ServiceExt;

use super::*;

/// A temporary folder, removed at the end.
struct Dir(std::path::PathBuf);
impl Dir {
    fn new() -> Self {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "blossom2-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn app(
    rules: Rules,
    files: Files,
    records: Records,
    register: Register,
    public_url: &str,
    trusted: Option<Vec<IpAddr>>,
) -> axum::Router {
    apps(rules, files, records, register, public_url, trusted).0
}

struct Server {
    app: axum::Router,
    register: Register,
    files: Files,
    _dir: Dir,
}

/// Rules without proof of work, so that the tests sign at once.
fn no_pow() -> Rules {
    Rules {
        pow_small: 0,
        pow_large: 0,
        ..Rules::default()
    }
}

fn server(rules: Rules) -> Server {
    let dir = Dir::new();
    let files = Files::open(dir.path()).unwrap();
    let register = Register::in_memory();
    Server {
        app: app(
            rules,
            files.clone(),
            Records::default(),
            register.clone(),
            "http://localhost",
            None,
        ),
        register,
        files,
        _dir: dir,
    }
}

fn sha(data: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(data))
}

fn reason(r: &Response) -> String {
    r.headers()
        .get("x-reason")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default()
}

async fn send(s: &Server, r: Request<Body>) -> Response {
    s.app.clone().oneshot(r).await.unwrap()
}

fn put(signer: &Signer, x: &str, data: &'static [u8]) -> Request<Body> {
    let ev = build_blossom_auth(signer, "upload", Some(x), None, "");
    Request::put("/upload")
        .header("authorization", auth_header_value(&ev))
        .header("content-length", data.len().to_string())
        .header("x-forwarded-for", "198.51.100.7")
        .body(Body::from(data))
        .unwrap()
}

fn del(signer: &Signer, x: &str) -> Request<Body> {
    let ev = build_blossom_auth(signer, "delete", Some(x), None, "");
    Request::delete(format!("/{x}"))
        .header("authorization", auth_header_value(&ev))
        .body(Body::empty())
        .unwrap()
}

fn list(signer: &Signer, key: &str) -> Request<Body> {
    let ev = build_blossom_auth(signer, "list", None, None, "");
    Request::get(format!("/list/{key}"))
        .header("authorization", auth_header_value(&ev))
        .body(Body::empty())
        .unwrap()
}

fn get(x: &str) -> Request<Body> {
    Request::get(format!("/{x}")).body(Body::empty()).unwrap()
}

async fn body_json(r: Response) -> serde_json::Value {
    let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    serde_json::from_slice(&b).unwrap()
}

#[tokio::test]
async fn v1_a_signed_upload_is_kept_and_recorded() {
    let s = server(no_pow());
    let key = Signer::generate();
    let r = send(&s, put(&key, &sha(b"abc"), b"abc")).await;
    assert_eq!(r.status(), StatusCode::OK);
    let d = s.register.about(&sha(b"abc"));
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].pubkey, key.public_key_hex());
    // Any address: `X-Forwarded-For` is the client's.
    assert_eq!(d[0].ip, "198.51.100.7");
    assert_eq!(send(&s, get(&sha(b"abc"))).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn v2_an_upload_without_enough_proof_of_work_is_refused_with_the_bits_asked() {
    let s = server(Rules::default());
    let key = Signer::generate();
    let r = send(&s, put(&key, &sha(b"abc"), b"abc")).await;
    // A new signature has 20 zero bits once in a million times.
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(reason(&r), "pow: 20 bits required");
}

#[tokio::test]
async fn v3_the_x_tag_must_be_the_file() {
    let s = server(no_pow());
    let r = send(&s, put(&Signer::generate(), &sha(b"other"), b"abc")).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert!(reason(&r).contains("x tag"));
    assert!(s.register.about(&sha(b"abc")).is_empty());
}

#[tokio::test]
async fn v4_no_authorisation_or_nip98_is_refused() {
    let s = server(no_pow());
    let r = send(
        &s,
        Request::put("/upload")
            .header("content-length", "3")
            .body(Body::from("abc"))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let key = Signer::generate();
    let mut ev = build_blossom_auth(&key, "upload", Some(&sha(b"abc")), None, "");
    ev.kind = 27235;
    let r = send(
        &s,
        Request::put("/upload")
            .header("authorization", auth_header_value(&ev))
            .header("content-length", "3")
            .body(Body::from("abc"))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert!(reason(&r).contains("24242"));
}

#[tokio::test]
async fn v5_a_blocked_key_deposits_nothing() {
    let s = server(no_pow());
    let key = Signer::generate();
    s.register
        .block(&key.public_key_hex(), "agent", "flood")
        .unwrap();
    let r = send(&s, put(&key, &sha(b"abc"), b"abc")).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(reason(&r), "blocked");
    // The preflight says so, when it carries the key.
    let ev = build_blossom_auth(&key, "upload", Some(&sha(b"abc")), None, "");
    let r = send(
        &s,
        Request::head("/upload")
            .header("authorization", auth_header_value(&ev))
            .header("x-content-length", "3")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    // Unblocked: it deposits again.
    assert!(s
        .register
        .unblock(&key.public_key_hex(), "host", "")
        .unwrap());
    let r = send(&s, put(&key, &sha(b"abc"), b"abc")).await;
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test]
async fn v6_a_depositor_lists_its_own_blobs_only() {
    let s = server(no_pow());
    let (a, b) = (Signer::generate(), Signer::generate());
    send(&s, put(&a, &sha(b"abc"), b"abc")).await;
    let r = send(&s, list(&a, &a.public_key_hex())).await;
    assert_eq!(r.status(), StatusCode::OK);
    let v = body_json(r).await;
    assert_eq!(v[0]["sha256"], sha(b"abc"));
    assert_eq!(v[0]["size"], 3);
    let r = send(&s, list(&b, &a.public_key_hex())).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = send(
        &s,
        Request::get(format!("/list/{}", a.public_key_hex()))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn v7_only_the_depositor_deletes_and_the_register_keeps_the_line() {
    let s = server(no_pow());
    let (a, b) = (Signer::generate(), Signer::generate());
    let h = sha(b"abc");
    send(&s, put(&a, &h, b"abc")).await;
    assert_eq!(send(&s, del(&b, &h)).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(send(&s, del(&a, &h)).await.status(), StatusCode::OK);
    assert_eq!(send(&s, get(&h)).await.status(), StatusCode::NOT_FOUND);
    let d = s.register.about(&h);
    assert_eq!(d.len(), 1);
    assert!(d[0].deleted_at.is_some());
}

#[tokio::test]
async fn v8_a_blob_two_keys_deposited_stays_until_both_delete() {
    let s = server(no_pow());
    let (a, b) = (Signer::generate(), Signer::generate());
    let h = sha(b"abc");
    send(&s, put(&a, &h, b"abc")).await;
    send(&s, put(&b, &h, b"abc")).await;
    assert_eq!(send(&s, del(&a, &h)).await.status(), StatusCode::OK);
    assert_eq!(send(&s, get(&h)).await.status(), StatusCode::OK);
    assert_eq!(send(&s, del(&b, &h)).await.status(), StatusCode::OK);
    assert_eq!(send(&s, get(&h)).await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn v9_a_blob_in_quarantine_is_kept_but_never_served_nor_deleted() {
    let s = server(no_pow());
    let a = Signer::generate();
    let h = sha(b"abc");
    send(&s, put(&a, &h, b"abc")).await;
    s.register.quarantine(&h, "host", "authority").unwrap();
    assert!(s.files.quarantine(&h).unwrap());
    let r = send(&s, get(&h)).await;
    assert_eq!(r.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
    assert_eq!(
        send(&s, del(&a, &h)).await.status(),
        StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
    );
    assert_eq!(
        send(&s, put(&a, &h, b"abc")).await.status(),
        StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
    );
    // Kept for the authority, out of the served folder.
    assert!(s.files.size(&h).is_none());
    assert!(std::path::Path::new(s._dir.path())
        .join("quarantine")
        .join(format!("{h}.blob"))
        .exists());
}

#[tokio::test]
async fn v10_a_full_server_says_so_before_the_file_is_sent() {
    let s = server(Rules {
        max_total: 100,
        ..Rules::default()
    });
    let head = |n: &str| {
        Request::head("/upload")
            .header("x-content-length", n)
            .body(Body::empty())
            .unwrap()
    };
    let r = send(&s, head("96")).await;
    assert_eq!(r.status(), StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(reason(&r), "full");
    let r = send(&s, head("10")).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(reason(&r), "pow: 20 bits");
}

#[tokio::test]
async fn v11_the_server_fetches_transforms_and_shows_nothing() {
    let s = server(Rules::default());
    for path in ["/mirror", "/media", "/status"] {
        let r = send(&s, Request::put(path).body(Body::empty()).unwrap()).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn v12_the_metrics_are_on_their_own_endpoints_only() {
    let dir = Dir::new();
    let (app, metrics) = apps(
        no_pow(),
        Files::open(dir.path()).unwrap(),
        Records::default(),
        Register::in_memory(),
        "http://localhost",
        None,
    );
    let at = |ip: [u8; 4]| {
        let mut r = Request::get("/metrics").body(Body::empty()).unwrap();
        r.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((ip, 40000))));
        r
    };
    for ip in [[10, 0, 2, 100], [127, 0, 0, 1]] {
        let r = app.clone().oneshot(at(ip)).await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }
    let _ = app
        .clone()
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let r = metrics.oneshot(at([127, 0, 0, 1])).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    let text = String::from_utf8(b.to_vec()).unwrap();
    assert!(text.contains("blossom2_bytes_used 0"), "{text}");
    assert!(
        text.contains("blossom2_ready{part=\"register\"} 1"),
        "{text}"
    );
    assert!(text.contains("blossom2_ready{part=\"data\"} 1"), "{text}");
    assert!(text.contains("blossom2_build_info{version="), "{text}");
    // The two refused /metrics and /health.
    assert!(
        text.contains("blossom2_request_seconds_count 3\n"),
        "{text}"
    );
    assert!(
        text.contains("blossom2_request_seconds_bucket{le=\"+Inf\"} 3\n"),
        "{text}"
    );
    assert!(text.ends_with("# EOF\n"));
}

#[test]
fn v13_the_register_survives_a_restart() {
    let dir = Dir::new();
    let path = std::path::Path::new(dir.path()).join("register.sqlite");
    let r = Register::open(&path).unwrap();
    r.record_deposit(&"a".repeat(64), "k", "192.0.2.1", "video/mp4")
        .unwrap();
    r.block("bad", "agent", "flood").unwrap();
    drop(r);
    let r = Register::open(&path).unwrap();
    assert!(r.holds(&"a".repeat(64), "k"));
    assert!(r.is_blocked("bad"));
}

#[test]
fn v14_the_client_address_comes_from_the_declared_front_only() {
    let g = |trusted| Guard {
        rules: Arc::new(Rules::default()),
        files: Files::open(Dir::new().path()).unwrap(),
        records: Records::default(),
        register: Register::in_memory(),
        metrics: Arc::default(),
        public_url: String::new(),
        trusted,
    };
    let mut h = HeaderMap::new();
    h.insert(
        "x-forwarded-for",
        "203.0.113.9, 198.51.100.7".parse().unwrap(),
    );
    let front: IpAddr = "10.0.2.100".parse().unwrap();
    let other: IpAddr = "10.0.2.5".parse().unwrap();
    let declared = g(Some(vec![front]));
    assert_eq!(client_ip(&declared, Some(front), &h), "198.51.100.7");
    assert_eq!(client_ip(&declared, Some(other), &h), "10.0.2.5");
    assert_eq!(client_ip(&g(None), Some(other), &h), "198.51.100.7");
}

fn put_typed(signer: &Signer, data: &'static [u8], kind: Option<&str>) -> Request<Body> {
    let mut r = put(signer, &sha(data), data);
    if let Some(k) = kind {
        r.headers_mut().insert("content-type", k.parse().unwrap());
    }
    r
}

fn with(mut r: Request<Body>, name: &'static str, value: &str) -> Request<Body> {
    r.headers_mut().insert(name, value.parse().unwrap());
    r
}

fn head(x: &str) -> Request<Body> {
    Request::head(format!("/{x}")).body(Body::empty()).unwrap()
}

fn header(r: &Response, name: &str) -> String {
    r.headers()
        .get(name)
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default()
}

const MP4: &[u8] = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2mp41 video";

#[tokio::test]
async fn v15_get_and_head_give_the_type_of_the_deposit() {
    let s = server(no_pow());
    let a = Signer::generate();
    let data: &'static [u8] = b"not a video";
    let h = sha(data);
    assert_eq!(
        send(&s, put_typed(&a, data, Some("Video/MP4; codecs=avc1")))
            .await
            .status(),
        StatusCode::OK
    );
    for r in [send(&s, get(&h)).await, send(&s, head(&h)).await] {
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(header(&r, "content-type"), "video/mp4");
        assert_eq!(header(&r, "x-content-type-options"), "nosniff");
        assert_eq!(header(&r, "content-length"), data.len().to_string());
    }
    let j = body_json(send(&s, list(&a, &a.public_key_hex())).await).await;
    assert_eq!(j[0]["type"], "video/mp4");
}

#[tokio::test]
async fn v16_the_type_survives_a_restart() {
    let dir = Dir::new();
    let path = std::path::Path::new(dir.path()).join("register.sqlite");
    let a = Signer::generate();
    let start = || {
        app(
            no_pow(),
            Files::open(dir.path()).unwrap(),
            Records::default(),
            Register::open(&path).unwrap(),
            "http://localhost",
            None,
        )
    };
    let r = start()
        .oneshot(put_typed(&a, b"movie", Some("video/quicktime")))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = start().oneshot(get(&sha(b"movie"))).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(header(&r, "content-type"), "video/quicktime");
}

#[tokio::test]
async fn v17_without_a_type_the_first_bytes_decide() {
    let s = server(no_pow());
    let a = Signer::generate();
    send(&s, put_typed(&a, MP4, None)).await;
    let r = send(&s, get(&sha(MP4))).await;
    assert_eq!(header(&r, "content-type"), "video/mp4");
    // `application/octet-stream` says nothing: the first bytes decide too.
    let png: &'static [u8] = b"\x89PNG\r\n\x1a\n....";
    send(&s, put_typed(&a, png, Some("application/octet-stream"))).await;
    let r = send(&s, get(&sha(png))).await;
    assert_eq!(header(&r, "content-type"), "image/png");
}

#[tokio::test]
async fn v18_a_type_that_runs_as_a_page_goes_out_as_bytes() {
    let s = server(no_pow());
    let a = Signer::generate();
    for (data, kind) in [
        (&b"<html><script>1</script></html>"[..], "text/html"),
        (&b"<svg onload=1></svg>"[..], "image/svg+xml"),
        (&b"<x/>"[..], "application/xml"),
        (&b"x"[..], "application/x-unknown"),
    ] {
        let data: &'static [u8] = data;
        assert_eq!(
            send(&s, put_typed(&a, data, Some(kind))).await.status(),
            StatusCode::OK
        );
        let r = send(&s, get(&sha(data))).await;
        assert_eq!(
            header(&r, "content-type"),
            "application/octet-stream",
            "{kind}"
        );
        assert_eq!(header(&r, "x-content-type-options"), "nosniff");
    }
}

#[tokio::test]
async fn v19_a_byte_range_is_served_and_counted_apart() {
    let dir = Dir::new();
    let (app, metrics) = apps(
        no_pow(),
        Files::open(dir.path()).unwrap(),
        Records::default(),
        Register::in_memory(),
        "http://localhost",
        None,
    );
    let a = Signer::generate();
    let h = sha(MP4);
    app.clone()
        .oneshot(put_typed(&a, MP4, Some("video/mp4")))
        .await
        .unwrap();
    let r = app
        .clone()
        .oneshot(with(get(&h), "range", "bytes=0-1"))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        header(&r, "content-range"),
        format!("bytes 0-1/{}", MP4.len())
    );
    assert_eq!(header(&r, "content-type"), "video/mp4");
    assert_eq!(header(&r, "x-content-type-options"), "nosniff");
    let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    assert_eq!(&b[..], &MP4[..2]);
    let r = app.clone().oneshot(get(&h)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(header(&r, "accept-ranges"), "bytes");
    // A HEAD counts nothing.
    app.clone().oneshot(head(&h)).await.unwrap();
    let mut m = Request::get("/metrics").body(Body::empty()).unwrap();
    m.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let r = metrics.oneshot(m).await.unwrap();
    let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    let text = String::from_utf8(b.to_vec()).unwrap();
    assert!(text.contains("blossom2_downloads_total 1\n"), "{text}");
    assert!(text.contains("blossom2_range_requests_total 1\n"), "{text}");
}

#[tokio::test]
async fn v20_a_blob_in_quarantine_is_refused_before_any_byte_range() {
    let s = server(no_pow());
    let a = Signer::generate();
    let h = sha(MP4);
    send(&s, put_typed(&a, MP4, None)).await;
    s.register.quarantine(&h, "host", "authority").unwrap();
    let r = send(&s, with(get(&h), "range", "bytes=0-1")).await;
    assert_eq!(r.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
    let r = send(&s, head(&h)).await;
    assert_eq!(r.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
}

#[test]
fn v21_a_register_of_an_older_version_gets_the_type_column() {
    let dir = Dir::new();
    let path = std::path::Path::new(dir.path()).join("register.sqlite");
    let h = "b".repeat(64);
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "CREATE TABLE deposits (sha256 TEXT NOT NULL, pubkey TEXT NOT NULL,
             at INTEGER NOT NULL, ip TEXT NOT NULL, deleted_at INTEGER);",
        )
        .unwrap();
        c.execute(
            "INSERT INTO deposits (sha256, pubkey, at, ip) VALUES (?1, 'k', 1, '192.0.2.1')",
            [&h],
        )
        .unwrap();
    }
    let r = Register::open(&path).unwrap();
    assert!(r.holds(&h, "k"));
    assert_eq!(r.mime(&h), None);
    r.record_deposit(&h, "k2", "192.0.2.2", "audio/ogg")
        .unwrap();
    assert_eq!(r.mime(&h).as_deref(), Some("audio/ogg"));
    // Opened again: no second column.
    drop(r);
    Register::open(&path).unwrap();
}

#[test]
fn v22_the_brand_of_an_iso_media_file_decides_its_type() {
    let iso = |brand: &[u8; 4]| {
        let mut d = b"\x00\x00\x00\x18ftyp".to_vec();
        d.extend_from_slice(brand);
        d.extend_from_slice(b"\x00\x00\x00\x00");
        d
    };
    for (brand, kind) in [
        (b"avif", "image/avif"),
        (b"avis", "image/avif"),
        (b"heic", "image/heic"),
        (b"heix", "image/heic"),
        (b"mif1", "image/heic"),
        (b"M4A ", "audio/mp4"),
        (b"qt  ", "video/quicktime"),
        (b"isom", "video/mp4"),
        (b"iso2", "video/mp4"),
        (b"mp41", "video/mp4"),
        (b"mp42", "video/mp4"),
        (b"avc1", "video/mp4"),
        (b"dash", "video/mp4"),
        (b"crx ", "application/octet-stream"),
    ] {
        assert_eq!(media::sniff(&iso(brand)), kind, "{brand:?}");
    }
    for (data, kind) in [
        (&b"\xFF\xD8\xFF\xE0"[..], "image/jpeg"),
        (b"GIF89a", "image/gif"),
        (b"RIFF\x00\x00\x00\x00WEBPVP8 ", "image/webp"),
        (b"%PDF-1.7", "application/pdf"),
        (b"\x1A\x45\xDF\xA3", "video/webm"),
        (b"ID3\x04", "audio/mpeg"),
        (b"OggS", "audio/ogg"),
        (b"<svg", "application/octet-stream"),
        (b"", "application/octet-stream"),
    ] {
        assert_eq!(media::sniff(data), kind);
    }
}

#[test]
fn v23_a_given_type_is_cleaned() {
    let v = |s: &str| media::given(Some(&s.parse().unwrap()));
    assert_eq!(v(" Image/PNG ; q=1").as_deref(), Some("image/png"));
    assert_eq!(v("application/octet-stream"), None);
    assert_eq!(v("nothing"), None);
    assert_eq!(v("a/b c"), None);
    assert_eq!(v(&format!("video/{}", "x".repeat(100))), None);
    assert_eq!(media::given(None), None);
}

#[tokio::test]
async fn v24_the_preflight_says_how_long_a_file_is_kept() {
    let s = server(Rules {
        keep: std::time::Duration::from_secs(9 * 86_400),
        ..no_pow()
    });
    let r = send(
        &s,
        Request::head("/upload")
            .header("x-content-length", "3")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()["x-keep-days"], "9");
}
