// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! The rules of B2 in front of blossom-rs.

use axum::body::Body;
use axum::http::Request;
use tower::ServiceExt;

use super::*;

fn server(rules: Rules) -> (axum::Router, tempfile_dir::Dir) {
    let dir = tempfile_dir::Dir::new();
    let files = Files::open(dir.path()).unwrap();
    (
        app(rules, files, Records::default(), "http://localhost"),
        dir,
    )
}

/// A temporary folder, removed at the end.
mod tempfile_dir {
    pub struct Dir(std::path::PathBuf);
    impl Dir {
        pub fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "blossom2-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&p).unwrap();
            Dir(p)
        }
        pub fn path(&self) -> &str {
            self.0.to_str().unwrap()
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

fn reason(r: &Response) -> String {
    r.headers()
        .get("x-reason")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default()
}

#[tokio::test]
async fn an_upload_without_enough_proof_of_work_is_refused_with_the_bits_asked() {
    let (app, _d) = server(Rules::default());
    // An authorisation whose ID has no zero bit.
    let ev = serde_json::json!({"id": "f".repeat(64), "kind": 24242});
    let auth = format!(
        "Nostr {}",
        base64::engine::general_purpose::STANDARD.encode(ev.to_string())
    );
    let r = app
        .oneshot(
            Request::put("/upload")
                .header("authorization", auth)
                .header("content-length", "3")
                .body(Body::from("abc"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(reason(&r), "pow: 20 bits required");
}

#[tokio::test]
async fn a_full_server_says_so_before_the_file_is_sent() {
    let (app, _d) = server(Rules {
        max_total: 100,
        ..Rules::default()
    });
    let r = app
        .clone()
        .oneshot(
            Request::head("/upload")
                .header("x-content-length", "96")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(reason(&r), "full");
    let r = app
        .oneshot(
            Request::head("/upload")
                .header("x-content-length", "10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(reason(&r), "pow: 20 bits");
}

#[tokio::test]
async fn the_server_fetches_and_lists_nothing() {
    let (app, _d) = server(Rules::default());
    for path in ["/mirror", "/media", "/list/abcd"] {
        let r = app
            .clone()
            .oneshot(Request::put(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path}");
    }
}
