// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! `blossom2-rs check`: the server answers as it must, from the machine itself (the
//! HEALTHCHECK of the image, and `conformite.sh`). Plain HTTP/1.1 on the listening port.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// The address to reach the server: its listening address, `0.0.0.0` read as
/// `127.0.0.1`.
fn target(listen: &str) -> String {
    let port = listen.rsplit(':').next().unwrap_or("8000");
    format!("127.0.0.1:{port}")
}

/// One request; gives the status line, the headers and the body, as text.
fn ask(listen: &str, method: &str, path: &str, headers: &str) -> std::io::Result<String> {
    let mut s = TcpStream::connect(target(listen))?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{headers}Connection: close\r\n\r\n"
    )?;
    let mut out = Vec::new();
    s.read_to_end(&mut out)?;
    Ok(String::from_utf8_lossy(&out).to_string())
}

fn status(answer: &str) -> u16 {
    answer
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// The body of `GET path`.
pub fn get(listen: &str, path: &str) -> std::io::Result<String> {
    let a = ask(listen, "GET", path, "")?;
    Ok(a.split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default())
}

/// One check: its name, the request (method, path, headers) and what the answer must be.
type Check = (
    &'static str,
    &'static str,
    String,
    &'static str,
    Box<dyn Fn(&str) -> bool>,
);

/// Runs the checks; prints PASSED or FAILED for each; true when all pass.
pub fn run(listen: &str) -> bool {
    let zero = "0".repeat(64);
    let checks: [Check; 5] = [
        (
            "health",
            "GET",
            "/health".into(),
            "",
            Box::new(|a| status(a) == 200),
        ),
        (
            "preflight asks a proof of work",
            "HEAD",
            "/upload".into(),
            "X-Content-Length: 1000\r\n",
            Box::new(|a| status(a) == 200 && a.to_ascii_lowercase().contains("x-reason: pow:")),
        ),
        (
            "unknown blob",
            "GET",
            format!("/{zero}"),
            "",
            Box::new(|a| status(a) == 404),
        ),
        (
            "list needs the depositor's key",
            "GET",
            format!("/list/{zero}"),
            "",
            Box::new(|a| status(a) == 401),
        ),
        (
            "metrics",
            "GET",
            "/metrics".into(),
            "",
            Box::new(|a| status(a) == 200 && a.contains("blossom2_bytes_used")),
        ),
    ];
    let mut all = true;
    for (name, method, path, headers, ok) in checks {
        let pass = ask(listen, method, &path, headers).is_ok_and(|a| ok(&a));
        println!("{}: {name}", if pass { "PASSED" } else { "FAILED" });
        all &= pass;
    }
    all
}
