// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! `blossom2-rs check`: the server answers as it must, from the machine itself (the
//! HEALTHCHECK of the image, and `conformite.sh`). Plain HTTP/1.1 on the first endpoint
//! that answers.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::listen::Endpoint;

/// A connection to the server, over TCP or a Unix socket.
trait Conn: Read + Write {}
impl<T: Read + Write> Conn for T {}

/// The addresses to reach the server on a network endpoint: every interface is reached
/// on the loopback, IPv6 first.
fn net_targets(e: &Endpoint) -> Vec<SocketAddr> {
    match e {
        Endpoint::Net { host, port } => {
            let unspecified = host.is_empty()
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_unspecified());
            if unspecified {
                vec![
                    SocketAddr::from((Ipv6Addr::LOCALHOST, *port)),
                    SocketAddr::from((Ipv4Addr::LOCALHOST, *port)),
                ]
            } else {
                let mut a: Vec<SocketAddr> = (host.as_str(), *port)
                    .to_socket_addrs()
                    .map(|i| i.collect())
                    .unwrap_or_default();
                a.sort_by_key(|a| !a.is_ipv6());
                a
            }
        }
        Endpoint::Iface { name, port } => if_addrs::get_if_addrs()
            .unwrap_or_default()
            .into_iter()
            .filter(|i| &i.name == name)
            .map(|i| SocketAddr::new(i.ip(), *port))
            .collect(),
        _ => Vec::new(),
    }
}

/// Reaches the server on the first endpoint that answers, from the machine itself.
fn connect(listen: &str) -> std::io::Result<Box<dyn Conn>> {
    let list = crate::listen::parse_list(listen)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let mut last = std::io::Error::new(std::io::ErrorKind::NotFound, "no endpoint to reach");
    for e in &list {
        #[cfg(unix)]
        if let Endpoint::Unix { path, .. } = e {
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(s) => {
                    s.set_read_timeout(Some(Duration::from_secs(10)))?;
                    return Ok(Box::new(s));
                }
                Err(err) => last = err,
            }
            continue;
        }
        for a in net_targets(e) {
            match TcpStream::connect_timeout(&a, Duration::from_secs(5)) {
                Ok(s) => {
                    s.set_read_timeout(Some(Duration::from_secs(10)))?;
                    return Ok(Box::new(s));
                }
                Err(err) => last = err,
            }
        }
    }
    Err(last)
}

/// One request; gives the status line, the headers and the body, as text.
fn ask(listen: &str, method: &str, path: &str, headers: &str) -> std::io::Result<String> {
    let mut s = connect(listen)?;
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

/// Runs the checks; prints PASSED or FAILED for each; true when all pass. The metrics
/// are checked on their own endpoints, when there are some.
pub fn run(listen: &str, metrics_listen: &str) -> bool {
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
            "no metrics on the endpoints of the server",
            "GET",
            "/metrics".into(),
            "",
            Box::new(|a| status(a) == 404),
        ),
    ];
    let mut all = true;
    for (name, method, path, headers, ok) in checks {
        let pass = ask(listen, method, &path, headers).is_ok_and(|a| ok(&a));
        println!("{}: {name}", if pass { "PASSED" } else { "FAILED" });
        all &= pass;
    }
    if !metrics_listen.trim().is_empty() {
        let pass = ask(metrics_listen, "GET", "/metrics", "").is_ok_and(|a| {
            status(&a) == 200
                && a.contains("blossom2_ready{part=\"register\"} 1")
                && a.contains("blossom2_ready{part=\"data\"} 1")
        });
        println!("{}: metrics", if pass { "PASSED" } else { "FAILED" });
        all &= pass;
    }
    all
}
