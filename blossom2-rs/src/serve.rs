// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! Where the server listens: the administrator chooses.
//!
//! - `BLOSSOM2_LISTEN` (or `--listen`) gives the endpoints, with the syntax of b2-listen
//!   ([`crate::listen`]). Default: the loopback, `[::1]` then `127.0.0.1`.
//! - `blossom2-rs listen <endpoints>` changes them while the server runs: it writes them
//!   in the file `listen` of the folder of the files, then tells the server (SIGHUP,
//!   through the file `blossom2.pid`). The server listens there at once, without a
//!   restart. `blossom2-rs listen default` goes back to `BLOSSOM2_LISTEN`.
//! - `BLOSSOM2_METRICS_LISTEN` (or `--metrics-listen`) gives the endpoints of the metrics,
//!   same syntax. Empty (the default): no metrics.

use std::net::{Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use axum::extract::ConnectInfo;
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use axum::serve::{IncomingStream, Listener};
use axum::Router;
use tokio::sync::mpsc;

use crate::listen::{self, Endpoint, Peer, Stream};
use crate::Args;

/// The file, in the folder of the files, that holds the endpoints set while running.
const LISTEN_FILE: &str = "listen";
/// The file, in the folder of the files, that holds the server's process number.
const PID_FILE: &str = "blossom2.pid";

fn listen_file(a: &Args) -> PathBuf {
    PathBuf::from(&a.data).join(LISTEN_FILE)
}

fn pid_file(a: &Args) -> PathBuf {
    PathBuf::from(&a.data).join(PID_FILE)
}

/// The endpoints now, as text: the file `listen`, else `BLOSSOM2_LISTEN`.
pub fn listen_text(a: &Args) -> String {
    std::fs::read_to_string(listen_file(a))
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| a.listen.clone())
}

fn endpoints(text: &str) -> Result<Vec<Endpoint>, String> {
    let list = listen::parse_list(text)?;
    if list.is_empty() {
        return Err(format!("no endpoint in {text:?}"));
    }
    Ok(list)
}

/// `blossom2-rs listen`: shows, sets or resets the endpoints, and tells the server.
pub fn set_listen(a: &Args, given: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if given.is_empty() {
        println!("{}", listen_text(a));
        return Ok(());
    }
    let text = given.join(", ");
    if text.trim() == "default" {
        match std::fs::remove_file(listen_file(a)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
    } else {
        let list = endpoints(&text)?;
        std::fs::write(listen_file(a), listen::list_text(&list) + "\n")?;
    }
    println!("listen: {}", listen_text(a));
    match std::fs::read_to_string(pid_file(a)) {
        Ok(pid) => {
            // Through the system call, not the `kill` program: the image has none.
            let ok = pid.trim().parse::<libc::pid_t>().is_ok_and(|p| {
                // SAFETY: kill(2) with a process number and a signal number; no memory
                // is shared.
                unsafe { libc::kill(p, libc::SIGHUP) == 0 }
            });
            if ok {
                println!("the server listens there now (see its log)");
            } else {
                println!("server not reached: it listens there at its next start");
            }
        }
        Err(_) => println!("no server running: it listens there at its next start"),
    }
    Ok(())
}

/// The client's address for the rules (`ConnectInfo<SocketAddr>`). A client of a Unix
/// socket is on the machine: it counts as the loopback.
#[derive(Clone, Copy, Debug)]
struct PeerAddr(SocketAddr);

/// The connections that [`listen::serve`] accepts, as a listener of the HTTP server.
struct Accepted(mpsc::Receiver<(Stream, Peer)>);

impl Listener for Accepted {
    type Io = Stream;
    type Addr = PeerAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.0.recv().await {
            Some((stream, peer)) => {
                let addr = peer
                    .ip()
                    .unwrap_or_else(|| SocketAddr::from((Ipv6Addr::LOCALHOST, 0)));
                (stream, PeerAddr(addr))
            }
            // The listeners are closed: the server stops with the process.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(PeerAddr(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))))
    }
}

impl axum::extract::connect_info::Connected<IncomingStream<'_, Accepted>> for PeerAddr {
    fn connect_info(stream: IncomingStream<'_, Accepted>) -> Self {
        *stream.remote_addr()
    }
}

/// Gives the rules the client's address as `ConnectInfo<SocketAddr>`.
async fn peer_info(mut req: Request, next: Next) -> Response {
    if let Some(ConnectInfo(PeerAddr(a))) = req.extensions().get::<ConnectInfo<PeerAddr>>() {
        let a = *a;
        req.extensions_mut().insert(ConnectInfo(a));
    }
    next.run(req).await
}

/// Binds the endpoints of `list`; the connections go to `tx`.
async fn bind(
    list: &[Endpoint],
    tx: &mpsc::Sender<(Stream, Peer)>,
) -> (listen::Served, listen::Report) {
    bind_as(list, tx, "blossom2").await
}

async fn bind_as(
    list: &[Endpoint],
    tx: &mpsc::Sender<(Stream, Peer)>,
    name: &'static str,
) -> (listen::Served, listen::Report) {
    let tx = tx.clone();
    let handler = move |stream, peer| {
        let tx = tx.clone();
        async move {
            let _ = tx.send((stream, peer)).await;
        }
    };
    listen::serve(list, &listen::Options::new(name), handler).await
}

/// Serves `app` on the connections of `rx`.
fn spawn_http(rx: mpsc::Receiver<(Stream, Peer)>, app: Router) -> tokio::task::JoinHandle<()> {
    let app = app.layer(axum::middleware::from_fn(peer_info));
    tokio::spawn(async move {
        let _ = axum::serve(
            Accepted(rx),
            app.into_make_service_with_connect_info::<PeerAddr>(),
        )
        .await;
    })
}

/// Serves the metrics on the endpoints of `BLOSSOM2_METRICS_LISTEN`, if any.
async fn metrics(
    a: &Args,
    app: Router,
) -> Result<Option<(listen::Served, tokio::task::JoinHandle<()>)>, Box<dyn std::error::Error>> {
    let list = listen::parse_list(&a.metrics_listen)
        .map_err(|e| format!("BLOSSOM2_METRICS_LISTEN: {e}"))?;
    if list.is_empty() {
        tracing::info!("metrics: off");
        return Ok(None);
    }
    let (tx, rx) = mpsc::channel(16);
    let (served, report) = bind_as(&list, &tx, "metrics").await;
    if report.bound.is_empty() {
        return Err(format!("metrics: cannot listen: {}", report.errors.join("; ")).into());
    }
    tracing::info!("metrics on {}", report.bound.join(", "));
    Ok(Some((served, spawn_http(rx, app))))
}

/// Serves `app` until Ctrl-C or SIGTERM, and follows a change of the endpoints (SIGHUP);
/// serves `metrics_app` on the endpoints of the metrics.
pub async fn run(
    a: &Args,
    app: Router,
    metrics_app: Router,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut current = endpoints(&listen_text(a))?;
    let metrics = metrics(a, metrics_app).await?;
    let (tx, rx) = mpsc::channel(256);
    let (mut served, report) = bind(&current, &tx).await;
    if report.bound.is_empty() {
        return Err(format!("cannot listen: {}", report.errors.join("; ")).into());
    }
    let _ = std::fs::write(pid_file(a), std::process::id().to_string());
    let http = spawn_http(rx, app);
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = term.recv() => break,
            _ = hangup.recv() => {
                let text = listen_text(a);
                let wanted = match endpoints(&text) {
                    Ok(w) => w,
                    Err(e) => {
                        tracing::warn!("listen {text}: {e}; unchanged");
                        continue;
                    }
                };
                if wanted == current {
                    continue;
                }
                served.stop().await;
                let (next, report) = bind(&wanted, &tx).await;
                if report.bound.is_empty() {
                    // Nothing could be taken: back to where it listened.
                    tracing::warn!(
                        "cannot listen on {text}: {}; back to {}",
                        report.errors.join("; "),
                        listen::list_text(&current)
                    );
                    served = bind(&current, &tx).await.0;
                } else {
                    served = next;
                    current = wanted;
                }
            }
        }
    }
    served.stop().await;
    http.abort();
    if let Some((m, h)) = metrics {
        m.stop().await;
        h.abort();
    }
    let _ = std::fs::remove_file(pid_file(a));
    Ok(())
}
