// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! Local copy of `b2-listen` (crate `crates/b2-listen` of nodus-retis, commit
//! c8b128276e8a), with the same syntax: the owner chose a copy, not a dependency
//! (2026-11-30). When the original changes, copy it again here.
//!
//! Where a B2 service listens, as the administrator chooses (owner's rule, 2026-11-30).
//!
//! B2 never imposes « 127.0.0.1 only ». Each service that accepts connections takes a list
//! of [`Endpoint`]s, written by the administrator:
//!
//! | Text | Listens on |
//! | --- | --- |
//! | `[2001:db8::1]:8080` | this IPv6 address |
//! | `192.0.2.1:8080` | this IPv4 address |
//! | `host.example:8080` | every address of the name, IPv6 first |
//! | `:8080` (or `8080`) | every interface: `[::]`, then `0.0.0.0` |
//! | `iface:en0:8080` | every address of the network interface `en0`, IPv6 first |
//! | `unix:/run/b2/web.sock` | a Unix socket (mode 0600 by default; `?mode=660` to change it) |
//! | `pipe:\\.\pipe\b2-web` | a Windows named pipe (local clients only) |
//!
//! Several endpoints are separated by commas: `[::1]:8080, 127.0.0.1:8080`.
//!
//! [`serve`] binds them all and hands each connection to the service. It reports what it
//! listens on and why an endpoint failed; the others still serve. [`Served::stop`] closes
//! them, so that a service follows a change of its settings at once, without a restart.
//!
//! The same mechanism serves every listening service of B2: the web page, the direct
//! transport, the node's control socket, the live output and the metrics.

// A full copy: some of its functions are not used by this program.
#![allow(dead_code)]

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;

/// The mode of a Unix socket when the endpoint does not give one: its owner only.
pub const DEFAULT_UNIX_MODE: u32 = 0o600;

/// Where a service listens, as the administrator writes it (see the crate's table).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Endpoint {
    /// An IP address or a host name with its port; an empty host: every interface.
    Net { host: String, port: u16 },
    /// Every address of a network interface (`en0`, `eth0`, `tun0`…), IPv6 first.
    Iface { name: String, port: u16 },
    /// A Unix socket, with its mode (`None`: the service's default, usually 0600).
    Unix { path: PathBuf, mode: Option<u32> },
    /// A Windows named pipe (`\\.\pipe\name`).
    Pipe(String),
}

/// The error text of an endpoint that cannot be read.
fn expected(t: &str) -> String {
    format!(
        "{t}: expected IP:port, host:port, :port, iface:<name>:port, unix:/path or \
         pipe:\\\\.\\pipe\\name"
    )
}

fn port_of(t: &str, p: &str) -> Result<u16, String> {
    p.parse().map_err(|_| expected(t))
}

impl Endpoint {
    /// Reads one endpoint (see the crate's table).
    pub fn parse(text: &str) -> Result<Self, String> {
        let t = text.trim();
        if t.is_empty() {
            return Err("empty endpoint".into());
        }
        if let Some(rest) = t.strip_prefix("unix:") {
            let (path, mode) = match rest.rsplit_once("?mode=") {
                Some((p, m)) => {
                    let mode = u32::from_str_radix(m.trim(), 8)
                        .ok()
                        .filter(|m| *m <= 0o777)
                        .ok_or_else(|| format!("{t}: the mode is octal, e.g. ?mode=660"))?;
                    (p, Some(mode))
                }
                None => (rest, None),
            };
            if path.is_empty() {
                return Err("unix: needs a path, e.g. unix:/run/b2/web.sock".into());
            }
            return Ok(Endpoint::Unix {
                path: path.into(),
                mode,
            });
        }
        if let Some(name) = t.strip_prefix("pipe:") {
            if !name.starts_with(r"\\.\pipe\") || name.len() <= r"\\.\pipe\".len() {
                return Err(r"pipe: needs a name like \\.\pipe\b2-web".into());
            }
            return Ok(Endpoint::Pipe(name.into()));
        }
        if let Some(rest) = t.strip_prefix("iface:") {
            let (name, port) = rest.rsplit_once(':').ok_or_else(|| expected(t))?;
            if name.is_empty() {
                return Err(format!(
                    "{t}: iface: needs an interface name, e.g. iface:en0:8080"
                ));
            }
            return Ok(Endpoint::Iface {
                name: name.into(),
                port: port_of(t, port)?,
            });
        }
        if let Ok(a) = t.parse::<SocketAddr>() {
            return Ok(Endpoint::Net {
                host: a.ip().to_string(),
                port: a.port(),
            });
        }
        let (host, port) = match t.rsplit_once(':') {
            Some((h, p)) => (h, p),
            None => ("", t),
        };
        let port = port_of(t, port)?;
        if host.contains(':') && !host.starts_with('[') {
            return Err(format!(
                "{t}: write an IPv6 address in brackets, [2001:db8::1]:{port}"
            ));
        }
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.contains(['/', ' ', '\\']) {
            return Err(expected(t));
        }
        Ok(Endpoint::Net {
            host: host.into(),
            port,
        })
    }

    /// Whether other machines may reach this endpoint: an IP address, a name or an
    /// interface, unless it is a loopback address. Unix sockets and local pipes are not.
    pub fn is_network(&self) -> bool {
        match self {
            Endpoint::Net { host, .. } => match host.parse::<IpAddr>() {
                Ok(ip) => !ip.is_loopback(),
                Err(_) => host != "localhost",
            },
            Endpoint::Iface { .. } => true,
            Endpoint::Unix { .. } | Endpoint::Pipe(_) => false,
        }
    }

    /// The socket addresses of a network endpoint, IPv6 first, then IPv4: every interface
    /// for an empty host (`[::]`, then `0.0.0.0`), the addresses of a name, or those of an
    /// interface. Empty for a Unix socket or a pipe.
    pub async fn addrs(&self) -> io::Result<Vec<SocketAddr>> {
        let mut addrs: Vec<SocketAddr> = match self {
            Endpoint::Net { host, port } if host.is_empty() => vec![
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, *port)),
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, *port)),
            ],
            Endpoint::Net { host, port } => tokio::net::lookup_host((host.as_str(), *port))
                .await?
                .collect(),
            Endpoint::Iface { name, port } => {
                let found: Vec<SocketAddr> = if_addrs::get_if_addrs()?
                    .into_iter()
                    .filter(|i| &i.name == name)
                    .map(|i| match i.ip() {
                        IpAddr::V6(ip) => {
                            // A link-local address needs the interface's index.
                            let scope = if ip.segments()[0] & 0xffc0 == 0xfe80 {
                                i.index.unwrap_or(0)
                            } else {
                                0
                            };
                            SocketAddr::V6(SocketAddrV6::new(ip, *port, 0, scope))
                        }
                        IpAddr::V4(ip) => SocketAddr::from((ip, *port)),
                    })
                    .collect();
                if found.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("no address on the interface {name}"),
                    ));
                }
                found
            }
            Endpoint::Unix { .. } | Endpoint::Pipe(_) => Vec::new(),
        };
        // Stable sort: IPv6 first, each family in its order.
        addrs.sort_by_key(|a| !a.is_ipv6());
        addrs.dedup();
        Ok(addrs)
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Endpoint::Net { host, port } if host.contains(':') => write!(f, "[{host}]:{port}"),
            Endpoint::Net { host, port } if host.is_empty() => write!(f, ":{port}"),
            Endpoint::Net { host, port } => write!(f, "{host}:{port}"),
            Endpoint::Iface { name, port } => write!(f, "iface:{name}:{port}"),
            Endpoint::Unix { path, mode: None } => write!(f, "unix:{}", path.display()),
            Endpoint::Unix {
                path,
                mode: Some(m),
            } => write!(f, "unix:{}?mode={m:o}", path.display()),
            Endpoint::Pipe(name) => write!(f, "pipe:{name}"),
        }
    }
}

impl std::str::FromStr for Endpoint {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Endpoint::parse(s)
    }
}

/// Reads a list of endpoints separated by commas. An empty text: none.
pub fn parse_list(text: &str) -> Result<Vec<Endpoint>, String> {
    let mut out = Vec::new();
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let e = Endpoint::parse(part)?;
        if !out.contains(&e) {
            out.push(e);
        }
    }
    Ok(out)
}

/// Writes a list of endpoints as [`parse_list`] reads it.
pub fn list_text(endpoints: &[Endpoint]) -> String {
    endpoints
        .iter()
        .map(Endpoint::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The loopback of this machine on `port`: `[::1]`, then `127.0.0.1`. A default value
/// only: the administrator replaces it with any endpoint.
pub fn loopback(port: u16) -> Vec<Endpoint> {
    vec![
        Endpoint::Net {
            host: Ipv6Addr::LOCALHOST.to_string(),
            port,
        },
        Endpoint::Net {
            host: Ipv4Addr::LOCALHOST.to_string(),
            port,
        },
    ]
}

/// A TCP listener on the loopback, `[::1]` first, then `127.0.0.1` when the machine has
/// no IPv6 loopback. For a link between two parts of one process (port 0: any port).
pub async fn bind_loopback(port: u16) -> io::Result<tokio::net::TcpListener> {
    match tokio::net::TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await {
        Ok(l) => Ok(l),
        Err(_) => tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await,
    }
}

/// How a service binds its endpoints.
#[derive(Clone, Debug)]
pub struct Options {
    /// The mode of a Unix socket whose endpoint gives none.
    pub unix_mode: u32,
    /// A name for the logs (`web`, `control`…).
    pub service: &'static str,
}

impl Options {
    pub fn new(service: &'static str) -> Self {
        Options {
            unix_mode: DEFAULT_UNIX_MODE,
            service,
        }
    }
}

/// Who connected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Peer {
    /// A network client, by its address.
    Ip(SocketAddr),
    /// A client of a Unix socket or a pipe (the endpoint's text).
    Local(String),
}

impl Peer {
    /// The client's address, when it came over the network.
    pub fn ip(&self) -> Option<SocketAddr> {
        match self {
            Peer::Ip(a) => Some(*a),
            Peer::Local(_) => None,
        }
    }

    /// Whether the client came from another machine (not the loopback, not a local
    /// socket or pipe).
    pub fn is_network(&self) -> bool {
        matches!(self, Peer::Ip(a) if !a.ip().is_loopback())
    }
}

impl fmt::Display for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Peer::Ip(a) => write!(f, "{a}"),
            Peer::Local(e) => f.write_str(e),
        }
    }
}

/// One accepted connection.
pub enum Stream {
    Tcp(tokio::net::TcpStream),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    #[cfg(windows)]
    Pipe(tokio::net::windows::named_pipe::NamedPipeServer),
}

impl Stream {
    /// The TCP connection, when it is one (to set options or peek at it).
    pub fn tcp(&self) -> Option<&tokio::net::TcpStream> {
        match self {
            Stream::Tcp(s) => Some(s),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }
}

macro_rules! each {
    ($self:ident, $s:ident => $e:expr) => {
        match $self.get_mut() {
            Stream::Tcp($s) => $e,
            #[cfg(unix)]
            Stream::Unix($s) => $e,
            #[cfg(windows)]
            Stream::Pipe($s) => $e,
        }
    };
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        each!(self, s => Pin::new(s).poll_read(cx, buf))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        each!(self, s => Pin::new(s).poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, s => Pin::new(s).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, s => Pin::new(s).poll_shutdown(cx))
    }
}

/// What [`serve`] listens on, and why an endpoint failed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The addresses, sockets and pipes it listens on.
    pub bound: Vec<String>,
    /// One line per endpoint it could not take.
    pub errors: Vec<String>,
}

/// The listeners of a service. [`Served::stop`], or dropping it, closes them; the
/// connections already accepted go on.
#[derive(Default)]
pub struct Served {
    tasks: Vec<JoinHandle<()>>,
    unix_paths: Vec<PathBuf>,
    /// The socket addresses bound (TCP only), e.g. to know the port of `:0`.
    pub local_addrs: Vec<SocketAddr>,
}

impl Served {
    /// Closes the listeners, and removes the Unix sockets' files.
    pub async fn stop(mut self) {
        let tasks = std::mem::take(&mut self.tasks);
        for t in &tasks {
            t.abort();
        }
        for t in tasks {
            let _ = t.await;
        }
        self.remove_files();
    }

    /// Whether every listener stopped by itself (none left).
    pub fn finished(&self) -> bool {
        self.tasks.iter().all(|t| t.is_finished())
    }

    fn remove_files(&mut self) {
        for p in std::mem::take(&mut self.unix_paths) {
            let _ = std::fs::remove_file(p);
        }
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
        self.remove_files();
    }
}

/// Binds every endpoint and hands each accepted connection to `handler`, in a task of
/// its own. An endpoint that fails is reported; the others serve. A name or an interface
/// listens on each of its addresses it can take (IPv6 first): with `[::]` taken by a
/// dual-stack socket, `0.0.0.0` is not needed, and its failure is not an error.
pub async fn serve<H, F>(endpoints: &[Endpoint], opts: &Options, handler: H) -> (Served, Report)
where
    H: Fn(Stream, Peer) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let mut served = Served::default();
    let mut report = Report::default();
    for e in endpoints {
        match bind(e, opts, &mut served, handler.clone()).await {
            Ok(bound) => report.bound.extend(bound),
            Err(err) => {
                tracing::warn!("{}: cannot listen on {e}: {err}", opts.service);
                report.errors.push(format!("{e}: {err}"));
            }
        }
    }
    if !report.bound.is_empty() {
        tracing::info!("{} listens on {}", opts.service, report.bound.join(", "));
    }
    (served, report)
}

fn tcp_listener(a: SocketAddr) -> io::Result<tokio::net::TcpListener> {
    let socket = if a.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    #[cfg(unix)]
    socket.set_reuseaddr(true)?;
    socket.bind(a)?;
    socket.listen(1024)
}

/// Pause after a failed accept (too many open files…), so that the loop does not spin.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

async fn bind<H, F>(
    e: &Endpoint,
    opts: &Options,
    served: &mut Served,
    handler: H,
) -> io::Result<Vec<String>>
where
    H: Fn(Stream, Peer) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    match e {
        Endpoint::Net { .. } | Endpoint::Iface { .. } => {
            let mut bound = Vec::new();
            let mut last_error = None;
            let wildcard = matches!(e, Endpoint::Net { host, .. } if host.is_empty());
            for a in e.addrs().await? {
                match tcp_listener(a) {
                    Ok(l) => {
                        let a = l.local_addr().unwrap_or(a);
                        bound.push(a.to_string());
                        served.local_addrs.push(a);
                        let h = handler.clone();
                        let service = opts.service;
                        served.tasks.push(tokio::spawn(async move {
                            loop {
                                match l.accept().await {
                                    Ok((s, peer)) => {
                                        let _ = s.set_nodelay(true);
                                        tokio::spawn(h(Stream::Tcp(s), Peer::Ip(peer)));
                                    }
                                    Err(err) => {
                                        tracing::debug!("{service}: accept on {a}: {err}");
                                        tokio::time::sleep(ACCEPT_PAUSE).await;
                                    }
                                }
                            }
                        }));
                    }
                    // `[::]` already takes IPv4 on a dual-stack system.
                    Err(err) if wildcard && a.is_ipv4() && !bound.is_empty() => {
                        tracing::debug!("{}: {a}: {err} (IPv4 served by [::])", opts.service);
                    }
                    Err(err) => last_error = Some(format!("{a}: {err}")),
                }
            }
            if bound.is_empty() {
                return Err(io::Error::other(
                    last_error.unwrap_or_else(|| "no address".into()),
                ));
            }
            if let Some(err) = last_error {
                tracing::warn!("{}: {err}", opts.service);
            }
            Ok(bound)
        }
        Endpoint::Unix { path, mode } => {
            bind_unix::<H, F>(path, mode.unwrap_or(opts.unix_mode), served, handler, e)
        }
        Endpoint::Pipe(name) => bind_pipe::<H, F>(name, served, handler, e, opts.service),
    }
}

#[cfg(unix)]
fn bind_unix<H, F>(
    path: &Path,
    mode: u32,
    served: &mut Served,
    handler: H,
    e: &Endpoint,
) -> io::Result<Vec<String>>
where
    H: Fn(Stream, Peer) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    use std::os::unix::fs::PermissionsExt;
    if path.exists() {
        // A socket left by a run that stopped: nobody answers there.
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another program answers on this socket",
            ));
        }
        std::fs::remove_file(path)?;
    }
    let l = tokio::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    served.unix_paths.push(path.to_path_buf());
    let text = e.to_string();
    let peer = text.clone();
    served.tasks.push(tokio::spawn(async move {
        loop {
            match l.accept().await {
                Ok((s, _)) => {
                    tokio::spawn(handler(Stream::Unix(s), Peer::Local(peer.clone())));
                }
                Err(_) => tokio::time::sleep(ACCEPT_PAUSE).await,
            }
        }
    }));
    Ok(vec![text])
}

#[cfg(not(unix))]
#[allow(clippy::extra_unused_type_parameters)]
fn bind_unix<H, F>(
    _path: &Path,
    _mode: u32,
    _served: &mut Served,
    _handler: H,
    _e: &Endpoint,
) -> io::Result<Vec<String>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Unix sockets: not on this system (use pipe:\\\\.\\pipe\\<name>)",
    ))
}

#[cfg(windows)]
fn bind_pipe<H, F>(
    name: &str,
    served: &mut Served,
    handler: H,
    e: &Endpoint,
    service: &'static str,
) -> io::Result<Vec<String>>
where
    H: Fn(Stream, Peer) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    use tokio::net::windows::named_pipe::ServerOptions;
    // Remote clients are refused. The pipe keeps Windows' default security descriptor:
    // write access for the user who created it, the administrators and the system only.
    let name = name.to_string();
    let instance = move |first: bool| {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create(&name)
    };
    let mut next = instance(true)?;
    let text = e.to_string();
    let peer = text.clone();
    served.tasks.push(tokio::spawn(async move {
        loop {
            if let Err(err) = next.connect().await {
                tracing::debug!("{service}: pipe: {err}");
                tokio::time::sleep(ACCEPT_PAUSE).await;
                continue;
            }
            let made = match instance(false) {
                Ok(n) => n,
                Err(err) => {
                    tracing::warn!("{service}: pipe: {err}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            let io = std::mem::replace(&mut next, made);
            tokio::spawn(handler(Stream::Pipe(io), Peer::Local(peer.clone())));
        }
    }));
    Ok(vec![text])
}

#[cfg(not(windows))]
#[allow(clippy::extra_unused_type_parameters)]
fn bind_pipe<H, F>(
    _name: &str,
    _served: &mut Served,
    _handler: H,
    _e: &Endpoint,
    _service: &'static str,
) -> io::Result<Vec<String>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "named pipes: Windows only (use unix:/path)",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn net(h: &str, p: u16) -> Endpoint {
        Endpoint::Net {
            host: h.into(),
            port: p,
        }
    }

    #[test]
    fn endpoints_are_read_and_written_back() {
        assert_eq!(Endpoint::parse("[::]:9464"), Ok(net("::", 9464)));
        assert_eq!(
            Endpoint::parse("[2001:db8::1]:80"),
            Ok(net("2001:db8::1", 80))
        );
        assert_eq!(
            Endpoint::parse("192.0.2.1:9464"),
            Ok(net("192.0.2.1", 9464))
        );
        assert_eq!(
            Endpoint::parse("node.example:80"),
            Ok(net("node.example", 80))
        );
        assert_eq!(Endpoint::parse(":8080"), Ok(net("", 8080)));
        assert_eq!(Endpoint::parse("8080"), Ok(net("", 8080)));
        assert_eq!(
            Endpoint::parse("iface:en0:8080"),
            Ok(Endpoint::Iface {
                name: "en0".into(),
                port: 8080
            })
        );
        assert_eq!(
            Endpoint::parse("unix:/run/b2/web.sock"),
            Ok(Endpoint::Unix {
                path: "/run/b2/web.sock".into(),
                mode: None
            })
        );
        assert_eq!(
            Endpoint::parse("unix:/run/b2/web.sock?mode=660"),
            Ok(Endpoint::Unix {
                path: "/run/b2/web.sock".into(),
                mode: Some(0o660)
            })
        );
        assert_eq!(
            Endpoint::parse(r"pipe:\\.\pipe\b2-web"),
            Ok(Endpoint::Pipe(r"\\.\pipe\b2-web".into()))
        );
        for t in [
            "[::1]:8080",
            "127.0.0.1:8080",
            ":8080",
            "node.example:80",
            "iface:tun0:47420",
            "unix:/tmp/a b/live.sock",
            "unix:/tmp/x.sock?mode=660",
            r"pipe:\\.\pipe\b2",
        ] {
            assert_eq!(Endpoint::parse(t).unwrap().to_string(), t);
        }
        for bad in [
            "",
            "::1:80",
            "host:port",
            "unix:",
            "pipe:b2",
            "iface::80",
            "iface:en0",
            "unix:/x?mode=999",
            "a/b:80",
        ] {
            assert!(Endpoint::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn lists_and_loopback() {
        let l = parse_list(" [::1]:8080 , 127.0.0.1:8080,,[::1]:8080 ").unwrap();
        assert_eq!(l, loopback(8080));
        assert_eq!(list_text(&l), "[::1]:8080, 127.0.0.1:8080");
        assert!(parse_list("").unwrap().is_empty());
        assert!(parse_list("[::1]:80, nope:x").is_err());
    }

    #[test]
    fn network_or_local() {
        assert!(!Endpoint::parse("[::1]:1").unwrap().is_network());
        assert!(!Endpoint::parse("127.0.0.1:1").unwrap().is_network());
        assert!(!Endpoint::parse("localhost:1").unwrap().is_network());
        assert!(!Endpoint::parse("unix:/x").unwrap().is_network());
        assert!(Endpoint::parse(":1").unwrap().is_network());
        assert!(Endpoint::parse("[2001:db8::1]:1").unwrap().is_network());
        assert!(Endpoint::parse("iface:lo:1").unwrap().is_network());
    }

    #[tokio::test]
    async fn every_interface_is_ipv6_first() {
        let a = Endpoint::parse(":8080").unwrap().addrs().await.unwrap();
        assert_eq!(
            a,
            vec![
                "[::]:8080".parse::<SocketAddr>().unwrap(),
                "0.0.0.0:8080".parse().unwrap()
            ]
        );
    }

    async fn echo(mut s: Stream, _p: Peer) {
        let mut b = [0u8; 4];
        if s.read_exact(&mut b).await.is_ok() {
            let _ = s.write_all(&b).await;
        }
    }

    #[tokio::test]
    async fn serves_tcp_and_reports_failures() {
        let eps = vec![
            Endpoint::parse("127.0.0.1:0").unwrap(),
            Endpoint::parse("iface:no-such-interface:1").unwrap(),
        ];
        let (served, report) = serve(&eps, &Options::new("test"), echo).await;
        assert_eq!(report.bound.len(), 1, "{report:?}");
        assert_eq!(report.errors.len(), 1, "{report:?}");
        let a = served.local_addrs[0];
        let mut c = tokio::net::TcpStream::connect(a).await.unwrap();
        c.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 4];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"ping");
        served.stop().await;
        assert!(tokio::net::TcpStream::connect(a).await.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn serves_unix_with_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let eps = vec![Endpoint::parse(&format!("unix:{}?mode=660", path.display())).unwrap()];
        let (served, report) = serve(&eps, &Options::new("test"), echo).await;
        assert!(report.errors.is_empty(), "{report:?}");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);
        let mut c = tokio::net::UnixStream::connect(&path).await.unwrap();
        c.write_all(b"pong").await.unwrap();
        let mut b = [0u8; 4];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"pong");
        // A second server on the same socket is refused while the first one answers.
        let (_s2, r2) = serve(&eps, &Options::new("test"), echo).await;
        assert_eq!(r2.errors.len(), 1, "{r2:?}");
        served.stop().await;
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn loopback_listener() {
        let l = bind_loopback(0).await.unwrap();
        assert!(l.local_addr().unwrap().ip().is_loopback());
    }
}
