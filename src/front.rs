// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! What the HTTPS front (the proxy in front of the relay) may tell the relay:
//! - the names the relay answers to: `[info] relay_url` and `[info] relay_aliases`. NIP-42
//!   accepts an AUTH for any of them; NIP-11 gives the one the client asked for;
//! - the addresses of the front (`[network] trusted_proxy`): when it is set, only the front
//!   may connect, and only from it is `[network] remote_ip_header` read.
//!
//! Set at the start and again on SIGHUP: a change applies at once, without a restart.

use crate::config::Settings;
use crate::utils::host_str;
use std::net::IpAddr;
use std::sync::RwLock;

#[derive(Debug, Default)]
struct Front {
    /// The relay addresses (`wss://…`): `relay_url` first, then the aliases.
    urls: Vec<String>,
    /// The host of each address, in the same order.
    hosts: Vec<String>,
    /// `None`: `remote_ip_header` is read from any address (no `trusted_proxy`).
    trusted: Option<Vec<IpAddr>>,
}

static FRONT: RwLock<Option<Front>> = RwLock::new(None);

/// The addresses of `trusted_proxy`: `None` when not set, or `*` (any address).
fn trusted(spec: Option<&str>) -> Result<Option<Vec<IpAddr>>, String> {
    let Some(spec) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if spec == "*" {
        return Ok(None);
    }
    spec.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .map(|ip| ip.to_canonical())
                .map_err(|_| format!("network.trusted_proxy: {s:?} is not an IP address"))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

fn front_of(settings: &Settings) -> Result<Front, String> {
    let mut urls = Vec::new();
    let mut hosts = Vec::new();
    let aliases = settings.info.relay_aliases.iter().flatten();
    for url in settings.info.relay_url.iter().chain(aliases) {
        let host = host_str(url).ok_or_else(|| format!("info: {url:?} is not an address"))?;
        urls.push(url.clone());
        hosts.push(host);
    }
    Ok(Front {
        urls,
        hosts,
        trusted: trusted(settings.network.trusted_proxy.as_deref())?,
    })
}

/// Checks the names and the front of `settings`.
pub fn check(settings: &Settings) -> Result<(), String> {
    front_of(settings).map(|_| ())
}

/// Takes the names and the front of `settings`.
pub fn set(settings: &Settings) -> Result<(), String> {
    let f = front_of(settings)?;
    *FRONT
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(f);
    Ok(())
}

fn with<T>(f: impl FnOnce(&Front) -> T) -> Option<T> {
    FRONT
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .map(f)
}

/// True when `url` (the `relay` tag of an AUTH) names this relay.
#[must_use]
pub fn is_ours(url: &str) -> bool {
    host_str(url).is_some_and(|h| with(|f| f.hosts.contains(&h)).unwrap_or(false))
}

/// The relay address for the host the client asked for (`Host`), else `relay_url`.
#[must_use]
pub fn url_for_host(host: Option<&str>) -> Option<String> {
    with(|f| {
        let asked = host.map(|h| {
            // `Host` may carry a port; an IPv6 address comes in brackets.
            let h = h.trim();
            let h = if let Some(rest) = h.strip_prefix('[') {
                rest.split(']').next().unwrap_or(rest)
            } else {
                h.split(':').next().unwrap_or(h)
            };
            h.to_ascii_lowercase()
        });
        asked
            .and_then(|h| f.hosts.iter().position(|x| *x == h))
            .and_then(|i| f.urls.get(i).cloned())
            .or_else(|| f.urls.first().cloned())
    })
    .flatten()
}

/// True when a connection from `peer` may come in.
///
/// When `trusted_proxy` is set, only the front may connect. A client that goes around the
/// front could give any address in `remote_ip_header`, so its connection is refused.
/// A local endpoint (Unix socket, pipe) has no IP address: its access rights choose who
/// connects, so it is accepted.
#[must_use]
pub fn accepts(peer: Option<IpAddr>) -> bool {
    let Some(peer) = peer else { return true };
    // A socket that listens on [::] gives an IPv4 peer as ::ffff:a.b.c.d. Compare the plain
    // IPv4 address.
    let peer = peer.to_canonical();
    with(|f| f.trusted.as_ref().is_none_or(|list| list.contains(&peer))).unwrap_or(true)
}

/// The address of the client: the last address of `header` (the front adds it at the end)
/// when the connection comes from the front, else the address of the connection. A local
/// endpoint (`None`) is a front: the header gives the client.
#[must_use]
pub fn client_ip(peer: Option<IpAddr>, header: Option<&str>) -> String {
    let peer = peer.map(|ip| ip.to_canonical());
    if accepts(peer) {
        if let Some(ip) = header
            .and_then(|v| v.rsplit(',').next())
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
        {
            return ip.to_canonical().to_string();
        }
    }
    peer.map_or_else(
        || std::net::Ipv6Addr::LOCALHOST.to_string(),
        |ip| ip.to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_front_and_the_names_are_the_administrator_s() {
        let mut s = Settings::default();
        s.info.relay_url = Some("wss://relay002.example.org/".into());
        s.info.relay_aliases = Some(vec!["wss://relay2.example.net".into()]);
        s.network.trusted_proxy = Some("192.0.2.10, [2001:db8::10]".into());
        set(&s).unwrap();
        assert!(is_ours("wss://relay002.example.org"));
        assert!(is_ours("wss://RELAY2.example.net/"));
        assert!(!is_ours("wss://other.example.org/"));
        assert_eq!(
            url_for_host(Some("relay2.example.net:443")).as_deref(),
            Some("wss://relay2.example.net")
        );
        assert_eq!(
            url_for_host(Some("127.0.0.1:8080")).as_deref(),
            Some("wss://relay002.example.org/")
        );
        let front: IpAddr = "2001:db8::10".parse().unwrap();
        let other: IpAddr = "192.0.2.99".parse().unwrap();
        let h = Some("203.0.113.9, 198.51.100.7");
        assert!(accepts(Some(front)));
        assert!(!accepts(Some(other)));
        assert!(accepts(None));
        assert_eq!(client_ip(Some(front), h), "198.51.100.7");
        assert_eq!(client_ip(None, h), "198.51.100.7");
        assert_eq!(client_ip(None, None), "::1");
        assert_eq!(client_ip(Some(front), Some("not an ip")), "2001:db8::10");
        // An IPv4 proxy seen through a socket on [::] (::ffff:a.b.c.d) is still the proxy,
        // and an IPv4 client is given as a plain IPv4 address.
        let mapped: IpAddr = "::ffff:192.0.2.10".parse().unwrap();
        assert!(accepts(Some(mapped)));
        assert_eq!(client_ip(Some(mapped), h), "198.51.100.7");
        let mapped_other: IpAddr = "::ffff:192.0.2.99".parse().unwrap();
        assert!(!accepts(Some(mapped_other)));
        s.network.trusted_proxy = Some("proxy".into());
        assert!(check(&s).is_err());
        s.network.trusted_proxy = Some("*".into());
        set(&s).unwrap();
        assert!(accepts(Some(other)));
        assert_eq!(client_ip(Some(other), h), "198.51.100.7");
    }
}
