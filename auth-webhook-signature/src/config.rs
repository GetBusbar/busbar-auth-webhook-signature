// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `twilio` origin, read once when an instance is built, never per request, so this module is
//! deliberately outside the request-path marker.

/// A `twilio` origin's parts.
pub(crate) struct Origin<'a> {
    scheme: &'a str,
    /// The origin through its host: the scheme, any userinfo, and the host.
    to_host: &'a str,
    /// The port it states.
    port: Option<&'a str>,
}

/// `origin` read as `scheme://authority` with nothing after the authority; `None` = not one. The
/// authority is never normalized: it is signed as written. Its host ends at its closing `]`, or at
/// its only `:`, and an explicit port is digits.
pub(crate) fn parts(origin: &str) -> Option<Origin<'_>> {
    let (scheme, authority) = origin.split_once("://")?;
    // RFC 3986 scheme: a letter, then letters, digits, `+`, `-` or `.`.
    let scheme_is_valid = scheme
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    let authority_is_valid = !authority.contains(['/', '?', '#'])
        && !authority
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control());
    if !(scheme_is_valid && authority_is_valid) {
        return None;
    }
    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((userinfo, host_port)) => (Some(userinfo), host_port),
        None => (None, authority),
    };
    if userinfo.is_some_and(|u| u.contains(['[', ']'])) {
        return None;
    }
    let host_len = match host_port.strip_prefix('[') {
        Some(bracketed) => {
            let end = bracketed.find(']').filter(|inside| *inside > 0)?;
            if bracketed[..end].contains('[') {
                return None;
            }
            end + 2
        }
        None => {
            if host_port.contains(['[', ']']) {
                return None;
            }
            host_port.find(':').unwrap_or(host_port.len())
        }
    };
    let after_host = &host_port[host_len..];
    let port = match after_host.strip_prefix(':') {
        Some(port) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => Some(port),
        None if after_host.is_empty() => None,
        _ => return None,
    };
    (host_len > 0).then_some(Origin {
        scheme,
        to_host: &origin[..origin.len() - after_host.len()],
        port,
    })
}

impl Origin<'_> {
    /// The origin with its scheme's default port added when it states none, or removed when it
    /// states that default: the other form of the URL Twilio's reference validators accept. The
    /// defaults are `https`/`wss` 443 and `http`/`ws` 80. `None` = no toggle applies: the scheme
    /// has no known default port, or the origin states another port.
    pub(crate) fn default_port_toggled(&self) -> Option<String> {
        let is = |scheme: &str| self.scheme.eq_ignore_ascii_case(scheme);
        let default = if is("https") || is("wss") {
            "443"
        } else if is("http") || is("ws") {
            "80"
        } else {
            return None;
        };
        match self.port {
            None => Some(format!("{}:{default}", self.to_host)),
            Some(port) if port == default => Some(self.to_host.to_owned()),
            Some(_) => None,
        }
    }
}
