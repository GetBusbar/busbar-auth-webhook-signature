// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Boot-time Twilio origin parsing and port toggling.

pub(crate) struct Origin<'a> {
    scheme: &'a str,
    to_host: &'a str,
    port: Option<&'a str>,
}

/// Parse `scheme://authority` without normalizing, because Twilio signs the authority verbatim.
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
    /// The other spelling Twilio may sign: without the explicit port, whatever it is, or, when there is none,
    /// with the scheme's default port (`:443` for `https`/`wss`, `:80` for `http`/`ws`).
    pub(crate) fn port_toggled(&self) -> Option<String> {
        if self.port.is_some() {
            return Some(self.to_host.to_owned());
        }
        let is = |scheme: &str| self.scheme.eq_ignore_ascii_case(scheme);
        let default = if is("https") || is("wss") {
            "443"
        } else if is("http") || is("ws") {
            "80"
        } else {
            return None;
        };
        Some(format!("{}:{default}", self.to_host))
    }
}
