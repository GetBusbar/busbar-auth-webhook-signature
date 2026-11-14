// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Boot-time derivations from the settings: run once when an instance is built, never per request,
//! so this module is deliberately outside the request-path marker.

/// `origin` (`scheme://authority`) with its scheme's default port added when it has none, or
/// removed when it is that default: the other form of the URL Twilio's reference validators accept.
/// The defaults are `https`/`wss` 443 and `http`/`ws` 80. `None` = no toggle applies: the scheme
/// has no known default port, or the origin carries an explicit non-default port.
#[must_use]
pub(crate) fn origin_with_default_port_toggled(origin: &str) -> Option<String> {
    let (scheme, authority) = origin.split_once("://")?;
    let default = match scheme.to_ascii_lowercase().as_str() {
        "https" | "wss" => "443",
        "http" | "ws" => "80",
        _ => return None,
    };

    let host_at = authority.rfind('@').map_or(0, |at| at + 1);
    let host = &authority[host_at..];
    match host.rfind(':') {
        Some(colon)
            if !host[colon + 1..].is_empty()
                && host[colon + 1..].bytes().all(|b| b.is_ascii_digit()) =>
        {
            (&host[colon + 1..] == default)
                .then(|| format!("{scheme}://{}{}", &authority[..host_at], &host[..colon]))
        }
        _ => Some(format!("{origin}:{default}")),
    }
}
