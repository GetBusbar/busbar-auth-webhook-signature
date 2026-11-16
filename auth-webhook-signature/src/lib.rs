// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! # busbar-auth-webhook-signature — an inbound request signed by its sender, one auth-kind plugin (MIN-3)
//!
//! [`WebhookSignature`] implements the SDK's `Auth` kind trait (`verify` only: pure compute, no Need) and
//! `Open`. A Twilio GET or HEAD signs the URL alone. Verified Standard Webhooks replay keys use
//! `standard-webhooks/<webhook-timestamp>/<webhook-id>` for UTF-8 ids and
//! `standard-webhooks-raw/<webhook-timestamp>/<lower-case hex>` for ids that are not UTF-8; a key over the
//! 256 bytes the kernel's replay claim takes is the digest form
//! `standard-webhooks-sha256/<webhook-timestamp>/<hex SHA-256 of the id>`.
//!
//! ## What the plugin declares
//!
//! `D_CRED_HEADER` `x-twilio-signature` and `webhook-signature` (core strips them upstream whatever the
//! verdict, and routes a request whose route names `x-twilio-signature` to the instances whose image
//! declares it), `FB_NEEDS_BODY` (both signatures cover the body), `D_SECRET_PATH` `/signing_secret`, and
//! the settings schema. An instance answers `NOT_MINE` when its variant's header is absent, so a
//! `twilio` and a `standard-webhooks` instance in one chain are not ambiguous. A verified
//! `standard-webhooks` request additionally answers `STRIP` for `webhook-id` and `webhook-timestamp`, the
//! two lines of its signature core does not strip by declaration.
//!
//! ## `open` is the migration
//!
//! The signing secret is the settings' `signing_secret`: a secret reference core bound to
//! `{"$secret": n}`, resolved by `need::secret` in `open`. A 1.5 bag held it as a literal string; `open`
//! reads that literal, serves, and answers through `Open::settled` the same bag plus `CORE_CFG(LIFT)` for
//! `/signing_secret`, so core writes the literal to a private secret file and replaces the slot with a
//! reference. A reload is a new `open`: a rotated secret is a new instance, the old one serving until
//! the swap.
//!
//! The MACs and digests are the host's (`HostExt`); the crate holds no `unsafe`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod signature;

mod config;

use busbar_plugin_abi::auth::{self, AuthReq};
use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::host::{level, Host, HostExt};
use busbar_plugin_abi::need::{need, ChainBytes, SecretHandle};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{core_cfg, settled, tag, Full, Out, Writer};
use busbar_plugin_abi::types::Pair;
use busbar_plugin_abi::Auth;
use serde::Deserialize;
use zeroize::Zeroizing;

#[cfg(test)]
#[path = "settings_schema_tests.rs"]
mod settings_schema_tests;

#[cfg(test)]
#[path = "tests/settings_tests.rs"]
mod settings_tests;

#[cfg(test)]
#[path = "tests/replay_key_tests.rs"]
mod replay_key_tests;

/// The header a `twilio` signature is presented in (matched ASCII case-insensitively).
pub(crate) const TWILIO_SIGNATURE_HEADER: &str = "x-twilio-signature";
/// The Standard Webhooks message id header.
pub(crate) const WEBHOOK_ID_HEADER: &str = "webhook-id";
/// The Standard Webhooks timestamp header (seconds since the epoch).
pub(crate) const WEBHOOK_TIMESTAMP_HEADER: &str = "webhook-timestamp";
/// The Standard Webhooks signature-list header.
pub(crate) const WEBHOOK_SIGNATURE_HEADER: &str = "webhook-signature";

/// The Standard Webhooks default tolerance, either direction: five minutes.
pub(crate) const DEFAULT_TOLERANCE_SECS: u64 = 300;

/// The most bytes a replay claim key may have (IF §8.3 `ReplayRec`).
pub(crate) const MAX_REPLAY_KEY: usize = 256;

/// The settings position that holds the signing secret (`D_SECRET_PATH`, JSON Pointer).
pub(crate) const SECRET_PATH: &str = "/signing_secret";

/// JSON Schema for the settings document, embedded in the describe answer. It covers every shape
/// `check` accepts: the bound reference (`{"$secret": n}`) and the 1.5 literal string.
const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

/// Which sender's algorithm a configured instance checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Variant {
    /// Twilio: HMAC-SHA1 over the full URL plus the sorted POST form parameters, base64, in
    /// `X-Twilio-Signature`.
    Twilio,
    /// Standard Webhooks: HMAC-SHA256 over `id.timestamp.body`, in `webhook-signature`.
    StandardWebhooks,
}

impl Variant {
    fn name(self) -> &'static str {
        match self {
            Variant::Twilio => "twilio",
            Variant::StandardWebhooks => "standard-webhooks",
        }
    }

    /// The lines a verified request of this variant has stripped beyond those the image declares
    /// `D_CRED_HEADER`: a const list, no per-request allocation.
    fn extra_strips(self) -> &'static [&'static str] {
        match self {
            Variant::Twilio => &[],
            Variant::StandardWebhooks => &[WEBHOOK_ID_HEADER, WEBHOOK_TIMESTAMP_HEADER],
        }
    }
}

/// A reference core bound at the secret position: `{"$secret": n}` (IF §12.7).
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bound {
    #[serde(rename = "$secret")]
    handle: u32,
}

/// The signing secret as the settings hold it.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub(crate) enum SigningSecret {
    /// A bound reference, resolved by a `SECRET` Need.
    Reference(Bound),
    /// A 1.5 literal, read as it stands and lifted by core (`CORE_CFG(LIFT)`).
    Literal(String),
}

impl std::fmt::Debug for SigningSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the literal.
        match self {
            SigningSecret::Reference(_) => f.write_str("SigningSecret::Reference"),
            SigningSecret::Literal(_) => f.write_str("SigningSecret::Literal"),
        }
    }
}

/// The settings document, one JSON object.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    /// The sender's algorithm.
    pub variant: Variant,
    /// `twilio` only, and required there: the scheme and authority the SENDER requested — exactly
    /// as configured at the sender (for a Twilio Media Stream, the scheme and host of the
    /// `<Stream url>`, e.g. `wss://edge.example.com`). The signed URL is this, then the received
    /// path and query, byte for byte. A signature over the same URL with the scheme's default port
    /// added or removed (`:443` for `https`/`wss`, `:80` for `http`/`ws`) also verifies, as Twilio's
    /// reference validators accept. Configuration rather than read off the request, because the
    /// sender signs the URL it was given, not whatever authority a front proxy forwards.
    #[serde(default)]
    pub origin: Option<String>,
    /// `standard-webhooks` only: the allowed distance, in seconds, between `webhook-timestamp` and
    /// now, either direction. Default [`DEFAULT_TOLERANCE_SECS`].
    #[serde(default)]
    pub tolerance_secs: Option<u64>,
    /// The identity a verified request is attributed to. Default `webhook-signature:<variant>`.
    #[serde(default)]
    pub subject: Option<String>,
    /// The shared signing secret (for `twilio`, the account's auth token; for `standard-webhooks`, the
    /// `whsec_` secret).
    pub signing_secret: SigningSecret,
}

/// The settings that stay with an instance: everything but the signing secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Config {
    pub variant: Variant,
    pub origin: Option<String>,
    pub tolerance_secs: Option<u64>,
    /// The identity's subject ([`Settings::subject`]), resolved once.
    pub subject: String,
}

impl Settings {
    /// Parse and check a settings document.
    pub fn parse(settings: &[u8]) -> Result<Self, &'static str> {
        // A derived struct also decodes from a JSON array, positionally; the document is an object.
        if !is_json_object(settings) {
            return Err(
                match serde_json::from_slice::<serde::de::IgnoredAny>(settings) {
                    Ok(_) => "settings: must be a JSON object",
                    Err(e) => decode_refusal(&e),
                },
            );
        }
        let s: Settings = serde_json::from_slice(settings).map_err(|e| decode_refusal(&e))?;
        match s.variant {
            Variant::Twilio => {
                let Some(origin) = &s.origin else {
                    return Err("settings.origin: required for `twilio`");
                };
                if !origin_is_scheme_and_authority(origin) {
                    return Err(
                        "settings.origin: must be scheme://authority, with no path, query or fragment",
                    );
                }
                if s.tolerance_secs.is_some() {
                    return Err("settings.tolerance_secs: a `standard-webhooks` setting");
                }
            }
            Variant::StandardWebhooks => {
                if s.origin.is_some() {
                    return Err("settings.origin: a `twilio` setting");
                }
            }
        }
        if s.subject.as_deref() == Some("") {
            return Err("settings.subject: must not be empty");
        }
        match &s.signing_secret {
            SigningSecret::Reference(bound) if !(1..=65_535).contains(&bound.handle) => {
                return Err("settings.signing_secret: not a secret reference");
            }
            SigningSecret::Literal(text) if text.trim_ascii().is_empty() => {
                return Err("settings.signing_secret: must not be empty");
            }
            _ => {}
        }
        Ok(s)
    }

    /// The instance's settings and its signing secret, apart.
    fn split(self) -> (Config, SigningSecret) {
        let subject = self
            .subject
            .unwrap_or_else(|| format!("webhook-signature:{}", self.variant.name()));
        (
            Config {
                variant: self.variant,
                origin: self.origin,
                tolerance_secs: self.tolerance_secs,
                subject,
            },
            self.signing_secret,
        )
    }
}

/// A settings decode error as a refusal line. The decoder's text is read only to tell the cases
/// apart and is never returned: a data error quotes the offending value. An unknown key cannot be
/// named in a `&'static str`, so the line lists the keys.
fn decode_refusal(e: &serde_json::Error) -> &'static str {
    use serde_json::error::Category;
    match e.classify() {
        // serde_json reports a number beyond any representation as a syntax error.
        Category::Syntax if e.to_string().starts_with("number out of range") => {
            "settings: a number is out of range"
        }
        Category::Syntax | Category::Eof | Category::Io => "settings: not well-formed JSON",
        Category::Data => {
            let text = e.to_string();
            if text.starts_with("missing field `variant`") {
                "settings.variant: required, `twilio` or `standard-webhooks`"
            } else if text.starts_with("missing field `signing_secret`") {
                "settings.signing_secret: required"
            } else if text.starts_with("unknown variant") {
                "settings.variant: must be `twilio` or `standard-webhooks`"
            } else if text.starts_with("duplicate field") {
                "settings: a key is set twice"
            } else if text.starts_with("invalid value: integer") {
                "settings.tolerance_secs: out of range, a count of seconds from 0"
            } else if text.starts_with("unknown field") {
                "settings: an unknown key is set; the keys are `variant`, `origin`, `tolerance_secs`, `subject` and `signing_secret`"
            } else if text.starts_with("data did not match any variant") {
                "settings.signing_secret: must be a secret reference or a string"
            } else {
                "settings: a value has the wrong type"
            }
        }
    }
}

/// Whether the document's first token (after JSON whitespace) opens an object.
fn is_json_object(settings: &[u8]) -> bool {
    settings
        .iter()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        == Some(&b'{')
}

/// `scheme://authority`, nothing after the authority.
fn origin_is_scheme_and_authority(origin: &str) -> bool {
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false;
    };
    !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        && !authority.is_empty()
        && !authority.contains(['/', '?', '#'])
        && !authority
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        && authority_has_valid_port(authority)
}

/// Check an explicit port without normalizing the authority used in the signature.
fn authority_has_valid_port(authority: &str) -> bool {
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let valid_port = |port: &str| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let Some((host, suffix)) = bracketed.split_once(']') else {
            return false;
        };
        !host.is_empty() && (suffix.is_empty() || suffix.strip_prefix(':').is_some_and(valid_port))
    } else {
        match host_port.split_once(':') {
            Some((host, port)) => !host.is_empty() && valid_port(port),
            None => !host_port.is_empty(),
        }
    }
}

/// The refusal of settings or a signing secret that is not this plugin's, as `R_CONFIG` text naming
/// the field. It never echoes a value.
pub(crate) fn config_refusal(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

/// The signing key an instance judges with, from the secret as resolved: the trimmed token for
/// `twilio`, the decoded base64 key for `standard-webhooks`.
///
/// # Errors
/// The secret is empty, not UTF-8, or (for `standard-webhooks`) not base64.
pub(crate) fn signing_key(
    variant: Variant,
    secret: &[u8],
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let secret = secret.trim_ascii();
    if secret.is_empty() {
        return Err("settings.signing_secret: the secret is not set");
    }
    if std::str::from_utf8(secret).is_err() {
        return Err("settings.signing_secret: the secret is not UTF-8");
    }
    match variant {
        Variant::Twilio => Ok(Zeroizing::new(secret.to_vec())),
        Variant::StandardWebhooks => signature::standard_webhooks_key(secret).ok_or(
            "settings.signing_secret: the secret is not a standard-webhooks secret (base64, optionally `whsec_`-prefixed)",
        ),
    }
}

/// One request, as much of it as a signature reads.
#[derive(Clone, Copy)]
pub(crate) struct Request<'a> {
    /// The method.
    pub method: &'a [u8],
    /// The path, raw as received.
    pub path: &'a [u8],
    /// The query without `?`, raw as received; `None` = none.
    pub query: Option<&'a [u8]>,
    /// The body (the host lends it: the image declares `FB_NEEDS_BODY`).
    pub body: &'a [u8],
    /// Wall-clock seconds, read once by the host for this call.
    pub now: u64,
    /// The header lines.
    pub headers: &'a [Pair<'a>],
}

impl<'a> Request<'a> {
    /// The first line named `name` (ASCII case-insensitive), as presented; `None` = absent.
    fn get(&self, name: &str) -> Option<&'a [u8]> {
        self.headers
            .iter()
            .find(|line| line.name.get().eq_ignore_ascii_case(name))
            .map(|line| line.value.get())
    }
}

/// A replay claim a verified Standard Webhooks attempt asks the kernel for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Replay {
    /// The claim key (at most [`MAX_REPLAY_KEY`] bytes).
    pub key: String,
    /// How long, in seconds, a replay of this attempt must be refused.
    pub ttl_secs: u64,
}

/// What judging one request came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Judged {
    /// No signature of this instance's variant is presented: not this plugin's.
    NotMine,
    /// The sender is identified; a Standard Webhooks attempt carries its replay claim.
    Identity(Option<Replay>),
    /// A signature was presented and is refused, with its short, secret-free reason word.
    Reject(&'static str),
}

/// The plugin: one configured instance, its settings and its signing key.
///
/// Immutable: a reload is a new `open`, the old instance serving until the swap. `Debug` is written
/// by hand and never prints the key.
pub(crate) struct WebhookSignature {
    config: Config,
    /// The signing key (the trimmed token, or the decoded Standard Webhooks key), wiped on drop.
    key: Zeroizing<Vec<u8>>,
    /// `twilio` only: the configured origin with its scheme's default port added (if absent) or
    /// removed (if present), the other URL form Twilio's reference validators accept.
    alt_origin: Option<String>,
    /// The bag as `open` read it, when its secret was a 1.5 literal: what `settled` hands back with
    /// the LIFT. Wiped on drop (it holds the literal).
    literal_bag: Option<Zeroizing<Vec<u8>>>,
}

impl std::fmt::Debug for WebhookSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookSignature")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl WebhookSignature {
    fn new(
        config: Config,
        key: Zeroizing<Vec<u8>>,
        literal_bag: Option<Zeroizing<Vec<u8>>>,
    ) -> Self {
        let alt_origin = config
            .origin
            .as_deref()
            .and_then(config::origin_with_default_port_toggled);
        WebhookSignature {
            config,
            key,
            alt_origin,
            literal_bag,
        }
    }

    /// Judge one request. `Err` is the host's crypto failing, never a verdict.
    pub(crate) fn judge(&self, h: &Host, r: &Request<'_>) -> Result<Judged, Fail> {
        match self.config.variant {
            Variant::Twilio => {
                let Some(presented) = r.get(TWILIO_SIGNATURE_HEADER) else {
                    return Ok(Judged::NotMine);
                };
                self.twilio_judged(h, r, presented)
            }
            Variant::StandardWebhooks => {
                let (id, ts, sig) = (
                    r.get(WEBHOOK_ID_HEADER),
                    r.get(WEBHOOK_TIMESTAMP_HEADER),
                    r.get(WEBHOOK_SIGNATURE_HEADER),
                );
                match (id, ts, sig) {
                    (None, None, None) => Ok(Judged::NotMine),
                    (Some(id), Some(ts), Some(sig)) => self.standard_webhooks(h, r, id, ts, sig),
                    _ => Ok(Judged::Reject("partial-headers")),
                }
            }
        }
    }

    /// Standard Webhooks: the signature over `id.timestamp.body` within the tolerance. A verified
    /// attempt asks the kernel to admit its (`webhook-timestamp`, `webhook-id`) pair ONCE for the
    /// rest of the window in which that timestamp is acceptable (`timestamp + tolerance - now`, plus
    /// a second), so a byte-identical replay inside the window is refused, and one after it is stale
    /// anyway. The key is the pair, not the id alone: a sender's retry keeps the id but carries a new
    /// timestamp and signature (Standard Webhooks spec), so it is a new attempt and is admitted. The
    /// timestamp is the parsed decimal value and leads the key: digits only, so the first `/` after
    /// it ends it, and no id can make two attempts one key.
    fn standard_webhooks(
        &self,
        h: &Host,
        r: &Request<'_>,
        id: &[u8],
        ts: &[u8],
        sig: &[u8],
    ) -> Result<Judged, Fail> {
        let tolerance = self.config.tolerance_secs.unwrap_or(DEFAULT_TOLERANCE_SECS);
        let message = signature::Message {
            id,
            timestamp: ts,
            body: r.body,
            signatures: sig,
        };
        let ts = match signature::standard_webhooks_verify(h, &self.key, &message, r.now, tolerance)
        {
            Ok(ts) => ts,
            Err(signature::StandardWebhooksRefusal::BadTimestamp) => {
                return Ok(Judged::Reject("bad-timestamp"));
            }
            Err(signature::StandardWebhooksRefusal::Stale) => return Ok(Judged::Reject("stale")),
            Err(signature::StandardWebhooksRefusal::BadSignature) => {
                return Ok(Judged::Reject("bad-signature"));
            }
            Err(signature::StandardWebhooksRefusal::Crypto(e)) => return Err(e.into()),
        };
        let ttl_secs = ts
            .saturating_add(tolerance)
            .saturating_sub(r.now)
            .saturating_add(1)
            .clamp(1, 86_400);
        let mut key = replay_key(ts, id);
        if key.len() > MAX_REPLAY_KEY {
            let digest = h.digest(busbar_plugin_abi::host::Hash::Sha256, id)?;
            key = digest_replay_key(ts, digest.as_slice());
        }
        Ok(Judged::Identity(Some(Replay { key, ttl_secs })))
    }

    /// Twilio: a GET or HEAD signs the URL; a POST whose URL carries `bodySHA256` signs the URL and binds
    /// the body by that digest; any other POST signs the URL plus its form parameters, at most
    /// [`signature::MAX_FORM_PAIRS`] of them.
    fn twilio_judged(&self, h: &Host, r: &Request<'_>, presented: &[u8]) -> Result<Judged, Fail> {
        const MISMATCH: &str = "twilio-mismatch";
        let origin = self.config.origin.as_deref().unwrap_or_default();
        let url = signature::Url {
            origin: origin.as_bytes(),
            path: r.path,
            query: r.query,
        };
        let alt_origin = self.alt_origin.as_deref().map(str::as_bytes);
        let verified = |form: Option<&[u8]>| -> Result<Judged, Fail> {
            Ok(
                match signature::twilio_verify(h, &self.key, &url, alt_origin, form, presented)? {
                    signature::Judged::Match => Judged::Identity(None),
                    signature::Judged::NoMatch => Judged::Reject(MISMATCH),
                    signature::Judged::Form(signature::FormRefusal::Malformed) => {
                        Judged::Reject("bad-form-body")
                    }
                    signature::Judged::Form(signature::FormRefusal::TooManyPairs) => {
                        Judged::Reject("too-many-form-pairs")
                    }
                },
            )
        };
        if r.method.eq_ignore_ascii_case(b"GET") || r.method.eq_ignore_ascii_case(b"HEAD") {
            if !r.body.is_empty() {
                return Ok(Judged::Reject("get-with-body"));
            }
            return verified(None);
        }
        match r
            .query
            .and_then(|q| signature::query_param(q, b"bodySHA256"))
        {
            Some(digest) => {
                if signature::body_sha256_matches(h, r.body, digest)? {
                    verified(None)
                } else {
                    Ok(Judged::Reject("body-digest-mismatch"))
                }
            }
            None => verified(Some(r.body)),
        }
    }

    /// Refusal context uses only the public configured identity, escaped as text, and the static
    /// variant. Neither the presented signature nor the signing key is logged.
    fn log_reject(&self, h: &Host, reason: &str) {
        h.log(
            level::INFO,
            &format!(
                "webhook-signature: request rejected variant={} subject={:?} reason={reason}",
                self.config.variant.name(),
                self.config.subject
            ),
        );
    }
}

/// The replay key of a verified Standard Webhooks attempt: `standard-webhooks/<ts>/<id>` for a UTF-8
/// id, else `standard-webhooks-raw/<ts>/<lower-case hex of the id>`, built in one allocation of
/// exactly its length.
pub(crate) fn replay_key(ts: u64, id: &[u8]) -> String {
    use std::fmt::Write as _;
    const UTF8: &str = "standard-webhooks/";
    const RAW: &str = "standard-webhooks-raw/";
    let digits = ts.checked_ilog10().map_or(1, |d| d as usize + 1);
    match std::str::from_utf8(id) {
        Ok(id) => {
            let mut key = String::with_capacity(UTF8.len() + digits + 1 + id.len());
            key.push_str(UTF8);
            let _ = write!(key, "{ts}");
            key.push('/');
            key.push_str(id);
            key
        }
        Err(_) => {
            let mut key = String::with_capacity(RAW.len() + digits + 1 + 2 * id.len());
            key.push_str(RAW);
            let _ = write!(key, "{ts}");
            key.push('/');
            push_hex(&mut key, id);
            key
        }
    }
}

/// The replay key of an attempt whose id would make [`replay_key`] longer than [`MAX_REPLAY_KEY`]:
/// `standard-webhooks-sha256/<ts>/<lower-case hex of the id's SHA-256>`.
pub(crate) fn digest_replay_key(ts: u64, digest: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut key = String::with_capacity(25 + 20 + 1 + 2 * digest.len());
    key.push_str("standard-webhooks-sha256/");
    let _ = write!(key, "{ts}");
    key.push('/');
    push_hex(&mut key, digest);
    key
}

/// Append `bytes` to `key` as lower-case hex.
fn push_hex(key: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in bytes {
        key.push(char::from(HEX[usize::from(b >> 4)]));
        key.push(char::from(HEX[usize::from(b & 0xf)]));
    }
}

impl Open for WebhookSignature {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let (settings, bag) = config.with(|bytes| {
            let settings = Settings::parse(bytes).map_err(config_refusal)?;
            let bag = matches!(settings.signing_secret, SigningSecret::Literal(_))
                .then(|| Zeroizing::new(bytes.to_vec()));
            Ok::<_, Fail>((settings, bag))
        })?;
        let (config, secret) = settings.split();
        let key = match secret {
            SigningSecret::Reference(bound) => {
                let secret = need::secret(SecretHandle(bound.handle)).await?;
                signing_key(config.variant, &secret[..]).map_err(config_refusal)?
            }
            SigningSecret::Literal(text) => {
                let text = Zeroizing::new(text.into_bytes());
                h.log(
                    level::INFO,
                    "webhook-signature: a literal signing_secret was read; core lifts it into a secret file",
                );
                signing_key(config.variant, &text[..]).map_err(config_refusal)?
            }
        };
        Ok(WebhookSignature::new(config, key, bag))
    }

    /// The bag as read plus `CORE_CFG(LIFT)` for the signing secret, when it was a 1.5 literal; nothing
    /// when it already was a reference (the bag was canonical).
    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        match &self.literal_bag {
            Some(bag) => {
                settled::config(w, &bag[..])?;
                let pointer = format!("\"{SECRET_PATH}\"");
                settled::core_cfg(w, core_cfg::LIFT, "", pointer.as_bytes())
            }
            None => Ok(()),
        }
    }

    /// DRY_RUN: every settings shape `open` takes. A literal secret is checked as `open` will use it; a
    /// reference is resolved only by `open`. No endpoint is opened or fetched.
    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let settings = Settings::parse(config).map_err(config_refusal)?;
        if let SigningSecret::Literal(text) = &settings.signing_secret {
            signing_key(settings.variant, text.as_bytes()).map_err(config_refusal)?;
        }
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(auth::M_VERIFY)
            .facts(auth::FB_NEEDS_BODY)
            .schema(SETTINGS_SCHEMA)
            .secret_path(SECRET_PATH)
            .item_text(auth::tag::D_CRED_HEADER, TWILIO_SIGNATURE_HEADER)
            .item_text(auth::tag::D_CRED_HEADER, WEBHOOK_SIGNATURE_HEADER);
    }
}

impl Auth for WebhookSignature {
    /// Pure compute over the request: the signature of this instance's variant, or `NOT_MINE` when its
    /// header is absent. A Standard Webhooks identity carries its replay claim and strips its own two
    /// other lines; core never verdict-caches an `FB_NEEDS_BODY` instance, and the answer says so.
    fn verify(&self, h: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
        let query = req.query.get();
        let request = Request {
            method: req.method.get().as_bytes(),
            path: req.path.get().as_bytes(),
            query: (!query.is_empty()).then_some(query.as_bytes()),
            body: req.body.get(),
            now: req.now_s,
            headers: req.headers.get(),
        };
        match self.judge(h, &request)? {
            Judged::NotMine => Err(Fail::refused(auth::NOT_MINE)),
            Judged::Reject(reason) => {
                self.log_reject(h, reason);
                Err(Fail::refused(auth::BAD_CREDENTIAL))
            }
            Judged::Identity(replay) => {
                out.put_text(tag::ID_SUBJECT, &self.config.subject)?;
                for line in self.config.variant.extra_strips() {
                    out.put_text(auth::tag::STRIP, line)?;
                }
                out.put_fact(auth::F_CACHE_S, 0)?;
                if let Some(replay) = replay {
                    out.put_pod_tail(
                        auth::tag::REPLAY,
                        &auth::ReplayRec {
                            ttl_s: replay.ttl_secs,
                        },
                        replay.key.as_bytes(),
                    )?;
                }
                Ok(())
            }
        }
    }
}

busbar_plugin_abi::plugin!(Auth, WebhookSignature, former_names: "webhook-signature");
