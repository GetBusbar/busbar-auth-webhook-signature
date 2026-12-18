// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! # busbar-auth-webhook-signature — an inbound request signed by its sender, one auth-kind plugin (MIN-3)
//!
//! [`WebhookSignature`] implements the SDK's `Auth` kind trait (`verify` only: pure compute, no Need) and
//! `Open`. A Twilio GET or HEAD signs the URL alone. A verified Twilio request's replay key is
//! `twilio-sha256/<hex SHA-256 of the signed message>`, held for the longest claim core keeps (a
//! Twilio signature has no nonce or timestamp). Verified Standard Webhooks replay keys use
//! `standard-webhooks/<webhook-timestamp>/<webhook-id>` for UTF-8 ids and
//! `standard-webhooks-raw/<webhook-timestamp>/<lower-case hex>` for ids that are not UTF-8; a key over the
//! 256 bytes the kernel's replay claim takes is the digest form
//! `standard-webhooks-sha256/<webhook-timestamp>/<hex SHA-256 of the id>`.
//!
//! ## What the plugin declares
//!
//! `D_CARRIER` `x-twilio-signature` and `webhook-signature` (the headers its credential rides in),
//! `FB_NEEDS_BODY` (both signatures cover the body), `D_BODY_MAX` (the most body bytes a signature
//! covers, one MiB), `D_SECRET_PATH` `/signing_secret`, and
//! the settings schema. A `twilio` instance answers `NOT_MINE` when `x-twilio-signature` is absent.
//! A `standard-webhooks` instance answers `NOT_MINE` only when `webhook-id`, `webhook-timestamp`
//! and `webhook-signature` are all absent. A partial set returns `BAD_CREDENTIAL` (`partial-headers`).
//! A verified `standard-webhooks` request additionally answers `STRIP` for `webhook-id` and
//! `webhook-timestamp`, the two lines of its signature core does not strip by declaration.
//!
//! ## The signing secret is a reference
//!
//! A stamped 1.6.0 config requires a `signing_secret` reference. Core binds it to `{"$secret": n}`
//! and `open` resolves it with `need::secret`. The 1.6.0 loader refuses unstamped files before any
//! plugin opens. Use `busbar-migrate` to convert older 1.x configs.
//!
//! When a conversion host supplies a valid literal, the plugin uses it and returns the settings
//! with `CORE_CFG(LIFT)` so core can move the secret to a file and replace it with a reference
//! (IF §47). Invalid literals are refused. A reload opens a new instance holding only the new key,
//! so the old secret stops verifying at the swap.
//!
//! The MACs and digests are the host's (`HostExt`); the crate holds no `unsafe`.
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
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
mod door;

mod cold;
mod config;
mod settings_json;

use std::sync::{Mutex, PoisonError};

use busbar_plugin_sdk::host::{level, HostExt};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::auth::DescribeAuth;
use busbar_plugin_sdk::typed::{
    refused, CoreSection, Ctx, Describe, Endpoints, Fail, Full, Plugin, SecretHandle, Settled,
};

#[cfg(test)]
#[path = "tests/schema_tests.rs"]
mod schema_tests;

#[cfg(test)]
#[path = "tests/settings_tests.rs"]
mod settings_tests;

#[cfg(test)]
#[path = "tests/replay_key_tests.rs"]
mod replay_key_tests;

#[cfg(test)]
#[path = "tests/refusal_tests.rs"]
mod refusal_tests;

#[cfg(test)]
#[path = "tests/scratch_tests.rs"]
mod scratch_tests;

/// The header a `twilio` signature is presented in (matched ASCII case-insensitively).
const TWILIO_SIGNATURE_HEADER: &str = "x-twilio-signature";
/// The Standard Webhooks message id header.
const WEBHOOK_ID_HEADER: &str = "webhook-id";
/// The Standard Webhooks timestamp header (seconds since the epoch).
const WEBHOOK_TIMESTAMP_HEADER: &str = "webhook-timestamp";
/// The Standard Webhooks signature-list header.
const WEBHOOK_SIGNATURE_HEADER: &str = "webhook-signature";
const TWILIO_VARIANT: &str = "twilio";
const STANDARD_WEBHOOKS_VARIANT: &str = "standard-webhooks";
/// The Standard Webhooks default tolerance, either direction: five minutes.
pub(crate) const DEFAULT_TOLERANCE_SECS: u64 = 300;

/// The most body bytes a signature of this image covers: its `D_BODY_MAX` (auth 4.0). Both variants
/// sign the body itself, so core must read it before `verify`; this is how much it reads. A longer
/// body is refused by core before any `verify`, and by [`WebhookSignature::judge`] if a host hands
/// one over anyway. One MiB: a webhook is an event notice, and no sender this image verifies sends
/// one near it.
pub(crate) const MAX_SIGNED_BODY: u64 = 1_048_576;

/// The most bytes a replay claim key may have (IF §8.3 `ReplayRec`).
pub(crate) const MAX_REPLAY_KEY: usize = 256;

/// The longest a replay claim is held, in seconds: the top of the `ReplayRec` ttl clamp core applies
/// (IF §8.3, `1..=86_400`).
pub(crate) const MAX_REPLAY_TTL_S: u64 = 86_400;

/// A timestamp first accepted `tolerance` seconds in the future needs a claim of `2 * tolerance + 1`
/// seconds to cover the entire inclusive window.
const MAX_TOLERANCE_SECS: u64 = (MAX_REPLAY_TTL_S - 1) / 2;

/// The settings position that holds the signing secret (`D_SECRET_PATH`, JSON Pointer).
const SECRET_PATH: &str = "/signing_secret";
/// [`SECRET_PATH`] as the JSON string `CORE_CFG(LIFT)` names it with.
const LIFT_POINTER: &[u8] = b"\"/signing_secret\"";

/// JSON Schema for the settings document, embedded in the describe answer. It covers the current
/// shape, with the signing secret a bound reference (`{"$secret": n}`).
const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

/// Which sender's algorithm a configured instance checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Variant {
    /// Twilio: HMAC-SHA1 over the full URL plus the sorted POST form parameters, base64, in
    /// `X-Twilio-Signature`.
    Twilio,
    /// Standard Webhooks: HMAC-SHA256 over `id.timestamp.body`, in `webhook-signature`.
    StandardWebhooks,
}

impl Variant {
    /// The variant a settings `variant` names, if it names one.
    fn named(name: &str) -> Option<Self> {
        match name {
            TWILIO_VARIANT => Some(Variant::Twilio),
            STANDARD_WEBHOOKS_VARIANT => Some(Variant::StandardWebhooks),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Variant::Twilio => TWILIO_VARIANT,
            Variant::StandardWebhooks => STANDARD_WEBHOOKS_VARIANT,
        }
    }

    /// The subject of an instance whose settings state none.
    fn default_subject(self) -> String {
        format!("webhook-signature:{}", self.name())
    }
}

/// What stands at the settings' secret position.
pub(crate) enum Secret {
    /// The reference core bound there: the handle of `{"$secret": n}` (IF §12.7). It is read as any
    /// `u64`; one outside 1..=65535 is refused by [`Settings::parse`].
    Bound(u64),
    /// A 1.x literal. As the reader leaves it, the secret as written; as [`Settings::parse`]
    /// returns it, the signing key made from it.
    Literal(SecureVec),
}

/// The settings document, one JSON object.
pub(crate) struct Settings {
    /// The sender's algorithm.
    pub variant: Variant,
    /// The scheme and authority Twilio signs. Required for `twilio`. For a Twilio Media Stream, use
    /// the scheme and host of the `<Stream url>`, e.g. `wss://edge.example.com`. For HTTP and HTTPS
    /// Voice and SMS callbacks, omit any username and password. Omit the explicit port for HTTPS
    /// Voice, and retain any explicit port for SMS and HTTP Voice.
    ///
    /// The signed URL is this origin followed by the received path and query, byte for byte.
    /// Verification also accepts the same URL with its default port added or removed
    /// (`:443` for `https`/`wss`, `:80` for `http`/`ws`), as Twilio's reference validators do. A
    /// trailing slash changes the signed path. Configure the origin explicitly so verification uses
    /// Twilio's signing origin even when a front proxy forwards a different authority.
    pub origin: Option<String>,
    /// `standard-webhooks` only: the allowed distance, in seconds, between `webhook-timestamp` and
    /// now, either direction. Default [`DEFAULT_TOLERANCE_SECS`], capped at [`MAX_TOLERANCE_SECS`] on open.
    pub tolerance_secs: Option<u64>,
    /// The identity a verified request is attributed to. Default `webhook-signature:<variant>`.
    pub subject: Option<String>,
    /// The shared signing secret (for `twilio`, the account's auth token; for `standard-webhooks`, the
    /// `whsec_` secret).
    pub signing_secret: Secret,
}

impl std::fmt::Debug for Settings {
    /// Which members are set, never their text: the origin, subject and secret stay out of every
    /// formatted line.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("variant", &self.variant)
            .field("origin", &self.origin.is_some())
            .field("tolerance_secs", &self.tolerance_secs.is_some())
            .field("subject", &self.subject.is_some())
            .finish_non_exhaustive()
    }
}

impl Settings {
    /// Parse and check a settings document, the current shape or the older one (a literal secret).
    pub fn parse(settings: &[u8]) -> Result<Self, &'static str> {
        let mut s = settings_json::read(settings)?;
        match s.variant {
            Variant::Twilio => {
                let Some(origin) = &s.origin else {
                    return Err("settings.origin: required for `twilio`");
                };
                if config::parts(origin).is_none() {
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
        s.signing_secret = match s.signing_secret {
            Secret::Bound(handle) if (1..=u64::from(u16::MAX)).contains(&handle) => {
                Secret::Bound(handle)
            }
            Secret::Bound(_) => return Err("settings.signing_secret: not a secret reference"),
            Secret::Literal(literal) => Secret::Literal(signing_key(s.variant, &literal)?),
        };
        Ok(s)
    }
}

/// The refusal of settings or a signing secret that is not this plugin's, as `R_CONFIG` text naming
/// the field. It never echoes a value.
fn config_refusal(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

/// The signing key an instance judges with, from the secret as resolved or as an older bag wrote
/// it: the trimmed token for `twilio`, the decoded base64 key for `standard-webhooks`.
///
/// # Errors
/// The secret is empty, not UTF-8, or (for `standard-webhooks`) not base64.
pub(crate) fn signing_key(variant: Variant, secret: &[u8]) -> Result<SecureVec, &'static str> {
    let secret = secret.trim_ascii();
    if secret.is_empty() {
        return Err("settings.signing_secret: the secret is not set");
    }
    if std::str::from_utf8(secret).is_err() {
        return Err("settings.signing_secret: the secret is not UTF-8");
    }
    match variant {
        Variant::Twilio => Ok(SecureVec::from(secret)),
        Variant::StandardWebhooks => signature::standard_webhooks_key(secret).ok_or(
            "settings.signing_secret: the secret is not a standard-webhooks secret (base64, optionally `whsec_`-prefixed)",
        ),
    }
}

/// The plugin: one configured instance, its settings and its signing key.
///
/// Immutable: a reload is a new `open`, the old instance serving until the swap.
pub(crate) struct WebhookSignature {
    variant: Variant,
    /// `twilio`: the configured origin. Empty for `standard-webhooks`.
    origin: String,
    /// `twilio` only: the configured origin with its scheme's default port added (if absent) or
    /// removed (if present), the other URL form Twilio's reference validators accept.
    alt_origin: Option<String>,
    /// The effective `standard-webhooks` tolerance used for verification and replay retention.
    tolerance_secs: u64,
    /// The identity's subject, the default when the settings state none.
    subject: String,
    /// The signing key (the trimmed token, or the decoded Standard Webhooks key), wiped on drop.
    key: SecureVec,
    /// The custody handle of a bound signing secret, read by `opened`.
    handle: Option<u32>,
    /// The settings `open` was given, when they held a literal secret: answered once by `settled`
    /// (which takes them, so they are wiped as soon as core has them), never read otherwise.
    older: Mutex<Option<SecureVec>>,
}

#[cfg(test)]
impl WebhookSignature {
    /// A `twilio` verifier with a one-byte key and no other settings (the scratch guard's form).
    pub(crate) fn twilio_scratch_verifier() -> Self {
        Self {
            variant: Variant::Twilio,
            origin: String::new(),
            alt_origin: None,
            tolerance_secs: DEFAULT_TOLERANCE_SECS,
            subject: String::new(),
            key: SecureVec::from(&b"k"[..]),
            handle: None,
            older: Mutex::new(None),
        }
    }
}

impl Plugin for WebhookSignature {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    /// The settings, read; a literal secret makes the key here, a bound one is read by `opened` (host I/O).
    fn open(cx: Ctx<'static>, bag: &[u8]) -> Result<Self, Fail> {
        let settings = Settings::parse(bag).map_err(config_refusal)?;
        let older =
            matches!(settings.signing_secret, Secret::Literal(_)).then(|| SecureVec::from(bag));
        // Settings::parse admitted only a handle in 1..=65535.
        let handle = match &settings.signing_secret {
            Secret::Bound(handle) => Some(*handle as u32),
            Secret::Literal(_) => None,
        };
        let key = match settings.signing_secret {
            Secret::Literal(key) => key,
            Secret::Bound(_) => SecureVec::new(),
        };
        let h = cx.services();
        let origin = settings.origin.unwrap_or_default();
        let requested_tolerance = settings.tolerance_secs.unwrap_or(DEFAULT_TOLERANCE_SECS);
        let tolerance_secs = requested_tolerance.min(MAX_TOLERANCE_SECS);
        if requested_tolerance > tolerance_secs && h.log_enabled(level::WARN) {
            h.log(
                level::WARN,
                &format!(
                    "webhook-signature: capping settings.tolerance_secs from {requested_tolerance} to {tolerance_secs} seconds"
                ),
            );
        }
        Ok(WebhookSignature {
            variant: settings.variant,
            alt_origin: config::parts(&origin).and_then(|origin| origin.default_port_toggled()),
            origin,
            tolerance_secs,
            subject: settings
                .subject
                .unwrap_or_else(|| settings.variant.default_subject()),
            key,
            handle,
            older: Mutex::new(older),
        })
    }

    /// The bound signing secret, asked of custody: the key an instance judges with.
    async fn opened(mut self, cx: Ctx<'static>) -> Result<Self, Fail> {
        if let Some(handle) = self.handle {
            let secret = cx.need(SecretHandle(handle)).await?;
            self.key = signing_key(self.variant, &secret[..]).map_err(config_refusal)?;
        }
        Ok(self)
    }

    /// Older settings (a literal secret) are answered as they were given, with `CORE_CFG(LIFT)` at the
    /// secret's position: core writes the literal to a secret file and the reference in its place.
    /// Current settings write nothing.
    fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
        let mut older = self.older.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(bag) = older.as_ref() else {
            return Ok(());
        };
        out.config(&bag[..])?;
        out.core(CoreSection::Lift, "", LIFT_POINTER)?;
        *older = None;
        Ok(())
    }

    /// DRY_RUN: the settings shapes `open` takes. A reference is resolved only by `open`. No
    /// endpoint is opened or fetched.
    fn check(_cx: Ctx<'static>, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Settings::parse(config).map(drop).map_err(config_refusal)
    }

    fn describe(d: &mut Describe<'_>) {
        // Each signature header carries the credential itself, raw (no scheme word, no proof flag); the
        // body-coverage statement is the most body bytes a signature covers.
        d.secret_path(SECRET_PATH)
            .carrier(TWILIO_SIGNATURE_HEADER, None, false)
            .carrier(WEBHOOK_SIGNATURE_HEADER, None, false)
            .body_max(MAX_SIGNED_BODY);
    }
}

busbar_plugin_sdk::typed_plugin!(Auth, WebhookSignature, former_names: "webhook-signature");
