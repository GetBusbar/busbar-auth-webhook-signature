// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Inbound webhook signature auth plugin supporting Twilio and Standard Webhooks verification
//! with replay claims and host-managed signing secrets.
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

const TWILIO_SIGNATURE_HEADER: &str = "x-twilio-signature";
const WEBHOOK_ID_HEADER: &str = "webhook-id";
const WEBHOOK_TIMESTAMP_HEADER: &str = "webhook-timestamp";
const WEBHOOK_SIGNATURE_HEADER: &str = "webhook-signature";
const TWILIO_VARIANT: &str = "twilio";
const STANDARD_WEBHOOKS_VARIANT: &str = "standard-webhooks";
pub(crate) const DEFAULT_TOLERANCE_SECS: u64 = 300;

/// Maximum signed request body size (1 MiB), advertised as `D_BODY_MAX` and rechecked in `judge`.
pub(crate) const MAX_SIGNED_BODY: u64 = 1_048_576;

pub(crate) const MAX_REPLAY_KEY: usize = 256;

/// Upper bound of the kernel replay TTL clamp (`1..=86_400` seconds).
pub(crate) const MAX_REPLAY_TTL_S: u64 = 86_400;

/// Seconds a replay claim outlives the last acceptable second: one because the kernel drops a claim at its expiry
/// second, one because it reads its clock again after `verify`, which can fall in the next second.
pub(crate) const REPLAY_TTL_SLACK_S: u64 = 2;

/// A timestamp accepted `tolerance` seconds ahead needs a claim of `2 * tolerance + REPLAY_TTL_SLACK_S` seconds.
const MAX_TOLERANCE_SECS: u64 = (MAX_REPLAY_TTL_S - REPLAY_TTL_SLACK_S) / 2;

/// Subject prefixes core reserves for keys and synthetic principals; it refuses any plugin identity under them.
const RESERVED_SUBJECTS: [&str; 3] = ["vk_", "user:", "group:"];

const SECRET_PATH: &str = "/signing_secret";
const LIFT_POINTER: &[u8] = b"\"/signing_secret\"";

const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Variant {
    Twilio,
    StandardWebhooks,
}

impl Variant {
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

    fn default_subject(self) -> String {
        format!("webhook-signature:{}", self.name())
    }
}

pub(crate) enum Secret {
    /// Host-bound `{"$secret": n}` handle; validated to `1..=65535` by [`Settings::parse`].
    Bound(u64),
    /// Legacy literal secret, converted into the decoded signing key by [`Settings::parse`].
    Literal(SecureVec),
}

pub(crate) struct Settings {
    pub variant: Variant,
    /// Scheme and authority Twilio signs (`twilio` only); verification also accepts [`config::Origin::port_toggled`].
    pub origin: Option<String>,
    pub tolerance_secs: Option<u64>,
    pub subject: Option<String>,
    pub signing_secret: Secret,
}

impl std::fmt::Debug for Settings {
    /// Redacts origin, subject, and secret values, logging only presence flags.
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
        match s.subject.as_deref() {
            Some("") => return Err("settings.subject: must not be empty"),
            Some(subject) if RESERVED_SUBJECTS.iter().any(|r| subject.starts_with(r)) => {
                return Err(
                    "settings.subject: must not start with `vk_`, `user:` or `group:`, which core reserves",
                );
            }
            _ => {}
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

fn config_refusal(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

/// Derive the signing key bytes (trimmed token for Twilio; decoded base64 for Standard Webhooks).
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

pub(crate) struct WebhookSignature {
    variant: Variant,
    origin: String,
    alt_origin: Option<String>,
    tolerance_secs: u64,
    subject: String,
    key: SecureVec,
    handle: Option<u32>,
    /// Held only when `open` received a legacy literal secret; consumed and wiped once `settled` lifts it.
    older: Mutex<Option<SecureVec>>,
}

#[cfg(test)]
impl WebhookSignature {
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

impl WebhookSignature {
    fn drain_older<E>(&self, emit: impl FnOnce(&[u8]) -> Result<(), E>) -> Result<(), E> {
        let mut older = self.older.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(bag) = older.as_ref() else {
            return Ok(());
        };
        emit(&bag[..])?;
        *older = None;
        Ok(())
    }
}

impl Plugin for WebhookSignature {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    fn open(cx: Ctx<'static>, bag: &[u8]) -> Result<Self, Fail> {
        let settings = Settings::parse(bag).map_err(config_refusal)?;
        let older =
            matches!(settings.signing_secret, Secret::Literal(_)).then(|| SecureVec::from(bag));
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
            alt_origin: config::parts(&origin).and_then(|origin| origin.port_toggled()),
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

    async fn opened(mut self, cx: Ctx<'static>) -> Result<Self, Fail> {
        if let Some(handle) = self.handle {
            let secret = cx.need(SecretHandle(handle)).await?;
            self.key = signing_key(self.variant, &secret[..]).map_err(config_refusal)?;
        }
        Ok(self)
    }

    /// Emit `CORE_CFG(LIFT)` once for legacy literal secrets so core migrates them to a secret file.
    fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
        self.drain_older(|bag| {
            out.config(bag)?;
            out.core(CoreSection::Lift, "", LIFT_POINTER)
        })
    }

    fn check(_cx: Ctx<'static>, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Settings::parse(config).map(drop).map_err(config_refusal)
    }

    fn describe(d: &mut Describe<'_>) {
        d.secret_path(SECRET_PATH)
            .carrier(TWILIO_SIGNATURE_HEADER, None, false)
            .carrier(WEBHOOK_SIGNATURE_HEADER, None, false)
            .body_max(MAX_SIGNED_BODY);
    }
}

busbar_plugin_sdk::typed_plugin!(Auth, WebhookSignature, former_names: "webhook-signature");
