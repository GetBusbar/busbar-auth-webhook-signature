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
//! the settings schema. An instance answers `NOT_MINE` when its variant's header is absent, so a
//! `twilio` and a `standard-webhooks` instance in one chain are not ambiguous. A verified
//! `standard-webhooks` request additionally answers `STRIP` for `webhook-id` and `webhook-timestamp`, the
//! two lines of its signature core does not strip by declaration.
//!
//! ## The signing secret is a reference
//!
//! The signing secret is the settings' `signing_secret`: a secret reference core bound to
//! `{"$secret": n}`, resolved by `need::secret` in `open`. Older settings that hold the secret itself
//! there (a literal string, which core leaves in place only on an unstamped boot) are migrated, never
//! refused: `open` uses the literal and answers the settings with `CORE_CFG(LIFT)`, so core moves it to
//! a secret file and writes the reference in its place (IF §47). A reload is a new `open`: a rotated
//! secret is a new instance holding the new key alone, so the old secret stops verifying at the swap.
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

mod config;
mod settings_json;

use std::sync::{Mutex, PoisonError};

use busbar_plugin_sdk::host::{level, Digest, Hash, HostExt};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::auth::{
    Answer, Auth, Deny, DescribeAuth, Facts, Methods, Now, Request, Verdict,
};
use busbar_plugin_sdk::typed::{
    refused, CoreSection, Ctx, Describe, Endpoints, Fail, Full, Plugin, SecretHandle, Settled,
};

use signature::{hex_pair, Refused};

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

/// Whether a body is longer than the bound this image states (`D_BODY_MAX`): never verified, whatever its
/// signature.
fn exceeds_stated_bound(len: usize) -> bool {
    !u64::try_from(len).is_ok_and(|len| len <= MAX_SIGNED_BODY)
}

thread_local! {
    /// This thread's idle `twilio` verification buffers ([`signature::Scratch`]), lent to one call at a time.
    static SCRATCH: std::cell::Cell<Option<signature::Scratch>> = const { std::cell::Cell::new(None) };
}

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

/// A replay claim key, built in place: never longer than [`MAX_REPLAY_KEY`], so never on the heap.
pub(crate) struct ReplayKey {
    bytes: [u8; MAX_REPLAY_KEY],
    len: usize,
}

impl ReplayKey {
    /// `<form>/<ts>/`, the head of a Standard Webhooks key, with `ts` in decimal. The longest
    /// head is 46 bytes.
    fn head(form: &str, ts: u64) -> Self {
        let mut key = ReplayKey {
            bytes: [0; MAX_REPLAY_KEY],
            len: 0,
        };
        let mut digits = [b'0'; 20];
        let mut at = digits.len();
        let mut rest = ts;
        loop {
            at -= 1;
            digits[at] = b'0' + (rest % 10) as u8;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        for part in [form.as_bytes(), b"/", &digits[at..], b"/"] {
            let _ = key.push(part);
        }
        key
    }

    /// Append `bytes`; `None` = they do not fit.
    fn push(&mut self, bytes: &[u8]) -> Option<()> {
        let end = self.len.checked_add(bytes.len())?;
        self.bytes.get_mut(self.len..end)?.copy_from_slice(bytes);
        self.len = end;
        Some(())
    }

    /// Append `bytes` as lower-case hex; `None` = it does not fit.
    fn push_hex(&mut self, bytes: &[u8]) -> Option<()> {
        let end = self.len.checked_add(bytes.len().checked_mul(2)?)?;
        let tail = self.bytes.get_mut(self.len..end)?;
        for (pair, &byte) in tail.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
            *pair = hex_pair(byte);
        }
        self.len = end;
        Some(())
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// The key as UTF-8 text (an ASCII head followed by hex or a UTF-8 id).
    fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_bytes()).unwrap_or_default()
    }
}

/// The replay key of a verified Standard Webhooks attempt: `standard-webhooks/<ts>/<id>` for a UTF-8
/// id, else `standard-webhooks-raw/<ts>/<lower-case hex of the id>`. `None` = the id makes it longer
/// than [`MAX_REPLAY_KEY`]: the attempt is keyed by [`digest_replay_key`].
pub(crate) fn replay_key(ts: u64, id: &[u8]) -> Option<ReplayKey> {
    // The shortest head is the text form with a one-digit timestamp. An id that cannot fit
    // under it cannot fit the longer hex form either.
    const MIN_HEAD_LEN: usize = STANDARD_WEBHOOKS_VARIANT.len() + "/0/".len();
    if id.len() > MAX_REPLAY_KEY - MIN_HEAD_LEN {
        return None;
    }
    if std::str::from_utf8(id).is_ok() {
        let mut key = ReplayKey::head(STANDARD_WEBHOOKS_VARIANT, ts);
        key.push(id).map(|()| key)
    } else {
        let mut key = ReplayKey::head("standard-webhooks-raw", ts);
        key.push_hex(id).map(|()| key)
    }
}

/// The replay key of an attempt whose id does not fit [`replay_key`]:
/// `standard-webhooks-sha256/<ts>/<lower-case hex of the id's SHA-256>` (110 bytes at most).
pub(crate) fn digest_replay_key(ts: u64, digest: &[u8]) -> ReplayKey {
    let mut key = ReplayKey::head("standard-webhooks-sha256", ts);
    let _ = key.push_hex(digest);
    key
}

/// The replay claim of a verified `twilio` request: `twilio-sha256/<lower-case hex of the SHA-256 of
/// the signed message under the configured origin>` (78 bytes), held for [`MAX_REPLAY_TTL_S`]. A
/// Twilio signature carries no nonce or timestamp, so the signed request itself is what is claimed
/// once: a byte-identical copy inside the window is refused by the kernel. The key holds a digest of
/// the message, never the signature, so the claim store holds nothing that verifies.
fn twilio_replay(digest: &[u8]) -> Replay {
    let mut key = ReplayKey {
        bytes: [0; MAX_REPLAY_KEY],
        len: 0,
    };
    let _ = key.push(b"twilio-sha256/");
    let _ = key.push_hex(digest);
    Replay {
        key,
        ttl_s: MAX_REPLAY_TTL_S,
    }
}

/// A replay claim a verified attempt asks the kernel for.
struct Replay {
    key: ReplayKey,
    /// How long, in seconds, a replay of this attempt must be refused.
    ttl_s: u64,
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

impl WebhookSignature {
    /// Judge one request: `Ok` identifies the sender, always with the replay claim of what was
    /// verified (no signature is admitted without one).
    fn judge(&self, h: &impl HostExt, req: &Request<'_>) -> Result<Replay, Refused> {
        const BODY_OVER_BOUND: Refused = Refused::Reject("body-over-bound");
        // The bound this image states is the bound it holds to: a body longer than its signature is
        // said to cover is never verified, whatever its signature. Judged only for a request that
        // is this variant's (its header is present), so another instance's request stays NOT_MINE.
        let body = req.body;
        let over_bound = exceeds_stated_bound(body.len());
        match self.variant {
            Variant::Twilio => {
                let presented = req
                    .headers()
                    .find(|line| line.name.eq_ignore_ascii_case(TWILIO_SIGNATURE_HEADER))
                    .map(|line| line.value)
                    .ok_or(Refused::NotMine)?;
                if over_bound {
                    return Err(BODY_OVER_BOUND);
                }
                let mut signed = Digest::empty();
                self.twilio(h, req, presented, &mut signed)?;
                Ok(twilio_replay(signed.as_slice()))
            }
            Variant::StandardWebhooks => {
                // Keep the first line of each name, regardless of header order or ASCII case.
                let (mut id, mut timestamp, mut signatures) = (None, None, None);
                for line in req.headers() {
                    let name = line.name;
                    if id.is_none() && name.eq_ignore_ascii_case(WEBHOOK_ID_HEADER) {
                        id = Some(line.value);
                    } else if timestamp.is_none()
                        && name.eq_ignore_ascii_case(WEBHOOK_TIMESTAMP_HEADER)
                    {
                        timestamp = Some(line.value);
                    } else if signatures.is_none()
                        && name.eq_ignore_ascii_case(WEBHOOK_SIGNATURE_HEADER)
                    {
                        signatures = Some(line.value);
                    } else {
                        continue;
                    }
                    if id.is_some() && timestamp.is_some() && signatures.is_some() {
                        break;
                    }
                }
                match (id, timestamp, signatures) {
                    (None, None, None) => Err(Refused::NotMine),
                    (Some(_), Some(_), Some(_)) if over_bound => Err(BODY_OVER_BOUND),
                    (Some(id), Some(timestamp), Some(signatures)) => {
                        let message = signature::Message {
                            id,
                            timestamp,
                            body,
                            signatures,
                        };
                        self.standard_webhooks(h, &message, req.now_s)
                    }
                    _ => Err(Refused::Reject("partial-headers")),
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
        h: &impl HostExt,
        message: &signature::Message<'_>,
        now: u64,
    ) -> Result<Replay, Refused> {
        let tolerance = self.tolerance_secs;
        let ts = signature::standard_webhooks_verify(h, &self.key, message, now, tolerance)?;
        let ttl_s = ts
            .saturating_add(tolerance)
            .saturating_sub(now)
            .saturating_add(1)
            .clamp(1, MAX_REPLAY_TTL_S);
        let key = match replay_key(ts, message.id) {
            Some(key) => key,
            None => {
                let mut id = Digest::empty();
                h.digest_into(Hash::Sha256, message.id, &mut id)?;
                digest_replay_key(ts, id.as_slice())
            }
        };
        Ok(Replay { key, ttl_s })
    }

    /// Twilio: a GET or HEAD signs the URL; a POST whose URL carries `bodySHA256` signs the URL and binds
    /// the body by that digest; any other POST signs the URL plus its form parameters, at most
    /// [`signature::MAX_FORM_PAIRS`] of them; any other method is refused. A match writes the SHA-256
    /// of the signed message under the configured origin ([`signature::twilio_verify`]), which the
    /// replay claim keys on.
    fn twilio(
        &self,
        h: &impl HostExt,
        req: &Request<'_>,
        presented: &[u8],
        out: &mut Digest,
    ) -> Result<(), Refused> {
        let (method, body) = (req.method, req.body);
        let query = req.query.as_bytes();
        let url = signature::Url {
            origin: self.origin.as_bytes(),
            path: req.path.as_bytes(),
            query: (!query.is_empty()).then_some(query),
        };
        let form = if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
            if !body.is_empty() {
                return Err(Refused::Reject("get-with-body"));
            }
            None
        } else if method.eq_ignore_ascii_case("POST") {
            if let Some(digest) = signature::query_param(query, b"bodySHA256") {
                if !signature::body_sha256_matches(h, body, digest)? {
                    return Err(Refused::Reject("body-digest-mismatch"));
                }
                None
            } else {
                Some(body)
            }
        } else {
            return Err(Refused::Reject("unsupported-method"));
        };
        let alt_origin = self.alt_origin.as_deref().map(str::as_bytes);
        self.with_scratch(|scratch| {
            signature::twilio_verify(
                h,
                &self.key,
                &url,
                alt_origin,
                &signature::Sent { form, presented },
                scratch,
                out,
            )
        })
    }

    /// Run `run` with this thread's verification buffer set, kept between calls while it is small
    /// enough to keep. The set is the thread's own, taken out for the call and put back after it: no
    /// lock is taken, and a verification on another thread never waits on this one. A kept set is wiped first: it
    /// outlives the instance, and no request's data may stay behind in it.
    fn with_scratch<R>(&self, run: impl FnOnce(&mut signature::Scratch) -> R) -> R {
        let mut scratch = SCRATCH.take().unwrap_or_default();
        let verified = run(&mut scratch);
        scratch.wipe();
        if scratch.keepable() {
            SCRATCH.set(Some(scratch));
        }
        verified
    }

    /// A `twilio` verifier with a one-byte key and no other settings (the scratch guard's form).
    #[cfg(test)]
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

    /// Refusal context uses only the public configured identity, escaped as text, and the static
    /// variant. Neither the presented signature nor the signing key is logged. Nothing is formatted
    /// when the host does not log at info.
    fn log_reject(&self, h: &impl HostExt, reason: &str) {
        if h.log_enabled(level::INFO) {
            h.log(
                level::INFO,
                &format!(
                    "webhook-signature: request rejected variant={} subject={:?} reason={reason}",
                    self.variant.name(),
                    self.subject
                ),
            );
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

impl From<Refused> for Fail {
    fn from(refusal: Refused) -> Self {
        match refusal {
            Refused::NotMine => Deny::NotMine.into(),
            Refused::Reject(reason) => Deny::BadCredential.because(reason),
            Refused::Crypto(error) => error.into(),
        }
    }
}

impl Auth for WebhookSignature {
    const METHODS: Methods = Methods::VERIFY;
    const FACTS: Facts = Facts::NEEDS_BODY;

    /// Pure compute over the request: the signature of this instance's variant, or `NOT_MINE` when its
    /// header is absent. Every identity carries its replay claim; a Standard Webhooks identity also
    /// strips its own two other lines. Core never verdict-caches an `FB_NEEDS_BODY` instance, and the
    /// answer says so.
    fn verify<'w>(
        &self,
        cx: Ctx<'_>,
        req: &Request<'_>,
        v: Verdict<'w, Now<'_>>,
    ) -> Result<Answer<'w>, Fail> {
        let h = cx.services();
        let replay = self.judge(h, req).map_err(|refusal| {
            if let Refused::Reject(reason) = refusal {
                self.log_reject(h, reason);
            }
            Fail::from(refusal)
        })?;
        let mut id = v.allow(&self.subject)?;
        if self.variant == Variant::StandardWebhooks {
            id.strip(WEBHOOK_ID_HEADER)?;
            id.strip(WEBHOOK_TIMESTAMP_HEADER)?;
        }
        id.cache_s(0)?;
        id.replay(replay.key.as_str(), replay.ttl_s)?;
        Ok(id.done())
    }
}

busbar_plugin_sdk::typed_plugin!(Auth, WebhookSignature, former_names: "webhook-signature");
