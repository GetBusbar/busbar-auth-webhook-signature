// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE REQUEST PATH: `verify` and everything it runs per request (the variant's judgement, the
//! thread's Twilio scratch buffers and the replay claim of what was verified). Settings, `open` and
//! the other lifecycle answers stay at the crate root; the rejection log line is [`crate::cold`]'s.

use busbar_plugin_sdk::host::{Digest, Hash, HostExt};
use busbar_plugin_sdk::typed::auth::{Answer, Auth, Deny, Facts, Methods, Now, Request, Verdict};
use busbar_plugin_sdk::typed::{Ctx, Fail};

use crate::signature::{self, hex_pair, Refused};
use crate::{
    cold, Variant, WebhookSignature, MAX_REPLAY_KEY, MAX_REPLAY_TTL_S, MAX_SIGNED_BODY,
    STANDARD_WEBHOOKS_VARIANT, TWILIO_SIGNATURE_HEADER, WEBHOOK_ID_HEADER,
    WEBHOOK_SIGNATURE_HEADER, WEBHOOK_TIMESTAMP_HEADER,
};

/// Whether a body is longer than the bound this image states (`D_BODY_MAX`): never verified, whatever its
/// signature.
pub(crate) fn exceeds_stated_bound(len: usize) -> bool {
    !u64::try_from(len).is_ok_and(|len| len <= MAX_SIGNED_BODY)
}

thread_local! {
    /// This thread's idle `twilio` verification buffers ([`signature::Scratch`]), lent to one call at a time.
    static SCRATCH: std::cell::Cell<Option<signature::Scratch>> = const { std::cell::Cell::new(None) };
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
pub(crate) fn twilio_replay(digest: &[u8]) -> Replay {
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

/// Request fields read when verifying a `twilio` signature.
pub(crate) struct TwilioInput<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub body: &'a [u8],
    pub presented: &'a [u8],
}

/// A replay claim a verified attempt asks the kernel for.
pub(crate) struct Replay {
    pub(crate) key: ReplayKey,
    /// How long, in seconds, a replay of this attempt must be refused.
    pub(crate) ttl_s: u64,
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
    pub(crate) fn standard_webhooks(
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
        self.twilio_verify_parts(
            h,
            &TwilioInput {
                method: req.method,
                path: req.path,
                query: req.query,
                body: req.body,
                presented,
            },
            out,
        )
    }

    /// Verify a `twilio` request from its borrowed parts.
    pub(crate) fn twilio_verify_parts(
        &self,
        h: &impl HostExt,
        input: &TwilioInput<'_>,
        out: &mut Digest,
    ) -> Result<(), Refused> {
        let (method, body) = (input.method, input.body);
        let query = input.query.as_bytes();
        let url = signature::Url {
            origin: self.origin.as_bytes(),
            path: input.path.as_bytes(),
            // `Request.query` is a `&str` without a query-present flag, so a bare trailing `?`
            // cannot be distinguished from no query and always rebuilds without `?`.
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
                &signature::Sent {
                    form,
                    presented: input.presented,
                },
                scratch,
                out,
            )
        })
    }

    /// Run `run` with this thread's verification buffer set, kept between calls while it is small
    /// enough to keep. The set is the thread's own, taken out for the call and put back after it: no
    /// lock is taken, and a verification on another thread never waits on this one. A kept set is wiped first: it
    /// outlives the instance, and no request's data may stay behind in it.
    pub(crate) fn with_scratch<R>(&self, run: impl FnOnce(&mut signature::Scratch) -> R) -> R {
        let mut scratch = SCRATCH.take().unwrap_or_default();
        let verified = run(&mut scratch);
        scratch.wipe();
        if scratch.keepable() {
            SCRATCH.set(Some(scratch));
        }
        verified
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
                cold::log_reject(h, self.variant.name(), &self.subject, reason);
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
