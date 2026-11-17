// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SIGNATURES THEMSELVES: what each variant signs, and the constant-time check of a presented
//! signature against it. No settings and no I/O. The MACs are the host's (`HostExt::hmac`, IF §5.2:
//! HMAC-SHA1 for `twilio`, HMAC-SHA256 for `standard-webhooks`), every tag compared with the host
//! `Digest::ct_eq`. What each variant signs is built here, in per-thread reused buffers that only
//! ever hold request data (never the key).

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use busbar_plugin_abi::host::{CryptoErr, Hash, Host, HostExt};
use busbar_plugin_abi::secure::SecureVec;
use percent_encoding::percent_decode;
use std::cell::RefCell;

/// Per-thread reused working buffers of one signature judgment, so a request allocates none of them
/// once its thread is warm. They only ever hold request data (never the key) and are emptied before
/// every use.
struct Scratch {
    /// The signed message of the requested URL spelling.
    message: Vec<u8>,
    /// The signed message of the other accepted origin spelling.
    alt: Vec<u8>,
    /// The decoded form parameters, each name then its value, in arrival order.
    decoded: Vec<u8>,
    /// Where each distinct parameter sits in `decoded`, in signing order.
    spans: Vec<Span>,
}

/// One decoded form parameter inside [`Scratch::decoded`]: where its name starts and the lengths of
/// its name and value.
#[derive(Clone, Copy)]
struct Span {
    at: usize,
    name: usize,
    value: usize,
}

/// The name and value `span` locates in `decoded`.
fn pair<'d>(decoded: &'d [u8], span: &Span) -> (&'d [u8], &'d [u8]) {
    let name_end = span.at + span.name;
    (
        &decoded[span.at..name_end],
        &decoded[name_end..name_end + span.value],
    )
}

/// The most capacity a thread keeps in each scratch buffer between requests.
const SCRATCH_KEEP: usize = 64 * 1024;

thread_local! {
    static SCRATCH: RefCell<Scratch> = const {
        RefCell::new(Scratch {
            message: Vec::new(),
            alt: Vec::new(),
            decoded: Vec::new(),
            spans: Vec::new(),
        })
    };
}

impl Scratch {
    fn reset(&mut self) {
        self.message.clear();
        self.alt.clear();
        self.decoded.clear();
        self.spans.clear();
    }

    /// Drop an outsized allocation a hostile request grew, keeping the common case's buffers.
    fn trim(&mut self) {
        self.message.shrink_to(SCRATCH_KEEP);
        self.alt.shrink_to(SCRATCH_KEEP);
        self.decoded.shrink_to(SCRATCH_KEEP);
        self.spans.shrink_to(SCRATCH_KEEP);
    }
}

/// The URL a `twilio` signature covers: the configured `origin`, then the received path, then `?query`
/// when the request had one, byte for byte.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Url<'a> {
    /// `scheme://authority` as configured.
    pub origin: &'a [u8],
    /// The path, raw as received.
    pub path: &'a [u8],
    /// The query without `?`; `None` = the request had none.
    pub query: Option<&'a [u8]>,
}

/// Append `origin`, the path and `?query` to `out`.
fn put_url(out: &mut Vec<u8>, origin: &[u8], path: &[u8], query: Option<&[u8]>) {
    out.extend_from_slice(origin);
    out.extend_from_slice(path);
    if let Some(query) = query {
        out.push(b'?');
        out.extend_from_slice(query);
    }
}

/// What judging a `twilio` request came to, short of a host crypto failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Judged {
    /// The presented signature is the request's.
    Match,
    /// The presented signature is not (or is not a signature at all).
    NoMatch,
    /// The form body was refused before any signature was judged.
    Form(FormRefusal),
}

/// The longest decoded tag a presented signature is judged as: the HMAC-SHA1 (20 bytes) and
/// HMAC-SHA256 (32 bytes) tags both fit, so a longer decoded value can never equal the expected tag,
/// and is not the signature, exactly as a value that is not base64 is not.
const TAG_CAP: usize = 64;

/// A presented tag, base64-decoded into a stack buffer; what the decode wrote is wiped on drop.
pub(crate) struct Tag {
    buf: [u8; TAG_CAP],
    len: usize,
}

impl Tag {
    /// `b64` decoded; `None` = not base64, or longer than any tag (so not the signature).
    fn decode(b64: &[u8]) -> Option<Self> {
        let mut tag = Tag {
            buf: [0; TAG_CAP],
            len: 0,
        };
        match STANDARD.decode_slice(b64, &mut tag.buf) {
            Ok(len) => {
                tag.len = len;
                Some(tag)
            }
            Err(_) => {
                // A refused decode may have written a prefix before it stopped.
                tag.len = TAG_CAP;
                None
            }
        }
    }

    fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl Drop for Tag {
    fn drop(&mut self) {
        // A plain fill, kept by black_box: only the decoded prefix ever held tag bytes.
        self.buf[..self.len].fill(0);
        std::hint::black_box(&self.buf[..self.len]);
    }
}

/// Build the `twilio` signed message of `url` (and, for a form POST, the decoded parameters) into
/// `scratch.message`: the URL, then each distinct parameter's name and value, sorted.
fn build_twilio_message(scratch: &mut Scratch, url: &Url<'_>, form: Option<&[u8]>) {
    let Scratch {
        message,
        decoded,
        spans,
        ..
    } = scratch;
    put_url(message, url.origin, url.path, url.query);
    if let Some(body) = form {
        twilio_form_pairs(body, decoded, spans);
        for span in spans.iter() {
            let (name, value) = pair(decoded, span);
            message.extend_from_slice(name);
            message.extend_from_slice(value);
        }
    }
}

/// Whether `presented` is the HMAC-SHA1 (base64, as Twilio presents it) of `url` and, for a form POST,
/// of the sorted form `body`, under `key`; or of the same message with the origin replaced by
/// `alternate_origin` (the other spelling Twilio's reference validators accept). Both MACs are compared
/// when an alternate exists, whichever matches.
///
/// # Errors
/// The host's crypto failed (never a verdict).
pub(crate) fn twilio_verify(
    h: &Host,
    key: &[u8],
    url: &Url<'_>,
    alternate_origin: Option<&[u8]>,
    form: Option<&[u8]>,
    presented: &[u8],
) -> Result<Judged, CryptoErr> {
    if let Some(body) = form {
        if let Err(refusal) = twilio_form_check(body) {
            return Ok(Judged::Form(refusal));
        }
    }
    let Some(tag) = Tag::decode(presented.trim_ascii()) else {
        return Ok(Judged::NoMatch);
    };
    SCRATCH.with_borrow_mut(|scratch| {
        scratch.reset();
        build_twilio_message(scratch, url, form);
        let judged = twilio_tags(h, key, scratch, url, alternate_origin, tag.bytes());
        scratch.trim();
        judged
    })
}

/// The MAC comparison of [`twilio_verify`] over the message already built.
fn twilio_tags(
    h: &Host,
    key: &[u8],
    scratch: &mut Scratch,
    url: &Url<'_>,
    alternate_origin: Option<&[u8]>,
    tag: &[u8],
) -> Result<Judged, CryptoErr> {
    let mut matched = h.hmac(Hash::Sha1, key, &scratch.message)?.ct_eq(tag);
    if let Some(alternate) = alternate_origin {
        let Scratch { message, alt, .. } = scratch;
        alt.extend_from_slice(alternate);
        alt.extend_from_slice(&message[url.origin.len()..]);
        matched |= h.hmac(Hash::Sha1, key, alt)?.ct_eq(tag);
    }
    Ok(if matched {
        Judged::Match
    } else {
        Judged::NoMatch
    })
}

/// The most non-empty `name=value` pairs a `twilio` form body may carry: far above the few dozen
/// parameters a Twilio voice, messaging or status callback carries. A body with more is refused
/// before its pairs are indexed, so a hostile body of many tiny pairs costs about one copy of
/// itself to judge, never a per-pair index of it.
pub const MAX_FORM_PAIRS: usize = 1024;

/// Why a `twilio` form body was refused before its signature could be judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormRefusal {
    /// Not a form body Twilio sent: a malformed escape (`%` not followed by two hex digits), or
    /// decoded bytes that are not UTF-8.
    Malformed,
    /// More than [`MAX_FORM_PAIRS`] non-empty pairs.
    TooManyPairs,
}

/// Refuse a `twilio` form `body` before anything is decoded: more than [`MAX_FORM_PAIRS`] non-empty
/// pairs, a `%` not followed by two hex digits, or decoded bytes that are not UTF-8 (Twilio signs
/// text; a lossy decode would let two different bodies share one signature).
fn twilio_form_check(body: &[u8]) -> Result<(), FormRefusal> {
    let count = body
        .split(|b| *b == b'&')
        .filter(|pair| !pair.is_empty())
        .take(MAX_FORM_PAIRS + 1)
        .count();
    if count > MAX_FORM_PAIRS {
        return Err(FormRefusal::TooManyPairs);
    }
    if !form_body_is_text(body) {
        return Err(FormRefusal::Malformed);
    }
    Ok(())
}

/// A checked `twilio` form `body`'s parameters, decoded by `form_urlencoded` (`+` is a space) into
/// the scratch's own buffers, in the order they are signed: sorted by name then value, a repeated
/// identical pair once.
fn twilio_form_pairs(body: &[u8], decoded: &mut Vec<u8>, spans: &mut Vec<Span>) {
    for (name, value) in form_urlencoded::parse(body) {
        let at = decoded.len();
        decoded.extend_from_slice(name.as_bytes());
        decoded.extend_from_slice(value.as_bytes());
        let probe = (name.as_bytes(), value.as_bytes());
        match spans.binary_search_by(|span| pair(decoded, span).cmp(&probe)) {
            Ok(_) => decoded.truncate(at),
            Err(place) => spans.insert(
                place,
                Span {
                    at,
                    name: name.len(),
                    value: value.len(),
                },
            ),
        }
    }
}

/// Whether a form `body` is text Twilio could have sent: every `%` opens two hex digits (a stray
/// `%` is not decoded leniently), and the decoded bytes are UTF-8. A valid escape never spans `&`
/// or `=`, and a UTF-8 sequence is never split by one, so the whole body answers for every pair.
pub(crate) fn form_body_is_text(body: &[u8]) -> bool {
    let strict = body.iter().enumerate().all(|(at, b)| {
        *b != b'%'
            || body
                .get(at + 1..at + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
    });
    strict && percent_decode(body).decode_utf8().is_ok()
}

/// The value of query parameter `name` in `query` (raw, not decoded); `None` = absent.
#[must_use]
pub fn query_param<'q>(query: &'q [u8], name: &[u8]) -> Option<&'q [u8]> {
    query.split(|b| *b == b'&').find_map(|pair| {
        let at = pair.iter().position(|b| *b == b'=')?;
        (&pair[..at] == name).then_some(&pair[at + 1..])
    })
}

/// Whether `expected_hex` (from `bodySHA256`) is the SHA-256 of `body`, hex (either case). Not a
/// secret comparison: the digest of the body is public, and what authenticates it is the signature
/// over the URL that carries it.
///
/// # Errors
/// The host's crypto failed.
pub fn body_sha256_matches(h: &Host, body: &[u8], expected_hex: &[u8]) -> Result<bool, CryptoErr> {
    let digest = h.digest(Hash::Sha256, body)?;
    let hex = |n: u8| b"0123456789abcdef"[usize::from(n)];
    Ok(expected_hex.len() == 64
        && digest
            .as_slice()
            .iter()
            .flat_map(|b| [hex(b >> 4), hex(b & 0xf)])
            .zip(expected_hex)
            .all(|(want, got)| want == got.to_ascii_lowercase()))
}

/// The signing key of a Standard Webhooks secret: base64, with an optional `whsec_` prefix; surrounding
/// ASCII whitespace is trimmed first, then the prefix stripped. `None` = not base64, or empty. The key
/// is decoded into a buffer sized once and wiped on drop (auth material is zeroised).
#[must_use]
pub(crate) fn standard_webhooks_key(secret: &[u8]) -> Option<SecureVec> {
    let secret = secret.trim_ascii();
    let b64 = secret.strip_prefix(b"whsec_").unwrap_or(secret);
    let mut key = SecureVec::zeroed(b64.len() / 4 * 3 + 3);
    let len = STANDARD.decode_slice(b64, &mut key[..]).ok()?;
    key.truncate(len);
    (len != 0).then_some(key)
}

/// Why a Standard Webhooks message did not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandardWebhooksRefusal {
    /// `webhook-timestamp` is not a decimal count of seconds.
    BadTimestamp,
    /// The timestamp is further than the tolerance from now (either direction).
    Stale,
    /// No `v1` entry of `webhook-signature` matches.
    BadSignature,
    /// The host's crypto failed: never a verdict.
    Crypto(CryptoErr),
}

/// The decimal timestamp of a `webhook-timestamp` value (surrounding ASCII whitespace ignored).
fn parse_timestamp(timestamp: &[u8]) -> Result<u64, StandardWebhooksRefusal> {
    std::str::from_utf8(timestamp.trim_ascii())
        .ok()
        .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|t| t.parse().ok())
        .ok_or(StandardWebhooksRefusal::BadTimestamp)
}

/// The Standard Webhooks signed message, `id.timestamp.body`, built into `out`.
fn standard_message(out: &mut Vec<u8>, id: &[u8], timestamp: &[u8], body: &[u8]) {
    out.extend_from_slice(id);
    out.push(b'.');
    out.extend_from_slice(timestamp);
    out.push(b'.');
    out.extend_from_slice(body);
}

/// One Standard Webhooks message, as much of it as its signature reads.
#[derive(Clone, Copy)]
pub(crate) struct Message<'a> {
    /// `webhook-id`, raw.
    pub id: &'a [u8],
    /// `webhook-timestamp`, raw.
    pub timestamp: &'a [u8],
    /// The body.
    pub body: &'a [u8],
    /// `webhook-signature`: a space-separated list of `version,base64` entries.
    pub signatures: &'a [u8],
}

/// Verify one Standard Webhooks message: only `v1` entries of its signature list are judged, `now` is
/// the wall clock in seconds, `tolerance_secs` the allowed skew either way.
///
/// `Ok` carries the timestamp, in seconds.
///
/// # Errors
/// The timestamp is malformed or outside the tolerance, no `v1` entry matches, or the host's crypto
/// failed.
pub(crate) fn standard_webhooks_verify(
    h: &Host,
    key: &[u8],
    message: &Message<'_>,
    now: u64,
    tolerance_secs: u64,
) -> Result<u64, StandardWebhooksRefusal> {
    let ts = parse_timestamp(message.timestamp)?;
    if now.abs_diff(ts) > tolerance_secs {
        return Err(StandardWebhooksRefusal::Stale);
    }
    let expected = SCRATCH.with_borrow_mut(|scratch| {
        scratch.reset();
        standard_message(
            &mut scratch.message,
            message.id,
            message.timestamp.trim_ascii(),
            message.body,
        );
        let expected = h.hmac(Hash::Sha256, key, &scratch.message);
        scratch.trim();
        expected
    });
    let expected = expected.map_err(StandardWebhooksRefusal::Crypto)?;
    let matched = message
        .signatures
        .trim_ascii()
        .split(|b| *b == b' ')
        .filter_map(|entry| entry.strip_prefix(b"v1,"))
        .filter_map(Tag::decode)
        .any(|tag| expected.ct_eq(tag.bytes()));
    if matched {
        Ok(ts)
    } else {
        Err(StandardWebhooksRefusal::BadSignature)
    }
}

/// The messages the two variants sign, for the unit tests: the same builders production runs, over
/// the same scratch.
#[cfg(test)]
pub(crate) mod messages {
    use super::*;

    /// The `twilio` signed message of `url` and an optional form `body`.
    pub(crate) fn twilio(url: &Url<'_>, form: Option<&[u8]>) -> Result<Vec<u8>, FormRefusal> {
        if let Some(body) = form {
            twilio_form_check(body)?;
        }
        Ok(SCRATCH.with_borrow_mut(|scratch| {
            scratch.reset();
            build_twilio_message(scratch, url, form);
            scratch.message.clone()
        }))
    }

    /// The Standard Webhooks signed message `id.timestamp.body`.
    pub(crate) fn standard(id: &[u8], timestamp: &[u8], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        standard_message(&mut out, id, timestamp, body);
        out
    }

    /// The timestamp [`standard_webhooks_verify`] reads.
    pub(crate) fn timestamp(value: &[u8]) -> Result<u64, StandardWebhooksRefusal> {
        parse_timestamp(value)
    }

    /// A presented tag decoded onto the stack.
    pub(crate) fn tag(b64: &[u8]) -> Option<Vec<u8>> {
        Tag::decode(b64).map(|t| t.bytes().to_vec())
    }

    /// The most bytes a decoded tag may have.
    pub(crate) const TAG_MAX: usize = TAG_CAP;
}

#[cfg(test)]
#[path = "tests/signature_tests.rs"]
mod tests;
