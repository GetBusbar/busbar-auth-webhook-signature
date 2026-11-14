// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SIGNATURES THEMSELVES, as pure functions: what each variant signs, and the constant-time
//! check of a presented signature against it. No ABI, no settings, no I/O. `standard-webhooks` is
//! the contract SDK's wiped HMAC-SHA256, its tag compared with `busbar_contract::constant_time_eq`;
//! `twilio` uses the SDK's wiped HMAC-SHA1 with an opaque credential, fed the signed string in
//! parts, and compares the tag with `busbar_contract::constant_time_eq`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use busbar_contract::abi::sdk::cred::Cred;
use busbar_contract::abi::sdk::hmac::hmac_sha1;
use busbar_contract::secure::{SecureArray, SecureVec};
use percent_encoding::percent_decode;
use std::cell::RefCell;

/// Per-thread reused working buffers of one signature judgment, so a request allocates none of them
/// once its thread is warm: the signed bytes after the URL. The
/// buffers only ever hold request data (never the key) and are emptied before every use.
struct Scratch {
    /// The bytes signed after the URL.
    signed: Vec<u8>,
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
            signed: Vec::new(),
            decoded: Vec::new(),
            spans: Vec::new(),
        })
    };
}

impl Scratch {
    fn reset(&mut self) {
        self.signed.clear();
        self.decoded.clear();
        self.spans.clear();
    }

    /// Drop an outsized allocation a hostile request grew, keeping the common case's buffers.
    fn trim(&mut self) {
        self.signed.shrink_to(SCRATCH_KEEP);
        self.decoded.shrink_to(SCRATCH_KEEP);
        self.spans.shrink_to(SCRATCH_KEEP);
    }
}

/// The parameters in the order a `twilio` signature signs them, as Twilio's reference validators
/// build it: the DISTINCT names sorted, and under each name its DISTINCT values sorted (a repeated
/// identical `name=value` pair is signed once).
#[cfg(test)]
fn twilio_pairs(params: &[(Vec<u8>, Vec<u8>)]) -> Vec<(&[u8], &[u8])> {
    let mut pairs: Vec<(&[u8], &[u8])> = params
        .iter()
        .map(|(n, v)| (n.as_slice(), v.as_slice()))
        .collect();
    pairs.sort();
    pairs.dedup();
    pairs
}

#[cfg(test)]
fn twilio_parts<'a>(url: &'a [u8], params: &'a [(Vec<u8>, Vec<u8>)]) -> Vec<&'a [u8]> {
    let pairs = twilio_pairs(params);
    let mut parts = Vec::with_capacity(1 + pairs.len() * 2);
    parts.push(url);
    for (name, value) in pairs {
        parts.push(name);
        parts.push(value);
    }
    parts
}

/// The most parts a `twilio` signed string is fed to the HMAC in: the origin, the path, `?` and
/// the query, then the decoded form parameters as one part.
const MAX_SIGNED_PARTS: usize = 5;

/// A `twilio` signed string as the borrowed parts whose concatenation it is: `origin`, the received
/// path, `?query` when the request had one, and (for a form POST) the decoded parameters. The URL is
/// never assembled: the HMAC is fed the parts, and the other accepted URL spelling only swaps the
/// first part (the origin).
#[derive(Clone, Copy)]
pub(crate) struct SignedParts<'a> {
    parts: [&'a [u8]; MAX_SIGNED_PARTS],
    len: usize,
}

impl<'a> SignedParts<'a> {
    /// The URL the sender requested: `origin`, the received path, and `?query` when the request had
    /// one.
    #[must_use]
    pub(crate) fn url(origin: &'a [u8], path: &'a [u8], query: Option<&'a [u8]>) -> Self {
        match query {
            Some(q) => SignedParts {
                parts: [origin, path, b"?", q, b""],
                len: 4,
            },
            None => SignedParts {
                parts: [origin, path, b"", b"", b""],
                len: 2,
            },
        }
    }

    /// The signed string's parts, in order.
    fn parts(&mut self) -> &mut [&'a [u8]] {
        &mut self.parts[..self.len]
    }

    /// These parts followed by `last`: a URL's parts never fill every slot.
    fn then(mut self, last: &'a [u8]) -> Self {
        self.parts[self.len] = last;
        self.len += 1;
        self
    }
}

/// Judge both accepted URL spellings with one decode and one parameter ordering. Both MACs are
/// compared when an alternate exists, regardless of which one matches.
#[cfg(test)]
#[must_use]
pub(crate) fn twilio_verify_either_cred(
    key: &Cred,
    url: &[u8],
    alternate: Option<&[u8]>,
    params: &[(Vec<u8>, Vec<u8>)],
    presented: &[u8],
) -> bool {
    let Some(tag) = Tag::decode(presented.trim_ascii()) else {
        return false;
    };
    twilio_tag_matches(key, tag.bytes(), &mut twilio_parts(url, params), alternate)
}

/// [`twilio_verify_either_cred`] for a request with no signed parameters (a GET or HEAD, or a POST
/// whose URL binds the body by `bodySHA256`): `url` is the requested URL, and `alternate_origin` the
/// other accepted spelling of its origin. Both MACs are compared when an alternate exists.
#[must_use]
pub(crate) fn twilio_verify_url<'a>(
    key: &Cred,
    mut url: SignedParts<'a>,
    alternate_origin: Option<&'a [u8]>,
    presented: &[u8],
) -> bool {
    let Some(tag) = Tag::decode(presented.trim_ascii()) else {
        return false;
    };
    twilio_tag_matches(key, tag.bytes(), url.parts(), alternate_origin)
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
        // A plain fill, kept by black_box (as busbar_contract::secure's hot wipes are): only the
        // decoded prefix ever held tag bytes.
        self.buf[..self.len].fill(0);
        std::hint::black_box(&self.buf[..self.len]);
    }
}

/// Whether `tag` is the HMAC-SHA1 of `parts` under `key`, or of `parts` with its first part
/// replaced by `alternate`. Both MACs are compared when an alternate exists.
#[must_use]
fn twilio_tag_matches<'a>(
    key: &Cred,
    tag: &[u8],
    parts: &mut [&'a [u8]],
    alternate: Option<&'a [u8]>,
) -> bool {
    let expected = hmac_sha1(key, parts);
    let mut matched = busbar_contract::constant_time_eq(&expected[..], tag);
    if let Some(alternate) = alternate {
        parts[0] = alternate;
        let expected = hmac_sha1(key, parts);
        matched |= busbar_contract::constant_time_eq(&expected[..], tag);
    }
    matched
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

/// [`twilio_verify_either_cred`] over a form `body`'s parameters ([`twilio_form_pairs`]): the body's
/// pairs are counted first, and one over [`MAX_FORM_PAIRS`] is refused before anything is decoded.
/// `Err` = refused before the signature is judged (see [`FormRefusal`]).
#[cfg(test)]
pub(crate) fn twilio_form_verify_either_cred(
    key: &Cred,
    url: &[u8],
    alternate: Option<&[u8]>,
    body: &[u8],
    presented: &[u8],
) -> Result<bool, FormRefusal> {
    twilio_form_verify(
        key,
        SignedParts::url(url, b"", None),
        alternate,
        body,
        presented,
    )
}

/// [`twilio_form_verify_either_cred`] over the requested URL's parts (see [`SignedParts`]) and the
/// other accepted spelling of its origin.
pub(crate) fn twilio_form_verify(
    key: &Cred,
    url: SignedParts<'_>,
    alternate_origin: Option<&[u8]>,
    body: &[u8],
    presented: &[u8],
) -> Result<bool, FormRefusal> {
    twilio_form_check(body)?;
    let Some(tag) = Tag::decode(presented.trim_ascii()) else {
        return Ok(false);
    };
    Ok(SCRATCH.with_borrow_mut(|scratch| {
        scratch.reset();
        twilio_form_pairs(body, scratch);
        for span in &scratch.spans {
            let (name, value) = pair(&scratch.decoded, span);
            scratch.signed.extend_from_slice(name);
            scratch.signed.extend_from_slice(value);
        }
        let matched = twilio_tag_matches(
            key,
            tag.bytes(),
            url.then(scratch.signed.as_slice()).parts(),
            alternate_origin,
        );
        scratch.trim();
        matched
    }))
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
fn twilio_form_pairs(body: &[u8], scratch: &mut Scratch) {
    for (name, value) in form_urlencoded::parse(body) {
        let at = scratch.decoded.len();
        scratch.decoded.extend_from_slice(name.as_bytes());
        scratch.decoded.extend_from_slice(value.as_bytes());
        let probe = (name.as_bytes(), value.as_bytes());
        match scratch
            .spans
            .binary_search_by(|span| pair(&scratch.decoded, span).cmp(&probe))
        {
            Ok(_) => scratch.decoded.truncate(at),
            Err(place) => scratch.spans.insert(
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
#[must_use]
pub fn body_sha256_matches(body: &[u8], expected_hex: &[u8]) -> bool {
    // The plain digest, not the wiped one: neither the body nor its digest is secret, so the
    // wiped helper's copy of the body (and its per-byte wipe) buys nothing here.
    let digest = busbar_contract::abi::sdk::digest::sha256(body);
    let hex = |n: u8| b"0123456789abcdef"[usize::from(n)];
    expected_hex.len() == 64
        && digest
            .iter()
            .flat_map(|b| [hex(b >> 4), hex(b & 0xf)])
            .zip(expected_hex)
            .all(|(want, got)| want == got.to_ascii_lowercase())
}

/// The signing key of a Standard Webhooks secret: base64, with an optional `whsec_` prefix; surrounding
/// ASCII whitespace is trimmed first, then the prefix stripped.
/// `None` = not base64, or empty. The key is decoded into a buffer sized once and wiped on drop
/// (auth material is zeroised).
#[must_use]
pub(crate) fn standard_webhooks_key(secret: &[u8]) -> Option<SecureVec> {
    let secret = secret.trim_ascii();
    let b64 = secret.strip_prefix(b"whsec_").unwrap_or(secret);
    let mut key = SecureVec::zeroed(b64.len() / 4 * 3 + 3);
    let len = STANDARD.decode_slice(b64, &mut key).ok()?;
    key.truncate(len);
    (len != 0).then_some(key)
}

/// The expected HMAC-SHA256 tag of one message under `key` (the decoded secret), in a buffer that is
/// wiped on drop: the contract SDK's wiped HMAC, not `ring::hmac::Key`, whose key schedule is freed
/// unwiped. The signed message is the request's own id, timestamp and body, none of it auth
/// material, so its contiguous copy is not wiped (as the decoded `twilio` form copy is not).
pub(crate) fn standard_webhooks_expected(
    key: &[u8],
    id: &[u8],
    timestamp: &[u8],
    body: &[u8],
) -> SecureArray<32> {
    SCRATCH.with_borrow_mut(|scratch| {
        scratch.reset();
        let signed = &mut scratch.signed;
        signed.extend_from_slice(id);
        signed.push(b'.');
        signed.extend_from_slice(timestamp);
        signed.push(b'.');
        signed.extend_from_slice(body);
        let tag = busbar_contract::abi::sdk::hmac::hmac_sha256(key, signed.as_slice());
        scratch.trim();
        tag
    })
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
}

/// Verify one Standard Webhooks message: `signatures` is the `webhook-signature` header (a
/// space-separated list of `version,base64` entries; only `v1` is judged), `now` the wall clock in
/// seconds, `tolerance_secs` the allowed skew either way.
///
/// `Ok` carries the timestamp, in seconds.
///
/// # Errors
/// The timestamp is malformed or outside the tolerance, or no `v1` entry matches.
pub fn standard_webhooks_verify(
    key: &[u8],
    id: &[u8],
    timestamp: &[u8],
    body: &[u8],
    signatures: &[u8],
    now: u64,
    tolerance_secs: u64,
) -> Result<u64, StandardWebhooksRefusal> {
    let ts: u64 = std::str::from_utf8(timestamp.trim_ascii())
        .ok()
        .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|t| t.parse().ok())
        .ok_or(StandardWebhooksRefusal::BadTimestamp)?;
    if now.abs_diff(ts) > tolerance_secs {
        return Err(StandardWebhooksRefusal::Stale);
    }

    let expected = standard_webhooks_expected(key, id, timestamp.trim_ascii(), body);
    let matched = signatures
        .trim_ascii()
        .split(|b| *b == b' ')
        .filter_map(|entry| entry.strip_prefix(b"v1,"))
        .filter_map(Tag::decode)
        .any(|tag| busbar_contract::constant_time_eq(tag.bytes(), &expected[..]));
    if matched {
        Ok(ts)
    } else {
        Err(StandardWebhooksRefusal::BadSignature)
    }
}

#[cfg(test)]
#[path = "tests/signature_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/signing.rs"]
pub(crate) mod signing;
