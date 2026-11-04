// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Twilio (HMAC-SHA1) and Standard Webhooks (HMAC-SHA256) signature verification using host MACs
//! and constant-time tag comparison, with zero-copy body MACing for Standard Webhooks.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use busbar_plugin_sdk::host::{CryptoErr, Digest, Hash, HostExt};
use busbar_plugin_sdk::secure::SecureVec;

const HEX: &[u8; 16] = b"0123456789abcdef";

pub(crate) fn hex_pair(byte: u8) -> [u8; 2] {
    [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 0xf)]]
}

pub(crate) enum Refused {
    NotMine,
    Reject(&'static str),
    Crypto(CryptoErr),
}

impl From<CryptoErr> for Refused {
    fn from(e: CryptoErr) -> Self {
        Refused::Crypto(e)
    }
}

pub(crate) struct Url<'a> {
    pub origin: &'a [u8],
    pub path: &'a [u8],
    /// Query without `?`; bare trailing `?` is indistinguishable from absent on `Request.query`.
    pub query: Option<&'a [u8]>,
}

/// Upper bound on stack-decoded signature tags (covers 20-byte SHA-1 and 32-byte SHA-256).
const TAG_CAP: usize = 64;

const TWILIO_TAG_LEN: usize = 20;

const STANDARD_WEBHOOKS_TAG_LEN: usize = 32;

pub(crate) fn wipe_bytes(bytes: &mut [u8]) {
    if !bytes.is_empty() {
        bytes.fill(0);
        std::hint::black_box(bytes);
    }
}

/// Stack-decoded presented MAC tag, wiped on drop.
struct Tag {
    buf: [u8; TAG_CAP],
    len: usize,
}

impl Tag {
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
                // Failed decode may have written a partial prefix; mark full buffer for Drop wipe.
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
        self.buf[..self.len].fill(0);
        std::hint::black_box(&self.buf[..self.len]);
    }
}

/// Upper bound on non-empty Twilio form pairs accepted before allocation.
pub(crate) const MAX_FORM_PAIRS: usize = 1024;

/// Reusable per-thread buffers for Twilio canonical message assembly, wiped after each call.
#[derive(Default)]
pub(crate) struct Scratch {
    message: Vec<u8>,
    decoded: Vec<u8>,
    spans: Vec<Span>,
}

impl Scratch {
    pub(crate) const KEEP: usize = 64 * 1024;

    pub(crate) fn keepable(&self) -> bool {
        self.message.capacity().max(self.decoded.capacity()) <= Self::KEEP
    }

    fn zero_buffers(&mut self) {
        wipe_bytes(&mut self.message);
        wipe_bytes(&mut self.decoded);
    }

    fn clear_buffers(&mut self) {
        self.message.clear();
        self.decoded.clear();
        self.spans.clear();
    }

    /// Zero written bytes before clearing so discarded request data cannot linger past `len`.
    pub(crate) fn wipe(&mut self) {
        self.zero_buffers();
        self.clear_buffers();
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(test)]
impl Scratch {
    pub(crate) fn warm(&mut self, n: usize) {
        self.message.reserve(n);
    }

    pub(crate) fn capacity(&self) -> usize {
        self.message.capacity()
    }

    pub(crate) fn decoded_capacity(&self) -> usize {
        self.decoded.capacity()
    }
}

/// Byte offsets of a decoded form parameter within `Scratch::decoded` (`MAX_SIGNED_BODY <= u32::MAX`).
#[derive(Clone, Copy)]
struct Span {
    start: u32,
    name_end: u32,
    end: u32,
}

const _: () = assert!(crate::MAX_SIGNED_BODY <= u32::MAX as u64);

fn param(decoded: &[u8], span: Span) -> (&[u8], &[u8]) {
    let name_end = span.name_end as usize;
    (
        &decoded[span.start as usize..name_end],
        &decoded[name_end..span.end as usize],
    )
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strict form-decode (`+` -> space, `%XX` -> byte) requiring valid UTF-8 so lossy decoding
/// cannot alias distinct raw bodies onto the same Twilio signature.
fn form_decode(piece: &[u8], out: &mut Vec<u8>) -> bool {
    let start = out.len();
    let mut rest = piece;
    while let Some(at) = rest.iter().position(|&b| matches!(b, b'+' | b'%')) {
        out.extend_from_slice(&rest[..at]);
        out.push(match &rest[at..] {
            [b'+', tail @ ..] => {
                rest = tail;
                b' '
            }
            [b'%', hi, lo, tail @ ..] => {
                let (Some(hi), Some(lo)) = (hex_digit(*hi), hex_digit(*lo)) else {
                    return false;
                };
                rest = tail;
                (hi << 4) | lo
            }
            _ => return false,
        });
    }
    out.extend_from_slice(rest);
    std::str::from_utf8(&out[start..]).is_ok()
}

fn decode_form(body: &[u8], scratch: &mut Scratch) -> Result<(), &'static str> {
    const BAD_FORM: &str = "bad-form-body";
    let pieces = || body.split(|b| *b == b'&').filter(|piece| !piece.is_empty());
    let mut count = 0;
    let mut max_decoded = 0;
    for piece in pieces() {
        count += 1;
        if count > MAX_FORM_PAIRS {
            return Err("too-many-form-pairs");
        }
        max_decoded += piece.len();
    }
    let Scratch { decoded, spans, .. } = scratch;
    wipe_bytes(decoded);
    decoded.clear();
    spans.clear();
    // Reserve the bounded decoded size while `decoded` is empty so form decoding cannot
    // reallocate and release an earlier allocation containing unwiped callback bytes.
    decoded.reserve(max_decoded);
    spans.reserve(count);
    for piece in pieces() {
        let (name, value) = match piece.iter().position(|b| *b == b'=') {
            Some(at) => (&piece[..at], &piece[at + 1..]),
            None => (piece, &piece[piece.len()..]),
        };
        let at = decoded.len();
        if !form_decode(name, decoded) {
            return Err(BAD_FORM);
        }
        let name_end = decoded.len();
        if !form_decode(value, decoded) {
            return Err(BAD_FORM);
        }
        let end = decoded.len();
        spans.push(Span {
            start: at as u32,
            name_end: name_end as u32,
            end: end as u32,
        });
    }
    let decoded: &[u8] = decoded;
    order_params(decoded, spans);
    spans.dedup_by(|a, b| param(decoded, *a) == param(decoded, *b));
    Ok(())
}

/// In-place O(n log n) heapsort required by Twilio's canonical parameter ordering (bounded by
/// [`MAX_FORM_PAIRS`]); instability is benign because equal pairs are deduplicated immediately.
fn order_params(decoded: &[u8], spans: &mut [Span]) {
    fn sift_down(decoded: &[u8], spans: &mut [Span], mut root: usize, end: usize) {
        loop {
            let mut child = 2 * root + 1;
            if child >= end {
                return;
            }
            if child + 1 < end && param(decoded, spans[child]) < param(decoded, spans[child + 1]) {
                child += 1;
            }
            if param(decoded, spans[root]) >= param(decoded, spans[child]) {
                return;
            }
            spans.swap(root, child);
            root = child;
        }
    }
    let len = spans.len();
    for root in (0..len / 2).rev() {
        sift_down(decoded, spans, root, len);
    }
    for end in (1..len).rev() {
        spans.swap(0, end);
        sift_down(decoded, spans, 0, end);
    }
}

/// Assemble path, optional `?query`, and sorted form pairs after `room` leading bytes reserved for the origin.
fn twilio_message<'s>(room: usize, url: &Url<'_>, scratch: &'s mut Scratch) -> &'s mut [u8] {
    let Scratch {
        message,
        decoded,
        spans,
    } = scratch;
    let form_bytes: usize = spans
        .iter()
        .map(|span| (span.end - span.start) as usize)
        .sum();
    let query = url.query.map_or(0, |query| query.len() + 1);
    wipe_bytes(message);
    message.clear();
    message.reserve(room + url.path.len() + query + form_bytes);
    message.resize(room, 0);
    message.extend_from_slice(url.path);
    if let Some(query) = url.query {
        message.push(b'?');
        message.extend_from_slice(query);
    }
    for span in &*spans {
        message.extend_from_slice(&decoded[span.start as usize..span.end as usize]);
    }
    message
}

/// Right-align `origin` immediately before `room` and return the resulting signed slice.
fn under<'m>(message: &'m mut [u8], room: usize, origin: &[u8]) -> &'m [u8] {
    let at = room - origin.len();
    message[at..room].copy_from_slice(origin);
    &message[at..]
}

#[derive(Clone, Copy)]
pub(crate) struct Sent<'a> {
    pub form: Option<&'a [u8]>,
    pub presented: &'a [u8],
}

/// Verify Twilio HMAC-SHA1 against `url.origin` and optional `alternate_origin` (evaluating both),
/// writing the canonical-origin SHA-256 into `out` for replay keying.
pub(crate) fn twilio_verify(
    h: &impl HostExt,
    key: &[u8],
    url: &Url<'_>,
    alternate_origin: Option<&[u8]>,
    sent: &Sent<'_>,
    scratch: &mut Scratch,
    out: &mut Digest,
) -> Result<(), Refused> {
    const MISMATCH: Refused = Refused::Reject("twilio-mismatch");
    let Sent { form, presented } = *sent;
    let Some(tag) =
        Tag::decode(presented.trim_ascii()).filter(|tag| tag.bytes().len() == TWILIO_TAG_LEN)
    else {
        return Err(MISMATCH);
    };
    struct WipeOnExit<'a>(&'a mut Scratch);
    impl Drop for WipeOnExit<'_> {
        fn drop(&mut self) {
            self.0.wipe();
        }
    }
    let guard = WipeOnExit(scratch);
    decode_form(form.unwrap_or_default(), guard.0).map_err(Refused::Reject)?;
    let room = url
        .origin
        .len()
        .max(alternate_origin.map_or(0, <[u8]>::len));
    let message = twilio_message(room, url, guard.0);
    let mut matched = false;
    let mut mac = Digest::empty();
    for origin in [Some(url.origin), alternate_origin].into_iter().flatten() {
        let signed = under(message, room, origin);
        h.hmac_into(Hash::Sha1, key, signed, &mut mac)?;
        matched |= mac.ct_eq(tag.bytes());
    }
    if !matched {
        return Err(MISMATCH);
    }
    let signed = under(message, room, url.origin);
    h.digest_into(Hash::Sha256, signed, out)?;
    Ok(())
}

pub(crate) fn query_param<'q>(query: &'q [u8], name: &[u8]) -> Option<&'q [u8]> {
    query.split(|b| *b == b'&').find_map(|pair| {
        let at = pair.iter().position(|b| *b == b'=')?;
        (&pair[..at] == name).then_some(&pair[at + 1..])
    })
}

/// Compare public `bodySHA256` hex against SHA-256(body); constant-time is unnecessary because the
/// URL signature authenticates the digest.
pub(crate) fn body_sha256_matches(
    h: &impl HostExt,
    body: &[u8],
    expected_hex: &[u8],
) -> Result<bool, CryptoErr> {
    if expected_hex.len() != 64 || !expected_hex.iter().all(u8::is_ascii_hexdigit) {
        return Ok(false);
    }
    let mut digest = Digest::empty();
    h.digest_into(Hash::Sha256, body, &mut digest)?;
    Ok(digest
        .as_slice()
        .iter()
        .copied()
        .flat_map(hex_pair)
        .zip(expected_hex)
        .all(|(want, got)| want == got.to_ascii_lowercase()))
}

/// Decode a trimmed Standard Webhooks base64 secret (optional `whsec_` prefix) into wiping custody.
pub(crate) fn standard_webhooks_key(secret: &[u8]) -> Option<SecureVec> {
    let b64 = secret.strip_prefix(b"whsec_").unwrap_or(secret);
    let mut key = SecureVec::zeroed(b64.len() / 4 * 3 + 3);
    let len = STANDARD.decode_slice(b64, &mut key[..]).ok()?;
    key.truncate(len);
    (len != 0).then_some(key)
}

fn parse_timestamp(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0_u64, |seconds, b| {
        let digit = b.checked_sub(b'0').filter(|digit| *digit < 10)?;
        seconds.checked_mul(10)?.checked_add(u64::from(digit))
    })
}

fn standard_parts<'a>(id: &'a [u8], timestamp: &'a [u8], body: &'a [u8]) -> [&'a [u8]; 5] {
    [id, b".", timestamp, b".", body]
}

pub(crate) struct Message<'a> {
    pub id: &'a [u8],
    pub timestamp: &'a [u8],
    pub body: &'a [u8],
    pub signatures: &'a [u8],
}

impl Message<'_> {
    fn validate_metadata(&self, now: u64, tolerance_secs: u64) -> Result<(&[u8], u64), Refused> {
        let timestamp = self.timestamp.trim_ascii();
        let Some(ts) = parse_timestamp(timestamp) else {
            return Err(Refused::Reject("bad-timestamp"));
        };
        if now.abs_diff(ts) > tolerance_secs {
            return Err(Refused::Reject("stale"));
        }
        // `.` delimits `id.timestamp.body` in the signed message.
        if self.id.is_empty() || self.id.contains(&b'.') {
            return Err(Refused::Reject("bad-id"));
        }
        Ok((timestamp, ts))
    }
}

/// Verify Standard Webhooks `v1` HMAC-SHA256 signatures within `tolerance_secs`, returning the parsed timestamp.
pub(crate) fn standard_webhooks_verify(
    h: &impl HostExt,
    key: &[u8],
    message: &Message<'_>,
    now: u64,
    tolerance_secs: u64,
) -> Result<u64, Refused> {
    let (timestamp, ts) = message.validate_metadata(now, tolerance_secs)?;
    let mut tags = message
        .signatures
        .trim_ascii()
        .split(|b| *b == b' ')
        .filter_map(|entry| entry.strip_prefix(b"v1,"))
        .filter_map(Tag::decode)
        .filter(|tag| tag.bytes().len() == STANDARD_WEBHOOKS_TAG_LEN);
    let Some(first) = tags.next() else {
        return Err(Refused::Reject("bad-signature"));
    };
    let signed = standard_parts(message.id, timestamp, message.body);
    let mut expected = Digest::empty();
    h.hmac_parts_into(Hash::Sha256, key, &signed, &mut expected)?;
    if expected.ct_eq(first.bytes()) || tags.any(|tag| expected.ct_eq(tag.bytes())) {
        Ok(ts)
    } else {
        Err(Refused::Reject("bad-signature"))
    }
}

#[cfg(test)]
#[path = "tests/signature_tests.rs"]
mod tests;
