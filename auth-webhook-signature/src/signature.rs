// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SIGNATURES THEMSELVES: what each variant signs, and the constant-time check of a presented
//! signature against it. No settings and no I/O. The MACs are the host's (`HostExt::hmac`, IF §5.2:
//! HMAC-SHA1 for `twilio`, HMAC-SHA256 for `standard-webhooks`), every tag compared with the host
//! `Digest::ct_eq`. The Standard Webhooks message is handed to the host as parts (`HostExt::hmac_parts_into`,
//! core 3.0), so the body is MACed where it lies and never copied. The Twilio message is not a
//! concatenation of request bytes (its parameters are decoded, sorted and deduplicated), so it is built
//! once in scratch buffers that hold request data. Each thread keeps at most one bounded set of these
//! buffers for reuse, wiped after every call.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use busbar_plugin_sdk::host::{CryptoErr, Digest, Hash, HostExt};
use busbar_plugin_sdk::secure::SecureVec;

/// Lower-case hex digits.
const HEX: &[u8; 16] = b"0123456789abcdef";

/// One byte as two lower-case hex digits.
pub(crate) fn hex_pair(byte: u8) -> [u8; 2] {
    [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 0xf)]]
}

/// Why a request is not identified.
pub(crate) enum Refused {
    /// No signature of the instance's variant is presented: not this plugin's.
    NotMine,
    /// A signature was presented and is refused, with its short, secret-free reason word.
    Reject(&'static str),
    /// The host's crypto failed: never a verdict.
    Crypto(CryptoErr),
}

impl From<CryptoErr> for Refused {
    fn from(e: CryptoErr) -> Self {
        Refused::Crypto(e)
    }
}

/// The URL a `twilio` signature covers: the configured `origin`, then the received path, then `?query`
/// when the request had one, byte for byte.
pub(crate) struct Url<'a> {
    /// `scheme://authority` as configured.
    pub origin: &'a [u8],
    /// The path, raw as received.
    pub path: &'a [u8],
    /// The query without `?`; `None` = the request had none.
    ///
    /// Because `Request.query` is a plain `&str` with no query-present flag, a bare trailing `?`
    /// cannot be distinguished from no query and maps to `None` (no `?` in the signed URL), so
    /// Twilio callback URLs ending in a bare `?` are unsupported.
    pub query: Option<&'a [u8]>,
}

/// The longest decoded tag a presented signature is judged as: the HMAC-SHA1 (20 bytes) and
/// HMAC-SHA256 (32 bytes) tags both fit, so a longer decoded value can never equal the expected tag,
/// and is not the signature, exactly as a value that is not base64 is not.
const TAG_CAP: usize = 64;

/// The byte length of a Twilio HMAC-SHA1 tag.
const TWILIO_TAG_LEN: usize = 20;

/// The byte length of a Standard Webhooks HMAC-SHA256 tag.
const STANDARD_WEBHOOKS_TAG_LEN: usize = 32;

/// Zero `bytes`, preventing dead-store elimination.
fn wipe_bytes(bytes: &mut [u8]) {
    if !bytes.is_empty() {
        bytes.fill(0);
        std::hint::black_box(bytes);
    }
}

/// A presented tag, base64-decoded into a stack buffer; what the decode wrote is wiped on drop.
struct Tag {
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

/// The most non-empty `name=value` pairs a `twilio` form body may carry: far above the few dozen
/// parameters a Twilio voice, messaging or status callback carries. A body with more is refused
/// before anything is allocated for it.
pub(crate) const MAX_FORM_PAIRS: usize = 1024;

/// The buffers one `twilio` verification builds in: the signed message, the decoded form bytes and the
/// parameters' spans in them. A call reuses its thread's set when one is kept. Before building the
/// message it resets the buffer lengths, and the buffers can grow as needed. The body is bounded by
/// `MAX_SIGNED_BODY` and the parameter count by [`MAX_FORM_PAIRS`].
#[derive(Default)]
pub(crate) struct Scratch {
    message: Vec<u8>,
    decoded: Vec<u8>,
    spans: Vec<Span>,
}

impl Scratch {
    /// The largest capacity in bytes retained between calls for each of `message` and `decoded`.
    pub(crate) const KEEP: usize = 64 * 1024;

    /// Whether this scratch is small enough to keep for the next call.
    pub(crate) fn keepable(&self) -> bool {
        self.message.capacity().max(self.decoded.capacity()) <= Self::KEEP
    }

    /// Overwrite the written bytes of both byte buffers with zeros without truncating them.
    fn zero_buffers(&mut self) {
        wipe_bytes(&mut self.message);
        wipe_bytes(&mut self.decoded);
    }

    /// Empty all buffers without releasing their retained capacity.
    fn clear_buffers(&mut self) {
        self.message.clear();
        self.decoded.clear();
        self.spans.clear();
    }

    /// Zero the written bytes of both byte buffers and empty the set. Discarded bytes (such as
    /// duplicate form pairs in [`decode_form`]) are wiped before truncation, so nothing past `len`
    /// holds request data.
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
    /// Grow the message buffer to hold at least `n` bytes.
    pub(crate) fn warm(&mut self, n: usize) {
        self.message.reserve(n);
    }

    /// The message buffer's capacity.
    pub(crate) fn capacity(&self) -> usize {
        self.message.capacity()
    }
}

/// One decoded form parameter: the byte offsets of its name, value, and end. Decoding never
/// increases the input length, so the body limit bounds all three offsets.
#[derive(Clone, Copy)]
struct Span {
    start: u32,
    name_end: u32,
    end: u32,
}

const _: () = assert!(crate::MAX_SIGNED_BODY <= u32::MAX as u64);

/// The name and value `span` locates in `decoded`.
fn param(decoded: &[u8], span: Span) -> (&[u8], &[u8]) {
    let name_end = span.name_end as usize;
    (
        &decoded[span.start as usize..name_end],
        &decoded[name_end..span.end as usize],
    )
}

/// The value of one hex digit.
fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Append one form name or value to `out`, decoded (`+` is a space, `%XX` its byte). `false` = not
/// text Twilio could have sent: a `%` not followed by two hex digits (never decoded leniently), or
/// decoded bytes that are not UTF-8 (Twilio signs text; a lossy decode would let two different
/// bodies share one signature).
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

/// Decode a form into distinct pairs in `scratch.decoded`, keeping their spans ordered by name
/// and then by value.
///
/// # Errors
/// The form body's reason word: more than [`MAX_FORM_PAIRS`] non-empty pairs, or not text
/// ([`form_decode`]).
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

/// Exception to the fleet's request-path sorting ban for Twilio form signatures only. Senders
/// can submit fields in any order, but the signed bytes require decoded name then value order.
/// [`decode_form`] caps the input at [`MAX_FORM_PAIRS`] before decoding. The in-place heap sort
/// uses O(n log n) comparisons and no extra allocation. Equal pairs are byte-identical and
/// deduplicated before signing, so their relative order cannot change the signed message.
fn order_params(decoded: &[u8], spans: &mut [Span]) {
    /// Restore the max-heap order of `spans[..end]` below `root`.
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

/// Build the Twilio signed message after `room` bytes left for the origin: the path, optional
/// `?query`, and the distinct decoded form pairs in name and value order.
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

/// `message` (a [`twilio_message`] built with `room`) under `origin`: the origin is written so that
/// it ends where the path starts, and the signed message starts where the origin does.
fn under<'m>(message: &'m mut [u8], room: usize, origin: &[u8]) -> &'m [u8] {
    let at = room - origin.len();
    message[at..room].copy_from_slice(origin);
    &message[at..]
}

/// What a twilio request carries besides its URL: the raw form body of a form POST, and the presented
/// signature.
#[derive(Clone, Copy)]
pub(crate) struct Sent<'a> {
    /// The form body; `None` = the request is not a form POST.
    pub form: Option<&'a [u8]>,
    /// The signature as presented.
    pub presented: &'a [u8],
}

/// Whether `presented` is the HMAC-SHA1 (base64, as Twilio presents it) of `url` and, for a form POST,
/// of the sorted form `body`, under `key`; or of the same message with the origin replaced by
/// `alternate_origin` (the other spelling Twilio's reference validators accept). Both MACs are
/// computed over the one message buffer and both are compared when an alternate exists, whichever
/// matches.
///
/// A match writes the SHA-256 of the signed message under the configured origin into `out`: the one name
/// of this signed request whichever origin spelling it was signed with, which its replay claim keys on.
///
/// # Errors
/// The reason word of a form body or signature that is refused, or the host's crypto failing.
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

/// The value of query parameter `name` in `query` (raw, not decoded); `None` = absent.
pub(crate) fn query_param<'q>(query: &'q [u8], name: &[u8]) -> Option<&'q [u8]> {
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

/// The signing key of a Standard Webhooks secret (already trimmed): base64, with an optional `whsec_`
/// prefix. `None` = not base64, or empty. The key is decoded into a buffer sized once and wiped on
/// drop (auth material is zeroised).
pub(crate) fn standard_webhooks_key(secret: &[u8]) -> Option<SecureVec> {
    let b64 = secret.strip_prefix(b"whsec_").unwrap_or(secret);
    let mut key = SecureVec::zeroed(b64.len() / 4 * 3 + 3);
    let len = STANDARD.decode_slice(b64, &mut key[..]).ok()?;
    key.truncate(len);
    (len != 0).then_some(key)
}

/// The decimal count of seconds `digits` (a trimmed `webhook-timestamp`) states; `None` = not one.
fn parse_timestamp(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0_u64, |seconds, b| {
        let digit = b.checked_sub(b'0').filter(|digit| *digit < 10)?;
        seconds.checked_mul(10)?.checked_add(u64::from(digit))
    })
}

/// The Standard Webhooks signed message, `id.timestamp.body`, as the five parts the host MACs in order
/// (`HostExt::hmac_parts_into`, core 3.0): nothing is allocated and no byte of the body is copied.
fn standard_parts<'a>(id: &'a [u8], timestamp: &'a [u8], body: &'a [u8]) -> [&'a [u8]; 5] {
    [id, b".", timestamp, b".", body]
}

/// One Standard Webhooks message, as much of it as its signature reads.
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

impl Message<'_> {
    /// Validate the metadata and return the signed timestamp bytes and their value in seconds.
    fn validate_metadata(&self, now: u64, tolerance_secs: u64) -> Result<(&[u8], u64), Refused> {
        let timestamp = self.timestamp.trim_ascii();
        let Some(ts) = parse_timestamp(timestamp) else {
            return Err(Refused::Reject("bad-timestamp"));
        };
        if now.abs_diff(ts) > tolerance_secs {
            return Err(Refused::Reject("stale"));
        }
        // The first period delimits the raw identifier in the signed message.
        if self.id.is_empty() || self.id.contains(&b'.') {
            return Err(Refused::Reject("bad-id"));
        }
        Ok((timestamp, ts))
    }
}

/// Verify one Standard Webhooks message: only `v1` entries of its signature list are judged, `now` is
/// the wall clock in seconds, `tolerance_secs` the allowed skew either way.
///
/// `Ok` carries the timestamp, in seconds.
///
/// # Errors
/// The reason word (invalid identifier, malformed timestamp, timestamp outside the tolerance, or no
/// matching `v1` entry), or the host's crypto failing.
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
