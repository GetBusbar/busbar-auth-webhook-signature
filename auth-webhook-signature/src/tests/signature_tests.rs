//! What each variant signs, and the pure helpers around it, with no host: the signed messages the
//! production builders assemble are checked against plain owned reference constructions. The MACs over
//! them (HMAC-SHA1 and HMAC-SHA256 by the host) are exercised end to end, against the published
//! vectors, by the SDK auth suite (`auth-webhook-signature-plugin/tests/suite.rs`).

use super::*;

/// The `twilio` signed message of `url` and an optional form `body`, as production builds it,
/// under the URL's own origin.
fn twilio(url: &Url<'_>, form: Option<&[u8]>) -> Result<Vec<u8>, &'static str> {
    let room = url.origin.len();
    let mut scratch = Scratch::default();
    decode_form(form.unwrap_or_default(), &mut scratch)?;
    let message = twilio_message(room, url, &mut scratch);
    Ok(under(message, room, url.origin).to_vec())
}

/// A presented tag decoded onto the stack.
fn tag(b64: &[u8]) -> Option<Vec<u8>> {
    Tag::decode(b64).map(|tag| tag.bytes().to_vec())
}

/// The timestamp a `webhook-timestamp` value states, as the verifier reads it.
fn timestamp(value: &[u8]) -> Option<u64> {
    parse_timestamp(value.trim_ascii())
}

/// Twilio's published request-validation example (its docs and every official helper library's
/// tests): this URL, these POST parameters.
const ORIGIN: &[u8] = b"https://mycompany.com";
const PATH: &[u8] = b"/myapp.php";
const QUERY: &[u8] = b"foo=1&bar=2";
const BODY: &[u8] = b"To=%2B18005551212&From=%2B12349013030&Digits=1234&Caller=%2B12349013030&CallSid=CA1234567890ABCDE";
/// The string Twilio's validators sign for it: the URL, then each sorted parameter's name and value.
const PUBLISHED_SIGNED: &[u8] = b"https://mycompany.com/myapp.php?foo=1&bar=2CallSidCA1234567890ABCDECaller+12349013030Digits1234From+12349013030To+18005551212";

fn url() -> Url<'static> {
    Url {
        origin: ORIGIN,
        path: PATH,
        query: Some(QUERY),
    }
}

/// An `application/x-www-form-urlencoded` body as Twilio signs it, decoded the plain, owned way:
/// each `name=value` pair percent-decoded (`+` is a space), in body order. `None` = not a form body:
/// a `%` that does not open two hex digits, or decoded bytes that are not UTF-8. This is the
/// reference the production decoder (one strict pass of its own) must agree with.
fn form_params(body: &[u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    let strict = body.iter().enumerate().all(|(at, b)| {
        *b != b'%'
            || body
                .get(at + 1..at + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
    });
    let text = strict && percent_encoding::percent_decode(body).decode_utf8().is_ok();
    text.then(|| {
        form_urlencoded::parse(body)
            .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
            .collect()
    })
}

/// The reference construction the production path must agree with: `url`, then each parameter's name
/// and value as Twilio's reference validators build it — the DISTINCT names sorted, and under each
/// name its DISTINCT values sorted (a repeated identical `name=value` pair is signed once).
fn twilio_signed_string(url: &[u8], params: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut pairs: Vec<(&[u8], &[u8])> = params
        .iter()
        .map(|(n, v)| (n.as_slice(), v.as_slice()))
        .collect();
    pairs.sort();
    pairs.dedup();
    let mut out = url.to_vec();
    for (name, value) in pairs {
        out.extend_from_slice(name);
        out.extend_from_slice(value);
    }
    out
}

fn assembled(origin: &[u8], path: &[u8], query: Option<&[u8]>) -> Vec<u8> {
    let mut url = origin.to_vec();
    url.extend_from_slice(path);
    if let Some(q) = query {
        url.push(b'?');
        url.extend_from_slice(q);
    }
    url
}

#[test]
fn twilios_published_vector_assembles_the_published_signed_string() {
    assert_eq!(twilio(&url(), Some(BODY)), Ok(PUBLISHED_SIGNED.to_vec()));
}

/// The URL the HMAC covers is the configured origin, the received path, and `?query` when the request
/// had one, with or without a query.
#[test]
fn twilio_url_parts_sign_the_assembled_url() {
    for (path, query) in [
        (&b"/myapp.php"[..], Some(&b"foo=1&bar=2"[..])),
        (b"/myapp.php", None),
        (b"", Some(b"")),
        (b"", None),
        (b"/a?b", Some(b"c=%20d")),
    ] {
        let url = Url {
            origin: ORIGIN,
            path,
            query,
        };
        assert_eq!(
            twilio(&url, None),
            Ok(assembled(ORIGIN, path, query)),
            "{path:?} {query:?}"
        );
    }
}

/// The production form path (borrowed pairs, decoded once into one buffer) signs exactly what the owned
/// reference signs: the same pair order, dedup and decoding, and refuses a body that is not a form body.
#[test]
fn the_borrowed_form_path_signs_exactly_as_the_owned_parameters() {
    let bodies: &[&[u8]] = &[
        b"",
        b"&&&",
        BODY,
        b"a=b&ab=&a=b&a",
        b"ab&a=b&a%3Db=c",
        b"x=%41&x=A&x=a+b&x=a%20b&x=%c3%a9",
        b"Z=last&A=z&A=b&A=b&=v&n=",
        b"b=2&a=10&a=9&a=1",
        b"a&a=&b",
        b"a=&a&a=x",
        b"%3D=1&=%3D1&=&",
        b"a%3D=b&a=%3Db&a%3Db",
        b"+=+&%20=%20&%20=+",
    ];
    for body in bodies {
        let params = form_params(body).expect("a form body");
        let want = twilio_signed_string(&assembled(ORIGIN, PATH, Some(QUERY)), &params);
        assert_eq!(
            twilio(&url(), Some(body)),
            Ok(want),
            "{}",
            String::from_utf8_lossy(body)
        );
    }
}

/// A repeated identical pair is signed once, and a name's distinct values are signed sorted: the
/// reference validators' `sorted(set(names))`, then `sorted(set(values))` under each.
#[test]
fn a_repeated_pair_is_signed_once_and_a_names_values_sorted() {
    let origin = Url {
        origin: b"u",
        path: b"",
        query: None,
    };
    assert_eq!(
        twilio(&origin, Some(b"Digits=1&To=%2B1&Digits=1")),
        twilio(&origin, Some(b"Digits=1&To=%2B1")),
    );
    assert_eq!(
        twilio(&origin, Some(b"A=z&A=b&A=b")),
        Ok(b"uAbAz".to_vec()),
        "distinct values, sorted"
    );
}

#[test]
fn a_form_body_decodes_plus_and_percent_escapes() {
    let origin = Url {
        origin: b"",
        path: b"",
        query: None,
    };
    assert_eq!(
        twilio(&origin, Some(b"a=x+y&b=%41%2b&c&=v")),
        Ok(b"vax ybA+c".to_vec()),
        "the sorted (name, value) pairs ('', v) (a, x y) (b, A+) (c, '')"
    );
    assert_eq!(twilio(&origin, Some(b"")), Ok(Vec::new()), "an empty form");
    assert_eq!(form_params(b"a=%4"), None, "a truncated escape");
    assert_eq!(form_params(b"a=%zz"), None, "a non-hex escape");
}

/// A `twilio` form body is text. Twilio signs its parameters as UTF-8 strings, so a body whose
/// decoded bytes are not UTF-8 is not a form body Twilio sent, and is refused before its signature is
/// judged, as a malformed escape is. Judging it over a lossy decode instead would let `%FF` and
/// `%EF%BF%BD` (U+FFFD) share one signature.
#[test]
fn a_form_body_that_is_not_text_is_refused() {
    for bad in [
        &b"a=%"[..],
        b"a=%4",
        b"a=%zz&b=1",
        b"ok=1&%g0=x",
        b"n=v&m=%2",
        b"k=%ff",
        b"k=%ff%00&k=%FF",
        b"k=%C3",
        b"%80=v",
        b"a=%C3&b=%A9",
        b"a=%ED%A0%80",
    ] {
        assert_eq!(
            twilio(&url(), Some(bad)),
            Err("bad-form-body"),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
    let origin = Url {
        origin: b"",
        path: b"",
        query: None,
    };
    assert_eq!(
        twilio(&origin, Some(b"k=%C3%A9%EF%BF%BD")),
        Ok("k\u{e9}\u{fffd}".as_bytes().to_vec())
    );
}

/// A form body may carry at most [`MAX_FORM_PAIRS`] non-empty pairs. One at the cap builds its message
/// (empty pairs between them do not count); one pair more is refused before anything is decoded.
#[test]
fn a_twilio_form_body_over_the_pair_cap_is_refused_and_one_at_it_is_built() {
    let body = |pairs: usize| {
        (0..pairs)
            .map(|i| format!("p{i}=v{i}"))
            .collect::<Vec<_>>()
            .join("&&")
    };
    assert_eq!(MAX_FORM_PAIRS, 1024);
    let at_cap = body(1024);
    let params = form_params(at_cap.as_bytes()).expect("a form body");
    assert_eq!(params.len(), 1024);
    assert_eq!(
        twilio(&url(), Some(at_cap.as_bytes())),
        Ok(twilio_signed_string(
            &assembled(ORIGIN, PATH, Some(QUERY)),
            &params
        ))
    );
    let over = body(1025);
    assert_eq!(
        twilio(&url(), Some(over.as_bytes())),
        Err("too-many-form-pairs")
    );
    assert_eq!(
        twilio(&url(), Some("a&".repeat(1 << 16).as_bytes())),
        Err("too-many-form-pairs")
    );
}

#[test]
fn a_json_body_is_bound_by_the_body_sha256_its_url_carries() {
    assert_eq!(
        query_param(b"x=1&bodySHA256=abc&y=2", b"bodySHA256"),
        Some(&b"abc"[..])
    );
    assert_eq!(query_param(b"x=1", b"bodySHA256"), None);
    assert_eq!(query_param(b"bodySHA256", b"bodySHA256"), None, "no value");
    assert_eq!(
        query_param(b"xbodySHA256=1", b"bodySHA256"),
        None,
        "a whole name"
    );
}

/// A presented tag decoded onto the stack is exactly what the owned decode gave whenever the decoded
/// value fits ([`TAG_CAP`] bytes, more than either tag), and is refused otherwise: a longer value can
/// never equal a 20- or 32-byte tag, and a value that is not base64 never could.
#[test]
fn a_stack_decoded_tag_is_the_owned_decode_of_every_value_that_can_be_a_tag() {
    let mut inputs: Vec<Vec<u8>> = Vec::new();
    for len in 0..=80_usize {
        let raw: Vec<u8> = (0..len).map(|i| (i * 37 + len) as u8).collect();
        let b64 = STANDARD.encode(&raw);
        inputs.push(b64.clone().into_bytes());
        inputs.push(b64.trim_end_matches('=').as_bytes().to_vec());
        inputs.push(format!("{b64}=").into_bytes());
        inputs.push(format!(" {b64}").into_bytes());
        inputs.push(format!("{b64}!").into_bytes());
        if let Some(last) = b64.len().checked_sub(2) {
            let mut flipped = b64.clone().into_bytes();
            flipped[last] ^= 1;
            inputs.push(flipped);
        }
    }
    inputs.extend([
        b"".to_vec(),
        b"!!".to_vec(),
        b"====".to_vec(),
        b"AA==AA==".to_vec(),
    ]);
    for input in inputs {
        let owned = STANDARD.decode(&input).ok();
        let stacked = tag(&input);
        match owned {
            Some(v) if v.len() <= TAG_CAP => assert_eq!(stacked, Some(v), "{input:?}"),
            _ => assert_eq!(stacked, None, "{input:?}"),
        }
    }
}

/// The Standard Webhooks message is `id.timestamp.body`, handed to the host as five parts that borrow
/// the request (the body part IS the request's body: same address, same length, no copy), and the
/// timestamp is a decimal count of seconds, surrounding ASCII whitespace ignored.
#[test]
fn the_standard_webhooks_message_and_timestamp() {
    let body: &[u8] = br#"{"test": 2432232314}"#;
    let parts = standard_parts(b"msg_p5jXN8AQM9LWM0D4loKWxJek", b"1614265330", body);
    assert_eq!(
        parts.concat(),
        br#"msg_p5jXN8AQM9LWM0D4loKWxJek.1614265330.{"test": 2432232314}"#.to_vec()
    );
    assert!(
        core::ptr::eq(parts[4], body),
        "the body is signed where it lies"
    );
    assert_eq!(parts[1], b".");
    assert_eq!(parts[3], b".");
    // An empty id, timestamp or body is still its own part: the separators never move.
    assert_eq!(standard_parts(b"", b"", b"").concat(), b"..".to_vec());
    assert_eq!(timestamp(b"1614265330"), Some(1_614_265_330));
    assert_eq!(timestamp(b" \t1614265330\t "), Some(1_614_265_330));
    assert_eq!(timestamp(b"0"), Some(0));
    assert_eq!(timestamp(b"0001614265330"), Some(1_614_265_330));
    assert_eq!(timestamp(b"18446744073709551615"), Some(u64::MAX));
    for bad in [
        &b""[..],
        b" ",
        b"+1",
        b"-1",
        b"1.5",
        b"1e3",
        b"0x10",
        b"12 34",
        b"18446744073709551616",
        b"\xff",
    ] {
        assert_eq!(timestamp(bad), None, "{bad:?}");
    }
}

#[test]
fn standard_webhooks_identifier_grammar() {
    let message = |id| Message {
        id,
        timestamp: b"42",
        body: b"",
        signatures: b"",
    };

    for id in [&b"msg_42"[..], b"\xff"] {
        assert!(message(id).validate_metadata(42, 0).is_ok(), "{id:?}");
    }
    for id in [&b""[..], b".", b"msg.1", b".msg", b"msg."] {
        assert!(
            matches!(
                message(id).validate_metadata(42, 0),
                Err(Refused::Reject("bad-id"))
            ),
            "{id:?}"
        );
    }
}

/// The reason word of a refused message's metadata at `now` (tolerance 300 s); `None` = it passes.
fn metadata_reason(id: &[u8], timestamp: &[u8], now: u64) -> Option<&'static str> {
    let message = Message {
        id,
        timestamp,
        body: b"",
        signatures: b"",
    };
    match message.validate_metadata(now, 300) {
        Ok(_) => None,
        Err(Refused::Reject(reason)) => Some(reason),
        Err(_) => panic!("metadata is refused only by a reason word"),
    }
}

/// The reason words of the metadata check: a timestamp outside the tolerance, either way, is `stale`;
/// one that is no decimal count of seconds (or is empty) is `bad-timestamp`; and both are judged
/// before the identifier, so a bad id never masks them.
#[test]
fn standard_webhooks_metadata_reason_words() {
    assert_eq!(metadata_reason(b"msg_1", b"1000", 1000), None);
    assert_eq!(metadata_reason(b"msg_1", b"1000", 1300), None);
    assert_eq!(metadata_reason(b"msg_1", b"1000", 700), None);
    assert_eq!(metadata_reason(b"msg_1", b"1000", 1301), Some("stale"));
    assert_eq!(metadata_reason(b"msg_1", b"1000", 699), Some("stale"));
    for bad in [&b""[..], b" ", b"soon", b"-1", b"+1", b"1.5", b"12 34"] {
        assert_eq!(
            metadata_reason(b"msg_1", bad, 1000),
            Some("bad-timestamp"),
            "{bad:?}"
        );
    }
    // Judged before the identifier.
    assert_eq!(metadata_reason(b"", b"soon", 1000), Some("bad-timestamp"));
    assert_eq!(metadata_reason(b"a.b", b"", 1000), Some("bad-timestamp"));
    assert_eq!(metadata_reason(b"", b"1000", 5000), Some("stale"));
    assert_eq!(metadata_reason(b"a.b", b"1000", 0), Some("stale"));
    assert_eq!(metadata_reason(b"", b"1000", 1000), Some("bad-id"));
    assert_eq!(metadata_reason(b"a.b", b"1000", 1000), Some("bad-id"));
}

/// A scratch is kept for the next call only while its two byte buffers stay within [`Scratch::KEEP`]:
/// a fresh one is kept, one grown past it in either buffer is dropped.
#[test]
fn a_scratch_grown_past_the_keep_limit_is_not_kept() {
    assert!(Scratch::default().keepable());
    let mut message_grown = Scratch::default();
    message_grown.message.reserve(Scratch::KEEP + 1);
    assert!(!message_grown.keepable());
    let mut decoded_grown = Scratch::default();
    decoded_grown.decoded.reserve(Scratch::KEEP + 1);
    assert!(!decoded_grown.keepable());
}

/// One message buffer serves both accepted spellings of the origin: each is written so that it
/// ends where the path starts, whichever of the two is the longer, in either order of use.
#[test]
fn one_message_buffer_signs_under_either_spelling_of_the_origin() {
    let params = form_params(BODY).expect("a form body");
    for (origin, alternate) in [
        (&b"https://h"[..], &b"https://h:443"[..]),
        (b"https://h:443", b"https://h"),
    ] {
        let url = Url {
            origin,
            path: PATH,
            query: Some(QUERY),
        };
        let room = origin.len().max(alternate.len());
        let mut scratch = Scratch::default();
        decode_form(BODY, &mut scratch).expect("a form body");
        let message = twilio_message(room, &url, &mut scratch);
        for spelling in [origin, alternate, origin] {
            assert_eq!(
                under(message, room, spelling),
                twilio_signed_string(&assembled(spelling, PATH, Some(QUERY)), &params),
                "{}",
                String::from_utf8_lossy(spelling)
            );
        }
    }
}

/// A form name or value is decoded in one strict pass: `+` is a space, `%XX` its byte in either hex
/// case, and nothing is appended for an empty piece.
#[test]
fn a_form_piece_is_decoded_in_one_strict_pass() {
    let decode = |piece: &[u8]| {
        let mut out = b"kept".to_vec();
        form_decode(piece, &mut out).then(|| out.split_off(4))
    };
    assert_eq!(decode(b""), Some(Vec::new()));
    assert_eq!(decode(b"a+b%2B%2b%41"), Some(b"a b++A".to_vec()));
    assert_eq!(decode(b"%c3%A9"), Some("\u{e9}".as_bytes().to_vec()));
    for bad in [&b"%"[..], b"%4", b"%4g", b"%g4", b"x%", b"%c3", b"%ff"] {
        assert_eq!(decode(bad), None, "{bad:?}");
    }
}

struct CountingHost {
    digests: std::cell::Cell<usize>,
    hmacs: std::cell::Cell<usize>,
    hmac_parts: std::cell::Cell<usize>,
    hmac_parts_ok: bool,
    /// Whether the host logs (at every level); the lines it was given.
    logs: bool,
    logged: std::cell::RefCell<Vec<String>>,
}

impl CountingHost {
    fn new() -> Self {
        Self {
            digests: std::cell::Cell::new(0),
            hmacs: std::cell::Cell::new(0),
            hmac_parts: std::cell::Cell::new(0),
            hmac_parts_ok: false,
            logs: false,
            logged: std::cell::RefCell::new(Vec::new()),
        }
    }

    fn logging() -> Self {
        Self {
            logs: true,
            ..Self::new()
        }
    }

    fn accepting_hmac_parts() -> Self {
        Self {
            hmac_parts_ok: true,
            ..Self::new()
        }
    }
}

impl HostExt for CountingHost {
    fn now_ns(&self) -> u64 {
        0
    }
    fn now_s(&self) -> u64 {
        0
    }
    fn mono_ns(&self) -> u64 {
        0
    }
    fn random<const N: usize>(&self) -> Result<[u8; N], CryptoErr> {
        Err(CryptoErr::Unavailable)
    }
    fn random_vec(&self, _len: usize) -> Result<Vec<u8>, CryptoErr> {
        Err(CryptoErr::Unavailable)
    }
    fn random_into(&self, _buf: &mut [u8]) -> Result<(), CryptoErr> {
        Err(CryptoErr::Unavailable)
    }
    fn digest_into(&self, _h: Hash, _data: &[u8], _out: &mut Digest) -> Result<(), CryptoErr> {
        self.digests.set(self.digests.get() + 1);
        Err(CryptoErr::Rng)
    }
    fn hmac_into(
        &self,
        _h: Hash,
        _key: &[u8],
        _data: &[u8],
        _out: &mut Digest,
    ) -> Result<(), CryptoErr> {
        self.hmacs.set(self.hmacs.get() + 1);
        Err(CryptoErr::Unavailable)
    }
    fn hmac_parts_into(
        &self,
        _h: Hash,
        _key: &[u8],
        _parts: &[&[u8]],
        _out: &mut Digest,
    ) -> Result<(), CryptoErr> {
        self.hmac_parts.set(self.hmac_parts.get() + 1);
        if self.hmac_parts_ok {
            Ok(())
        } else {
            Err(CryptoErr::Rng)
        }
    }
    fn pbkdf2_sha256_into(
        &self,
        _password: &[u8],
        _salt: &[u8],
        _iterations: u32,
        _out: &mut Digest,
    ) -> Result<(), CryptoErr> {
        Err(CryptoErr::Unavailable)
    }
    fn hash_stream(&self, _h: Hash) -> Result<busbar_plugin_sdk::host::HashStream<'_>, CryptoErr> {
        Err(CryptoErr::Unavailable)
    }
    fn verify(
        &self,
        _sig: busbar_plugin_sdk::host::Sig,
        _key: busbar_plugin_sdk::host::Key<'_>,
        _msg: &[u8],
        _signature: &[u8],
    ) -> Result<bool, CryptoErr> {
        Err(CryptoErr::Unavailable)
    }
    fn sign(
        &self,
        _alg: busbar_plugin_sdk::host::SignAlg,
        _pkcs8: &[u8],
        _msg: &[u8],
    ) -> Result<Vec<u8>, CryptoErr> {
        Err(CryptoErr::Unavailable)
    }
    fn aead_seal(&self, _key: &[u8], _aad: &[u8], _plaintext: &[u8]) -> Result<Vec<u8>, CryptoErr> {
        Err(CryptoErr::Unavailable)
    }
    fn aead_open(
        &self,
        _key: &[u8],
        _nonce: &[u8; 12],
        _aad: &[u8],
        _sealed: &[u8],
    ) -> Result<busbar_plugin_sdk::host::Plaintext, CryptoErr> {
        Err(CryptoErr::Unavailable)
    }
    fn aead_seal_explicit_into(
        &self,
        _key: &[u8],
        _nonce: &[u8; 12],
        _aad: &[u8],
        _plaintext: &[u8],
        _out: &mut Vec<u8>,
    ) -> Result<(), CryptoErr> {
        Err(CryptoErr::Unavailable)
    }
    fn aead_open_into(
        &self,
        _key: &[u8],
        _nonce: &[u8; 12],
        _aad: &[u8],
        _sealed: &[u8],
        _out: &mut Vec<u8>,
    ) -> Result<(), CryptoErr> {
        Err(CryptoErr::Unavailable)
    }
    fn aes_ctr_into(
        &self,
        _key: &[u8],
        _iv: &[u8; 16],
        _data: &[u8],
        _out: &mut Vec<u8>,
    ) -> Result<(), CryptoErr> {
        Err(CryptoErr::Unavailable)
    }
    fn rsa_oaep_sha1_encrypt(
        &self,
        _public: busbar_plugin_sdk::host::Key<'_>,
        _plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoErr> {
        Err(CryptoErr::Unavailable)
    }
    fn log(&self, _level: u32, msg: &str) {
        if self.logs {
            self.logged.borrow_mut().push(msg.to_owned());
        }
    }
    fn log_error(&self, _level: u32, _error: u16, _msg: &str) {}
    fn log_enabled(&self, _level: u32) -> bool {
        self.logs
    }
    fn deployment_id(&self) -> Option<busbar_plugin_sdk::host::DeploymentId> {
        None
    }
    fn service(
        &self,
        _id: u64,
        _call: &busbar_plugin_sdk::types::Call<'_>,
        _answer: &mut [u8],
    ) -> (busbar_plugin_sdk::types::Status, usize) {
        (busbar_plugin_sdk::types::Status::FAULT, 0)
    }
    fn child<'a>(
        &self,
        _payload: &'a [u8],
    ) -> busbar_plugin_sdk::need::need::NeedFut<'a, busbar_plugin_sdk::host::ChildAnswer> {
        unimplemented!()
    }
}

/// A rejected request's line names the variant, the subject escaped as text and the reason word, one
/// line per rejection from the thread's reused buffer; nothing is written when the host does not log
/// at info.
#[test]
fn a_rejection_is_logged_only_when_the_host_logs_at_info() {
    let quiet = CountingHost::new();
    crate::cold::log_reject(&quiet, "twilio", "s", "twilio-mismatch");
    assert!(quiet.logged.borrow().is_empty());

    let host = CountingHost::logging();
    crate::cold::log_reject(&host, "standard-webhooks", "a\"b\n", "bad-signature");
    crate::cold::log_reject(&host, "twilio", "s", "stale");
    assert_eq!(
        *host.logged.borrow(),
        [
            r#"webhook-signature: request rejected variant=standard-webhooks subject="a\"b\n" reason=bad-signature"#,
            r#"webhook-signature: request rejected variant=twilio subject="s" reason=stale"#,
        ]
    );
}

#[test]
fn body_sha256_matches_rejects_malformed_hex_without_calling_host_crypto() {
    let short = [b'a'; 63];
    let long = [b'a'; 65];
    let mut bad_char = [b'a'; 64];
    bad_char[0] = b'g';
    let mut with_space = [b'0'; 64];
    with_space[32] = b' ';

    for bad in [&b""[..], b"abc", &short, &long, &bad_char, &with_space] {
        let host = CountingHost::new();
        assert_eq!(
            body_sha256_matches(&host, br#"{"x":1}"#, bad),
            Ok(false),
            "{bad:?}"
        );
        assert_eq!(host.digests.get(), 0, "{bad:?}");
    }
}

/// Well-formed `bodySHA256` hex reaches the host digest, and a host failure there is the host's error,
/// propagated unchanged: never `Ok(false)`, which would answer `body-digest-mismatch`.
#[test]
fn body_sha256_matches_propagates_a_host_digest_failure() {
    for hex in [[b'a'; 64], [b'A'; 64], [b'0'; 64]] {
        let host = CountingHost::new();
        assert_eq!(
            body_sha256_matches(&host, br#"{"x":1}"#, &hex),
            Err(CryptoErr::Rng),
            "{hex:?}"
        );
        assert_eq!(host.digests.get(), 1, "{hex:?}");
    }
}

/// The in-place parameter order is the reference's for every length around the heap's edge cases,
/// with pairs given in reverse, interleaved and repeated.
#[test]
fn form_pairs_are_ordered_and_deduplicated_in_place() {
    for n in 0..48_usize {
        let pairs: Vec<String> = (0..n)
            .rev()
            .map(|i| format!("k{}={}", i % 7, (i * 5) % 3))
            .collect();
        let body = pairs.join("&");
        let params = form_params(body.as_bytes()).expect("a form body");
        assert_eq!(
            twilio(&url(), Some(body.as_bytes())),
            Ok(twilio_signed_string(
                &assembled(ORIGIN, PATH, Some(QUERY)),
                &params
            )),
            "{body}"
        );
    }
}

#[test]
fn standard_webhooks_verify_rejects_missing_v1_without_calling_host_crypto() {
    let oversized_b64 = [b"v1,".as_slice(), &[b'A'; 88]].concat();
    for signatures in [
        &b""[..],
        b"   ",
        b"v2,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        b"v1",
        b"v1,!!",
        b"v1,Zg=",
        &oversized_b64,
    ] {
        let host = CountingHost::new();
        let message = Message {
            id: b"msg_1",
            timestamp: b"1000",
            body: br#"{"ok":true}"#,
            signatures,
        };
        assert!(
            matches!(
                standard_webhooks_verify(&host, b"secret", &message, 1000, 300),
                Err(Refused::Reject("bad-signature"))
            ),
            "{signatures:?}"
        );
        assert_eq!(host.hmac_parts.get(), 0, "{signatures:?}");
    }
}

#[test]
fn scratch_wipe_clears_all_buffers_and_spans() {
    let mut scratch = Scratch::default();
    decode_form(b"b=2&a=secret+value", &mut scratch).expect("a form body");
    let _ = twilio_message(ORIGIN.len(), &url(), &mut scratch);
    let message_len = scratch.message.len();
    let decoded_len = scratch.decoded.len();
    assert!(message_len > 0);
    assert!(decoded_len > 0);
    assert!(!scratch.spans.is_empty());

    let message_cap = scratch.message.capacity();
    let decoded_cap = scratch.decoded.capacity();
    scratch.zero_buffers();

    assert_eq!(scratch.message.len(), message_len);
    assert_eq!(scratch.decoded.len(), decoded_len);
    assert!(scratch.message.iter().all(|&b| b == 0));
    assert!(scratch.decoded.iter().all(|&b| b == 0));

    scratch.clear_buffers();
    assert!(scratch.message.is_empty());
    assert!(scratch.decoded.is_empty());
    assert!(scratch.spans.is_empty());
    assert_eq!(scratch.message.capacity(), message_cap);
    assert_eq!(scratch.decoded.capacity(), decoded_cap);

    decode_form(b"b=2&a=secret+value", &mut scratch).expect("a form body");
    let _ = twilio_message(ORIGIN.len(), &url(), &mut scratch);
    scratch.wipe();
    assert!(scratch.message.is_empty());
    assert!(scratch.decoded.is_empty());
    assert!(scratch.spans.is_empty());
    assert_eq!(scratch.message.capacity(), message_cap);
    assert_eq!(scratch.decoded.capacity(), decoded_cap);
}

#[test]
fn wipe_bytes_zeroes_every_byte_and_accepts_empty_slice() {
    let mut empty: [u8; 0] = [];
    wipe_bytes(&mut empty);

    let mut buf = b"secret-form-data".to_vec();
    wipe_bytes(&mut buf);
    assert_eq!(buf, vec![0u8; b"secret-form-data".len()]);

    let mut bordered = b"keep-wipe-keep".to_vec();
    wipe_bytes(&mut bordered[5..9]);
    assert_eq!(&bordered, b"keep-\0\0\0\0-keep");
}

#[test]
fn twilio_verify_rejects_malformed_or_wrong_length_tag_before_form_work() {
    let valid_19 = STANDARD.encode([0u8; 19]);
    let valid_21 = STANDARD.encode([0u8; 21]);
    let valid_32 = STANDARD.encode([0u8; 32]);
    let too_many_pairs = "a=1&".repeat(MAX_FORM_PAIRS + 2);
    for presented in [
        b"".as_slice(),
        b"!!!",
        valid_19.as_bytes(),
        valid_21.as_bytes(),
        valid_32.as_bytes(),
    ] {
        for form in [Some(b"a=%zz".as_slice()), Some(too_many_pairs.as_bytes())] {
            let host = CountingHost::new();
            let mut scratch = Scratch::default();
            let mut out = Digest::empty();
            let sent = Sent { form, presented };
            assert!(
                matches!(
                    twilio_verify(
                        &host,
                        b"secret",
                        &url(),
                        None,
                        &sent,
                        &mut scratch,
                        &mut out
                    ),
                    Err(Refused::Reject("twilio-mismatch"))
                ),
                "{presented:?}"
            );
            assert_eq!(host.hmacs.get(), 0, "{presented:?}");
            assert!(scratch.decoded.is_empty());
            assert!(scratch.message.is_empty());
            assert_eq!(scratch.decoded.capacity(), 0);
            assert_eq!(scratch.message.capacity(), 0);
        }
    }
}

#[test]
fn twilio_verify_wipes_written_scratch_on_early_errors_and_duplicate_pairs() {
    let valid_20 = STANDARD.encode([0x11u8; TWILIO_TAG_LEN]);
    let host = CountingHost::new();
    let mut scratch = Scratch::default();
    let mut out = Digest::empty();

    // Early form-decode error after writing partial decoded bytes and a duplicate pair.
    let bad_form = Sent {
        form: Some(b"a=secret&a=secret&b=%zz"),
        presented: valid_20.as_bytes(),
    };
    assert!(matches!(
        twilio_verify(
            &host,
            b"secret",
            &url(),
            None,
            &bad_form,
            &mut scratch,
            &mut out
        ),
        Err(Refused::Reject("bad-form-body"))
    ));
    assert!(scratch.decoded.is_empty());
    assert!(scratch.message.is_empty());
    assert!(scratch.spans.is_empty());
    assert_eq!(host.hmacs.get(), 0);

    // Valid form with duplicate pairs reaching host HMAC error wipes both decoded and message.
    let dup_form = Sent {
        form: Some(b"b=2&a=secret&a=secret&c=3"),
        presented: valid_20.as_bytes(),
    };
    assert!(matches!(
        twilio_verify(
            &host,
            b"secret",
            &url(),
            None,
            &dup_form,
            &mut scratch,
            &mut out
        ),
        Err(Refused::Crypto(CryptoErr::Unavailable))
    ));
    assert_eq!(host.hmacs.get(), 1);
    assert!(scratch.decoded.is_empty());
    assert!(scratch.message.is_empty());
    assert!(scratch.spans.is_empty());
}

#[test]
fn standard_webhooks_verify_skips_wrong_length_tags_and_computes_hmac_once() {
    let b64_0 = format!("v1,{}", STANDARD.encode([]));
    let b64_20 = format!("v1,{}", STANDARD.encode([1u8; 20]));
    let b64_31 = format!("v1,{}", STANDARD.encode([2u8; 31]));
    let b64_33 = format!("v1,{}", STANDARD.encode([3u8; 33]));
    let b64_64 = format!("v1,{}", STANDARD.encode([4u8; 64]));
    for signatures in [&b64_0, &b64_20, &b64_31, &b64_33, &b64_64] {
        let host = CountingHost::new();
        let message = Message {
            id: b"msg_1",
            timestamp: b"1000",
            body: br#"{"ok":true}"#,
            signatures: signatures.as_bytes(),
        };
        assert!(
            matches!(
                standard_webhooks_verify(&host, b"secret", &message, 1000, 300),
                Err(Refused::Reject("bad-signature"))
            ),
            "{signatures}"
        );
        assert_eq!(host.hmac_parts.get(), 0, "{signatures}");
    }

    // Multiple 32-byte v1 tags mixed with non-v1, invalid, and wrong-length entries compute HMAC
    // exactly once.
    let t1 = STANDARD.encode([0xaa; STANDARD_WEBHOOKS_TAG_LEN]);
    let t2 = STANDARD.encode([0xbb; STANDARD_WEBHOOKS_TAG_LEN]);
    let mixed = format!("v2,{t1} v1,!! {b64_20} v1,{t1} v1,{t2}");
    let host = CountingHost::accepting_hmac_parts();
    let message = Message {
        id: b"msg_1",
        timestamp: b"1000",
        body: br#"{"ok":true}"#,
        signatures: mixed.as_bytes(),
    };
    assert!(matches!(
        standard_webhooks_verify(&host, b"secret", &message, 1000, 300),
        Err(Refused::Reject("bad-signature"))
    ));
    assert_eq!(host.hmac_parts.get(), 1);
}

#[test]
fn decode_form_reserves_bounded_decoded_size_before_writing_fields() {
    // Early decode failure on the first pair still sees the upfront reservation made while empty.
    let mut scratch = Scratch::default();
    let bad_first = format!("a=%zz&b={}", "x".repeat(512));
    assert_eq!(
        decode_form(bad_first.as_bytes(), &mut scratch),
        Err("bad-form-body")
    );
    assert!(
        scratch.decoded.capacity() >= 512,
        "decoded capacity {} must be pre-reserved before writing field bytes",
        scratch.decoded.capacity()
    );

    // Repeated duplicate pairs still reserve upfront for the bounded decoded size before writing.
    let mut dup_scratch = Scratch::default();
    let pair = "k=1234567890";
    let repeated = format!("{pair}&").repeat(64);
    assert_eq!(decode_form(repeated.as_bytes(), &mut dup_scratch), Ok(()));
    assert!(
        dup_scratch.decoded.capacity() >= pair.len() * 64,
        "decoded capacity {} must cover bounded pairs before dedup",
        dup_scratch.decoded.capacity()
    );

    // Bodies exceeding MAX_FORM_PAIRS are refused before reserving decoded scratch.
    let mut over_scratch = Scratch::default();
    let over = "a=1&".repeat(MAX_FORM_PAIRS + 1);
    assert_eq!(
        decode_form(over.as_bytes(), &mut over_scratch),
        Err("too-many-form-pairs")
    );
    assert_eq!(over_scratch.decoded.capacity(), 0);

    // Empty-pairs-only bodies allocate nothing.
    let mut empty_scratch = Scratch::default();
    assert_eq!(decode_form(b"&&&&", &mut empty_scratch), Ok(()));
    assert_eq!(empty_scratch.decoded.capacity(), 0);
}
