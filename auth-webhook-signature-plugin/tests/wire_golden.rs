// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open with and without a secret NEED, every verify: each variant's admitted request and
//! each refusal) was recorded from the image before its port to the typed interface, and the image must answer
//! exactly it. A changed byte fails here with the transcript. Host crypto is the recorder's stand-in
//! (`golden::fixed`, a keyed fold over every byte of `key ‖ message`), so each test signature is built here with
//! that same function, and a signature over any other message or key does not verify.

mod golden;

use busbar_plugin_sdk::need::{need_status, op};
use busbar_plugin_sdk::records::tag;
use golden::{fixed, AuthCall, CRYPTO_FAIL};

const NOW: u64 = 1_700_000_000;

fn b64(bytes: &[u8]) -> Vec<u8> {
    b64_encode(bytes).into_bytes()
}

/// Lower-case hex.
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::new();
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0xf)]));
    }
    out
}

/// A verify call, to `/hook` with no query unless `at path, query;` leads. A macro, not a fn: the header slice
/// literal stays a field of the struct literal in the `let calls = [...]` initializer, so its temporary lives as
/// long as `calls`.
macro_rules! call {
    (at $path:expr, $query:expr; $method:expr, $headers:expr, $body:expr $(,)?) => {
        AuthCall::Verify {
            method: $method,
            path: $path,
            query: $query,
            authority: "edge.example",
            headers: $headers,
            body: $body,
            issued: b"",
            flags: 0,
            now_s: NOW,
        }
    };
    ($method:expr, $headers:expr, $body:expr $(,)?) => {
        call!(at "/hook", ""; $method, $headers, $body)
    };
}

/// A Standard Webhooks signature header over `id`, `ts` and `body`, keyed by the one-byte key `k`.
fn standard_sig(id: &[u8], ts: &str, body: &[u8]) -> Vec<u8> {
    let mac = fixed(32, &[b"k", id, b".", ts.as_bytes(), b".", body]);
    [b"v1,".to_vec(), b64(&mac)].concat()
}

fn twilio(settings: &[u8], answer: impl FnMut(&[u8]) -> Vec<u8>) -> String {
    let sig = |msg: &[u8]| b64(&fixed(20, &[b"tok", msg]));
    let get = sig(b"https://hooks.example/hook");
    let post = sig(b"https://hooks.example/hooka1b2");
    let wrong = sig(b"https://hooks.example/other");
    let big = vec![b'a'; 1_048_577];
    // Well-formed (base64 of 20 bytes) but not the MAC: a wrong key, and all zeros.
    let wrong_key = b64(&fixed(20, &[b"tox", b"https://hooks.example/hook"]));
    let zeros = b64(&[0; 20]);
    // Signed under the explicit-port spelling of the origin only.
    let port = sig(b"https://hooks.example:443/hook");
    // bodySHA256: the URL carries the body's SHA-256 (the stand-in's), and the signature covers that URL.
    let json = br#"{"x":1}"#;
    let digest = format!("bodySHA256={}", hex(&fixed(32, &[b"", json])));
    let digest_sig = sig(format!("https://hooks.example/hook?{digest}").as_bytes());
    let stale_digest = format!("bodySHA256={}", hex(&fixed(32, &[b"", b"{}"])));
    let stale_sig = sig(format!("https://hooks.example/hook?{stale_digest}").as_bytes());
    // One pair more than MAX_FORM_PAIRS (1024).
    let pairs = b"a=1&".repeat(1025);
    let crypto_path = format!("/{}", String::from_utf8_lossy(CRYPTO_FAIL));
    // bodySHA256: host SHA-256 failure propagates the crypto error rather than body-digest-mismatch.
    let crypto_body = [br#"{""#.as_slice(), CRYPTO_FAIL, br#"":1}"#].concat();
    let crypto_body_digest = format!("bodySHA256={}", hex(&fixed(32, &[b"", &crypto_body])));
    let crypto_body_sig =
        sig(format!("https://hooks.example/hook?{crypto_body_digest}").as_bytes());
    let calls = [
        call!("GET", &[("x-twilio-signature", &get)], b""),
        call!("get", &[("X-Twilio-Signature", &get)], b""),
        call!("HEAD", &[("x-twilio-signature", &get)], b""),
        call!("GET", &[("x-twilio-signature", &get)], b"a=1"),
        call!("POST", &[("x-twilio-signature", &post)], b"b=2&a=1"),
        call!("POST", &[("x-twilio-signature", &post)], b"b=2&a=%zz"),
        call!("POST", &[("x-twilio-signature", &post)], b"b=2&a=1&c"),
        call!("GET", &[("x-twilio-signature", &wrong)], b""),
        call!("GET", &[("x-twilio-signature", b"!!notbase64")], b""),
        call!("GET", &[], b""),
        call!("GET", &[("webhook-id", b"x")], b""),
        call!("POST", &[("x-twilio-signature", &post)], &big),
        call!("GET", &[("x-twilio-signature", &wrong_key)], b""),
        call!("GET", &[("x-twilio-signature", &zeros)], b""),
        call!("GET", &[("x-twilio-signature", &port)], b""),
        call!(at "/hook", &digest; "POST", &[("x-twilio-signature", &digest_sig)], json),
        call!(at "/hook", &stale_digest; "POST", &[("x-twilio-signature", &stale_sig)], json),
        call!("POST", &[("x-twilio-signature", &post)], &pairs),
        call!(at &crypto_path, ""; "GET", &[("x-twilio-signature", &get)], b""),
        call!(at "/hook", &crypto_body_digest; "POST", &[("x-twilio-signature", &crypto_body_sig)], &crypto_body),
    ];
    golden::auth(
        &busbar_auth_webhook_signature::PLUGIN,
        settings,
        &calls,
        answer,
    )
}

fn standard(settings: &[u8], answer: impl FnMut(&[u8]) -> Vec<u8>) -> String {
    let body = br#"{"a":1}"#;
    let ts = NOW.to_string();
    let stale = (NOW - 1000).to_string();
    let good = standard_sig(b"msg_1", &ts, body);
    let raw_id = [b'm', 0xff, 0xfe];
    let raw = standard_sig(&raw_id, &ts, body);
    let long_id = vec![b'i'; 300];
    let long = standard_sig(&long_id, &ts, body);
    let old = standard_sig(b"msg_1", &stale, body);
    let wrong = standard_sig(b"msg_2", &ts, body);
    let dotted = standard_sig(b"a.b", &ts, body);
    let list = [b"v2,AAAA ".to_vec(), good.clone()].concat();
    let v2 = [b"v2,".to_vec(), good[3..].to_vec()].concat();
    let big = vec![b'a'; 1_048_577];
    // The host MAC fails over this body (the stand-in fails on CRYPTO_FAIL): the crypto-error class.
    let failing = [br#"{""#.as_slice(), CRYPTO_FAIL, br#"":1}"#].concat();
    let failing_sig = standard_sig(b"msg_1", &ts, &failing);
    let t = ts.as_bytes();
    let calls = [
        call!(
            "POST",
            &[
                ("webhook-id", b"msg_1"),
                ("webhook-timestamp", t),
                ("webhook-signature", &good),
            ],
            body,
        ),
        call!(
            "POST",
            &[
                ("Webhook-Signature", &good),
                ("WEBHOOK-TIMESTAMP", t),
                ("Webhook-Id", b"msg_1"),
            ],
            body,
        ),
        call!(
            "POST",
            &[
                ("webhook-id", b"msg_1"),
                ("webhook-timestamp", t),
                ("webhook-signature", &list),
            ],
            body,
        ),
        call!(
            "POST",
            &[
                ("webhook-id", &raw_id),
                ("webhook-timestamp", t),
                ("webhook-signature", &raw),
            ],
            body,
        ),
        call!(
            "POST",
            &[
                ("webhook-id", &long_id),
                ("webhook-timestamp", t),
                ("webhook-signature", &long),
            ],
            body,
        ),
        call!(
            "POST",
            &[
                ("webhook-id", b"msg_1"),
                ("webhook-timestamp", stale.as_bytes()),
                ("webhook-signature", &old),
            ],
            body,
        ),
        call!(
            "POST",
            &[
                ("webhook-id", b"msg_1"),
                ("webhook-timestamp", t),
                ("webhook-signature", &wrong),
            ],
            body,
        ),
        call!(
            "POST",
            &[
                ("webhook-id", b"a.b"),
                ("webhook-timestamp", t),
                ("webhook-signature", &dotted),
            ],
            body,
        ),
        call!(
            "POST",
            &[
                ("webhook-id", b"msg_1"),
                ("webhook-timestamp", b"soon"),
                ("webhook-signature", &good),
            ],
            body,
        ),
        call!(
            "POST",
            &[
                ("webhook-id", b"msg_1"),
                ("webhook-timestamp", t),
                ("webhook-signature", &v2),
            ],
            body,
        ),
        call!(
            "POST",
            &[("webhook-id", b"msg_1"), ("webhook-signature", &good)],
            body,
        ),
        call!("POST", &[], body),
        call!(
            "POST",
            &[
                ("webhook-id", b"msg_1"),
                ("webhook-timestamp", t),
                ("webhook-signature", &good),
            ],
            &big,
        ),
        call!(
            "POST",
            &[
                ("webhook-id", b"msg_1"),
                ("webhook-timestamp", t),
                ("webhook-signature", &failing_sig),
            ],
            &failing,
        ),
    ];
    golden::auth(
        &busbar_auth_webhook_signature::PLUGIN,
        settings,
        &calls,
        answer,
    )
}

#[test]
fn the_wire_is_the_recorded_golden() {
    const TWILIO: &[u8] =
        br#"{"variant":"twilio","origin":"https://hooks.example","signing_secret":"tok"}"#;
    const TWILIO_BOUND: &[u8] = br#"{"variant":"twilio","origin":"https://hooks.example:443","signing_secret":{"$secret":1},"subject":"twilio-prod"}"#;
    const STANDARD: &[u8] = br#"{"variant":"standard-webhooks","signing_secret":"whsec_aw=="}"#;
    const STANDARD_BOUND: &[u8] = br#"{"variant":"standard-webhooks","signing_secret":{"$secret":2},"tolerance_secs":600,"subject":"stripe"}"#;
    const STANDARD_CAPPED: &[u8] =
        br#"{"variant":"standard-webhooks","signing_secret":"aw==","tolerance_secs":999999}"#;
    let secret = |value: &'static [u8]| move |_: &[u8]| need_res(op::SECRET, 0, 0, value, &[]);
    let mut wire = twilio(TWILIO, |_| Vec::new());
    wire += &twilio(TWILIO_BOUND, secret(b" tok\n"));
    wire += &standard(STANDARD, |_| Vec::new());
    wire += &standard(STANDARD_BOUND, secret(b"whsec_aw=="));
    wire += &standard(STANDARD_CAPPED, |_| Vec::new());
    let plugin = &busbar_auth_webhook_signature::PLUGIN;
    wire += &golden::auth(plugin, TWILIO_BOUND, &[], |_| {
        need_res(op::SECRET, need_status::DENIED, 0, b"", &[])
    });
    wire += &golden::auth(plugin, STANDARD_BOUND, &[], secret(b"not base64!"));
    wire += &golden::auth(plugin, TWILIO_BOUND, &[], secret(b"   "));
    for refused in [
        br#"{"variant":"twilio","signing_secret":"tok"}"#.as_slice(),
        br#"{"variant":"twilio","origin":"https://h.example/p","signing_secret":"tok"}"#,
        br#"{"variant":"twilio","origin":"https://h.example","signing_secret":"tok","tolerance_secs":5}"#,
        br#"{"variant":"standard-webhooks","origin":"https://h.example","signing_secret":"aw=="}"#,
        br#"{"variant":"other","signing_secret":"aw=="}"#,
        br#"{"variant":"standard-webhooks","signing_secret":"aw==","subject":""}"#,
        br#"{"variant":"standard-webhooks","signing_secret":{"$secret":0}}"#,
        br#"{"variant":"standard-webhooks","signing_secret":"  "}"#,
        br#"{"variant":"standard-webhooks","signing_secret":"@@@"}"#,
        br#"{"variant":"standard-webhooks"}"#,
        br#"[]"#,
    ] {
        wire += &golden::auth(plugin, refused, &[], |_| Vec::new());
    }
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}

/// Standard base64 with padding.
fn b64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// One NEED_RES record as core's need router writes it: `op`, `status`, `a`, data0, then data1's header pairs (a
/// non-OK answer carries only its status). Every field native-endian, the record padded to 8.
fn need_res(op: u32, status: u32, a: u64, data0: &[u8], pairs1: &[(&str, &[u8])]) -> Vec<u8> {
    let ok = status == 0;
    let mut data1 = Vec::new();
    for (name, value) in pairs1.iter().filter(|_| ok) {
        let body = 8 + name.len() + value.len();
        data1.extend_from_slice(&tag::PAIR.to_ne_bytes());
        data1.extend_from_slice(&[0, 0]);
        data1.extend_from_slice(&(body as u32).to_ne_bytes());
        data1.extend_from_slice(&(name.len() as u32).to_ne_bytes());
        data1.extend_from_slice(&[0; 4]);
        data1.extend_from_slice(name.as_bytes());
        data1.extend_from_slice(value);
        data1.resize(data1.len().next_multiple_of(8), 0);
    }
    let (a, data0) = if ok { (a, data0) } else { (0, &[][..]) };
    let mut out = Vec::new();
    out.extend_from_slice(&tag::NEED_RES.to_ne_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&((40 + data0.len() + data1.len()) as u32).to_ne_bytes());
    for word in [op, status] {
        out.extend_from_slice(&word.to_ne_bytes());
    }
    for word in [a, 0] {
        out.extend_from_slice(&word.to_ne_bytes());
    }
    for len in [data0.len(), data1.len()] {
        out.extend_from_slice(&(len as u32).to_ne_bytes());
    }
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(data0);
    out.extend_from_slice(&data1);
    out.resize(out.len().next_multiple_of(8), 0);
    out
}
