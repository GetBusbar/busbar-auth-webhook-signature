// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open with and without a secret NEED, every verify: each variant's admitted request and
//! each refusal) was recorded from the image before its port to the typed interface, and the image must answer
//! exactly it. A changed byte fails here with the transcript. Host crypto is the recorder's stand-in: a MAC of N
//! bytes is `key ‖ message` cut or zero-padded to N, so each test signature is built here the same way.

mod golden;

use busbar_plugin_sdk::need::{need_status, op};
use golden::{need_res, AuthCall};

const NOW: u64 = 1_700_000_000;

fn fixed(len: usize, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = parts.concat();
    out.resize(len, 0);
    out
}

fn b64(bytes: &[u8]) -> Vec<u8> {
    b64_encode(bytes).into_bytes()
}

fn call<'a>(method: &'a str, headers: &'a [(&'a str, &'a [u8])], body: &'a [u8]) -> AuthCall<'a> {
    AuthCall::Verify {
        method,
        path: "/hook",
        authority: "edge.example",
        headers,
        body,
        issued: b"",
        flags: 0,
        now_s: NOW,
    }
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
    let calls = [
        call("GET", &[("x-twilio-signature", &get)], b""),
        call("get", &[("X-Twilio-Signature", &get)], b""),
        call("HEAD", &[("x-twilio-signature", &get)], b""),
        call("GET", &[("x-twilio-signature", &get)], b"a=1"),
        call("POST", &[("x-twilio-signature", &post)], b"b=2&a=1"),
        call("POST", &[("x-twilio-signature", &post)], b"b=2&a=%zz"),
        call("POST", &[("x-twilio-signature", &post)], b"b=2&a=1&c"),
        call("GET", &[("x-twilio-signature", &wrong)], b""),
        call("GET", &[("x-twilio-signature", b"!!notbase64")], b""),
        call("GET", &[], b""),
        call("GET", &[("webhook-id", b"x")], b""),
        call("POST", &[("x-twilio-signature", &post)], &big),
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
    let t = ts.as_bytes();
    let calls = [
        call(
            "POST",
            &[
                ("webhook-id", b"msg_1"),
                ("webhook-timestamp", t),
                ("webhook-signature", &good),
            ],
            body,
        ),
        call(
            "POST",
            &[
                ("Webhook-Signature", &good),
                ("WEBHOOK-TIMESTAMP", t),
                ("Webhook-Id", b"msg_1"),
            ],
            body,
        ),
        call(
            "POST",
            &[
                ("webhook-id", b"msg_1"),
                ("webhook-timestamp", t),
                ("webhook-signature", &list),
            ],
            body,
        ),
        call(
            "POST",
            &[
                ("webhook-id", &raw_id),
                ("webhook-timestamp", t),
                ("webhook-signature", &raw),
            ],
            body,
        ),
        call(
            "POST",
            &[
                ("webhook-id", &long_id),
                ("webhook-timestamp", t),
                ("webhook-signature", &long),
            ],
            body,
        ),
        call(
            "POST",
            &[
                ("webhook-id", b"msg_1"),
                ("webhook-timestamp", stale.as_bytes()),
                ("webhook-signature", &old),
            ],
            body,
        ),
        call(
            "POST",
            &[
                ("webhook-id", b"msg_1"),
                ("webhook-timestamp", t),
                ("webhook-signature", &wrong),
            ],
            body,
        ),
        call(
            "POST",
            &[
                ("webhook-id", b"a.b"),
                ("webhook-timestamp", t),
                ("webhook-signature", &dotted),
            ],
            body,
        ),
        call(
            "POST",
            &[
                ("webhook-id", b"msg_1"),
                ("webhook-timestamp", b"soon"),
                ("webhook-signature", &good),
            ],
            body,
        ),
        call(
            "POST",
            &[
                ("webhook-id", b"msg_1"),
                ("webhook-timestamp", t),
                ("webhook-signature", &v2),
            ],
            body,
        ),
        call(
            "POST",
            &[("webhook-id", b"msg_1"), ("webhook-signature", &good)],
            body,
        ),
        call("POST", &[], body),
        call(
            "POST",
            &[
                ("webhook-id", b"msg_1"),
                ("webhook-timestamp", t),
                ("webhook-signature", &good),
            ],
            &big,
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
        wire == include_str!("wire_golden.txt"),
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
