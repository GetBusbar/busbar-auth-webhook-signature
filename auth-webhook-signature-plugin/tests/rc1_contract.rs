// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! GAP-021-08 contract tests for the webhook-signature plugin, read off the real image's answers (the golden
//! recorder's transcript, decoded frame by frame): both signature headers are declared carriers (core strips
//! them upstream whatever the verdict), a Standard Webhooks identity additionally strips its own `webhook-id`
//! and `webhook-timestamp` lines, a Twilio identity strips nothing more, and a refused signature carries no
//! identity, no strip and never echoes the presented signature.

mod golden;

use golden::{fixed, AuthCall, CRYPTO_FAIL};

const NOW: u64 = 1_700_000_000;
const ID_SUBJECT: u16 = 0x0050;
const STRIP: u16 = 0x0103;
const D_CARRIER: u16 = 0x0187;

const STANDARD: &[u8] = br#"{"variant":"standard-webhooks","signing_secret":"whsec_aw=="}"#;
const TWILIO: &[u8] =
    br#"{"variant":"twilio","origin":"https://hooks.example","signing_secret":"tok"}"#;

/// Standard base64 with padding.
fn b64(bytes: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]);
            } else {
                out.push(b'=');
            }
        }
    }
    out
}

fn call<'a>(headers: &'a [(&'a str, &'a [u8])], body: &'a [u8]) -> AuthCall<'a> {
    AuthCall::Verify {
        method: if body.is_empty() { "GET" } else { "POST" },
        path: "/hook",
        query: "",
        authority: "edge.example",
        headers,
        body,
        issued: b"",
        flags: 0,
        now_s: NOW,
    }
}

/// The status and answer bytes of the transcript line `label`.
fn line(wire: &str, label: &str) -> (u32, Vec<u8>) {
    let row = wire
        .lines()
        .find(|l| l.split(' ').next() == Some(label))
        .unwrap_or_else(|| panic!("no transcript line {label}"));
    let mut parts = row.split(' ');
    parts.next();
    let status = parts.next().expect("status").parse().expect("number");
    let hex = parts.next().unwrap_or("");
    let bytes = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
        .collect();
    (status, bytes)
}

/// The top-level frames of an answer: (tag, body).
fn frames(bytes: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 8 <= bytes.len() {
        let tag = u16::from_ne_bytes([bytes[at], bytes[at + 1]]);
        let len = u32::from_ne_bytes(bytes[at + 4..at + 8].try_into().expect("4 bytes")) as usize;
        out.push((tag, bytes[at + 8..at + 8 + len].to_vec()));
        at += 8 + len.next_multiple_of(8);
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn strips(bytes: &[u8]) -> Vec<Vec<u8>> {
    frames(bytes)
        .into_iter()
        .filter(|(tag, _)| *tag == STRIP)
        .map(|(_, body)| body)
        .collect()
}

fn standard_wire() -> String {
    let body = br#"{"a":1}"#;
    let ts = NOW.to_string();
    let mac = fixed(32, &[b"k", b"msg_1", b".", ts.as_bytes(), b".", body]);
    let good = [b"v1,".to_vec(), b64(&mac)].concat();
    let bad = [b"v1,".to_vec(), b64(&fixed(32, &[b"k", b"other"]))].concat();
    let t = ts.as_bytes();
    let good_headers: [(&str, &[u8]); 3] = [
        ("webhook-id", b"msg_1"),
        ("webhook-timestamp", t),
        ("webhook-signature", &good),
    ];
    let bad_headers: [(&str, &[u8]); 3] = [
        ("webhook-id", b"msg_1"),
        ("webhook-timestamp", t),
        ("webhook-signature", &bad),
    ];
    let calls = [call(&good_headers, body), call(&bad_headers, body)];
    golden::auth(
        &busbar_auth_webhook_signature::PLUGIN,
        STANDARD,
        &calls,
        |_| Vec::new(),
    )
}

fn twilio_wire() -> String {
    let sig = b64(&fixed(20, &[b"tok", b"https://hooks.example/hook"]));
    let headers: [(&str, &[u8]); 1] = [("x-twilio-signature", &sig)];
    let calls = [call(&headers, b"")];
    golden::auth(
        &busbar_auth_webhook_signature::PLUGIN,
        TWILIO,
        &calls,
        |_| Vec::new(),
    )
}

#[test]
fn both_signature_headers_are_declared_carriers_so_core_strips_them() {
    let wire = standard_wire();
    let (status, describe) = line(&wire, "describe");
    assert_eq!(status, 0);
    let carriers: Vec<Vec<u8>> = frames(&describe)
        .into_iter()
        .filter(|(tag, _)| *tag == D_CARRIER)
        .map(|(_, body)| body)
        .collect();
    assert_eq!(carriers.len(), 2, "one carrier per signature header");
    assert!(carriers.iter().any(|c| contains(c, b"x-twilio-signature")));
    assert!(carriers.iter().any(|c| contains(c, b"webhook-signature")));
}

#[test]
fn a_standard_webhooks_identity_strips_its_id_and_timestamp_lines_only() {
    let (status, bytes) = line(&standard_wire(), "verify.0");
    assert_eq!(status, 0, "the signed request is admitted");
    let strips = strips(&bytes);
    assert_eq!(
        strips.len(),
        2,
        "exactly the two lines the carrier does not cover"
    );
    assert!(contains(&strips[0], b"webhook-id"));
    assert!(contains(&strips[1], b"webhook-timestamp"));
    assert!(strips.iter().all(|s| !contains(s, b"webhook-signature")));
}

#[test]
fn a_twilio_identity_strips_nothing_beyond_its_declared_carrier() {
    let (status, bytes) = line(&twilio_wire(), "verify.0");
    assert_eq!(status, 0, "the signed request is admitted");
    assert!(frames(&bytes).iter().any(|(tag, _)| *tag == ID_SUBJECT));
    assert!(strips(&bytes).is_empty());
}

#[test]
fn a_refused_signature_carries_no_identity_no_strip_and_no_echo() {
    let (status, bytes) = line(&standard_wire(), "verify.1");
    assert_ne!(status, 0, "a wrong signature is refused");
    let recs = frames(&bytes);
    assert!(recs
        .iter()
        .all(|(tag, _)| *tag != ID_SUBJECT && *tag != STRIP));
    assert!(!contains(&bytes, b"v1,"));
    assert!(!contains(&bytes, b"msg_1"));
}

#[test]
fn twilio_refuses_methods_other_than_get_head_and_post() {
    let hex_lower = |bytes: &[u8]| -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(char::from(DIGITS[usize::from(b >> 4)]));
            out.push(char::from(DIGITS[usize::from(b & 0xf)]));
        }
        out
    };
    let sig_form = b64(&fixed(20, &[b"tok", b"https://hooks.example/hooka1b2"]));
    let json = br#"{"x":1}"#;
    let digest_query = format!("bodySHA256={}", hex_lower(&fixed(32, &[b"", json])));
    let digest_msg = format!("https://hooks.example/hook?{digest_query}");
    let sig_digest = b64(&fixed(20, &[b"tok", digest_msg.as_bytes()]));

    let form_headers: [(&str, &[u8]); 1] = [("x-twilio-signature", &sig_form)];
    let digest_headers: [(&str, &[u8]); 1] = [("x-twilio-signature", &sig_digest)];

    let calls = [
        AuthCall::Verify {
            method: "POST",
            path: "/hook",
            query: "",
            authority: "edge.example",
            headers: &form_headers,
            body: b"b=2&a=1",
            issued: b"",
            flags: 0,
            now_s: NOW,
        },
        AuthCall::Verify {
            method: "POST",
            path: "/hook",
            query: &digest_query,
            authority: "edge.example",
            headers: &digest_headers,
            body: json,
            issued: b"",
            flags: 0,
            now_s: NOW,
        },
        AuthCall::Verify {
            method: "PUT",
            path: "/hook",
            query: "",
            authority: "edge.example",
            headers: &form_headers,
            body: b"b=2&a=1",
            issued: b"",
            flags: 0,
            now_s: NOW,
        },
        AuthCall::Verify {
            method: "PUT",
            path: "/hook",
            query: &digest_query,
            authority: "edge.example",
            headers: &digest_headers,
            body: json,
            issued: b"",
            flags: 0,
            now_s: NOW,
        },
        AuthCall::Verify {
            method: "DELETE",
            path: "/hook",
            query: "",
            authority: "edge.example",
            headers: &form_headers,
            body: b"b=2&a=1",
            issued: b"",
            flags: 0,
            now_s: NOW,
        },
        AuthCall::Verify {
            method: "PATCH",
            path: "/hook",
            query: "",
            authority: "edge.example",
            headers: &form_headers,
            body: b"b=2&a=1",
            issued: b"",
            flags: 0,
            now_s: NOW,
        },
        AuthCall::Verify {
            method: "OPTIONS",
            path: "/hook",
            query: "",
            authority: "edge.example",
            headers: &form_headers,
            body: b"b=2&a=1",
            issued: b"",
            flags: 0,
            now_s: NOW,
        },
    ];
    let wire = golden::auth(
        &busbar_auth_webhook_signature::PLUGIN,
        TWILIO,
        &calls,
        |_| Vec::new(),
    );

    for admitted in ["verify.0", "verify.1"] {
        let (status, bytes) = line(&wire, admitted);
        assert_eq!(status, 0, "{admitted} must be admitted");
        assert!(frames(&bytes).iter().any(|(tag, _)| *tag == ID_SUBJECT));
    }
    for refused in ["verify.2", "verify.3", "verify.4", "verify.5", "verify.6"] {
        let (status, bytes) = line(&wire, refused);
        assert_ne!(status, 0, "{refused} must be refused");
        assert!(frames(&bytes).iter().all(|(tag, _)| *tag != ID_SUBJECT));
        assert!(
            contains(&bytes, b"unsupported-method"),
            "{refused} must report unsupported-method"
        );
    }
}

/// A `bodySHA256` POST whose body digest the host fails to compute is the host's crypto error, like a failed
/// MAC, never `body-digest-mismatch` and never an identity. The stand-in fails on the body alone: the signature
/// covers only the URL, so the MAC over it succeeds.
#[test]
fn twilio_body_digest_crypto_failure_is_the_hosts_error() {
    let query = format!("bodySHA256={}", "0".repeat(64));
    let msg = format!("https://hooks.example/hook?{query}");
    let sig = b64(&fixed(20, &[b"tok", msg.as_bytes()]));
    let headers: [(&str, &[u8]); 1] = [("x-twilio-signature", &sig)];
    let failing = [br#"{"x":""#.as_slice(), CRYPTO_FAIL, br#""}"#].concat();
    let crypto_path = format!("/{}", String::from_utf8_lossy(CRYPTO_FAIL));
    let calls = [
        AuthCall::Verify {
            method: "POST",
            path: "/hook",
            query: &query,
            authority: "edge.example",
            headers: &headers,
            body: &failing,
            issued: b"",
            flags: 0,
            now_s: NOW,
        },
        AuthCall::Verify {
            method: "GET",
            path: &crypto_path,
            query: "",
            authority: "edge.example",
            headers: &headers,
            body: b"",
            issued: b"",
            flags: 0,
            now_s: NOW,
        },
        AuthCall::Verify {
            method: "POST",
            path: "/hook",
            query: &query,
            authority: "edge.example",
            headers: &headers,
            body: br#"{"x":1}"#,
            issued: b"",
            flags: 0,
            now_s: NOW,
        },
    ];
    let wire = golden::auth(
        &busbar_auth_webhook_signature::PLUGIN,
        TWILIO,
        &calls,
        |_| Vec::new(),
    );
    let (digest_failed, bytes) = line(&wire, "verify.0");
    let (mac_failed, _) = line(&wire, "verify.1");
    let (mismatch, mismatch_bytes) = line(&wire, "verify.2");
    assert!(contains(&mismatch_bytes, b"body-digest-mismatch"));
    assert_ne!(digest_failed, 0, "a failed digest is never admitted");
    assert_eq!(digest_failed, mac_failed, "the host's crypto error class");
    assert_ne!(digest_failed, mismatch, "not a judged mismatch");
    assert!(!contains(&bytes, b"body-digest-mismatch"));
    assert!(frames(&bytes).iter().all(|(tag, _)| *tag != ID_SUBJECT));
}
