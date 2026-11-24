// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `webhook-signature` plugin through the SDK's auth suite and `migrate` suite (IF §14), on the safe
//! test host: the generic cases (describe, open, close, the entry guard, zeroize) plus these verify
//! cases, on the plugin's own `PLUGIN` and, in CI, its release cdylib through admit
//! (`BUSBAR_PLUGIN_CDYLIB`). No `unsafe`, no raw door.
//!
//! These replace the old door tests (`door_both_ways`, `door_statement_refusals`, the two conformance
//! vector files). The published Twilio and Standard Webhooks vectors are kept as table rows; the other
//! fixtures are signed here with `ring`, independently of the code under test. A rotated secret is a new
//! `open`, so rotation is two suite runs, each refusing the other's signatures.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use busbar_auth_webhook_signature::PLUGIN;
use busbar_plugin_abi::auth::BAD_CREDENTIAL;
use busbar_plugin_abi::fail::refused::R_CONFIG;
use busbar_plugin_abi::records::core_cfg;
use busbar_plugin_abi::types::{Bytes, Pair, Str};
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::suites::{self, AuthCase, AuthIn, Expect, MigrateExpect};
use busbar_plugin_test::FakeNeeds;
use ring::{digest, hmac};

/// The signing secret's position, as the operator writes a reference there.
const SECRET_PATH: &str = "/signing_secret";

fn line<'a>(name: &'a str, value: &'a str) -> Pair<'a> {
    Pair {
        name: Str::new(name),
        value: Bytes::new(value.as_bytes()),
    }
}

/// A request with `lines` and `body`, at `now_s`.
fn request<'a>(
    method: &'a str,
    path: &'a str,
    query: &'a str,
    lines: &'a [Pair<'a>],
    body: &'a [u8],
    now_s: u64,
) -> AuthIn<'a> {
    AuthIn {
        method,
        path,
        query,
        authority: "edge.example.com",
        headers: lines,
        peer: "203.0.113.9:4000",
        tls_peer_cert: &[],
        body,
        now_s,
    }
}

fn needs_with(secret: &[u8]) -> FakeNeeds {
    let mut needs = FakeNeeds::new();
    needs.secret(SECRET_PATH, secret);
    needs
}

// ---- twilio ----

const TOKEN: &str = "twilio-auth-token";
const TWILIO: &[u8] =
    br#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":{"env":"TWILIO_AUTH_TOKEN"}}"#;
const PATH: &str = "/twilio/inbound";
const QUERY: &str = "tenant=acme";
const SIGNED_URL: &str = "wss://edge.example.com/twilio/inbound?tenant=acme";

/// Twilio's signature of `url` and the sorted, distinct `params`, base64.
fn twilio_sign(secret: &str, url: &str, params: &[(&str, &str)]) -> String {
    let mut signed = url.to_string();
    for (name, value) in params {
        signed.push_str(name);
        signed.push_str(value);
    }
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret.as_bytes());
    STANDARD.encode(hmac::sign(&key, signed.as_bytes()).as_ref())
}

fn sha256_hex(body: &[u8]) -> String {
    digest::digest(&digest::SHA256, body)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn twilio_requests_are_identified_or_refused() {
    const IDENTITY: &str = "webhook-signature:twilio";
    let get_sig = twilio_sign(TOKEN, SIGNED_URL, &[]);
    let other_url_sig = twilio_sign(
        TOKEN,
        "wss://edge.example.com/twilio/other?tenant=acme",
        &[],
    );
    let wrong_token_sig = twilio_sign("not-the-token", SIGNED_URL, &[]);
    let toggled_sig = twilio_sign(
        TOKEN,
        "wss://edge.example.com:443/twilio/inbound?tenant=acme",
        &[],
    );
    let wrong_port_sig = twilio_sign(
        TOKEN,
        "wss://edge.example.com:80/twilio/inbound?tenant=acme",
        &[],
    );
    let padded_sig = format!(" \t{get_sig}\t ");

    let form: &[u8] = b"To=%2B18005551212&From=%2B1+234&CallSid=CA1&CallSid=CA1";
    let form_sig = twilio_sign(
        TOKEN,
        SIGNED_URL,
        &[
            ("CallSid", "CA1"),
            ("From", "+1 234"),
            ("To", "+18005551212"),
        ],
    );
    let tampered_form: &[u8] = b"To=%2B18005551212&From=%2B1+235&CallSid=CA1";

    let json: &[u8] = br#"{"property": "value", "boolean": true}"#;
    let json_query = format!("tenant=acme&bodySHA256={}", sha256_hex(json));
    let json_url = format!("wss://edge.example.com/twilio/inbound?{json_query}");
    let json_sig = twilio_sign(TOKEN, &json_url, &[]);
    let other_json: &[u8] = br#"{"property": "other"}"#;

    let bad_form: &[u8] = b"a=%zz";

    let l_get = [line("x-twilio-signature", &get_sig)];
    let l_other_url = [line("x-twilio-signature", &other_url_sig)];
    let l_wrong_token = [line("x-twilio-signature", &wrong_token_sig)];
    let l_toggled = [line("x-twilio-signature", &toggled_sig)];
    let l_wrong_port = [line("x-twilio-signature", &wrong_port_sig)];
    let l_padded = [line("x-twilio-signature", &padded_sig)];
    let l_form = [line("x-twilio-signature", &form_sig)];
    let l_json = [line("x-twilio-signature", &json_sig)];
    let l_not_base64 = [line("x-twilio-signature", "not base64!")];
    let l_empty = [line("x-twilio-signature", "")];
    let l_other_variant = [line("webhook-id", "msg_1")];
    let l_unrelated = [line("authorization", "Bearer something")];

    let cases = [
        // A GET signs the URL alone.
        AuthCase {
            req: request("GET", PATH, QUERY, &l_get, b"", 0),
            expect: Expect::Subject(IDENTITY),
        },
        AuthCase {
            req: request("HEAD", PATH, QUERY, &l_get, b"", 0),
            expect: Expect::Subject(IDENTITY),
        },
        AuthCase {
            req: request("GET", PATH, QUERY, &l_padded, b"", 0),
            expect: Expect::Subject(IDENTITY),
        },
        // The scheme's default port added is the other spelling Twilio's validators accept; another is not.
        AuthCase {
            req: request("GET", PATH, QUERY, &l_toggled, b"", 0),
            expect: Expect::Subject(IDENTITY),
        },
        AuthCase {
            req: request("GET", PATH, QUERY, &l_wrong_port, b"", 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        // A signature replayed on another URL, or made with another token, is refused.
        AuthCase {
            req: request("GET", PATH, QUERY, &l_other_url, b"", 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request("GET", PATH, QUERY, &l_wrong_token, b"", 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request("GET", "/twilio/other", QUERY, &l_get, b"", 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request("GET", PATH, QUERY, &l_not_base64, b"", 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request("GET", PATH, QUERY, &l_empty, b"", 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        // A GET or HEAD carrying a body is refused.
        AuthCase {
            req: request("GET", PATH, QUERY, &l_get, b"x=1", 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        // A form POST signs the URL and its sorted, distinct parameters.
        AuthCase {
            req: request("POST", PATH, QUERY, &l_form, form, 0),
            expect: Expect::Subject(IDENTITY),
        },
        AuthCase {
            req: request("POST", PATH, QUERY, &l_form, tampered_form, 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request("POST", PATH, QUERY, &l_form, bad_form, 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        // A JSON POST is bound by the bodySHA256 its signed URL carries.
        AuthCase {
            req: request("POST", PATH, &json_query, &l_json, json, 0),
            expect: Expect::Subject(IDENTITY),
        },
        AuthCase {
            req: request("POST", PATH, &json_query, &l_json, other_json, 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        // No signature of this variant presented: not this plugin's.
        AuthCase {
            req: request("GET", PATH, QUERY, &[], b"", 0),
            expect: Expect::NotMine,
        },
        AuthCase {
            req: request("POST", PATH, QUERY, &l_other_variant, form, 0),
            expect: Expect::NotMine,
        },
        AuthCase {
            req: request("POST", PATH, QUERY, &l_unrelated, form, 0),
            expect: Expect::NotMine,
        },
    ];
    suites::auth(&PLUGIN, TWILIO, needs_with(TOKEN.as_bytes()), &cases);
}

/// Twilio's published request-validation example (its docs and every official helper library's tests):
/// auth token `12345`, this URL, these POST parameters, and the signature Twilio publishes for them.
#[test]
fn twilios_published_vector_verifies_as_a_signed_form_post() {
    const SETTINGS: &[u8] =
        br#"{"variant":"twilio","origin":"https://mycompany.com","signing_secret":{"env":"TWILIO_AUTH_TOKEN"}}"#;
    const PUBLISHED: &str = "0/KCTR6DLpKmkAf8muzZqo1nDgQ=";
    let body: &[u8] = b"To=%2B18005551212&From=%2B12349013030&Digits=1234&Caller=%2B12349013030&CallSid=CA1234567890ABCDE";
    let signed = [line("x-twilio-signature", PUBLISHED)];
    let tampered = [line("x-twilio-signature", "AAAAAAAAAAAAAAAAAAAAAAAAAAA=")];
    let cases = [
        AuthCase {
            req: request("POST", "/myapp.php", "foo=1&bar=2", &signed, body, 0),
            expect: Expect::Subject("webhook-signature:twilio"),
        },
        AuthCase {
            req: request("POST", "/myapp.php", "foo=1&bar=2", &tampered, body, 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
    ];
    suites::auth(&PLUGIN, SETTINGS, needs_with(b"12345"), &cases);
}

/// An origin configured WITH its scheme's default port also verifies a signature over the URL
/// without it (the shorter of the two spellings), for a GET and for a form POST, and no other port.
#[test]
fn a_configured_default_port_may_be_left_out_of_the_signed_url() {
    const WITH_PORT: &[u8] = br#"{"variant":"twilio","origin":"wss://edge.example.com:443","signing_secret":{"env":"TWILIO_AUTH_TOKEN"}}"#;
    const URL_WITH_PORT: &str = "wss://edge.example.com:443/twilio/inbound?tenant=acme";
    const PARAMS: [(&str, &str); 2] = [("CallSid", "CA123"), ("To", "+18005551212")];
    const BODY: &[u8] = b"To=%2B18005551212&CallSid=CA123";
    let bare = twilio_sign(TOKEN, SIGNED_URL, &[]);
    let with_port = twilio_sign(TOKEN, URL_WITH_PORT, &[]);
    let other_port = twilio_sign(
        TOKEN,
        "wss://edge.example.com:80/twilio/inbound?tenant=acme",
        &[],
    );
    let bare_form = twilio_sign(TOKEN, SIGNED_URL, &PARAMS);
    let l_bare = [line("x-twilio-signature", &bare)];
    let l_with_port = [line("x-twilio-signature", &with_port)];
    let l_other_port = [line("x-twilio-signature", &other_port)];
    let l_bare_form = [line("x-twilio-signature", &bare_form)];
    let replay_key = format!("twilio-sha256/{}", sha256_hex(URL_WITH_PORT.as_bytes()));
    let expected_replay = || Expect::SubjectReplay {
        subject: "webhook-signature:twilio",
        key: replay_key.as_bytes(),
        ttl_s: 86_400,
    };
    let cases = [
        AuthCase {
            req: request("GET", PATH, QUERY, &l_bare, b"", 0),
            expect: expected_replay(),
        },
        AuthCase {
            req: request("GET", PATH, QUERY, &l_with_port, b"", 0),
            expect: expected_replay(),
        },
        AuthCase {
            req: request("POST", PATH, QUERY, &l_bare_form, BODY, 0),
            expect: Expect::Subject("webhook-signature:twilio"),
        },
        AuthCase {
            req: request("GET", PATH, QUERY, &l_other_port, b"", 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
    ];
    suites::auth(&PLUGIN, WITH_PORT, needs_with(TOKEN.as_bytes()), &cases);
}

/// The path is signed as received, byte for byte: a trailing `/` added or removed is another URL,
/// refused under either port spelling, and a root request is not the bare origin. Twilio signs the
/// exact URL it requests ("use the exact URL from Twilio ... If you decode or re-encode the URL,
/// signature validation fails", its webhook-security docs), and its official validators (Node,
/// Python, Java, Go, Ruby, C#) try only the default port added and removed, never a slash toggled.
#[test]
fn a_trailing_slash_is_signed_as_received_and_never_toggled() {
    const SLASHED: &str = "/twilio/inbound/";
    fn l(sig: &str) -> [Pair<'_>; 1] {
        [line("x-twilio-signature", sig)]
    }
    let sign = |url: &str| twilio_sign(TOKEN, url, &[]);
    let exact = sign(SIGNED_URL);
    let exact_slashed = sign("wss://edge.example.com/twilio/inbound/?tenant=acme");
    let exact_root = sign("wss://edge.example.com/?tenant=acme");
    let slash_added_port = sign("wss://edge.example.com:443/twilio/inbound/?tenant=acme");
    let slash_removed_port = sign("wss://edge.example.com:443/twilio/inbound?tenant=acme");
    let root_bare = sign("wss://edge.example.com?tenant=acme");
    let root_bare_port = sign("wss://edge.example.com:443?tenant=acme");
    let (l_exact, l_exact_slashed, l_exact_root) = (l(&exact), l(&exact_slashed), l(&exact_root));
    let (l_added_port, l_removed_port) = (l(&slash_added_port), l(&slash_removed_port));
    let (l_root_bare, l_root_bare_port) = (l(&root_bare), l(&root_bare_port));
    let cases = [
        // Each path verifies the signature over itself.
        AuthCase {
            req: request("GET", PATH, QUERY, &l_exact, b"", 0),
            expect: Expect::Subject("webhook-signature:twilio"),
        },
        AuthCase {
            req: request("GET", SLASHED, QUERY, &l_exact_slashed, b"", 0),
            expect: Expect::Subject("webhook-signature:twilio"),
        },
        AuthCase {
            req: request("GET", "/", QUERY, &l_exact_root, b"", 0),
            expect: Expect::Subject("webhook-signature:twilio"),
        },
        // A signature over the path with a trailing slash added is refused.
        AuthCase {
            req: request("GET", PATH, QUERY, &l_exact_slashed, b"", 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request("GET", PATH, QUERY, &l_added_port, b"", 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        // A signature over the path with its trailing slash removed is refused.
        AuthCase {
            req: request("GET", SLASHED, QUERY, &l_exact, b"", 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request("GET", SLASHED, QUERY, &l_removed_port, b"", 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        // A root request does not verify a signature over the bare origin.
        AuthCase {
            req: request("GET", "/", QUERY, &l_root_bare, b"", 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request("GET", "/", QUERY, &l_root_bare_port, b"", 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
    ];
    suites::auth(&PLUGIN, TWILIO, needs_with(TOKEN.as_bytes()), &cases);
}

/// A rotated secret is a new `open` holding the new key alone: the new token's signature is accepted
/// and the old one's refused at once (no window in which both verify).
#[test]
fn a_rotated_secret_accepts_its_signatures_and_refuses_the_old() {
    let old = twilio_sign(TOKEN, SIGNED_URL, &[]);
    let new = twilio_sign("the-rotated-token", SIGNED_URL, &[]);
    let l_old = [line("x-twilio-signature", &old)];
    let l_new = [line("x-twilio-signature", &new)];
    let cases = [
        AuthCase {
            req: request("GET", PATH, QUERY, &l_new, b"", 0),
            expect: Expect::Subject("webhook-signature:twilio"),
        },
        AuthCase {
            req: request("GET", PATH, QUERY, &l_old, b"", 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
    ];
    suites::auth(&PLUGIN, TWILIO, needs_with(b"the-rotated-token"), &cases);
}

// ---- standard-webhooks ----

/// The published Standard Webhooks sample: its secret, message id, timestamp, body and signature.
const SW_SECRET: &[u8] = b"whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
const SW_ID: &str = "msg_p5jXN8AQM9LWM0D4loKWxJek";
const SW_TS: &str = "1614265330";
const SW_NOW: u64 = 1_614_265_330;
const SW_BODY: &[u8] = br#"{"test": 2432232314}"#;
const SW_SIG: &str = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=";
const SW_SETTINGS: &[u8] = br#"{"variant":"standard-webhooks","subject":"conformance-sender","signing_secret":{"env":"WEBHOOK_SECRET"}}"#;

#[test]
fn standard_webhooks_deliveries_are_identified_or_refused() {
    const SENDER: &str = "conformance-sender";
    let all = [
        line("webhook-id", SW_ID),
        line("webhook-timestamp", SW_TS),
        line("webhook-signature", SW_SIG),
    ];
    let listed_sig = format!(" \tv1,AAAA v2,{} {SW_SIG} v1,not-base64!\t ", &SW_SIG[3..]);
    let listed = [
        line("webhook-id", SW_ID),
        line("webhook-timestamp", SW_TS),
        line("webhook-signature", &listed_sig),
    ];
    let padded = [
        line("webhook-id", SW_ID),
        line("webhook-timestamp", " \t1614265330\t "),
        line("webhook-signature", SW_SIG),
    ];
    let other_sig = [
        line("webhook-id", SW_ID),
        line("webhook-timestamp", SW_TS),
        line(
            "webhook-signature",
            "v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc=",
        ),
    ];
    let only_v2 = [
        line("webhook-id", SW_ID),
        line("webhook-timestamp", SW_TS),
        line(
            "webhook-signature",
            "v2,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
        ),
    ];
    let other_id = [
        line("webhook-id", "msg_other"),
        line("webhook-timestamp", SW_TS),
        line("webhook-signature", SW_SIG),
    ];
    let soon = [
        line("webhook-id", SW_ID),
        line("webhook-timestamp", "soon"),
        line("webhook-signature", SW_SIG),
    ];
    let no_signature = [line("webhook-id", SW_ID), line("webhook-timestamp", SW_TS)];
    let signature_only = [line("webhook-signature", SW_SIG)];
    let twilio_only = [line("x-twilio-signature", "AAAAAAAAAAAAAAAAAAAAAAAAAAA=")];

    // Every accepted request below is one delivery (one `webhook-id` and `webhook-timestamp`, so one
    // replay key). The replay claim is the kernel's, not the suite's (busbar 8c440e3c71, e1eff395b0: the
    // suite reports the raw one-call answer), so each is still run alone only to keep every case a first
    // delivery.
    let replay_key = format!("standard-webhooks/{SW_TS}/{SW_ID}");
    let accepted = [
        AuthCase {
            req: request("POST", "/v1/webhooks/inbound", "", &all, SW_BODY, SW_NOW),
            expect: Expect::Subject(SENDER),
        },
        // At either edge of the five-minute tolerance, keep the claim through the last accepted second.
        AuthCase {
            req: request(
                "POST",
                "/v1/webhooks/inbound",
                "",
                &all,
                SW_BODY,
                SW_NOW + 300,
            ),
            expect: Expect::SubjectReplay {
                subject: SENDER,
                key: replay_key.as_bytes(),
                ttl_s: 1,
            },
        },
        AuthCase {
            req: request(
                "POST",
                "/v1/webhooks/inbound",
                "",
                &all,
                SW_BODY,
                SW_NOW - 300,
            ),
            expect: Expect::SubjectReplay {
                subject: SENDER,
                key: replay_key.as_bytes(),
                ttl_s: 601,
            },
        },
        // Any one v1 entry of the list may match; junk and other versions are skipped.
        AuthCase {
            req: request("POST", "/v1/webhooks/inbound", "", &listed, SW_BODY, SW_NOW),
            expect: Expect::Subject(SENDER),
        },
        AuthCase {
            req: request("POST", "/v1/webhooks/inbound", "", &padded, SW_BODY, SW_NOW),
            expect: Expect::Subject(SENDER),
        },
    ];
    for case in accepted {
        suites::auth(&PLUGIN, SW_SETTINGS, needs_with(SW_SECRET), &[case]);
    }

    let cases = [
        AuthCase {
            req: request("POST", "/v1/webhooks/inbound", "", &all, SW_BODY, SW_NOW),
            expect: Expect::Subject(SENDER),
        },
        // Refused: another signature, only another version, another id, a changed body, a stale or
        // future timestamp, a timestamp that is no count of seconds.
        AuthCase {
            req: request(
                "POST",
                "/v1/webhooks/inbound",
                "",
                &other_sig,
                SW_BODY,
                SW_NOW,
            ),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request(
                "POST",
                "/v1/webhooks/inbound",
                "",
                &only_v2,
                SW_BODY,
                SW_NOW,
            ),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request(
                "POST",
                "/v1/webhooks/inbound",
                "",
                &other_id,
                SW_BODY,
                SW_NOW,
            ),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request(
                "POST",
                "/v1/webhooks/inbound",
                "",
                &all,
                br#"{"test": 1}"#,
                SW_NOW,
            ),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request("POST", "/v1/webhooks/inbound", "", &all, b"", SW_NOW),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request(
                "POST",
                "/v1/webhooks/inbound",
                "",
                &all,
                SW_BODY,
                SW_NOW + 301,
            ),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request(
                "POST",
                "/v1/webhooks/inbound",
                "",
                &all,
                SW_BODY,
                SW_NOW - 301,
            ),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request("POST", "/v1/webhooks/inbound", "", &soon, SW_BODY, SW_NOW),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        // Some but not all three headers: a refused attempt, never a pass.
        AuthCase {
            req: request(
                "POST",
                "/v1/webhooks/inbound",
                "",
                &no_signature,
                SW_BODY,
                SW_NOW,
            ),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request(
                "POST",
                "/v1/webhooks/inbound",
                "",
                &signature_only,
                SW_BODY,
                SW_NOW,
            ),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        // None of them, or another variant's: not this plugin's.
        AuthCase {
            req: request("POST", "/v1/webhooks/inbound", "", &[], SW_BODY, SW_NOW),
            expect: Expect::NotMine,
        },
        AuthCase {
            req: request(
                "POST",
                "/v1/webhooks/inbound",
                "",
                &twilio_only,
                SW_BODY,
                SW_NOW,
            ),
            expect: Expect::NotMine,
        },
        // The accepted delivery again, its padded-timestamp form included: the plugin identifies it again
        // (one replay key); refusing the second claim of that key is the kernel's replay check.
        AuthCase {
            req: request("POST", "/v1/webhooks/inbound", "", &all, SW_BODY, SW_NOW),
            expect: Expect::Subject(SENDER),
        },
        AuthCase {
            req: request("POST", "/v1/webhooks/inbound", "", &padded, SW_BODY, SW_NOW),
            expect: Expect::Subject(SENDER),
        },
    ];
    suites::auth(&PLUGIN, SW_SETTINGS, needs_with(SW_SECRET), &cases);
}

/// The same secret, with or without its `whsec_` prefix and surrounding whitespace, is one key; and a
/// zero tolerance accepts only the exact second.
#[test]
fn the_secret_prefix_and_the_configured_tolerance() {
    let all = [
        line("webhook-id", SW_ID),
        line("webhook-timestamp", SW_TS),
        line("webhook-signature", SW_SIG),
    ];
    let cases = [AuthCase {
        req: request("POST", "/v1/webhooks/inbound", "", &all, SW_BODY, SW_NOW),
        expect: Expect::Subject("conformance-sender"),
    }];
    suites::auth(
        &PLUGIN,
        SW_SETTINGS,
        needs_with(b" MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw\n"),
        &cases,
    );

    const ZERO: &[u8] = br#"{"variant":"standard-webhooks","tolerance_secs":0,"signing_secret":{"env":"WEBHOOK_SECRET"}}"#;
    let cases = [
        AuthCase {
            req: request("POST", "/v1/webhooks/inbound", "", &all, SW_BODY, SW_NOW),
            expect: Expect::Subject("webhook-signature:standard-webhooks"),
        },
        AuthCase {
            req: request(
                "POST",
                "/v1/webhooks/inbound",
                "",
                &all,
                SW_BODY,
                SW_NOW + 1,
            ),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
    ];
    suites::auth(&PLUGIN, ZERO, needs_with(SW_SECRET), &cases);
}

#[test]
fn standard_webhooks_caps_the_configured_tolerance() {
    const SETTINGS: &[u8] = br#"{"variant":"standard-webhooks","tolerance_secs":43200,"signing_secret":{"env":"WEBHOOK_SECRET"}}"#;
    let headers = [
        line("webhook-id", SW_ID),
        line("webhook-timestamp", SW_TS),
        line("webhook-signature", SW_SIG),
    ];
    let cases = [AuthCase {
        req: request(
            "POST",
            "/v1/webhooks/inbound",
            "",
            &headers,
            SW_BODY,
            SW_NOW,
        ),
        expect: Expect::SubjectReplay {
            subject: "webhook-signature:standard-webhooks",
            key: b"standard-webhooks/1614265330/msg_p5jXN8AQM9LWM0D4loKWxJek",
            ttl_s: 43_200,
        },
    }];
    suites::auth(&PLUGIN, SETTINGS, needs_with(SW_SECRET), &cases);
}

// ---- the body bound the image states (D_BODY_MAX) ----

/// The most body bytes the image says its signature covers: its describe's `D_BODY_MAX`. Core reads
/// no more than this before it calls `verify` on a signed route, and refuses a longer body itself.
const STATED_BODY_MAX: usize = 1_048_576;

/// A Standard Webhooks `v1` signature of `body` under [`SW_SECRET`], made here with `ring`.
fn sw_sign(id: &str, timestamp: &str, body: &[u8]) -> String {
    let secret = STANDARD
        .decode(&SW_SECRET["whsec_".len()..])
        .expect("the sample secret is base64");
    let key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
    let mut signed = hmac::Context::with_key(&key);
    for part in [id.as_bytes(), b".", timestamp.as_bytes(), b".", body] {
        signed.update(part);
    }
    format!("v1,{}", STANDARD.encode(signed.sign().as_ref()))
}

/// The bound is the image's own statement, so the image holds to it: a body of exactly the stated
/// size verifies, and one byte more is refused although its signature is right. Core never hands
/// such a body over (it is refused before `verify`); a host that did would still not be told the
/// sender is verified.
#[test]
fn a_body_over_the_stated_bound_is_refused_whatever_its_signature() {
    {
        let harness = Harness::admit(&PLUGIN, needs_with(SW_SECRET)).expect("admit the plugin");
        let port = harness
            .open_auth("body-bound", SW_SETTINGS)
            .expect("open the auth port");
        assert_eq!(port.body_max(), Some(STATED_BODY_MAX as u64));
    }

    let at_bound = vec![b'a'; STATED_BODY_MAX];
    let over = vec![b'a'; STATED_BODY_MAX + 1];
    let (at_sig, over_sig) = (
        sw_sign(SW_ID, SW_TS, &at_bound),
        sw_sign(SW_ID, SW_TS, &over),
    );
    let at_lines = [
        line("webhook-id", SW_ID),
        line("webhook-timestamp", SW_TS),
        line("webhook-signature", &at_sig),
    ];
    let over_lines = [
        line("webhook-id", SW_ID),
        line("webhook-timestamp", SW_TS),
        line("webhook-signature", &over_sig),
    ];
    let cases = [
        AuthCase {
            req: request(
                "POST",
                "/v1/webhooks/inbound",
                "",
                &at_lines,
                &at_bound,
                SW_NOW,
            ),
            expect: Expect::Subject("conformance-sender"),
        },
        AuthCase {
            req: request(
                "POST",
                "/v1/webhooks/inbound",
                "",
                &over_lines,
                &over,
                SW_NOW,
            ),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
    ];
    suites::auth(&PLUGIN, SW_SETTINGS, needs_with(SW_SECRET), &cases);
}

/// A body over the stated bound is judged only for a request that is this variant's: a Twilio form
/// POST correctly signed for its parameters is refused one byte over, and the same body with no
/// `x-twilio-signature` (or with no `webhook-*` header, for `standard-webhooks`) is not this plugin's
/// request at all, so it stays `NOT_MINE` and a later plugin in the chain may claim it.
#[test]
fn the_body_bound_is_judged_only_for_this_variants_requests() {
    let mut over = b"a=".to_vec();
    over.resize(STATED_BODY_MAX + 1, b'b');
    let value = "b".repeat(STATED_BODY_MAX - 1);
    let sig = twilio_sign(TOKEN, SIGNED_URL, &[("a", value.as_str())]);
    let l_over = [line("x-twilio-signature", &sig)];
    let l_unrelated = [line("authorization", "Bearer something")];
    let cases = [
        AuthCase {
            req: request("POST", PATH, QUERY, &l_over, &over, 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request("POST", PATH, QUERY, &[], &over, 0),
            expect: Expect::NotMine,
        },
        AuthCase {
            req: request("POST", PATH, QUERY, &l_unrelated, &over, 0),
            expect: Expect::NotMine,
        },
    ];
    suites::auth(&PLUGIN, TWILIO, needs_with(TOKEN.as_bytes()), &cases);

    let cases = [
        AuthCase {
            req: request("POST", "/v1/webhooks/inbound", "", &[], &over, SW_NOW),
            expect: Expect::NotMine,
        },
        AuthCase {
            req: request(
                "POST",
                "/v1/webhooks/inbound",
                "",
                &l_unrelated,
                &over,
                SW_NOW,
            ),
            expect: Expect::NotMine,
        },
    ];
    suites::auth(&PLUGIN, SW_SETTINGS, needs_with(SW_SECRET), &cases);
}

/// A JSON POST's `bodySHA256` must be exactly the 64 hex characters of the body's SHA-256, in either
/// case: the upper-case spelling binds the body, and a digest one character short or one long does
/// not, although its URL is properly signed.
#[test]
fn the_body_sha256_binding_takes_either_case_and_exactly_64_hex_chars() {
    const IDENTITY: &str = "webhook-signature:twilio";
    let json: &[u8] = br#"{"property": "value", "boolean": true}"#;
    let hex = sha256_hex(json);
    let upper = hex.to_ascii_uppercase();
    let short = hex[..63].to_string();
    let long = format!("{hex}0");
    let queries = [upper, short, long].map(|digest| format!("tenant=acme&bodySHA256={digest}"));
    let sigs = queries.clone().map(|query| {
        twilio_sign(
            TOKEN,
            &format!("wss://edge.example.com/twilio/inbound?{query}"),
            &[],
        )
    });
    let lines = sigs.each_ref().map(|sig| [line("x-twilio-signature", sig)]);
    let cases = [
        AuthCase {
            req: request("POST", PATH, &queries[0], &lines[0], json, 0),
            expect: Expect::Subject(IDENTITY),
        },
        AuthCase {
            req: request("POST", PATH, &queries[1], &lines[1], json, 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request("POST", PATH, &queries[2], &lines[2], json, 0),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
    ];
    suites::auth(&PLUGIN, TWILIO, needs_with(TOKEN.as_bytes()), &cases);
}

/// A verified Twilio POST claims `twilio-sha256/<hex SHA-256 of the signed message>` for a day: for a
/// form POST the message is the URL then the sorted, distinct name and value pairs, and for a
/// `bodySHA256` JSON POST it is the URL alone (the digest rides in it).
#[test]
fn a_verified_twilio_post_claims_the_digest_of_its_signed_message() {
    const IDENTITY: &str = "webhook-signature:twilio";
    let form: &[u8] = b"To=%2B18005551212&From=%2B1+234&CallSid=CA1&CallSid=CA1";
    let params = [
        ("CallSid", "CA1"),
        ("From", "+1 234"),
        ("To", "+18005551212"),
    ];
    let form_sig = twilio_sign(TOKEN, SIGNED_URL, &params);
    let mut signed = SIGNED_URL.to_string();
    for (name, value) in params {
        signed.push_str(name);
        signed.push_str(value);
    }
    let form_key = format!("twilio-sha256/{}", sha256_hex(signed.as_bytes()));

    let json: &[u8] = br#"{"property": "value", "boolean": true}"#;
    let json_query = format!("tenant=acme&bodySHA256={}", sha256_hex(json));
    let json_url = format!("wss://edge.example.com/twilio/inbound?{json_query}");
    let json_sig = twilio_sign(TOKEN, &json_url, &[]);
    let json_key = format!("twilio-sha256/{}", sha256_hex(json_url.as_bytes()));

    let l_form = [line("x-twilio-signature", &form_sig)];
    let l_json = [line("x-twilio-signature", &json_sig)];
    let cases = [
        AuthCase {
            req: request("POST", PATH, QUERY, &l_form, form, 0),
            expect: Expect::SubjectReplay {
                subject: IDENTITY,
                key: form_key.as_bytes(),
                ttl_s: 86_400,
            },
        },
        AuthCase {
            req: request("POST", PATH, &json_query, &l_json, json, 0),
            expect: Expect::SubjectReplay {
                subject: IDENTITY,
                key: json_key.as_bytes(),
                ttl_s: 86_400,
            },
        },
    ];
    suites::auth(&PLUGIN, TWILIO, needs_with(TOKEN.as_bytes()), &cases);
}

/// Header names are matched ASCII case-insensitively, and for `standard-webhooks` the FIRST line of
/// each name is the one judged: a later duplicate of `webhook-id` is ignored when the first is the
/// signed id, and a signed id placed second is not the id judged.
#[test]
fn header_names_match_in_any_ascii_case_and_the_first_line_of_a_name_wins() {
    const SENDER: &str = "conformance-sender";
    let get_sig = twilio_sign(TOKEN, SIGNED_URL, &[]);
    let l_twilio = [line("X-Twilio-Signature", &get_sig)];
    let cases = [AuthCase {
        req: request("GET", PATH, QUERY, &l_twilio, b"", 0),
        expect: Expect::Subject("webhook-signature:twilio"),
    }];
    suites::auth(&PLUGIN, TWILIO, needs_with(TOKEN.as_bytes()), &cases);

    let mixed = [
        line("Webhook-Id", SW_ID),
        line("WEBHOOK-TIMESTAMP", SW_TS),
        line("Webhook-Signature", SW_SIG),
    ];
    let first_wins = [
        line("webhook-id", SW_ID),
        line("webhook-id", "msg_other"),
        line("webhook-timestamp", SW_TS),
        line("webhook-signature", SW_SIG),
    ];
    let second_ignored = [
        line("webhook-id", "msg_other"),
        line("webhook-id", SW_ID),
        line("webhook-timestamp", SW_TS),
        line("webhook-signature", SW_SIG),
    ];
    // Each accepted delivery is run alone, so each is a first delivery.
    for lines in [&mixed[..], &first_wins[..]] {
        let cases = [AuthCase {
            req: request("POST", "/v1/webhooks/inbound", "", lines, SW_BODY, SW_NOW),
            expect: Expect::Subject(SENDER),
        }];
        suites::auth(&PLUGIN, SW_SETTINGS, needs_with(SW_SECRET), &cases);
    }
    let cases = [AuthCase {
        req: request(
            "POST",
            "/v1/webhooks/inbound",
            "",
            &second_ignored,
            SW_BODY,
            SW_NOW,
        ),
        expect: Expect::Rejected(BAD_CREDENTIAL),
    }];
    suites::auth(&PLUGIN, SW_SETTINGS, needs_with(SW_SECRET), &cases);
}

/// A `webhook-id` too long for the text replay key is claimed under the digest form
/// `standard-webhooks-sha256/<timestamp>/<hex SHA-256 of the id>`, held to the end of the tolerance
/// window (`ts + 300 - now + 1`, so 301 when `now` is the timestamp).
#[test]
fn a_webhook_id_too_long_for_the_text_key_is_claimed_by_its_digest() {
    let id = format!("msg_{}", "x".repeat(300));
    let sig = sw_sign(&id, SW_TS, SW_BODY);
    let lines = [
        line("webhook-id", &id),
        line("webhook-timestamp", SW_TS),
        line("webhook-signature", &sig),
    ];
    let key = format!(
        "standard-webhooks-sha256/{SW_TS}/{}",
        sha256_hex(id.as_bytes())
    );
    let cases = [AuthCase {
        req: request("POST", "/v1/webhooks/inbound", "", &lines, SW_BODY, SW_NOW),
        expect: Expect::SubjectReplay {
            subject: "conformance-sender",
            key: key.as_bytes(),
            ttl_s: 301,
        },
    }];
    suites::auth(&PLUGIN, SW_SETTINGS, needs_with(SW_SECRET), &cases);
}

// ---- settings: the migration of `open` ----

/// Older settings hold the signing secret itself. An upgrade boot leaves that string at the secret's
/// position, and `open` migrates it, never refuses it: it opens on the literal and answers the same
/// settings with `CORE_CFG(LIFT)` naming the position, so core moves the literal to a secret file and
/// writes the reference there. The suite then opens the settings core wrote (the reference, resolved
/// to that literal) and finds them current.
#[test]
fn a_literal_signing_secret_is_lifted_not_refused() {
    const LIFT: (u32, &str, &[u8]) = (core_cfg::LIFT, "", br#""/signing_secret""#);
    for bag in [
        &br#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":"twilio-auth-token"}"#[..],
        br#"{"variant":"standard-webhooks","subject":"conformance-sender","signing_secret":"whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"}"#,
    ] {
        suites::migrate(
            &PLUGIN,
            bag,
            FakeNeeds::new(),
            MigrateExpect::Settled {
                config: None,
                core_cfg: &[LIFT],
            },
        );
    }
}

/// A reference is the canonical shape: nothing is handed back.
#[test]
fn a_secret_reference_is_current_and_nothing_is_handed_back() {
    suites::migrate(
        &PLUGIN,
        TWILIO,
        needs_with(TOKEN.as_bytes()),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
    suites::migrate(
        &PLUGIN,
        SW_SETTINGS,
        needs_with(SW_SECRET),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

/// Settings in no shape this plugin takes are refused `R_CONFIG` (`open` writes nothing).
#[test]
fn settings_in_no_known_shape_are_refused() {
    for bag in [
        &b"{ not json"[..],
        b"[]",
        b"null",
        br#"{"variant":"twilio","signing_secret":{"env":"X"}}"#,
        br#"{"variant":"twilio","origin":"wss://edge.example.com/","signing_secret":{"env":"X"}}"#,
        br#"{"variant":"standard-webhooks","origin":"https://x","signing_secret":{"env":"X"}}"#,
        br#"{"variant":"standard-webhooks","tolerance_secs":-1,"signing_secret":{"env":"X"}}"#,
        br#"{"variant":"stripe","signing_secret":{"env":"X"}}"#,
        br#"{"variant":"standard-webhooks"}"#,
        br#"{"variant":"standard-webhooks","signing_secret":""}"#,
        br#"{"variant":"standard-webhooks","signing_secret":"whsec_%%%"}"#,
        br#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":" "}"#,
        br#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":5}"#,
    ] {
        suites::migrate(
            &PLUGIN,
            bag,
            needs_with(SW_SECRET),
            MigrateExpect::Refused(R_CONFIG),
        );
    }
}

/// A secret that is no key for its variant refuses the open: not base64 for `standard-webhooks`, blank
/// for either.
#[test]
fn a_secret_that_is_no_key_refuses_the_open() {
    for (bag, secret) in [
        (SW_SETTINGS, &b"whsec_%%%"[..]),
        (SW_SETTINGS, &b"   "[..]),
        (TWILIO, &b""[..]),
        (TWILIO, &b"\xff\xfe"[..]),
    ] {
        suites::migrate(
            &PLUGIN,
            bag,
            needs_with(secret),
            MigrateExpect::Refused(R_CONFIG),
        );
    }
}

/// The number of the auth describe item `D_CRED_HEADER`, retired in E01 phase 2 for `D_CARRIER`
/// (docs/plugin-interface-1.6-growth.md, "Retired in phase 2 (auth)"); the number stays reserved, the name leaves.
const RETIRED_D_CRED_HEADER: u16 = 0x0180;

/// E01 (1.6 names): the image states its credential carriers as `D_CARRIER` only, never the retired
/// `D_CRED_HEADER`. The loader reads the carriers' header fields as the instance's cred headers, so core's strip
/// set and verdict cache key are unchanged.
#[test]
fn the_image_states_its_carriers_as_d_carrier_only() {
    let harness =
        busbar_plugin_test::suites::harness::Harness::admit(&PLUGIN, needs_with(TOKEN.as_bytes()))
            .expect("the image is admitted");
    let port = harness
        .open_auth("webhook-signature", TWILIO)
        .unwrap_or_else(|e| panic!("open refused the settings: {e:?}"));
    let stated: Vec<(String, String, Option<String>, bool)> = port
        .carriers()
        .iter()
        .map(|c| {
            (
                format!("{:?}", c.place),
                c.field.to_string(),
                c.scheme.as_deref().map(str::to_owned),
                c.proof,
            )
        })
        .collect();
    let expected: &[(&str, Option<&str>)] =
        &[("x-twilio-signature", None), ("webhook-signature", None)];
    assert_eq!(
        stated,
        expected
            .iter()
            .map(|(field, scheme)| (
                "Header".to_owned(),
                (*field).to_owned(),
                scheme.map(str::to_owned),
                false
            ))
            .collect::<Vec<_>>(),
        "D_CARRIER: one header carrier per credential line, no proof flag"
    );
    // The cred headers come from the D_CARRIER fields alone.
    let cred: Vec<&str> = port.cred_headers().iter().map(|h| &**h).collect();
    assert_eq!(
        cred,
        expected.iter().map(|(field, _)| *field).collect::<Vec<_>>(),
        "the cred headers are exactly the carrier fields, once each"
    );
    let described = harness
        .registry()
        .described(harness.identity())
        .expect("the admitted image's describe");
    assert!(
        described
            .items
            .iter()
            .all(|(tag, _)| *tag != RETIRED_D_CRED_HEADER),
        "the describe states no retired D_CRED_HEADER item"
    );
}
