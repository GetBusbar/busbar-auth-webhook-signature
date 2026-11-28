// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one-MiB body bound, host-driven: the cases the conformance file cannot state (a body of 1 MiB and one byte
//! more). Kept on busbar-plugin-test pending the owner ruling.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use busbar_auth_webhook_signature::PLUGIN;
use busbar_plugin_sdk::auth::BAD_CREDENTIAL;
use busbar_plugin_sdk::types::{Bytes, Pair, Str};
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::suites::{self, AuthCase, AuthIn, Expect};
use busbar_plugin_test::FakeNeeds;
use ring::hmac;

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

/// The published Standard Webhooks sample: its secret, message id, timestamp, body and signature.
const SW_SECRET: &[u8] = b"whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
const SW_ID: &str = "msg_p5jXN8AQM9LWM0D4loKWxJek";
const SW_TS: &str = "1614265330";
const SW_NOW: u64 = 1_614_265_330;
const SW_SETTINGS: &[u8] = br#"{"variant":"standard-webhooks","subject":"conformance-sender","signing_secret":{"env":"WEBHOOK_SECRET"}}"#;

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
