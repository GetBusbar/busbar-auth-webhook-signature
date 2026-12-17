//! The Standard Webhooks replay key against the Standard Webhooks spec: a sender's retry keeps its
//! `webhook-id` but carries a fresh `webhook-timestamp` and signature, so it is a new attempt and
//! must be admitted; a byte-identical copy of an admitted attempt inside the window is a replay and
//! must be refused. The kernel's claim is core's: this module judges only the key the plugin asks
//! it to claim. The end-to-end answer (the REPLAY record of a verified attempt) is the SDK suite's.

use super::*;
use crate::door::{digest_replay_key, replay_key, twilio_replay};

const T0: u64 = 1_614_265_330;

/// The key of an id that fits the claim bound, as text.
fn key(ts: u64, id: &[u8]) -> String {
    let key = replay_key(ts, id).expect("the key fits the claim bound");
    String::from_utf8(key.as_bytes().to_vec()).expect("a key is ASCII or the id's own UTF-8")
}

fn digest_key(ts: u64, digest: &[u8]) -> String {
    String::from_utf8(digest_replay_key(ts, digest).as_bytes().to_vec()).expect("an ASCII key")
}

/// The key names the id and the attempt's timestamp; the timestamp leads (it is digits only, so the
/// first `/` after it ends it) and an id holding `/` or digits cannot make two attempts one key.
#[test]
fn the_key_is_the_timestamp_and_the_id_unambiguously() {
    assert_eq!(key(T0, b"msg_1"), format!("standard-webhooks/{T0}/msg_1"));
    assert_ne!(key(T0, b"msg_1"), key(T0 + 1, b"msg_1"));
    assert_ne!(key(T0, b"1/x"), key(T0 + 1, b"x"));
    assert_ne!(key(T0, b"x/1"), key(T0, b"x/"));
    assert_eq!(
        key(T0, b"evt-\xff"),
        format!("standard-webhooks-raw/{T0}/6576742dff")
    );
    assert_ne!(key(T0, b"evt-\xff"), key(T0 + 1, b"evt-\xff"));
}

/// Distinct non-UTF-8 ids never share a key, and never share one with a UTF-8 id that spells their hex.
#[test]
fn distinct_non_utf8_webhook_ids_get_distinct_replay_keys() {
    let a = key(T0, b"\xff\x01");
    let b = key(T0, b"\xff\x02");
    assert_ne!(a, b);
    assert_ne!(a, key(T0, b"ff01"));
}

/// The replay key is byte for byte what a `format!` construction builds, for UTF-8 and non-UTF-8 ids
/// and timestamps of every digit count, whenever that fits the claim bound; an id that does not fit
/// has no such key.
#[test]
fn the_replay_key_matches_the_formatted_key_when_it_fits() {
    fn formatted(ts: u64, id: &[u8]) -> String {
        match std::str::from_utf8(id) {
            Ok(id) => format!("standard-webhooks/{ts}/{id}"),
            Err(_) => {
                use std::fmt::Write as _;
                let mut key = format!("standard-webhooks-raw/{ts}/");
                for b in id {
                    let _ = write!(key, "{b:02x}");
                }
                key
            }
        }
    }
    let ids: [&[u8]; 8] = [
        b"",
        b"msg_p5jXN8AQM9LWM0D4loKWxJek",
        "msg-\u{e9}\u{1f600}".as_bytes(),
        b"\xff",
        b"msg_\x00\x7f\x80\xfe\xff",
        &[0xc3; 300],
        &[b'x'; 300],
        b"a/b",
    ];
    let mut timestamps = vec![0, 1, 9, 10, 99, 100, T0, u64::MAX];
    timestamps.extend((0..20).map(|e| 10_u64.pow(e)));
    timestamps.extend((1..20).map(|e| 10_u64.pow(e) - 1));
    for ts in timestamps {
        for id in ids {
            let want = Some(formatted(ts, id)).filter(|key| key.len() <= MAX_REPLAY_KEY);
            let got = replay_key(ts, id).map(|key| key.as_bytes().to_vec());
            assert_eq!(got, want.map(String::into_bytes), "ts {ts} id {id:?}");
        }
    }
}

/// An id too long for the 256-byte claim key is keyed by its digest: still one key per (timestamp, id),
/// and within the bound whatever the id's length.
#[test]
fn a_key_over_the_claim_bound_is_the_digest_form() {
    let digest = [0xab_u8; 32];
    let key = digest_key(T0, &digest);
    assert_eq!(
        key,
        format!("standard-webhooks-sha256/{T0}/{}", "ab".repeat(32))
    );
    assert_eq!(
        digest_key(u64::MAX, &digest),
        format!("standard-webhooks-sha256/{}/{}", u64::MAX, "ab".repeat(32))
    );
    assert_ne!(key, digest_key(T0 + 1, &digest));
    assert_ne!(key, digest_key(T0, &[0xcd_u8; 32]));
    let at_bound = vec![b'x'; MAX_REPLAY_KEY - "standard-webhooks/".len() - 10 - 1];
    let fits = replay_key(T0, &at_bound).expect("a key of exactly the bound");
    assert_eq!(fits.as_bytes().len(), MAX_REPLAY_KEY);
    let past_bound = vec![b'x'; at_bound.len() + 1];
    assert!(replay_key(T0, &past_bound).is_none());
    // A raw id's hex is refused whole: half a byte never ends a key.
    let raw = vec![0xff_u8; (MAX_REPLAY_KEY - "standard-webhooks-raw/".len() - 10 - 1) / 2 + 1];
    assert!(replay_key(T0, &raw).is_none());
}

/// A verified `twilio` request is bound to a replay claim, never admitted without one (the kernel
/// refuses a signature its verifier binds to no claim). Its signature carries no nonce or timestamp,
/// so the claim names the signed request itself: the SHA-256 of the message Twilio signs (the URL
/// under the configured origin, then the sorted parameters), held for the longest claim the kernel
/// keeps. Distinct signed requests never share a key, and no `twilio` key is a Standard Webhooks one.
#[test]
fn a_verified_twilio_request_is_bound_to_a_replay_claim() {
    let digest = [0xab_u8; 32];
    let replay = twilio_replay(&digest);
    assert_eq!(
        replay.key.as_bytes(),
        format!("twilio-sha256/{}", "ab".repeat(32)).as_bytes()
    );
    assert!(replay.key.as_bytes().len() <= MAX_REPLAY_KEY);
    assert_eq!(replay.ttl_s, MAX_REPLAY_TTL_S);
    assert_eq!(MAX_REPLAY_TTL_S, 86_400);
    assert_ne!(
        twilio_replay(&[0xcd_u8; 32]).key.as_bytes(),
        replay.key.as_bytes()
    );
    assert!(!replay.key.as_bytes().starts_with(b"standard-webhooks"));
}
