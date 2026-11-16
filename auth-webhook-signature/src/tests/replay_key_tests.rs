//! The Standard Webhooks replay key against the Standard Webhooks spec: a sender's retry keeps its
//! `webhook-id` but carries a fresh `webhook-timestamp` and signature, so it is a new attempt and
//! must be admitted; a byte-identical copy of an admitted attempt inside the window is a replay and
//! must be refused. The kernel's claim is core's: this module judges only the key the plugin asks
//! it to claim. The end-to-end answer (the REPLAY record of a verified attempt) is the SDK suite's.

use super::*;

const T0: u64 = 1_614_265_330;

/// The key names the id and the attempt's timestamp; the timestamp leads (it is digits only, so the
/// first `/` after it ends it) and an id holding `/` or digits cannot make two attempts one key.
#[test]
fn the_key_is_the_timestamp_and_the_id_unambiguously() {
    assert_eq!(
        replay_key(T0, b"msg_1"),
        format!("standard-webhooks/{T0}/msg_1")
    );
    assert_ne!(replay_key(T0, b"msg_1"), replay_key(T0 + 1, b"msg_1"));
    assert_ne!(replay_key(T0, b"1/x"), replay_key(T0 + 1, b"x"));
    assert_ne!(replay_key(T0, b"x/1"), replay_key(T0, b"x/"));
    assert_eq!(
        replay_key(T0, b"evt-\xff"),
        format!("standard-webhooks-raw/{T0}/6576742dff")
    );
    assert_ne!(replay_key(T0, b"evt-\xff"), replay_key(T0 + 1, b"evt-\xff"));
}

/// Distinct non-UTF-8 ids never share a key, and never share one with a UTF-8 id that spells their hex.
#[test]
fn distinct_non_utf8_webhook_ids_get_distinct_replay_keys() {
    let a = replay_key(T0, b"\xff\x01");
    let b = replay_key(T0, b"\xff\x02");
    assert_ne!(a, b);
    assert_ne!(a, replay_key(T0, b"ff01"));
}

/// The replay key is byte for byte what a `format!` construction builds, for UTF-8 and non-UTF-8 ids
/// and timestamps of every digit count, and is allocated once at exactly its length.
#[test]
fn the_replay_key_matches_the_formatted_key_and_is_sized_exactly() {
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
    let ids: [&[u8]; 7] = [
        b"",
        b"msg_p5jXN8AQM9LWM0D4loKWxJek",
        "msg-\u{e9}\u{1f600}".as_bytes(),
        b"\xff",
        b"msg_\x00\x7f\x80\xfe\xff",
        &[0xc3; 300],
        b"a/b",
    ];
    let mut timestamps = vec![0, 1, 9, 10, 99, 100, T0, u64::MAX];
    timestamps.extend((0..20).map(|e| 10_u64.pow(e)));
    timestamps.extend((1..20).map(|e| 10_u64.pow(e) - 1));
    for ts in timestamps {
        for id in ids {
            let key = replay_key(ts, id);
            assert_eq!(key, formatted(ts, id), "ts {ts} id {id:?}");
            assert_eq!(key.capacity(), key.len(), "ts {ts} id {id:?}");
        }
    }
}

/// An id too long for the 256-byte claim key is keyed by its digest: still one key per (timestamp, id),
/// and within the bound whatever the id's length.
#[test]
fn a_key_over_the_claim_bound_is_the_digest_form() {
    let digest = [0xab_u8; 32];
    let key = digest_replay_key(T0, &digest);
    assert_eq!(
        key,
        format!("standard-webhooks-sha256/{T0}/{}", "ab".repeat(32))
    );
    assert!(key.len() <= MAX_REPLAY_KEY);
    assert!(digest_replay_key(u64::MAX, &digest).len() <= MAX_REPLAY_KEY);
    assert_ne!(key, digest_replay_key(T0 + 1, &digest));
    assert_ne!(key, digest_replay_key(T0, &[0xcd_u8; 32]));
    let at_bound = vec![b'x'; MAX_REPLAY_KEY - "standard-webhooks/".len() - 10 - 1];
    assert_eq!(replay_key(T0, &at_bound).len(), MAX_REPLAY_KEY);
    let past_bound = vec![b'x'; at_bound.len() + 1];
    assert!(replay_key(T0, &past_bound).len() > MAX_REPLAY_KEY);
}
