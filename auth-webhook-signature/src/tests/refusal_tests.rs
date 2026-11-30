// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::cell::RefCell;
use std::sync::Mutex;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use busbar_plugin_sdk::auth;
use busbar_plugin_sdk::host::{CryptoErr, Digest, Hash, HostExt};
use busbar_plugin_sdk::secure::SecureVec;

use super::door::{exceeds_stated_bound, TwilioInput};
use super::signature::Refused;
use super::{Fail, Variant, WebhookSignature, DEFAULT_TOLERANCE_SECS, MAX_SIGNED_BODY};

#[test]
fn rejection_keeps_the_operator_reason() {
    let reason = "test-refusal";
    let failure = Fail::from(Refused::Reject(reason));

    assert_eq!(failure.code(), auth::BAD_CREDENTIAL);
    assert_eq!(failure.text(), reason);
}

/// The image states one MiB (`D_BODY_MAX`, checked in the conformance cases); a body of exactly that
/// size is verified and one byte more is not, whatever its signature.
#[test]
fn a_body_over_the_stated_bound_is_never_verified() {
    assert_eq!(MAX_SIGNED_BODY, 1_048_576);
    assert!(!exceeds_stated_bound(0));
    assert!(!exceeds_stated_bound(1_048_576));
    assert!(exceeds_stated_bound(1_048_577));
}

struct RecordingHost {
    hmac_inputs: RefCell<Vec<Vec<u8>>>,
}

impl RecordingHost {
    fn new() -> Self {
        Self {
            hmac_inputs: RefCell::new(Vec::new()),
        }
    }
}

impl HostExt for RecordingHost {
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
        Err(CryptoErr::Unavailable)
    }
    fn hmac_into(
        &self,
        _h: Hash,
        _key: &[u8],
        data: &[u8],
        _out: &mut Digest,
    ) -> Result<(), CryptoErr> {
        self.hmac_inputs.borrow_mut().push(data.to_vec());
        Ok(())
    }
    fn hmac_parts_into(
        &self,
        _h: Hash,
        _key: &[u8],
        _parts: &[&[u8]],
        _out: &mut Digest,
    ) -> Result<(), CryptoErr> {
        Err(CryptoErr::Unavailable)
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
    fn log(&self, _level: u32, _msg: &str) {}
    fn log_error(&self, _level: u32, _error: u16, _msg: &str) {}
    fn log_enabled(&self, _level: u32) -> bool {
        false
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

/// `Request.query` is a `&str` without a query-present flag, so a bare trailing `?` cannot be
/// distinguished from no query and always signs without `?`, refusing such callbacks.
#[test]
fn a_twilio_url_with_bare_trailing_question_mark_is_refused() {
    let verifier = WebhookSignature {
        variant: Variant::Twilio,
        origin: "https://edge.example.com".to_owned(),
        alt_origin: Some("https://edge.example.com:443".to_owned()),
        tolerance_secs: DEFAULT_TOLERANCE_SECS,
        subject: "webhook-signature:twilio".to_owned(),
        key: SecureVec::from(&b"twilio-auth-token"[..]),
        handle: None,
        older: Mutex::new(None),
    };
    let host = RecordingHost::new();
    let presented = STANDARD.encode([0x11u8; 20]);
    let mut out = Digest::empty();
    let result = verifier.twilio_verify_parts(
        &host,
        &TwilioInput {
            method: "GET",
            path: "/twilio/inbound",
            query: "",
            body: b"",
            presented: presented.as_bytes(),
        },
        &mut out,
    );
    assert!(matches!(result, Err(Refused::Reject("twilio-mismatch"))));
    assert_eq!(
        *host.hmac_inputs.borrow(),
        vec![
            b"https://edge.example.com/twilio/inbound".to_vec(),
            b"https://edge.example.com:443/twilio/inbound".to_vec(),
        ]
    );
}

#[cfg(feature = "golden")]
mod host_crypto_tests {
    use busbar_plugin_sdk::host::{alg, crypto_status, Host};
    use busbar_plugin_sdk::host_side::entry;
    use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};

    use super::*;
    use crate::signature::{twilio_verify, Message, Scratch, Sent, Url};

    fn tag_fold(len: usize, parts: &[&[u8]]) -> Vec<u8> {
        let mut state: u64 = 0xcbf2_9ce4_8422_2325;
        for b in parts.iter().flat_map(|part| part.iter()) {
            state = (state ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3);
        }
        let mut out = Vec::with_capacity(len);
        for round in 1..=len as u64 {
            state = (state ^ round).wrapping_mul(0x0100_0000_01b3);
            state ^= state >> 29;
            out.push(state.to_be_bytes()[0]);
        }
        out
    }

    struct DigestFailingHost;

    impl HostCrypto for DigestFailingHost {
        fn crypto(r: &Req<'_>) -> CryptoOut {
            match r.alg {
                alg::HMAC_SHA1 => CryptoOut::written(20, |o| {
                    o.copy_from_slice(&tag_fold(20, &[r.key, r.data]));
                    Ok(())
                }),
                alg::SHA256 => CryptoOut::status(crypto_status::RNG),
                _ => CryptoOut::status(crypto_status::UNAVAILABLE),
            }
        }
        fn random(_out: &mut [u8]) -> Result<(), u32> {
            Err(crypto_status::UNAVAILABLE)
        }
        fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], u32> {
            let mut all = Vec::with_capacity(1 + parts.len());
            all.push(key);
            all.extend_from_slice(parts);
            let mut out = [0u8; 32];
            out.copy_from_slice(&tag_fold(32, &all));
            Ok(out)
        }
        fn digest_stream(_digest: u32) -> Result<Box<dyn StreamDigest>, u32> {
            Err(crypto_status::UNAVAILABLE)
        }
    }

    struct DigestOkHost;

    impl HostCrypto for DigestOkHost {
        fn crypto(r: &Req<'_>) -> CryptoOut {
            match r.alg {
                alg::HMAC_SHA1 => CryptoOut::written(20, |o| {
                    o.copy_from_slice(&tag_fold(20, &[r.key, r.data]));
                    Ok(())
                }),
                alg::SHA256 => CryptoOut::written(32, |o| {
                    o.copy_from_slice(&tag_fold(32, &[r.key, r.data]));
                    Ok(())
                }),
                _ => CryptoOut::status(crypto_status::UNAVAILABLE),
            }
        }
        fn random(_out: &mut [u8]) -> Result<(), u32> {
            Err(crypto_status::UNAVAILABLE)
        }
        fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], u32> {
            DigestFailingHost::hmac_sha256_parts(key, parts)
        }
        fn digest_stream(_digest: u32) -> Result<Box<dyn StreamDigest>, u32> {
            Err(crypto_status::UNAVAILABLE)
        }
    }

    static DIGEST_FAILING_HOST: Host = host::<DigestFailingHost>();
    static DIGEST_OK_HOST: Host = host::<DigestOkHost>();

    #[test]
    fn bare_trailing_question_mark_signature_is_refused_even_when_hmac_host_works() {
        let verifier = WebhookSignature {
            variant: Variant::Twilio,
            origin: "https://edge.example.com".to_owned(),
            alt_origin: Some("https://edge.example.com:443".to_owned()),
            tolerance_secs: DEFAULT_TOLERANCE_SECS,
            subject: "webhook-signature:twilio".to_owned(),
            key: SecureVec::from(&b"twilio-auth-token"[..]),
            handle: None,
            older: Mutex::new(None),
        };
        let presented = STANDARD.encode(tag_fold(
            20,
            &[
                b"twilio-auth-token",
                b"https://edge.example.com/twilio/inbound?",
            ],
        ));
        let mut block = vec![0u8; 4096];
        let (bare_result, with_query_result) = entry::guard_fixed(1, 0, &mut block, |_| {
            let mut out = Digest::empty();
            let bare = verifier.twilio_verify_parts(
                &DIGEST_OK_HOST,
                &TwilioInput {
                    method: "GET",
                    path: "/twilio/inbound",
                    query: "",
                    body: b"",
                    presented: presented.as_bytes(),
                },
                &mut out,
            );
            let mut scratch = Scratch::default();
            let mut out2 = Digest::empty();
            let with_query = twilio_verify(
                &DIGEST_OK_HOST,
                b"twilio-auth-token",
                &Url {
                    origin: b"https://edge.example.com",
                    path: b"/twilio/inbound",
                    query: Some(b""),
                },
                None,
                &Sent {
                    form: None,
                    presented: presented.as_bytes(),
                },
                &mut scratch,
                &mut out2,
            );
            (bare, with_query)
        })
        .expect("entry guard");
        assert!(matches!(
            bare_result,
            Err(Refused::Reject("twilio-mismatch"))
        ));
        assert!(with_query_result.is_ok());
    }

    #[test]
    fn host_digest_failure_after_matching_hmac_returns_refused_crypto() {
        let twilio_verifier = WebhookSignature {
            variant: Variant::Twilio,
            origin: "https://edge.example.com".to_owned(),
            alt_origin: None,
            tolerance_secs: DEFAULT_TOLERANCE_SECS,
            subject: "webhook-signature:twilio".to_owned(),
            key: SecureVec::from(&b"twilio-auth-token"[..]),
            handle: None,
            older: Mutex::new(None),
        };
        let twilio_sig = STANDARD.encode(tag_fold(
            20,
            &[
                b"twilio-auth-token",
                b"https://edge.example.com/twilio/inbound",
            ],
        ));

        let long_id = [b'i'; 300];
        let sw_verifier = WebhookSignature {
            variant: Variant::StandardWebhooks,
            origin: String::new(),
            alt_origin: None,
            tolerance_secs: DEFAULT_TOLERANCE_SECS,
            subject: "webhook-signature:standard-webhooks".to_owned(),
            key: SecureVec::from(&b"k"[..]),
            handle: None,
            older: Mutex::new(None),
        };
        let sw_sig = format!(
            "v1,{}",
            STANDARD.encode(tag_fold(32, &[b"k", &long_id, b".", b"1000", b".", b"{}"]))
        );

        let mut block = vec![0u8; 4096];
        let (twilio_direct, twilio_door, sw_door) = entry::guard_fixed(1, 0, &mut block, |_| {
            let mut scratch = Scratch::default();
            let mut out1 = Digest::empty();
            let twilio_direct = twilio_verify(
                &DIGEST_FAILING_HOST,
                b"twilio-auth-token",
                &Url {
                    origin: b"https://edge.example.com",
                    path: b"/twilio/inbound",
                    query: None,
                },
                None,
                &Sent {
                    form: None,
                    presented: twilio_sig.as_bytes(),
                },
                &mut scratch,
                &mut out1,
            );
            let mut out2 = Digest::empty();
            let twilio_door = twilio_verifier.twilio_verify_parts(
                &DIGEST_FAILING_HOST,
                &TwilioInput {
                    method: "GET",
                    path: "/twilio/inbound",
                    query: "",
                    body: b"",
                    presented: twilio_sig.as_bytes(),
                },
                &mut out2,
            );
            let message = Message {
                id: &long_id,
                timestamp: b"1000",
                body: b"{}",
                signatures: sw_sig.as_bytes(),
            };
            let sw_door = sw_verifier.standard_webhooks(&DIGEST_FAILING_HOST, &message, 1000);
            (twilio_direct, twilio_door, sw_door)
        })
        .expect("entry guard");

        assert!(matches!(
            twilio_direct,
            Err(Refused::Crypto(CryptoErr::Rng))
        ));
        assert!(matches!(twilio_door, Err(Refused::Crypto(CryptoErr::Rng))));
        assert!(matches!(sw_door, Err(Refused::Crypto(CryptoErr::Rng))));
    }

    fn standard_verifier(tolerance_secs: u64) -> WebhookSignature {
        WebhookSignature {
            variant: Variant::StandardWebhooks,
            origin: String::new(),
            alt_origin: None,
            tolerance_secs,
            subject: "webhook-signature:standard-webhooks".to_owned(),
            key: SecureVec::from(&b"k"[..]),
            handle: None,
            older: Mutex::new(None),
        }
    }

    fn standard_tag() -> String {
        STANDARD.encode(tag_fold(32, &[b"k", b"msg_1", b".", b"50000", b".", b"{}"]))
    }

    /// The kernel reads its clock again when it claims, which can be the second after `verify`, and drops a claim at
    /// its expiry second. The first claim must still stand when a copy judged in the last acceptable second is
    /// claimed in the next one.
    #[test]
    fn a_replay_claim_outlives_a_copy_judged_in_the_last_second() {
        const TS: u64 = 50_000;
        let signatures = format!("v1,{}", standard_tag());
        let mut block = vec![0u8; 4096];
        for tolerance in [0, 300, crate::MAX_TOLERANCE_SECS] {
            let verifier = standard_verifier(tolerance);
            let last = TS + tolerance;
            for now in [TS - tolerance, TS, last] {
                let message = Message {
                    id: b"msg_1",
                    timestamp: b"50000",
                    body: b"{}",
                    signatures: signatures.as_bytes(),
                };
                let judged = entry::guard_fixed(1, 0, &mut block, |_| {
                    verifier.standard_webhooks(&DIGEST_OK_HOST, &message, now)
                })
                .expect("entry guard");
                let Ok(replay) = judged else {
                    panic!("a signed delivery at {now} is inside tolerance {tolerance}");
                };
                assert!(
                    now + replay.ttl_s > last + 1,
                    "tolerance {tolerance}: claimed at {now} for {} s",
                    replay.ttl_s
                );
            }
        }
    }

    /// A sender rotating its secret signs with both: the match may be any `v1` tag of the list.
    #[test]
    fn a_match_on_a_later_v1_tag_verifies() {
        let other = STANDARD.encode([0xaa_u8; 32]);
        let good = standard_tag();
        let verifier = standard_verifier(DEFAULT_TOLERANCE_SECS);
        let mut block = vec![0u8; 4096];
        for (signatures, verifies) in [
            (format!("v1,{other} v1,{good}"), true),
            (format!("v1,{other} v1,{other} v1,{good}"), true),
            (format!("v1,{other} v1,{other}"), false),
        ] {
            let message = Message {
                id: b"msg_1",
                timestamp: b"50000",
                body: b"{}",
                signatures: signatures.as_bytes(),
            };
            let judged = entry::guard_fixed(1, 0, &mut block, |_| {
                verifier.standard_webhooks(&DIGEST_OK_HOST, &message, 50_000)
            })
            .expect("entry guard");
            assert_eq!(judged.is_ok(), verifies, "{signatures}");
        }
    }
}
