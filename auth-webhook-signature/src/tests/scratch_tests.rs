// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::host::{Digest, Hash};

use super::*;
use crate::signature::Refused;

fn verifier() -> WebhookSignature {
    WebhookSignature::twilio_scratch_verifier()
}

/// A kept set of verification buffers is reused by the next call on the same thread, whichever verifier runs it.
#[test]
fn a_kept_scratch_is_reused_across_verifiers() {
    const CALLS: usize = 1000;
    let v = verifier();
    verifier().with_scratch(|s| s.warm(4096));
    let mut reused = 0;
    for _ in 0..CALLS {
        v.with_scratch(|s| reused += usize::from(s.capacity() >= 4096));
    }
    assert_eq!(reused, CALLS, "a kept set is reused");
}

/// A set grown past the keep limit is dropped, not kept.
#[test]
fn an_oversized_scratch_is_not_kept() {
    let v = verifier();
    v.with_scratch(|s| s.warm(signature::Scratch::KEEP + 1));
    v.with_scratch(|s| assert!(s.capacity() < signature::Scratch::KEEP));
}

struct NoopHost;

impl HostExt for NoopHost {
    fn now_ns(&self) -> u64 {
        0
    }
    fn now_s(&self) -> u64 {
        0
    }
    fn mono_ns(&self) -> u64 {
        0
    }
    fn random<const N: usize>(&self) -> Result<[u8; N], busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn random_vec(&self, _len: usize) -> Result<Vec<u8>, busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn random_into(&self, _buf: &mut [u8]) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn digest_into(
        &self,
        _h: Hash,
        _data: &[u8],
        _out: &mut Digest,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn hmac_into(
        &self,
        _h: Hash,
        _key: &[u8],
        _data: &[u8],
        _out: &mut Digest,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn hmac_parts_into(
        &self,
        _h: Hash,
        _key: &[u8],
        _parts: &[&[u8]],
        _out: &mut Digest,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn pbkdf2_sha256_into(
        &self,
        _password: &[u8],
        _salt: &[u8],
        _iterations: u32,
        _out: &mut Digest,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn hash_stream(
        &self,
        _h: Hash,
    ) -> Result<busbar_plugin_sdk::host::HashStream<'_>, busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn verify(
        &self,
        _sig: busbar_plugin_sdk::host::Sig,
        _key: busbar_plugin_sdk::host::Key<'_>,
        _msg: &[u8],
        _signature: &[u8],
    ) -> Result<bool, busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn sign(
        &self,
        _alg: busbar_plugin_sdk::host::SignAlg,
        _pkcs8: &[u8],
        _msg: &[u8],
    ) -> Result<Vec<u8>, busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn aead_seal(
        &self,
        _key: &[u8],
        _aad: &[u8],
        _plaintext: &[u8],
    ) -> Result<Vec<u8>, busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn aead_open(
        &self,
        _key: &[u8],
        _nonce: &[u8; 12],
        _aad: &[u8],
        _sealed: &[u8],
    ) -> Result<busbar_plugin_sdk::host::Plaintext, busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn aead_seal_explicit_into(
        &self,
        _key: &[u8],
        _nonce: &[u8; 12],
        _aad: &[u8],
        _plaintext: &[u8],
        _out: &mut Vec<u8>,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn aead_open_into(
        &self,
        _key: &[u8],
        _nonce: &[u8; 12],
        _aad: &[u8],
        _sealed: &[u8],
        _out: &mut Vec<u8>,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn aes_ctr_into(
        &self,
        _key: &[u8],
        _iv: &[u8; 16],
        _data: &[u8],
        _out: &mut Vec<u8>,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn rsa_oaep_sha1_encrypt(
        &self,
        _public: busbar_plugin_sdk::host::Key<'_>,
        _plaintext: &[u8],
    ) -> Result<Vec<u8>, busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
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

/// Growing `decoded` past `KEEP` drops the scratch even when `message` stays within `KEEP`.
#[test]
fn a_scratch_with_oversized_decoded_is_not_kept() {
    let v = verifier();
    v.with_scratch(|s| s.warm(4096));
    // Trailing invalid escape aborts inside `decode_form` after `decoded` reserves past `KEEP`,
    // before `twilio_message` runs, so `message` capacity remains at 4096.
    let mut oversized_form = vec![b'a'; signature::Scratch::KEEP];
    oversized_form.extend_from_slice(b"%zz");
    let url = signature::Url {
        origin: b"https://example.com",
        path: b"/hook",
        query: None,
    };
    let sent = signature::Sent {
        form: Some(&oversized_form),
        // Valid 20-byte base64 tag so verification enters form decoding.
        presented: b"AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    };
    let mut out = Digest::empty();
    let result = v.with_scratch(|s| {
        signature::twilio_verify(&NoopHost, b"k", &url, None, &sent, s, &mut out)
    });
    assert!(matches!(result, Err(Refused::Reject("bad-form-body"))));
    v.with_scratch(|s| {
        assert_eq!(s.capacity(), 0);
        assert_eq!(s.decoded_capacity(), 0);
    });
}

/// A malformed or wrong-length Twilio tag is rejected before form decoding, so an oversized body
/// never grows or evicts the retained scratch.
#[test]
fn a_malformed_twilio_tag_does_not_decode_or_evict_scratch() {
    let v = verifier();
    v.with_scratch(|s| s.warm(4096));
    let oversized_form = vec![b'a'; signature::Scratch::KEEP + 1];
    let url = signature::Url {
        origin: b"https://example.com",
        path: b"/hook",
        query: None,
    };
    for presented in [
        &b"!"[..],
        b"",
        b"AAAAAAAAAAAAAAAAAAAAAAAAAA==",                 // 19 bytes
        b"AAAAAAAAAAAAAAAAAAAAAAAAAAAA",                 // 21 bytes
        b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", // 32 bytes
    ] {
        let sent = signature::Sent {
            form: Some(&oversized_form),
            presented,
        };
        let mut out = Digest::empty();
        let result = v.with_scratch(|s| {
            signature::twilio_verify(&NoopHost, b"k", &url, None, &sent, s, &mut out)
        });
        assert!(
            matches!(result, Err(Refused::Reject("twilio-mismatch"))),
            "{presented:?}"
        );
        v.with_scratch(|s| assert!(s.capacity() >= 4096, "{presented:?}"));
    }
}
