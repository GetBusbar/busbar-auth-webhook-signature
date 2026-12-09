// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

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
