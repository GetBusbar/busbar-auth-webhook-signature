// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold rejection logging called from [`crate::door`].

use std::cell::RefCell;
use std::fmt::Write as _;

use busbar_plugin_sdk::host::{level, HostExt};

thread_local! {
    /// Reused per-thread formatting buffer so rejection floods do not allocate repeatedly.
    static LINE: RefCell<String> = const { RefCell::new(String::new()) };
}

/// Log variant, escaped subject, and reason at `INFO`; never logs signatures or secrets.
#[cold]
#[inline(never)]
pub(crate) fn log_reject(h: &impl HostExt, variant: &str, subject: &str, reason: &str) {
    if !h.log_enabled(level::INFO) {
        return;
    }
    LINE.with_borrow_mut(|line| {
        line.clear();
        let _ = write!(
            line,
            "webhook-signature: request rejected variant={variant} subject={subject:?} reason={reason}"
        );
        h.log(level::INFO, line);
    });
}
