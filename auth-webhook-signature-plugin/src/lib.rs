// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Exported `busbar_plugin` cdylib entrypoint for the webhook-signature auth plugin.
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_auth_webhook_signature::PLUGIN);
