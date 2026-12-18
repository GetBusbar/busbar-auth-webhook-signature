// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Enforces that the `dimpl` bans in `deny.toml` admit the version the workspace pins.

fn read(name: &str) -> String {
    let path = format!("{}/../{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {path}: {e}"))
}

/// The version between the only occurrence of `prefix` and the quote that closes it.
fn version_after(text: &str, prefix: &str) -> (u64, u64, u64) {
    let (_, rest) = text
        .split_once(prefix)
        .unwrap_or_else(|| panic!("no `{prefix}` row"));
    assert!(!rest.contains(prefix), "more than one `{prefix}` row");
    let version = rest.split('"').next().unwrap_or("");
    let mut parts = version
        .split('.')
        .map(|p| p.parse::<u64>().expect("a numeric version part"));
    let mut part = || parts.next().expect("a three-part version");
    (part(), part(), part())
}

#[test]
fn the_dimpl_bans_admit_the_workspace_pin() {
    let deny = read("deny.toml");
    let pin = version_after(&read("Cargo.toml"), "dimpl = { version = \"=");
    let below = version_after(&deny, "crate = \"dimpl:<");
    let from = version_after(&deny, "crate = \"dimpl:>=");
    assert!(
        (below..from).contains(&pin),
        "the workspace pins dimpl {pin:?}; deny.toml admits only {below:?} up to {from:?}"
    );
}
