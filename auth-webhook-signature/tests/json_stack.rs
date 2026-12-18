// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settled data-format stack (DEP-3): the runtime reads full JSON with sonic-rs. No manifest row
//! and no source names serde_json.

use std::path::{Path, PathBuf};

fn members() -> [PathBuf; 2] {
    let logic = Path::new(env!("CARGO_MANIFEST_DIR"));
    [
        logic.to_owned(),
        logic.join("../auth-webhook-signature-plugin"),
    ]
}

/// The rows of the manifest's runtime `[dependencies]` table.
fn runtime_dependencies(manifest: &str) -> Vec<&str> {
    let mut rows = Vec::new();
    let mut runtime = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            runtime = line == "[dependencies]";
            continue;
        }
        if runtime && !line.is_empty() && !line.starts_with('#') {
            rows.push(line);
        }
    }
    rows
}

#[test]
fn the_runtime_names_no_serde_json() {
    for member in members() {
        let manifest =
            std::fs::read_to_string(member.join("Cargo.toml")).expect("the manifest reads");
        let rows = runtime_dependencies(&manifest);
        assert!(
            !rows.is_empty(),
            "no runtime dependencies read in {member:?}"
        );
        let json: Vec<&str> = rows
            .iter()
            .copied()
            .filter(|row| row.contains("serde_json"))
            .collect();
        assert!(
            json.is_empty(),
            "runtime serde_json in {member:?}: {json:?}"
        );
    }
}

/// Every `.rs` file under `dir`.
fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("a source directory reads") {
        let path = entry.expect("a source entry reads").path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn no_test_names_serde_json() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let checker = crate_dir.join("tests/json_stack.rs");
    let mut files = Vec::new();
    for member in members() {
        let manifest =
            std::fs::read_to_string(member.join("Cargo.toml")).expect("the manifest reads");
        let rows: Vec<&str> = manifest
            .lines()
            .map(str::trim)
            .filter(|row| !row.starts_with('#') && row.contains("serde_json"))
            .collect();
        assert!(
            rows.is_empty(),
            "serde_json declared in {member:?}: {rows:?}"
        );
        sources(&member.join("src"), &mut files);
        sources(&member.join("tests"), &mut files);
    }
    sources(&crate_dir.join("../testing"), &mut files);
    let mut found = Vec::new();
    for file in files {
        if file == checker {
            continue;
        }
        let text = std::fs::read_to_string(&file).expect("a source reads");
        for (n, line) in text.lines().enumerate() {
            let code = line.trim_start();
            if !code.starts_with("//") && code.contains("serde_json") {
                found.push(format!("{}:{}: {code}", file.display(), n + 1));
            }
        }
    }
    assert!(found.is_empty(), "serde_json named:\n{}", found.join("\n"));
}
