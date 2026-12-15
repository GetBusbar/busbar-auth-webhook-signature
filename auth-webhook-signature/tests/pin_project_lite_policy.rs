//! Dependency policy (Aikido 66266449): no lockfile of this repository may resolve
//! `pin-project-lite` below 0.2.19.

fn parse(version: &str) -> (u64, u64, u64, bool) {
    let without_build = version.split('+').next().unwrap_or(version);
    let (core, is_release) = match without_build.split_once('-') {
        Some((c, _)) => (c, false),
        None => (without_build, true),
    };
    let mut it = core.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
    (
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
        is_release,
    )
}

fn toml_string_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let (lhs, rhs) = line.split_once('=')?;
    if lhs.trim() != key {
        return None;
    }
    let val = rhs.trim();
    val.strip_prefix('"')?.strip_suffix('"')
}

#[test]
fn lockfiles_resolve_pin_project_lite_at_0_2_19_or_newer() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let mut checked = 0;
    for rel in ["Cargo.lock", "fuzz/Cargo.lock"] {
        let path = format!("{root}/{rel}");
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => panic!("failed to read {rel}: {e}"),
        };
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            if toml_string_value(line, "name") != Some("pin-project-lite") {
                continue;
            }
            let version = lines
                .next()
                .and_then(|next| toml_string_value(next, "version"))
                .unwrap_or("");
            assert!(
                parse(version) >= (0, 2, 19, true),
                "{rel} resolves pin-project-lite {version}; 0.2.19 or newer is required"
            );
            checked += 1;
        }
    }
    assert!(
        checked > 0,
        "no pin-project-lite entry found in any lockfile"
    );
}
