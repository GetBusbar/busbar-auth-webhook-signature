//! Dependency policy (Aikido 1349724017, GHSA-j7wg-xg3h-2pr6): no lockfile of this repository may resolve
//! `bumpalo` below 3.20.4.

/// `(major, minor, patch, is_release)`: a prerelease sorts below its release, as in SemVer.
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

#[test]
fn a_prerelease_of_the_minimum_is_below_it() {
    assert!(parse("3.20.4-rc.1") < (3, 20, 4, true));
    assert!(parse("3.20.4+build.1") >= (3, 20, 4, true));
    assert!(parse("3.20.5-rc.1") >= (3, 20, 4, true));
}

#[test]
fn lockfiles_resolve_bumpalo_at_3_20_4_or_newer() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let mut checked = 0;
    for rel in ["Cargo.lock", "fuzz/Cargo.lock"] {
        let path = format!("{root}/{rel}");
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            if line.trim() != "name = \"bumpalo\"" {
                continue;
            }
            let version = lines
                .next()
                .unwrap_or("")
                .trim()
                .trim_start_matches("version = ")
                .trim_matches('"');
            assert!(
                parse(version) >= (3, 20, 4, true),
                "{rel} resolves bumpalo {version}; 3.20.4 or newer is required"
            );
            checked += 1;
        }
    }
    assert!(checked > 0, "no bumpalo entry found in any lockfile");
}
