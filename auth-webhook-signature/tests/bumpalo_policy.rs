//! Enforces that all repository lockfiles resolve `bumpalo` at 3.20.4 or newer (GHSA-j7wg-xg3h-2pr6).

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

fn read_lockfile(path: &str) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => panic!("failed to read {path}: {e}"),
    }
}

#[test]
#[should_panic(expected = "failed to read")]
fn a_lockfile_that_exists_but_cannot_be_read_fails() {
    // A directory exists but does not read as a string.
    read_lockfile(env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn a_missing_lockfile_is_skipped() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/no-such-dir/Cargo.lock");
    assert_eq!(read_lockfile(path), None);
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
        let Some(text) = read_lockfile(&path) else {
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
