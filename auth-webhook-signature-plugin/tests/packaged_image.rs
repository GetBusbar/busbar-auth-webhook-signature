// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies the built cdylib (`BUSBAR_PLUGIN_CDYLIB`) exports `busbar_plugin` and matches the linked image stamp.

use std::ops::Range;
use std::path::PathBuf;

use busbar_plugin_sdk::ffi::image::Admitted;

const MAGIC: &[u8] = b"BUSBAR\0PLUGSTAMP";
/// Per-build stamp fields (`flags` and `build_id`) excluded from equality comparison.
const PER_BUILD: [Range<usize>; 2] = [36..40, 216..248];

fn packaged() -> Vec<u8> {
    let path = PathBuf::from(std::env::var_os("BUSBAR_PLUGIN_CDYLIB").expect(
        "BUSBAR_PLUGIN_CDYLIB names the built cdylib (plugin CI exports it); unset is a failure, not a skip",
    ));
    assert!(
        path.is_absolute() && path.is_file(),
        "BUSBAR_PLUGIN_CDYLIB must name the existing absolute library: {}",
        path.display()
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn offsets(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    hay.windows(needle.len())
        .enumerate()
        .filter(|(_, window)| *window == needle)
        .map(|(at, _)| at)
        .collect()
}

#[test]
fn the_packaged_library_is_this_plugins_image() {
    let image = packaged();
    assert!(
        !offsets(&image, b"busbar_plugin\0").is_empty(),
        "the packaged library names its `busbar_plugin` export"
    );
    let at = offsets(&image, MAGIC);
    assert_eq!(
        at.len(),
        1,
        "the packaged library carries exactly one stamp"
    );
    let linked = Admitted::linked(&busbar_auth_webhook_signature::PLUGIN)
        .expect("a linked image")
        .stamp()
        .0;
    let packaged = image
        .get(at[0]..at[0] + linked.len())
        .expect("the whole stamp lies inside the library");
    for (i, (p, l)) in packaged.iter().zip(&linked).enumerate() {
        if !PER_BUILD.iter().any(|r| r.contains(&i)) {
            assert_eq!(p, l, "stamp byte {i} differs from the linked image's");
        }
    }
}
