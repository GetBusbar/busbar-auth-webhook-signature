# Contributing to busbar-auth-webhook-signature

Thanks for your interest in improving `busbar-auth-webhook-signature`.

## Ground rules

- Be respectful and constructive in all project spaces (see
  [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)).
- By contributing, you agree your contributions are licensed under the project's
  [Apache-2.0](LICENSE) license.
- Security issues go through [SECURITY.md](SECURITY.md), **not** public issues.

## Layout

Every busbar plugin repo has the same skeleton. This one is a two-crate Cargo workspace: `auth-webhook-signature/` holds the plugin's logic and `auth-webhook-signature-plugin/` is the thin `cdylib` that packages it as a droppable `kind: auth` plugin.

`.busbar-ref` selects the busbar Git reference (currently the `engine-green` tag). For locked
builds, the exact SDK commit is the SHA after `#` in the `busbar-plugin-sdk` source in `Cargo.lock`.
The CI, release, dependency and lint configuration
are rendered by `busbar-release plugin heal` from the fleet template (example-private/busbar-release
`template/`), [busbar's plugin registry](https://github.com/GetBusbar/busbar/blob/main/plugins.yaml)
and busbar's dependency policy (`fleet/deps.toml` and the root `[workspace.dependencies]`
at the pin); change them there, not here.

## This repo tests itself against busbar

Internal CI tests against the SDK commit recorded in `Cargo.lock`. It runs formatting,
strict Clippy, dependency checks and this repository's ordinary Rust tests. The Rust wire golden
and contract tests drive the linked image through its real entries. CI exports the absolute
library path as `BUSBAR_PLUGIN_CDYLIB`: `auth-webhook-signature-plugin/tests/packaged_image.rs`
checks that library is this plugin's image (a missing library fails it), and the conformance
suites in `testing/conformance/suites.tsv` drive it through core's loader.

Keep product assertions in this repository. Exercise both actual loading paths and retain negative
cases that distinguish a refused input or failed operation from success. There is no shared kind
script or generated host adapter. Configure any real service backends and existing test-only
features in this repository's registry entry; test-image features do not change production builds.

The plugin keeps its own `Cargo.lock`. Heal seeds its resolution from busbar's lock at the pin;
this does not make the two complete dependency graphs or every resolved version identical.

## Before you open a pull request

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --release --locked -p busbar-auth-webhook-signature-plugin --lib --features dropped-in
BUSBAR_PLUGIN_CDYLIB="$PWD/target/release/libbusbar_auth_webhook_signature_plugin.so" cargo test --release --workspace --locked
```

The README's Tests section names any live backend the full suite needs. Add or update
tests for any behavior change, and update the README when you change behavior or
config. Keep commits focused and describe what changed, why, and how it was verified.
