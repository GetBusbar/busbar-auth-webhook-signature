# busbar-auth-webhook-signature

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Busbar](https://img.shields.io/badge/busbar-1.6.0-0A66C2)](https://getbusbar.com)
[![Plugin kind](https://img.shields.io/badge/kind-auth-2ea043)](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

Inbound webhook signature verification for Busbar: a `kind: auth` plugin (canonical name
`busbar-auth-webhook-signature`, config alias `webhook-signature`, crate
`busbar-auth-webhook-signature-plugin`) that authenticates a request by the HMAC its sender computed
with a shared secret, for Twilio (`X-Twilio-Signature`) and [Standard Webhooks](https://www.standardwebhooks.com/)
(`webhook-signature`) senders. It is **not linked into the default Busbar 1.6.0 binary**; install it
as a signed plugin tarball.

A webhook sender holds no Busbar credential. It signs each request with a secret it shares with the
receiver; this plugin checks that signature in the auth kind's `verify`, so the request's handler
never sees the secret.

## Installation and enabling (Busbar 1.6.0)

Drop the signed `.tar.gz` into the plugin directory and enable plugin loading:

```yaml
plugins:
  enabled: true
  dir: plugins
```

Busbar verifies first-party signed tarballs automatically: the ECDSA P-256 root keys compiled into
the binary authenticate the keys document in the tarball, which authorizes the P-256 release signer,
whose signed release manifest lists the plugin artefact's SHA-256. List the
plugin directory's inventory with `busbar --list-plugins` (it reads the manifests only and loads no
plugin code) and check a config with `busbar --validate`. See
[docs/plugins.md](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md) and
[docs/verify.md](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md).

## Configuration (1.6.0 YAML)

Declare each sender in the `identity-providers:` map and reference it by bare name from
`auth.chain`. The example is a fragment to merge into a stamped 1.6.0 config (one carrying
`config_version: 1`); Busbar refuses an unstamped file:

```yaml
identity-providers:
  twilio-media:
    module: webhook-signature
    settings:
      variant: twilio
      origin: wss://edge.example.com
      signing_secret: { env: TWILIO_AUTH_TOKEN }
  billing-events:
    module: webhook-signature
    settings:
      variant: standard-webhooks
      subject: billing-events
      tolerance_secs: 300
      signing_secret: { env: WEBHOOK_SECRET }

auth:
  chain: [twilio-media, billing-events]
```

A `twilio` instance answers `NOT_MINE` when `X-Twilio-Signature` is absent. A `standard-webhooks`
instance answers `NOT_MINE` only when all three of its headers are absent; if `webhook-id` or
`webhook-timestamp` is present without the others it answers `BAD_CREDENTIAL` (`partial-headers`).
The chain stops at the first identity or rejection, so a request carrying both variants' headers is
judged by whichever instance comes first in `auth.chain`.

### Settings

Settings are one JSON object. Unknown keys are refused (`additionalProperties: false`); `null` for
an optional key is the same as leaving it out.

| key | type | variant | default | notes |
|---|---|---|---|---|
| `variant` | string | both, *(required)* | — | `twilio` or `standard-webhooks` |
| `signing_secret` | secret reference | both, *(required)* | — | The shared signing secret: for `twilio` the account auth token, for `standard-webhooks` the base64 `whsec_` secret. See [Signing secret](#signing-secret) |
| `origin` | string | `twilio`, *(required)*; refused for `standard-webhooks` | — | The scheme and authority Twilio signs (e.g. `wss://edge.example.com`), with no path, query, fragment, ASCII whitespace or control characters. A bracketed host must be non-empty; an explicit port must be decimal digits |
| `tolerance_secs` | unsigned integer | `standard-webhooks` only; refused for `twilio` | `300` | Allowed distance between `webhook-timestamp` and now, either direction, in seconds. `0` requires the timestamp to equal the receiver's current second. Effective maximum 43,199 (see below) |
| `subject` | string | both | `webhook-signature:<variant>` | The identity a verified request is attributed to. An empty string is refused, and so is a prefix core reserves for its own principals (`vk_`, `user:`, `group:`); whitespace is retained |

Diagnostics are `R_CONFIG` refusals. Field-specific checks name the field (for example
``settings.origin: required for `twilio` ``); document-level errors (not well-formed JSON, not an
object, a wrong value type, a key set twice, an unknown key, a number out of range) name only
`settings`. No refusal echoes a setting value; the `tolerance_secs` cap warning (below) does print the
requested number.

The default subject is shared by every instance of the same variant. Set an explicit, distinct
`subject` when deliveries from different configured senders must be attributed to different
identities.

**`origin`.** The signed URL is this origin followed by the received path and query, byte for byte;
the authority is never normalized. Because the SDK's `Request.query` is a plain `&str` with no
query-present flag, a bare trailing `?` cannot be distinguished from no query; the plugin always
rebuilds the URL without `?`, so Twilio callback URLs ending in a bare `?` are unsupported and
refused. One other port spelling of the same URL also verifies: without the port when `origin` has an
explicit one, or with the scheme's default port (`:443` for `https`/`wss`, `:80` for `http`/`ws`) when it
has none. Configure the origin explicitly so verification uses Twilio's signing
origin even when a front proxy forwards a different authority. For a Media Stream, use the scheme
and host of the `<Stream url>`. For HTTP or HTTPS Voice and SMS callbacks, omit any username and
password. Keep a non-default port in `origin` if Twilio may sign with or without it: the plugin
accepts both spellings. See
[Twilio's webhook security documentation](https://www.twilio.com/docs/usage/security).

**`tolerance_secs` cap.** A value above 43,199 still opens: the plugin verifies with 43,199 and
logs a warning with the requested and effective values when `WARN` logging is enabled. A delivery with more than 43,199 seconds of
timestamp skew is refused. The cap keeps the complete symmetric acceptance window, both endpoints
included, within the kernel's 86,400-second replay claim limit.

## Behavior

### Variants

- **`twilio`:** HMAC-SHA1, base64, in `X-Twilio-Signature` (Twilio's legacy Auth Token scheme),
  over the URL plus the sorted POST form parameters. Twilio's newer HMAC-SHA256 shared-key
  signatures are not supported and are refused as `twilio-mismatch`. A POST whose query carries
  `bodySHA256` signs the URL alone and binds the body by that SHA-256 digest (a JSON POST). A GET
  or HEAD (for example a Media Streams upgrade) signs the URL alone, so one that carries a body is
  rejected; any other method is rejected. A form body may carry at most 1024 non-empty `&`-delimited
  segments, far above what Twilio sends; a bare name without `=` counts as a segment and decodes
  with an empty value. The count is checked before buffers are allocated, and the form is decoded
  once.
- **`standard-webhooks`:** the Standard Webhooks specification, HMAC-SHA256 over
  `id.timestamp.body`, in `webhook-id`, `webhook-timestamp` and `webhook-signature`. Only `v1`
  entries of the space-separated signature list are judged. Senders must use non-empty `webhook-id`
  values without ASCII periods (`.`).

Both variants can bind the body (Standard Webhooks always; Twilio for a form POST directly and for
a `bodySHA256` POST by digest, but never for GET or HEAD), so the plugin declares `FB_NEEDS_BODY` and a body bound (`D_BODY_MAX`)
of **1 MiB**. A longer body is never verified, whatever its signature. Verdicts are never cached
(`cache_s(0)`).

### Verdicts

- **None of the variant's headers present:** `NOT_MINE` (not this plugin's credential; a chain whose
  only alternative is this one then refuses the request).
- **A signature that verifies:** the configured identity (`subject`). Standard Webhooks also requires
  an ID that follows the grammar above and a timestamp inside the tolerance.
- **Anything else the plugin judges:** `BAD_CREDENTIAL`, including a partial header set or an
  unsupported Twilio method. The verifier receives the body as a byte slice and cannot tell an
  omitted body from an empty one, so an empty slice verifies if the presented signature matches an
  empty payload (and for Twilio form POSTs, a body of only `&` separators signs identically to an
  empty body); whenever the presented signature or `bodySHA256` digest covers a non-empty body that
  was omitted, it fails as a mismatch: `bad-signature` or `twilio-mismatch`, or
  `body-digest-mismatch` for a Twilio `bodySHA256` POST (whose digest is checked before the
  signature). The client sees one opaque reject. The reject carries a short `reason` word, which the host writes to the operator's logs:

  | reason | cause |
  |---|---|
  | `partial-headers` | some but not all of the Standard Webhooks headers |
  | `bad-id` | empty `webhook-id`, or one containing `.` (checked after the timestamp, so a bad ID with a bad or stale timestamp reports the timestamp) |
  | `bad-timestamp` | `webhook-timestamp` is not a decimal number of seconds, or overflows `u64` |
  | `stale` | timestamp outside `tolerance_secs` |
  | `bad-signature` | no `v1` signature entry matches |
  | `twilio-mismatch` | `X-Twilio-Signature` does not match |
  | `body-digest-mismatch` | the body does not match the URL's `bodySHA256` |
  | `bad-form-body` | the POST form body does not decode as strict, UTF-8 form encoding |
  | `too-many-form-pairs` | more than 1024 non-empty `&`-delimited segments, counted before decoding (bare names and repeated segments included) |
  | `get-with-body` | a Twilio GET or HEAD with a body |
  | `unsupported-method` | a Twilio method other than GET, HEAD or POST |
  | `body-over-bound` | a body over 1 MiB that the host lends anyway. Busbar withholds one and the plugin judges an empty body instead, so an oversize delivery normally reports `bad-signature`, `twilio-mismatch` or `body-digest-mismatch` |

  When the host logs at info, the plugin log also records the reject with the variant, the escaped
  configured subject and the reason. Neither log line ever carries a signature, secret or body.
- **The host's crypto failing:** the host's error propagates as is, not as `BAD_CREDENTIAL`, and no
  reason word is logged.

The plugin declares `x-twilio-signature` and `webhook-signature` as credential carriers, which core
strips from the request; a verified `standard-webhooks` identity additionally strips `webhook-id`
and `webhook-timestamp`.

### Replay

Every verified identity carries a replay claim; no signature is admitted without one.

**Standard Webhooks.** The key names the attempt: `standard-webhooks/<webhook-timestamp>/<webhook-id>`,
with the timestamp as its decimal value. A `webhook-id` that is not UTF-8 is keyed
`standard-webhooks-raw/<webhook-timestamp>/<lower-case hex>`, so distinct byte IDs cannot collapse
into one key through lossy text conversion. An ID whose key would exceed the 256 bytes the kernel's
replay claim takes is keyed `standard-webhooks-sha256/<webhook-timestamp>/<lower-case hex SHA-256 of
the id>`. The TTL is the rest of the tolerance window in which that timestamp is acceptable, plus two
seconds: a claim is dropped at its expiry second, and the kernel reads its clock again after the plugin has
judged the request. The kernel refuses the same key again inside the window, so a byte-identical replay of an
admitted request is refused, and after the window it is stale anyway.

The key is not the `webhook-id` alone: per the Standard Webhooks spec a sender's retry keeps the
`webhook-id` but carries a new `webhook-timestamp` and a new signature, so a legitimate retry inside
the tolerance window is a new attempt and is accepted. A verified identity strips `webhook-id` (see
above), so the upstream never receives it: a receiver that must process each event once deduplicates
on an event identifier inside the signed payload instead.

This guarantee depends on a consistent effective tolerance across reloads and on all nodes sharing
the provider's claims. Increasing the tolerance can extend acceptance beyond the expiry of claims
created under the earlier, shorter window.

**Twilio.** The key names the signed request itself: `twilio-sha256/<lower-case hex SHA-256 of the
signed message>` (the URL under the configured `origin`, followed by the sorted parameters). Both
accepted port spellings produce the same key for a given configuration; keep the same
`origin` spelling across reloads and across nodes that share a replay store. A Twilio signature has
no nonce or timestamp, so the TTL is the longest claim the kernel holds, 86,400 seconds: with a
shared, durable replay store configured, a byte-identical copy of an admitted request inside that
day is refused, and after it a captured request verifies again. Without a backing store, claims live
only in process memory, so a captured request is accepted again after a restart or on another node.
Give each signed URL a per-request unique value (for example a query nonce or per-request token) so
that two legitimate requests are never byte-identical; a per-call identifier alone (such as
`/twilio/{call_id}` or `CallSid`) is not enough when a call opens a second Media Stream or loops
through `<Gather>` or `<Redirect>` with identical parameters, which would otherwise be refused with
401 for up to 24 hours. Bind the route to its auth instance and budget as well. The key holds a
digest, never the signature.

**Replay claim capacity.** The engine caps live replay claims at 32,768 per provider scope and
61,440 across all non-admin providers combined. Because every admitted Twilio request holds a claim
for 86,400 seconds, a single Twilio provider can sustain at most ~0.38 requests/s before reaching
the 32,768 cap; once full, correctly signed new requests are refused with 401 until earlier claims
expire (without a plugin rejection log, because the plugin already accepted them), and busy Twilio
providers can also starve other non-admin providers sharing the 61,440 pool.

Twilio's default retry setting (`ct`: retry only on TCP connection and TLS handshake failures; see
[Twilio's connection overrides](https://www.twilio.com/docs/usage/webhooks/webhooks-connection-overrides#retry-policy))
never collides with the replay key, because a request that never reached Busbar was never accepted.
A read timeout is not covered by `ct` but by `rt`, and a request that timed out on read may already
have been accepted. If the retry setting is changed to retry on `rt`, `4xx`, `5xx` or all, a resend of a request Busbar already accepted is
refused as a replay; with `4xx`, Twilio retries that refusal up to its limit of at most 5 retries.
Leave the default, or expect those refusals in the log.

The kernel scopes each claim by the configured provider name (the `identity-providers:` key) on the
request chain, so two differently configured instances never share a claim. A backing store receives
a SHA-256 digest of the scope, a NUL separator and the key. Several nodes sharing one store share a
provider's claims on purpose.

**Admin chain warning.** Do not configure this plugin on the admin chain. The admin chain currently
invokes auth plugins with an empty body (`&[]`) regardless of `FB_NEEDS_BODY`, so Standard Webhooks
and Twilio body-signing requests with a body always fail there, and a valid signature over an empty
body is accepted with any body attached.

## Signing secret

`signing_secret` is a secret reference core resolves for the plugin (the plugin declares
`D_SECRET_PATH` `/signing_secret`), from any source an admitted secret plugin declares (for example
`{ env: WEBHOOK_SECRET }`). Surrounding ASCII whitespace is trimmed first, then a `whsec_` prefix is
stripped for `standard-webhooks`; a secret that is empty after that, not UTF-8, or (for
`standard-webhooks`) not base64 is refused at open.

A stamped 1.6.0 config must use a secret reference. The Busbar 1.6.0 loader refuses an unstamped
file before any plugin opens and directs the operator to `busbar-migrate`; convert older 1.x configs
that hold the secret itself (a literal string) that way. When a conversion host does pass a literal
through, the plugin opens on it and hands the settings back with `CORE_CFG(LIFT)` at the secret's
position, so core can move the secret to a secret file and write the reference in its place. See the
[1.6 migration guide](https://getbusbar.com/docs/migration-1-6/).

When generating a new Standard Webhooks signing secret, use 24–64 cryptographically random bytes
serialized as base64 with a `whsec_` prefix, as specified by
[Standard Webhooks](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md#signature-scheme).
The plugin accepts existing base64 secrets that decode to a non-empty key, with an optional `whsec_`
prefix.

**Rotation.** A reload is a new open: a rotated secret is a new instance holding the new key alone,
so the old secret stops verifying the moment the new instance is swapped in (there is no window in
which both verify), and a refused open leaves the instance that was serving in place.

## Security

- **Fail closed.** Only a matching signature over a body within the 1 MiB bound is admitted: a
  signature or `bodySHA256` digest mismatch (including when a signed non-empty body is omitted) is
  `BAD_CREDENTIAL` and a host crypto failure is an error, never a pass.
- **Constant-time comparison.** Computed MACs are compared to presented tags in constant time. The
  MACs and digests are computed by the host (`HostExt`); the plugin carries no crypto crate.
- **Secret handling.** The signing key is held in a wiping `SecureVec`, and literal settings handed
  back for migration are wiped once core has them. The secret, presented signatures and bodies are
  never logged or echoed; the settings' `Debug` form shows the selected `variant` and only whether each other key is set.
- **Scratch buffers.** Each worker thread keeps at most one set of Twilio scratch buffers for reuse,
  up to 64 KiB each for the signed message and decoded form, plus space for the bounded list of
  parameter spans. A kept set is wiped after every call.
- **No `unsafe`.** Both crates forbid `unsafe_code`; the plugin cdylib's one exported symbol is
  `busbar_plugin`.

Report vulnerabilities per [SECURITY.md](SECURITY.md).

## Development

The workspace has two crates: `busbar-auth-webhook-signature` (`auth-webhook-signature/`) holds the
logic, and `busbar-auth-webhook-signature-plugin` (`auth-webhook-signature-plugin/`) is the thin
`cdylib` exporting it via `busbar_plugin_sdk::export!(busbar_auth_webhook_signature::PLUGIN)` behind
the `dropped-in` feature.

```bash
cargo build --release --locked -p busbar-auth-webhook-signature-plugin --lib --features dropped-in
BUSBAR_PLUGIN_CDYLIB="$PWD/target/release/libbusbar_auth_webhook_signature_plugin.so" cargo test --release --workspace --locked
```

`auth-webhook-signature/src/tests/` holds the settings, schema, signature, replay-key, refusal and
scratch unit tests; `auth-webhook-signature-plugin/tests/` drives the linked image through its real
entries against a recorded wire golden and checks that the packaged library (`BUSBAR_PLUGIN_CDYLIB`)
carries this image's stamp. `testing/conformance/cases.toml` holds the `open` and `auth`
conformance cases, run against the packaged library, with signatures computed independently of the
code under test.
`testing/conformance/standard-webhooks.sh` checks the published Standard Webhooks v1 known-answer
vector, fetched at a pinned upstream commit and digest, plus tampered-payload and expired-timestamp
negatives.

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Licensed under Apache-2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
