<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-auth-webhook-signature

First-party signed kind:auth plugin cdylib: the webhook-signature auth module, packaged as a droppable busbar plugin. Drop the signed tarball into plugins/.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `auth` | `webhook-signature` | `busbar-auth-webhook-signature-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-auth-webhook-signature` is a `kind: auth` busbar plugin. A webhook sender that holds no busbar
credential signs each request with a secret it shares with the receiver; this plugin checks that
signature on the auth kind's inbound `verify`, so the request's handler never sees the secret. A
claim names it under the `webhook-signature` scheme alternative.

## Config

Configured under the `webhook-signature` module name. Settings are one JSON object:

| key | variant | meaning |
|---|---|---|
| `variant` | both, required | `twilio` or `standard-webhooks` |
| `origin` | `twilio`, required | the scheme and authority Twilio signs (e.g. `wss://edge.example.com`), with no path, query or fragment. The signed URL is this plus the received path and query. A signature over the same URL with the scheme's default port added or removed (`:443` for `https`/`wss`, `:80` for `http`/`ws`) also verifies. |
| `tolerance_secs` | `standard-webhooks` | allowed distance between `webhook-timestamp` and now in either direction, in seconds (default 300, effective maximum 43,199). Zero requires the timestamp to equal the receiver's current second. |
| `subject` | both, optional | the identity a verified request is attributed to (default `webhook-signature:<variant>`) |
| `signing_secret` | both, required | the shared signing secret, as a secret reference (see Secret) |

The default subject is shared by instances of the same variant. Set an explicit, distinct subject
when deliveries from different configured receivers must be attributed to different identities.

For HTTP or HTTPS Voice and SMS callbacks, omit any username and password from the configured
`origin`. Omit the explicit port for HTTPS Voice callbacks. Retain any explicit port for SMS
callbacks and HTTP Voice callbacks. See [Twilio's webhook signature rules](https://www.twilio.com/docs/usage/security#a-few-notes).

Standard Webhooks instances configured above 43,199 seconds still open and log a warning with the
requested and effective values. The lower effective tolerance means a delivery with more than
43,199 seconds of timestamp skew is refused. This cap keeps the complete symmetric acceptance
window, including both endpoints, within the kernel's 86,400-second replay claim limit.

Variants:

* `twilio`: HMAC-SHA1 over the URL plus the sorted POST form parameters (a JSON POST binds its body
  through `bodySHA256`), in `X-Twilio-Signature`. A GET or HEAD (a Media Streams upgrade) signs the URL
  alone, so one that carries a body is rejected. A form body may carry at most 1024 non-empty
  `name=value` pairs, far above what Twilio sends. The verifier checks the pair count before allocating
  buffers for the form and decodes it once if it fits the limit. Each worker thread keeps at
  most one set of scratch buffers for reuse, with up to 64 KiB each for the signed message and decoded
  form, plus space for the bounded list of parameter spans. A kept set is wiped after every call.
* `standard-webhooks`: the Standard Webhooks specification, HMAC-SHA256 over `id.timestamp.body`, in
  `webhook-id`, `webhook-timestamp` and `webhook-signature`. Senders must use nonempty
  `webhook-id` values without ASCII periods (`.`).

### Retries and replay

Twilio's default retry setting (retry on connection failures and timeouts only) never collides with
the replay key, because a request that never reached Busbar was never accepted.

If the Twilio retry setting is changed to retry on `rt`, `4xx`, `5xx` or all, a resend of a request
Busbar already accepted is refused as a replay. When the retry setting includes `4xx`, Twilio retries
that refusal up to its limit of at most 5 retries. Leave the default, or expect those refusals in the log.

A Twilio signature covers no timestamp, so after the 24 hour window (86400 seconds, the plugin's
replay TTL) a captured request verifies again. The window is the bound. Bind the route to its auth
instance and its budget as well.

### Secret

The signing secret (for `twilio` the account auth token, for `standard-webhooks` the base64 `whsec_`
secret) is the settings' `signing_secret`, a secret reference core resolves for the plugin
(`D_SECRET_PATH`): `{<secret source>: ...}`, any source an admitted secret plugin declares. Older settings that hold the secret
itself there (a literal string) are migrated, not refused: on the boot that finds them the plugin
opens on the literal and hands the settings back to core, which moves the secret to a secret file
and writes the reference in its place. Surrounding ASCII whitespace is trimmed first (then `whsec_`
is stripped); a secret empty after that is refused at open. A reload is a new open: a rotated
secret is a new instance holding the new key alone, so the old secret stops verifying the moment
the new instance is swapped in (there is no window in which both verify), and a refused open leaves
the instance that was serving in place. The secret is never logged or echoed.

When generating a new Standard Webhooks HMAC signing secret, use 24–64 cryptographically random
bytes and serialize them as base64 with a `whsec_` prefix, as specified by
[Standard Webhooks](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md#signature-scheme).
The plugin accepts existing base64 secrets that decode to a nonempty key, with an optional
`whsec_` prefix.

### Verdicts

* none of the variant's headers present: `NOT_MINE` (not this plugin's credential; a chain whose only
  alternative is this one is then refused);
* a signature that verifies yields the configured identity (`subject`). Standard Webhooks also
  requires an ID that follows the grammar above and a timestamp inside the tolerance.
* anything else, including a partial header set, an unsupported Twilio method, or a request whose
  signature covers a body (every `standard-webhooks` delivery, every `twilio` POST) that the host
  did not lend: reject. The client sees one opaque reject. The reject names a short `reason` word
  (`stale`, `bad-id`, `bad-timestamp`, `bad-signature`, `partial-headers`, `twilio-mismatch`,
  `body-digest-mismatch`, `bad-form-body`, `too-many-form-pairs`, `get-with-body`,
  `unsupported-method`, and `body-over-bound` for a body over 1 MiB), which the host writes to the operator's logs; when
  the host logs at info the plugin log also records it with `module = "webhook-signature"`, the
  variant and the escaped configured subject. Neither ever carries a signature, secret or body.

An instance names and strips only its own variant's header lines.

### Replay

A verified `standard-webhooks` identity carries a replay key naming the attempt: its
`webhook-timestamp` and its `webhook-id`, `standard-webhooks/<webhook-timestamp>/<webhook-id>` (the
timestamp as its decimal value; a webhook-id that is not UTF-8 is keyed
`standard-webhooks-raw/<webhook-timestamp>/<lower-case hex>`, so distinct byte ids cannot collapse
into one key through lossy text conversion; an id whose key in its form would pass the 256 bytes
the kernel's replay claim takes is keyed
`standard-webhooks-sha256/<webhook-timestamp>/<lower-case hex SHA-256 of the id>`). Its TTL is the
rest of the tolerance window in which
that timestamp is acceptable, plus one second. The kernel refuses the same key again inside the
window, so a byte-identical replay of an admitted request is refused, and after the window it is
stale anyway. The key is not the webhook-id alone: per the Standard Webhooks spec a sender's retry
keeps the webhook-id but carries a new `webhook-timestamp` and a new signature, so a legitimate
retry inside the tolerance window is a new attempt and is accepted. A receiver that must process
each event once deduplicates on the webhook-id itself, as the spec's idempotency guidance says.

This replay guarantee depends on a consistent effective tolerance across reloads and on all nodes
sharing the provider's claims. Increasing the tolerance can extend acceptance beyond the expiry
of claims created under the earlier, shorter window.

A verified `twilio` identity carries a replay key naming the signed request itself:
`twilio-sha256/<lower-case hex SHA-256 of the signed message>` (the URL under the configured
`origin`, followed by the sorted parameters). Both accepted default-port spellings produce the
same key for a given configuration. Keep the same `origin` spelling for a provider across reloads
and nodes that share a replay store to keep its replay keys consistent. A Twilio signature has no
nonce or timestamp, so its TTL is the longest claim the kernel holds, 86400 seconds: a byte-identical
copy of an admitted request inside that day is refused. Give each signed URL something per call or
per event (a Media Stream's `/twilio/{call_id}` path, a `CallSid` or status parameter in the body)
so that two legitimate requests are never byte-identical. The key holds a digest, never the
signature.

The kernel stores each claim under the configured provider name (the `identity-providers:` key,
`<provider>/<key>`), so two differently configured instances never share a claim; one provider
named in both the request and admin auth chains, or on several nodes sharing one store, is one sender
and one secret and shares its claims on purpose.

## Build

```bash
cargo build --release -p busbar-auth-webhook-signature-plugin --features dropped-in
```

## Tests

```bash
cargo test --workspace --locked
```

## License

Apache-2.0. See [LICENSE](LICENSE).
