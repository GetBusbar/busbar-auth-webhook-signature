# Standard Webhooks v1 verifier vectors

The unmodified Apache-2.0 file `standard-webhooks-upstream.mjs` comes from
[Standard Webhooks' JavaScript ecosystem cases](https://github.com/standard-webhooks/standard-webhooks/blob/d897a9ffdcbb694d8b7fcfbbe18aba43fe0dbddf/libraries/javascript/ecosystem-tests/shared/cases.mjs).
The launcher verifies its SHA-256 and feeds the published symmetric known answer
through the pinned Engine's conformance runner using the plugin library selected
by the release gate. The same fixture supplies the altered-body and expired-timestamp
cases. The report covers the symmetric v1 verifier. Upstream also tests signing,
endpoint verification challenges, and asymmetric v2a APIs.
