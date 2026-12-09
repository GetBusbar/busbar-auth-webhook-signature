# Standard Webhooks v1 verifier vectors

The launcher fetches the unmodified Apache-2.0 file
[Standard Webhooks' JavaScript ecosystem cases](https://github.com/standard-webhooks/standard-webhooks/blob/d897a9ffdcbb694d8b7fcfbbe18aba43fe0dbddf/libraries/javascript/ecosystem-tests/shared/cases.mjs)
at that pinned commit and refuses it unless its SHA-256 matches the pinned digest. The file is
not vendored here, so the specification's published test-vector signing secret is not committed
to this repository. The launcher feeds the published symmetric known answer
through the pinned Engine's conformance runner using the plugin library selected
by the release gate. The same fixture supplies the altered-body and expired-timestamp
cases. The report covers the symmetric v1 verifier. Upstream also tests signing,
endpoint verification challenges, and asymmetric v2a APIs.
