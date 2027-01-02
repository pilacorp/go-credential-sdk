# Unreleased

- #288 — Token verification resolves a single unreserved path segment such as `key-1` against `iss`. Without `iss`, a relative token `kid` now returns `jose.ErrMalformed`. A signing pin or `SelectVMForPurpose` argument of `key-1` still selects only `#key-1`. Use the full URL to pin a path. Pin your current key if a newly eligible `JsonWebKey` changes the default. Conflicting definitions of the same path in one list return `ErrInvalidDocument`.
  Use fragment IDs for JSON proofs and keys shared with `digitalcredential` or `didkeys`. Other relative forms such as `./key-1` are not normalized. Use the same ID for a key and its revocation.
- #289 — Signing and verification now check revocations across entries with the same method ID and honor expiry in `verificationMethod`. Refresh cached DID documents from their source and review custom key acceptance rules.
