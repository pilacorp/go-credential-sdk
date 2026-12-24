# Context loader option, no fetch by default, relatedResource digests

Base: `integration/json-gold-fork` af5f884b. Issue: none (user request, session of 2026-12-23).
Will live in the repo as `docs/superpowers/specs/2026-12-24-context-loader.md`.

## Problem and current behavior
- The SDK itself fetches a `@context` URL it does not bundle (`contextBudget.LoadDocument`, `credential/common/processor/document_loader.go`), from build, sign, `Hash`, `LegacyHash`,
  `Verify`, `Derive`, `ParseRenderMethods`. The only hook is process-wide (`SetDocumentLoaderHTTPClient`). VC Data Integrity 1.0 (DI) §2.4: contexts SHOULD be permanently cached in production.
- `Verify` accepts such a URL only when the whole `@context` equals a value of `WithKnownContexts`.
- VC Data Model 2.0 (VCDM) §5.3: a verifier that uses a resource listed in `relatedResource` MUST compute its digest and MUST produce an error on mismatch. The SDK checks the shape only.
- DI §2.4, CID 1.0 §4.2 and Bitstring Status List 1.0 §5.2: an implementation MUST treat `multikey/v1`, `jwk/v1`, `cid/v1` and `credentials/status/v1` as already resolved. None is bundled.
- The bundled `credentials/v1` and `examples/v2` hold the published JSON in other bytes (whitespace), so a digest over them differs from the published one.

## Decisions
User, 2026-12-23: D1 the ten bundled URLs stay. D2 any other URL goes to a loader passed as an option; no loader, or a loader error, is an error and never a fetch. D3 a URL the loader answers is
approved. D4 inline contexts still need `WithKnownContexts` at `Verify`. D5 the credential keeps the loader it was made with. D6 digests of contexts in use are checked at `Verify`. No other "accept all" option.

Added while writing, told to the user: D7 the four contexts above are bundled too, because three standards say MUST. D8 the SDK ships no HTTP loader: no source asks for one, both known consumers
accept contexts their clients choose, and an SDK loader that answers every URL would make "accept everything" the shortest path. D9 REQ-11 goes beyond D6 to schemas and status lists, since §5.3 names no resource type.

## Contract
- INV-01 No call of the root module requests a `@context` URL.
- INV-02 A document whose contexts were bundled before gives the same hash and signature input as before, and the same result, except that `Verify` now refuses one whose `relatedResource` digest is wrong, malformed or cannot be compared (REQ-10, REQ-11), and `Verify` and `VerifyStatusList` a status list whose own is, or whose `relatedResource` lacks the form of §5.3 (REQ-16).
- INV-03 One call (`Verify`, build, parse, sign, attach, `Derive`, `Hash`), carried credentials and status lists included, asks one loader at most once per URL, answer or error, so every step reads the same bytes.
- INV-04 A value the caller builds (`JSONLDOptions`, a credential, a presentation) carries no counter and no cached context: it can be reused and shared between goroutines.
- REQ-01 `vc.WithContextLoader(load)` and `vp.WithContextLoader(load)`, `load func(ctx context.Context, url string) ([]byte, error)`, accepted wherever an option is.
- REQ-02 A credential or presentation keeps the loader it was built or parsed with. That loader is the first option of every later call; a later `WithContextLoader` wins by ordinary option order;
  `WithContextLoader(nil)` means no loader for that call. `Derive`, `Present` (of a presentation too) and `PresentWithKBJWT` hand the kept loader on. Calls without options (`Hash`, `GetSigningInput`) use the kept one.
- REQ-03 An unbundled URL and no loader: error that wraps `processor.ErrNoContextLoader` and `processor.ErrContextLoad`, and names the URL and `WithContextLoader`. Never `ErrNonConformingDocument`.
- REQ-04 Any loader failure gives one text whatever the cause: the call failed or panicked, more than 1 MiB, not a JSON object, no `@context` member. It wraps `ErrContextLoad` and the cause. URLs in these texts are quoted and clipped,
  those met inside a context (`@import`, scoped) too.
- REQ-05 `ValidateContext` passes a `@context` when it equals an approved value, or when every entry is a bundled URL or a URL the loader answers. An array with an inline object is refused before
  any loader call. The refusal of a URL wraps `ErrUnknownContext`, `ErrContextLoad` and, with no loader, `ErrNoContextLoader`.
- REQ-06 `WithKnownContexts` approves values and supplies no content: an unbundled URL inside one still needs the loader.
- REQ-07 A presentation's build, signature, gate and canonicalization use the presentation's loader for the whole document, carried credentials included. It is also the default loader of the credentials' own checks and of
  their status lists; one given through `WithVCValidation` replaces it for those own checks only, and is shared and bounded over all carried credentials like the presentation's, with its own count.
- REQ-08 One call as in INV-03 makes at most 1024 calls to one loader, takes at most 4 MiB from it, and gives it 30 s in total through `ctx`; only time spent inside the loader counts. The per-operation bounds on parsed bytes and terms stay.
- REQ-09 The loader sees only absolute http and https URLs with a host; anything else is refused before it, as today's fetch does. `SetDocumentLoaderHTTPClient` is removed.
- REQ-10 At `Verify`, for a VC 2.0 credential of any format, each `relatedResource` entry whose `id` is a context the credential uses, `@import`ed and scoped ones included, must match the bytes used. `id` and the URL used are the same resource when their WHATWG URL serialisations without the fragment are equal, here and in REQ-11 (`https://EXAMPLE.org` and `https://example.org/`):
  - every digest of `digestSRI` must match: a string of one or more hash expressions separated by spaces or tabs (SRI REC 2016-06-23 §3.5), or a list of such strings; an algorithm other than sha256, sha384, sha512, a string with no hash expression, or a malformed value, is an error; options after `?` are ignored;
  - every `digestMultibase` digest (a string or a list; base58btc or base64url) of a supported algorithm must match (sha2-256, sha2-384, sha2-512, sha3-256, sha3-384); malformed is an error; a well-formed unknown algorithm is skipped if another digest of the entry, of either member, matched;
  - a digest that was computed and differs is an error whatever the others say, and at least one must have been computed and matched. Error: `vc.ErrRelatedResourceMismatch`.
  Each time a resource is used, its bytes are hashed at most once per algorithm, however many entries name it.
  VCDM 2.0 gives no rule for several digests; "every" is what its successor draft says for `digestSRI` (VCDM 2.1 WD-20261213 §5.3) and is applied to both.
- REQ-11 The same digest check for the JSON Schema `WithSchemaValidation` loads, before it is evaluated, and for the status list `WithCheckRevocation` fetches, over the response body, before it is parsed. A schema named by `relatedResource` that is loaded
  without `WithSchemaLoader` is refused with `vc.ErrRelatedResourceUnchecked`, which says to pass one: the SDK does not see its bytes. REQ-10 and REQ-11 run only when the proof is verified, never in a build or a signing call.
- REQ-16 A status list credential is held to its own `relatedResource` in the same way, for the contexts loaded to verify it, by `vc` and by a direct `VerifyStatusList`, wherever its `@context` names the 2.0 context: a proof over the RDF does not cover that order. Its error wraps `credentialstatus.ErrStatusVerification` and `vc.ErrRelatedResourceMismatch`. Its entries must have the form §5.3 gives them, as in a credential; the error wraps `ErrStatusVerification` and `jose.ErrMalformed` but not `vc.ErrNonConformingDocument`, which speaks of the credential handed in. The reason: in the same RDF, whoever serves the list can write an entry as a bare URL and its digest at another mention of that URL. For the same reason the whole member written at another mention of the list's own `id` is refused (`ErrNotCompactedForm`), as in a credential. A credential's entries do not govern the contexts of the list, nor the list's those of the credential. §5.3 does not settle this; holding each document to its own entries is this SDK's reading of it.
- REQ-12 The bundled files hold the published bytes; a test compares each with the SHA-256 its standard states, or the one computed from the published file where none does.
- REQ-13 `WithContextLoader`'s godoc states: to meet DI §2.4.1 return only content you approved, a local copy or bytes checked against a pinned hash, with content codings removed (a digest is over the bytes without them: VCDM 2.1 WD-20261213 §5.3, RFC 9110 §8.4); a loader that answers any URL
  approves any context, so a holder can swap what terms mean under a valid proof; it reaches the addresses the sender names (SSRF); a holder can respell, reorder, replace or drop a context, so `relatedResource` does not replace pinning
  and an absent name is not an absent claim; the hash changes when the content does; honour `ctx`, stop at 1 MiB; it may be called concurrently and its bytes must not change afterwards; a relative URL inside a context resolves against the URL
  asked for, not a redirect's target (JSON-LD 1.1 API §9.4.1 step 3 says the latter); approved contexts must not give one term two meanings, or its value must be read by IRI; a loader given at build or parse also approves contexts at a later `Verify`: pass
  another one, or nil, there when it answers more than you approve; a holder of a vc+sd-jwt or a derived ecdsa-sd-2023 credential can leave `relatedResource` out unless the issuer kept it always disclosed; set `MaxScopedContextUses` when senders are unknown, since one loaded context used on many nodes costs CPU before the signature is judged.
- REQ-14 The godoc of `ECDSASDCredential` signing says to list `/relatedResource` as mandatory. A vc+sd-jwt with an undisclosed root claim is not refused for it: the verifier cannot tell that the claim is `relatedResource`, and refusing would hit issuers who never used it.
- REQ-15 Under `WithLegacyDocuments` REQ-10 and REQ-11 do not apply, like the other rules added after v1.15.1. REQ-16 does, as the other checks of a status list do.

Not in scope, known gaps told to the user: a render template named by `relatedResource` (it has its own digest member); a schema reached only by `$ref`. Also not in scope: loaders for DID documents; comparing digests when signing (§5.3 binds the verifier;
the godoc says so); `digestSRI` on other objects (MAY); `mediaType` (SHOULD, for an implementation that retrieves the resource: a loader gets a URL only, and for a status list, which the SDK does fetch, the digest fixes the bytes, so a `Content-Type` label adds no protection; without the `Accept` header a server that negotiates may send another representation, whose digest then differs, so the list is refused, never accepted wrongly); `relatedResource` on a presentation (the v2 context defines it for credentials).

## Compatibility
Breaking, in README "Upgrading": a custom context URL needs a loader; `SetDocumentLoaderHTTPClient` is gone (domain-did and authen-service call it in `pkg/infrastructure/jsonld/proxy.go:34`; each turns that client into a loader for building and signing,
and gives `Verify` a loader that answers only contexts it approved; one that fetches any URL accepts any context); `processor.ErrContextAddress` and `processor.ErrContextRequests` are gone: a service without an egress proxy can write its loader on
`credentialstatus.NewPublicOnlyHTTPClient()`, which refuses non-public addresses; `Verify` refuses a credential whose `relatedResource` digest was wrong all along, and `Verify` and `VerifyStatusList` a status list whose own was, or whose `relatedResource` lacks the form of §5.3; direct callers write `processor.CanonicalizeDocument(doc, processor.JSONLDOptions{ContextLoader: load})`; `ecdsasd.CreateBaseProof` takes `issuerPub` as a plain parameter. No stored hash or signature changes by this change. The move to JSON-LD 1.1 before it changed one case
of custom contexts, now in README "Upgrading from piprate/json-gold": a context named by a relative URL where an inline `@base` is in force, which v1.15.1 resolved against that `@base` and refused without one; `LegacyHash` still does. go-auth-sdk compiles unchanged but offers no loader option yet. No data migration; rollback is the previous SDK version.

## Acceptance
| AC | Given / When | Then |
|---|---|---|
| 1 | v2 + custom URL, no loader; each call of REQ-02 in each format that reads contexts, `AddCustomProof` with `WithVerifyProof` included | error of REQ-03 (at Verify also ErrUnknownContext); a server on that URL got 0 requests |
| 2 | same with a map loader | build, sign, Hash, Verify succeed; Hash equals a value recorded from v1.15.1 over the same content |
| 3 | parsed with the loader; then `Verify()`, `Hash()`; then `Verify(WithContextLoader(nil))` | pass, pass, REQ-03 error |
| 4 | [v2, custom] signed; holder reorders, or adds a URL the loader does not answer | passes; ErrUnknownContext + ErrContextLoad and no DID resolved |
| 5 | [v2, custom, inline object] | ErrUnknownContext, 0 loader calls; passes with the whole value in WithKnownContexts |
| 6 | loader whose answer changes each call; `Verify` of one credential, of a presentation carrying 3 credentials that name one URL, the same with the loader in `WithVCValidation` (one call per loader); sign with ecdsa-rdfc-2019 and ecdsa-sd-2023, `Derive` | one loader call per URL per SDK call; passes |
| 7 | 2,000 URLs in one credential, and spread over 4 carried ones, also with the loader in `WithVCValidation` | ErrContextOverflow, at most 1024 calls |
| 8 | one options value over 1,100 documents each naming a new URL | all pass |
| 9 | relatedResource right / one byte off: ecdsa-rdfc-2019, derived ecdsa-sd-2023, JwtProof2020, vc+jwt, vc+sd-jwt, vc+cose | passes / ErrRelatedResourceMismatch |
| 10 | VCDM Example 26 value and SHA-384 of the published file for credentials/v2; sha3-384 multihash; Example 25 as printed (65 characters) | pass, pass, error |
| 11 | two digests, one wrong; unknown SRI algorithm; only an unknown multihash; SRI expressions separated by a line break; a list with a blank string | error each |
| 11b | `digestSRI` right and `digestMultibase` of an unknown algorithm in one entry | passes |
| 11c | 80 entries `url#0`..`url#79` for one 15 MiB status list | one hash per algorithm |
| 11d | wrong digest, `id` with a 9,000-byte fragment | ErrRelatedResourceMismatch |
| 12 | relatedResource names an image, wrong digest | passes, nothing loaded |
| 13 | schema, right / wrong digest / no WithSchemaLoader; status list, right / wrong digest; each not used by the call; wrong schema digest while signing | passes / mismatch / unchecked; passes / mismatch; passes; signs |
| 14 | status list credential with a custom context | verified with the credential's loader, refused without |
| 14b | status list whose own `relatedResource` states a wrong digest for its context; through `vc`, also with `WithLegacyDocuments`, and through `VerifyStatusList`; the same signed list served with its contexts in another order | ErrRelatedResourceMismatch + ErrStatusVerification |
| 14c | that signed list, served with the entry as a bare URL and its digest at the other place that names the URL | ErrStatusVerification, not ErrNonConformingDocument |
| 14d | that signed list, whose subject has the id of the list, served with the whole member in the subject | ErrNotCompactedForm + ErrStatusVerification |
| 15 | context that `@import`s: a second URL; `file:///x`; a URL with a newline | goes to the loader; refused before it; one-line error |
| 16b | loader panics, at build, `Hash` and `Verify` | ErrContextLoad that names the URL, the panic value not in the text; no panic leaves the SDK |
| 16 | loader blocks until ctx ends (bound shortened in the test) | Verify returns ErrContextLoad |
| 17 | concurrent Verify and Hash on one credential, `-race` | clean |
| 18 | WithJSONLDLimits, generous and strict, and WithContextLoader in either order | both hold |
| 19 | each of the four new bundled URLs, no loader | loads; passes the gate |
| 20 | vp+jwt with an enveloped credential naming a custom URL, no loader, credentials checked | the error names WithContextLoader and the URL once |
| 21 | loader slow resolver: 40 s pass outside the loader (clock shortened) | passes |
| 22 | `digestMultibase` of 1 MB of base58 | malformed, before decoding |
| 23 | wrong digest, `id` written in another spelling of the URL used: host in capitals, default port, fragment, no final slash; for a context, a schema and a status list | ErrRelatedResourceMismatch |
| 24 | `JOSEPresentation.Present` of a presentation parsed with a loader | the result verifies without passing it again |
| 25 | a caller writes into the bytes `UsedContexts` returned | later calls are unaffected |
