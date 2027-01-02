# `digitalcredential` — IETF SD-JWT VC

IETF SD-JWT VC (`dc+sd-jwt`, draft-ietf-oauth-sd-jwt-vc-19). For a W3C VC secured with SD-JWT (`vc+sd-jwt`), use
`credential/vc` of the root module.

Module `github.com/pilacorp/go-credential-sdk/digitalcredential`, tagged `digitalcredential/v0.x.y`; the Go package
is `dc`. It imports module `jose` of this repository and neither go-ethereum nor the root module.

```go
import dc "github.com/pilacorp/go-credential-sdk/digitalcredential"
```

## Roles

| Role | Does | With |
|---|---|---|
| Issuer | Signs a credential for a Holder | `dc.Issue(ctx, req, key)`, `req.Validate()` |
| Holder | Stores the credential, then presents only the claims it chooses, with a Key Binding JWT when the Verifier asks for one | `dc.Parse(s)`, `cred.Present(ctx, req)` |
| Verifier | Checks a presented credential and reads its claims | `dc.Parse(s)`, `cred.Verify(ctx, issuers, opts...)`, `issuermeta.NewResolver(cfg)`, `didresolver.New(cfg)`, `statuslist.NewChecker(cfg)` |
| Status Issuer | Publishes the status of the credentials it issued | `statuslist.New(size, bits)`, `list.Set(i, v)`, `list.IssueToken(ctx, claims, key)` |
| Any | Names a credential, for example to record or anchor it | `cred.Hash()` |

## What the SDK does and what the caller does

| The SDK | The caller |
|---|---|
| Builds the payload, conceals the claims in `Disclose` (RFC 9901 §4.2), keeps the claims draft 19 §2.2.2.3 forbids concealing in the Issuer-signed JWT | Chooses the claims, `vct`, the paths to conceal and the number of decoys |
| Signs through `jws.Signer` and checks the signature with `SigningKey.Public` before returning (`jose`) | Holds the private key: a `jws.Signer` over a key in memory, or `jws.DigestSigner` over a remote signing service |
| Selects the disclosures of the claims in `Reveal` by OpenID4VP 1.0 §7.1.1 claims path pointers, with their concealed ancestors (RFC 9901 §4.2.6) | Asks the user which claims to present; RFC 9901 §7.2 leaves consent out of scope. Decides whether what is concealed inside a named claim goes too (`RevealNested`) |
| Writes the Key Binding JWT with `sd_hash` over exactly the SD-JWT sent (RFC 9901 §4.3.1), signed by the key of `cnf.jwk` | Sets `KeyBinding` when the Verifier requires Key Binding, with the Verifier's `aud` and `nonce` |
| Retrieves JWT VC Issuer Metadata with the bounds of draft 19 §3 and refuses addresses that are not globally reachable (§7.1) | Lists the issuers it trusts (`Config.TrustedIssuerOrigins`, §2.5), blocks hosts of its own network with its egress policy |
| Reads the keys of an `iss` that is a DID from its DID document (W3C DID Resolution v1.0, W3C Controlled Identifiers v1.0) | Names the DID resolver it trusts (`didresolver.Config.URL`), or brings one of its own (`Config.Resolver`) |
| Verifies the signature, the Disclosures, the times, Key Binding and status (draft 19 §2.4, RFC 9901 §7.1, §7.3) | Sets `aud` and a fresh `nonce` per transaction and accepts each nonce once; checks that the issuer may issue this `vct` (§7.7) and the claims a protocol adds to the KB-JWT |
| Retrieves, checks, merges and caches Type Metadata, and checks the payload against its claim metadata (draft 19 §5, §6) | Decides whether Type Metadata is processed and required, and which publishers it trusts (`typemeta.Config.TrustedPublisherOrigins`, §5.7, §7.8); renders the credential |
| Fetches, verifies and caches Status List Tokens (draft-ietf-oauth-status-list-21 §8) | Chooses the issuers whose status keys it trusts (`statuslist.Config.Issuers`) and how old a list may be (`MaxAge`) |

## Object model

| Object | Package | What it is |
|---|---|---|
| `Credential` | `dc` | An SD-JWT VC in compact form: as issued, as kept or as presented (RFC 9901 §4, §4.3). It never changes; `Serialize` returns its string as given |
| `IssueRequest` | `dc` | The content of one credential: `vct`, `iss`, `iat`, `nbf`, `exp`, the holder key, other claims, paths to conceal |
| `PresentRequest`, `KeyBinding` | `dc` | Which claims to present, and the content of the Key Binding JWT |
| `Error`, `Code` | `dc` | Why `Parse` or `Verify` refused a token; `Code` is a fixed value to branch on and store |
| `VerifyOption`, `Result` | `dc` | One choice the standards leave to the Verifier, and what `Verify` returns for an accepted credential |
| `List`, `Ref`, `TokenClaims` | `statuslist` | A Status List (draft 21 §4), the `status_list` reference of a credential (§6.2), the claims of a Status List Token (§5.1) |
| `Checker`, `Config` | `statuslist` | Reads a credential's status from its issuer's Status List Token; share one, it caches by `ttl` |
| `SigningKey` | `issuerkey` | The Issuer's `jws.Signer`, its public key and `kid` |
| `PublicKey` | `issuerkey` | A key an Issuer publishes for verifying, with its `kid` (RFC 7517 §4.5) |
| `Config` | `issuermeta` | The configuration of a `Resolver`, copied at construction; an empty `TrustedIssuerOrigins` trusts every https issuer, and any other zero field gives a safe default |
| `Config` | `didresolver` | The source of DID documents: `URL`, a DID resolver endpoint, or `Resolver`, a `DIDResolver` of your own |

| Interface | Does | In the SDK | Written by the caller, for example |
|---|---|---|---|
| `jws.Signer` | Declares `alg` and signs the JWS Signing Input | `jws.PrivateKeySigner`, `jws.DigestSigner` | KMS, HSM, wallet key store |
| `issuerkey.Resolver` | Returns the keys an `iss` currently publishes | `issuermeta.Resolver` (draft 19 §4), `didresolver.Resolver` (DID issuers); `issuerkey.Multi` combines resolvers | Fixed key table |
| `didresolver.DIDResolver` | Resolves a DID to its resolution result or DID document, over any transport | The HTTP(S) binding, through `Config.URL` | gRPC client of a DID service, local registry |
| `dc.StatusChecker` | Returns the raw status of the entry a credential points to | `*statuslist.Checker` | Another status mechanism, a local mirror of the lists |

## Issue

`dc.Issue(ctx, req, key)` returns `<Issuer-signed JWT>~<Disclosure>~…~`, with `typ` `dc+sd-jwt` and `kid` from
`key.KID`. `req.Validate()` returns the error `Issue` would return for `req`, without signing. `Example` in
`example_test.go` runs issue, present and verify end to end.

```go
cred, err := dc.Issue(ctx, dc.IssueRequest{
	Issuer:    "https://issuer.example",
	VCT:       "https://credentials.example/identity_credential",
	IssuedAt:  time.Now(),
	HolderKey: holderPub, // written as cnf.jwk
	Claims:    map[string]any{"given_name": "Erika", "birthdate": "1963-08-12"},
	Disclose:  []sdjwt.Path{{"given_name"}, {"birthdate"}}, // concealed, disclosed by the Holder
}, issuerkey.SigningKey{Signer: signer, Public: issuerPub, KID: "key-1"}) // signer: a jws.Signer
if err != nil {
	return err // jose.ErrInvalidArgument for the request; key and signer errors as jwk and jws return them
}
issued := cred.Serialize()
```

- `VCT` is required (draft 19 §2.2.2.3). `Issuer`, `IssuedAt`, `NotBefore` and `Expiry` are optional; times are
  written in whole seconds. `HolderKey` is written as `cnf.jwk` (RFC 7800 §3.2).
- A claim whose field is unset may come in `Claims` instead, in any form the standards allow: `iat`, `nbf`, `exp` as
  a NumericDate with a fraction (RFC 7519 §2), `cnf` in any form of RFC 7800, `status`. `iss` and `vct` come only from
  their fields, and a claim set both ways is refused.
- `Status` is written as `status.status_list` `{"idx", "uri"}` (draft-ietf-oauth-status-list-21 §6.2) and must pass
  `statuslist.Ref.Validate`. Another status mechanism goes in `Claims`, with `Status` nil.
- `aka_vcts` must be a non-empty array of strings without the value of `vct` (§2.2.2.2). A credential with `cnf`
  needs `iss` or `sub` (RFC 7800 §3). Decoys (`MinDigests`) need at least one `Disclose` path (§2.2.2.5).
- `Issuer` holding `:` must be a URI (RFC 7519 §2). `Issuer` and `VCT` must be valid UTF-8: the Message is UTF-8
  (RFC 7519 §7.1 step 2, RFC 8259 §8.1). A string or name in `Claims` that is not valid UTF-8 is refused too, unless it
  is inside a Go type `jose.EncodeJSON` does not look into, such as a struct: there it is signed with U+FFFD.
- `sub`, `aud` and `jti` in `Claims` must have the types RFC 7519 gives them: `sub` a string, `aud` a string or an array
  of strings, each a URI when it holds `:` (§2, §4.1.2, §4.1.3), `jti` a string (§4.1.7).
- `Issue` caps no size. `sdjwt.Conceal` refuses work that is too large for one call; Holders and Verifiers built on
  this SDK refuse a credential over 1 MiB, with more than 1000 disclosures or nested deeper than 32 levels.
- `TypeMetadata`, from `typemeta.Load`, makes `Issue` check the payload against the claim metadata before signing
  (draft 19 §5.6): a missing `mandatory` claim, an `sd: always` claim in the clear or an `sd: never` claim concealed
  is `jose.ErrInvalidArgument` wrapping `typemeta.ErrViolated`, and a check over the SDK's limit wraps
  `typemeta.ErrClaims`. Arrays then get no decoys, since §5.6 counts array
  elements as issued. Its `VCT()` must be `VCT`, and a `vct#integrity` in `Claims` must match the document it was
  loaded from.

Prefer P-256 for the signing key and for `HolderKey`. No standard here requires a Verifier to support `ES256K`. HAIP 1.0
§7 requires `ES256` for the KB-JWT and the Status List Token, which a secp256k1 `HolderKey` or status key would sign
with `ES256K` (see Algorithms in the `jose` README).

## Present

`cred.Present(ctx, req)` builds what the Holder sends (RFC 9901 §7.2). Each path in `Reveal` is a claims path pointer:
a string selects a key, a non-negative int an index, `nil` every element of an array. Naming a claim inside a
concealed object sends that object's disclosure too, which shows its other plain members. `Present` does not verify
the Issuer's signature: check the credential when you receive it. It refuses an SD-JWT+KB.

By default, naming a claim does not send what is concealed inside it, and `Present` reports no error (RFC 9901 §7.2
leaves the choice to the Holder). For a concealed `address` whose `locality` and `region` are concealed too:

| `Reveal` | `RevealNested` | The Verifier reads |
|---|---|---|
| `{"address"}` | `false`, the default | `"address": {}` |
| `{"address"}`, `{"address", "locality"}` | `false` | `"address": {"locality": "Anytown"}` |
| `{"address"}` | `true` | `"address": {"locality": "Anytown", "region": "Anystate"}` |

`RevealNested` sends every claim the credential holds inside each one named, at every level.

To show the user which claims of the credential go out, call `Present` first with the same `Reveal` and `RevealNested`
and no `KeyBinding`, and read `Result.Claims` of your own `Verify` of what it returns. Pass
`WithKeyBinding(KeyBindingNotRequired)` and `WithoutStatusCheck()`, and `WithCredentialAudience` with a value of its
`aud` when it has one. `Verify` gives no claims for a credential it refuses, such as an expired one. What you put in
`KeyBinding.Claims` goes out too and is not among these claims.

OpenID4VP 1.0 does not settle whether a query for an object or an array also selects what is concealed inside it. Its
example (§7.3) reads `["address"]` as the claim with its sub-claims; §6.4 forbids sending selectively disclosable claims
that were not selected. How to read such a query is the application's choice: to send the whole claim, set
`RevealNested`.

```go
held, err := dc.Parse(issued)
if err != nil {
	return err // a *dc.Error
}
vp, err := held.Present(ctx, dc.PresentRequest{
	Reveal: []sdjwt.Path{{"given_name"}},
	KeyBinding: &dc.KeyBinding{
		Signer:   holderSigner, // the private key of cnf.jwk
		Audience: "https://verifier.example",
		Nonce:    nonce, // from the Verifier's request
		IssuedAt: time.Now(),
	},
})
if err != nil {
	return err // jose.ErrInvalidArgument, jose.ErrMalformed, dc.ErrKeyBindingUnsupported, or a jws error from signing
}
send(vp.Serialize())
```

With `KeyBinding` set, the key comes from `cnf.jwk`. A credential with no `cnf` is `jose.ErrInvalidArgument`. A `cnf`
this SDK cannot bind (no `jwk`, or a key type other than EC P-256 or secp256k1) is `dc.ErrKeyBindingUnsupported`. A
`cnf` the Issuer got wrong (concealed, more than one key, not an object, symmetric, broken) is `jose.ErrMalformed`. On a
P-256 `cnf.jwk`, `use`, `alg` and `key_ops` are not read, unlike on an issuer key: RFC 7517 §4.3 leaves `use` and
`key_ops` to the application, and `alg` (§4.4) is a choice of this SDK.

For OpenID4VP 1.0 transaction data (§8.4), put the claim its type defines, such as `transaction_data_hashes`
(Appendix B.3.3.1), in `KeyBinding.Claims`.

## Verify

`cred.Verify(ctx, issuers, opts...)` checks a credential as received (draft 19 §2.4) and returns a `*dc.Result`: the
processed claims (RFC 9901 §7.1), `Issuer`, `VCT`, `AKAVCTs`, whether a Key Binding JWT was checked (`KeyBound`) and its
claims, and the status value.

```go
cred, err := dc.Parse(presented)
if err != nil {
	return err // a *dc.Error
}
res, err := cred.Verify(ctx, resolver,
	dc.WithAudience("https://verifier.example"), // the Verifier's client_id
	dc.WithNonce(nonce),                         // fresh per transaction
	dc.WithStatus(checker))                      // a *statuslist.Checker
var e *dc.Error
switch {
case errors.As(err, &e): // rejected: e.Code, such as dc.CodeRevoked
case errors.Is(err, dc.ErrPolicy): // the caller's arguments or wiring
case err != nil: // ctx ended: nothing is known about the token
}
if err != nil {
	return err
}
```

An `*dc.Error` that a resolver, the `WithIATCheck` function or the `StatusChecker` led to wraps its error, and so does
the ctx error, which wraps `ctx.Err()` too. `errors.Is` and `errors.As` reach the cause, such as an `issuermeta.StatusError`.

With no option, `Verify` follows the standard's rule where it sets one, and otherwise the SDK default in the table, which never accepts what the standard rejects. The options set what the standards leave to the Verifier:

| Option | Not passed |
|---|---|
| `WithAllowedAlgs(algs...)` | `ES256` and `ES256K`, for the Issuer-signed JWT and the KB-JWT |
| `WithKeyBinding(mode)` | `KeyBindingIfCnf`: Key Binding is required exactly when the credential has `cnf` |
| `WithIgnoreUncheckedKBJWT()` | A KB-JWT that is not required is `KB_UNEXPECTED`: RFC 9901 §7.2 and §4 require that under `KeyBindingNotRequired`, and it is the SDK default for a credential without `cnf` |
| `WithAudience(aud)`, `WithNonce(n)` | Needed whenever a KB-JWT is checked, compared byte for byte (§7.3 step 5f) |
| `WithCredentialAudience(aud)` | A credential with `aud` is `AUDIENCE_MISMATCH` (RFC 7519 §4.1.3) |
| `WithMaxKBAge(d)` | 5 minutes for the KB-JWT `iat` (§7.3 step 5e) |
| `WithClockSkew(d)` | 1 minute on `exp`, `nbf`, the KB-JWT `iat` and the check of `WithRejectFutureIAT` |
| `WithRejectFutureIAT()` | A future `iat` verifies: RFC 7519 §4.1.6 sets no rule on it. Passed, an `iat` later than now plus the skew is `NOT_YET_VALID`; an absent or concealed `iat` passes. With or without it, an `iat` that is not a NumericDate is `MALFORMED` |
| `WithIATCheck(verify)` | No check of the caller's. Passed, `verify` gets `iat`, or `nil` when the credential shows none, after every check but status. An `*dc.Error` it returns refuses with that `Code`; any other error is `IAT_CHECK_FAILED` |
| `WithStatus(checker)` | A credential with `status_list` is `ErrPolicy`, so a forgotten checker never accepts a revoked credential |
| `WithoutStatusCheck()` | Status is checked, as -19 §2.4 says it SHOULD be; with this option it is not, and `Result.StatusSkipped` says so |
| `WithAcceptedStatus(v...)` | Only `0x00`, VALID (draft 21 §7.1) |
| `WithNow(t)` | `time.Now()`, read once |
| `WithAcceptedIssuers(iss...)` | `iss` is not compared; the resolver decides which issuers it accepts. Passed, an `iss` equal to none, byte for byte (RFC 7519 §2), is `ISSUER_NOT_ACCEPTED`, and the resolver is not asked |
| `WithAcceptedVCTs(vcts...)` | Types are not compared; read `Result.VCT` and `Result.AKAVCTs`. Passed, a credential whose `vct` and `aka_vcts` match none is `VCT_NOT_ACCEPTED` (§2.2.2.1, §2.2.2.2) |
| `WithExtendedVCTMatch()` | `WithAcceptedVCTs` matches `vct` and `aka_vcts` only; with it, the types the credential's type `extends` too (§5.4) |
| `WithTypeMetadata(r)`, `WithOptionalTypeMetadata(r)` | Type Metadata is not processed (§5.7 leaves it to the Verifier); see Type Metadata below |
| `WithAllDisclosures()` | The claim metadata is checked as a Verifier must, never reading a claim it was not shown as one left out (§5.6) |

Each option may be passed once per call. An option the call cannot use (no alg, a negative duration, `WithStatus` with
`WithoutStatusCheck`, `KeyBindingRequired` without `WithAudience` and `WithNonce`, both Type Metadata options,
`WithAllDisclosures` or `WithExtendedVCTMatch` without a Type Metadata option) is `dc.ErrPolicy`, before the token is
read.

The alg is judged before `iss` and before the resolver is asked, so a token whose alg is refused is `ALG_NOT_ALLOWED`
and costs no request for a key. A `sub`, `aud` or `jti`, disclosed or not concealed, that `Issue` would refuse is `MALFORMED`,
before `exp`, `nbf` and the audience are judged; one that is withheld is not judged.

An `iss` holding `:` that is not a URI (RFC 7519 §2, RFC 3986), a host in Unicode included, is `MALFORMED`, and the
resolver is not asked. Any other `iss` reaches the resolver as written, whatever its scheme, since a key may come from a
mechanism other than https (§2.5). The host of an http or https `iss` is the resolver's to check (RFC 9110 §4.2.1,
§4.2.2): `issuermeta` refuses one without a host with `ErrIssuerNotSupported` (§4).

Take the issuer from `Result.Issuer`, the `iss` whose key verified the credential, empty when it has none, and read
`Result.Claims` and `Result.KeyBindingClaims` by exact key. Names are compared exactly (RFC 7519 §7.3), so a claim or header
parameter `Iss` is not `iss`: `Verify` does not refuse the credential for it, and `Result.Claims` keeps the claim.
`encoding/json` fills a struct field from a member in any letter case, so a struct decoded from the claims or from the
header can show an issuer that did not sign.

`Verify` keeps no state: accepting each nonce once is the caller's (RFC 9901 §7.3 step 5f). It does not check that the
issuer may issue the credential's type (draft 19 §7.7), nor the claims a protocol adds to the KB-JWT, such as OpenID4VP
1.0 `transaction_data_hashes`: read them from `Result.KeyBindingClaims`. A claim the Issuer concealed and the Holder
withheld is absent, so a withheld `cnf` reads as no `cnf`; use `KeyBindingRequired` when your use case always needs Key
Binding.

## Type Metadata

Package `typemeta` implements SD-JWT VC Type Metadata (draft 19 §5, §6). A publisher builds a `typemeta.Document` and
serves the bytes of `Encode`; `Encoded.Integrity()` is the value an Issuer writes as `vct#integrity`. Issuer, Holder
and Verifier get a type's documents through a `typemeta.Resolver`:

```go
types, err := typemeta.NewHTTPResolver(typemeta.Config{
	TrustedPublisherOrigins: []string{"https://types.example"}, // the publishers you trust (§7.8)
})
if err != nil {
	return err
}
res, err := cred.Verify(ctx, resolver, dc.WithTypeMetadata(types))
if err != nil {
	return err
}
```

`NewHTTPResolver` fetches a `vct` that is a URI (RFC 3986) and an https URL whose origin `TrustedPublisherOrigins` covers (§5.3.1), with the
bounds of §3 and the address check of the issuer metadata resolver, and caches a document for its HTTP freshness, at
most 24 hours; a document whose integrity was checked stays until evicted. An empty `TrustedPublisherOrigins` recognizes
every https publisher; its entries are origins, read as for the issuer metadata resolver. `Redirects` judges each
redirect of a `vct` or `extends` as it does for the issuer metadata, integrity or not; the refusal is
`typemeta.ErrRedirectNotAllowed`, which `Verify` reports as `TYPE_METADATA_UNAVAILABLE` under `WithTypeMetadata`, and a
`vct` served from a CDN on another origin needs `typemeta.RedirectTo`. A 404 is `typemeta.ErrNotFound`; any other failed
retrieval wraps its cause, with the sentinels and `StatusError` of the issuer metadata resolver under `typemeta` names.
Integrity does not lift the rule, because the issuer writes the hash as well as the URL, while the origin is what you
recognize. `typemeta.Static(docs...)` serves documents you ship, and `typemeta.Multi(r1, r2, …)` asks resolvers in
order, moving on only on `typemeta.ErrNotFound`.

`typemeta.Load` follows `extends` up to 8 documents, checks each `#integrity` (§6, W3C SRI), the structure and the
`vct`, and merges display and claim metadata (§5.5.2, §5.6.5). `Verify` then checks the payload as issued against the
claim metadata (§5.6) and returns the merged `*typemeta.Metadata` in `Result.TypeMetadata`:

| Outcome | `WithTypeMetadata` | `WithOptionalTypeMetadata` |
|---|---|---|
| No resolver has the type | `TYPE_METADATA_NOT_FOUND` | skipped, `Result.TypeMetadataSkipped` says why |
| Retrieval failed | `TYPE_METADATA_UNAVAILABLE` | skipped |
| A document is not usable: hash, structure, `vct`, broken chain | `TYPE_METADATA_INVALID` | skipped |
| Claim metadata breaks §5.6 or needs more work than the SDK's limit, or an `extends` cycle (§7.4) | `TYPE_METADATA_INVALID` | `TYPE_METADATA_INVALID` (§5.7) |
| The payload violates the claim metadata | `TYPE_METADATA_VIOLATED` | `TYPE_METADATA_VIOLATED` |

A Verifier sees only the Disclosures it was sent, so a `mandatory` claim that an undisclosed digest may hold passes
(§5.6). The Holder, which received every Disclosure, passes `dc.WithAllDisclosures()` to see a missing one; with a Key
Binding JWT it is `ErrPolicy`. Choosing a locale, rendering, and fetching the images and SVG templates a document
names are the display application's; `typemeta.CheckIntegrity` checks what it fetches. A rendering `uri` that is a
`data:` URI holds only RFC 3986 characters, since its data is `*uric` (RFC 2397 §3 as corrected by EID 2045): raw `<`,
space or non-ASCII is `ErrInvalid`, and percent-encoded or base64 data passes.

## Status

The Status Issuer keeps one `statuslist.List` per set of credentials, sets an entry per credential and publishes the
list as a Status List Token (draft-ietf-oauth-status-list-21 §5):

```go
list, err := statuslist.New(1<<17, 1) // 131072 entries of 1 bit
if err != nil {
	return err
}
if err := list.Set(7, 0x01); err != nil { // entry 7 INVALID (§7.1)
	return err
}
token, err := list.IssueToken(ctx, statuslist.TokenClaims{
	Sub: "https://status.example/lists/1", IssuedAt: time.Now(), TTL: 12 * time.Hour,
}, key) // an issuerkey.SigningKey
if err != nil {
	return err
}
serve(token) // as application/statuslist+jwt (§8.2)
```

The Issuer writes `Status: &statuslist.Ref{URI: "https://status.example/lists/1", Index: 7}` in the `IssueRequest`.
Choose each index at random among the unused ones and add decoy entries, so the list does not show how many
credentials exist (§12.4, §12.5.1).

The Verifier builds one `statuslist.Checker` and passes it with `dc.WithStatus`. It fetches the list over https only
(http too with `Config.InsecureHTTP`), verifies its signature with a key of the credential's `iss` from
`Config.Issuers`, checks `typ` and the alg before it asks for a key, then `sub`, `iss`, `iat`, `exp`, `nbf`, `aud` and
the type of `jti` (§5.1, §8.3), and caches it for its `ttl`, at most 24 hours. A list without `ttl` is fetched again on
every check. `Status` returns the raw value; `Verify` maps it: `0x01` is `REVOKED`, `0x02` `SUSPENDED`, any other value
not accepted `STATUS_NOT_ACCEPTED`, and a list it cannot fetch or verify `STATUS_UNAVAILABLE`. An index outside the list
is `MALFORMED` (§8.3 step 6). `Config.AllowedAlgs`, `ClockSkew` and the clock of the Checker are its own:
`dc.WithAllowedAlgs`, `dc.WithClockSkew` and `dc.WithNow` do not reach it.

The Checker follows up to 3 redirects to any origin (§8.2), each to an https URL with a host and no userinfo (http too
with `Config.InsecureHTTP`). The response's Content-Type is not judged: §8.2 puts that MUST on the Status Provider, and
`typ` carries the type. The list is bound to the credential's issuer by its signature and to the uri by `sub`, so any
server that answers can return only a list that issuer signed for that uri, an older one included. `exp` is RECOMMENDED,
not required (§5.1): with `Config.MaxAge` zero, a list without `exp` is accepted at any age. `Config.HTTPClient`'s
`CheckRedirect` can refuse redirects too. Under `STATUS_UNAVAILABLE`, each failure wraps its own value:
`statuslist.ErrURINotSupported`, `ErrTokenType`, `ErrSubjectMismatch`, `ErrIssuerMismatch`, `ErrIssuedInFuture`,
`ErrTooOld`, `jose.ErrMalformed`, the error of `jws` or `jwt`, or for a failed fetch `statuslist.StatusError` and the
causes of the issuer metadata resolver under `statuslist` names, except `ErrRedirectNotAllowed` and
`ErrContentTypeNotAccepted`.

## Hash

`cred.Hash()` returns the hex SHA-256 of the Issuer-signed JWT exactly as given, the part before the first `~`
(RFC 9901 §4). A credential and every presentation of it have one hash. Any other serialization, the same token with
its signature's S flipped included, has another. `Hash` verifies nothing, so hash the credential `Issue` returned or
one you verified.

## Issuer keys

`issuermeta.NewResolver(issuermeta.Config{TrustedIssuerOrigins: …})` returns an `issuerkey.Resolver` that reads the keys of
an https issuer from its JWT VC Issuer Metadata (draft 19 §4): the metadata at the well-known location, its `issuer`
identical to `iss`, and the JWK Set in `jwks` or at `jwks_uri`.

- `TrustedIssuerOrigins` is your trust list (§2.5), with entries in the style of CORS origins. Empty, it trusts every
  https issuer, and you judge the `iss` of a verified credential yourself. An entry `https://host`, with or without a
  port and a final `/`, covers every `iss` of that origin, and `https://*.host` every `iss` of a subdomain of `host`,
  not `host` itself; both compare the parsed host in any ASCII case and the port with the default implied (RFC 6454 §4).
  Any other entry is rejected: `"*"`, since the empty list already trusts every issuer; a host with an empty label,
  a final `.` included, or not in ASCII (write each non-ASCII label as its `xn--` A-label); a host with `:` or `[` that is
  not an IPv6 address, or `*.` before one; a port with a leading zero or out of range; and one with a path such as
  `https://host/tenant/`. The origin's server decides which resource a path names (RFC 3986 §3.2), and the metadata
  of every `iss` sits under `/.well-known/` at the root of its origin (§4, §4.1, RFC 8615 §3), so that server answers
  for every issuer it hosts. To trust some issuers of a shared origin, list the origin and pass those issuers to
  `Verify` with `WithAcceptedIssuers`, as below. Do the same for an origin where others can publish files: whoever signs
  a credential chooses the path of its `iss`, and a server may resolve a path to one of those files in ways this resolver
  cannot see. An issuer writes the host of its `iss` the same way, as A-labels: a host in Unicode is not a URI (RFC 7519
  §2, RFC 3986 §3.2.2).
- `Redirects` says where a redirect of the metadata or of `jwks_uri` may lead, and the trust list does not. By default
  each one must stay on the origin of the URL requested, or the retrieval fails before it is sent: the credential
  chooses the path of `iss`, and an open redirect on the issuer's server could otherwise hand its keys to another
  server, even when you check the `iss` yourself. `issuermeta.RedirectTo(origins...)` also follows a redirect to the
  origins listed, entries read as in the trust list, without trusting an `iss` there; `issuermeta.RedirectAny()`
  follows any https redirect, one an open redirect on the issuer's server sends included. `jwks_uri` itself may name
  another origin, since the metadata chose it; only its redirects are judged, from its own origin. A `jwks_uri` that
  redirects to a key CDN on another origin needs `RedirectTo`:

  ```go
  r, err := issuermeta.NewResolver(issuermeta.Config{
  	TrustedIssuerOrigins: []string{"https://issuer.example"},
  	Redirects:            issuermeta.RedirectTo("https://keys-cdn.example"),
  })
  if err != nil {
  	return err
  }
  ```

  So does an issuer whose metadata redirects from `https://abc.com` to `https://www.abc.com`, with
  `RedirectTo("https://www.abc.com")`: they are one site but two origins (RFC 6454 §5).
- An `iss` outside the list, one that is not a URI (RFC 3986), or one whose path has a dot-segment, is
  `issuerkey.ErrIssuerNotSupported`, with no request made. A dot-segment is `.` or `..`, raw or as `%2e`
  (draft-ietf-oauth-sd-jwt-vc-20 §4, RFC 3986 §2.3). As its own policy the SDK also reads `%2F` and `%5C` as separators
  and cuts a segment at `;`, so these forms stay inside `/.well-known/` on a server that decodes a path once. A front
  that decodes twice can still reach another file, so on an origin where others publish files pass the issuers to
  `WithAcceptedIssuers`. Metadata or a JWK Set that must not be used, a `jwks_uri` that is not a URI or not an https URL
  included, is `issuerkey.ErrNoUsableKey`. A failed retrieval is any other error, which `Verify` reports as
  `ISSUER_KEY_UNAVAILABLE`, or as the ctx error once ctx is done. It wraps the cause: an `issuermeta.StatusError`,
  `ErrRedirectNotAllowed` for a redirect `Redirects` refuses, `ErrRedirectTargetNotAllowed` for one that is not https
  with a host and no userinfo, `ErrTooManyRedirects`, `ErrContentTypeNotAccepted`, `ErrBodyTooLarge`,
  `ErrAddressBlocked`, or an error of the client.
- Only P-256 and secp256k1 keys whose `use`, `alg` and `key_ops`, if present, allow verifying are returned.
- Answers are cached as RFC 9111 allows, at most 24 hours. A key the issuer removes still verifies while its answer
  is cached; `DisableCache` retrieves every time. Share one `Resolver`.
- `HTTPClient` passes your own client, for an egress proxy. That client is trusted code: the address check exists
  only in the default one, which cannot know hosts reachable only inside your network, so block those with your
  egress policy. Draft 19 §7.1 forbids fetching issuer metadata or Type Metadata from such hosts. For an issuer
  inside your network, use an `issuerkey.Resolver` over a fixed key table, and `typemeta.Static` for its Type
  Metadata. A status list on an internal host is the Relying Party's choice (draft 21 §6.2): pass
  `statuslist.Config.HTTPClient` or a `StatusChecker` of your own.

An `iss` that is a DID is none of this: draft 19 §2.5 leaves such key discovery to other specifications, so
`issuermeta` refuses it with `ErrIssuerNotSupported` and the error text names `didresolver`, the package that reads it.

```go
dids, err := didresolver.New(didresolver.Config{URL: "https://resolver.example/1.0/identifiers/"})
if err != nil {
	return err
}
res, err := cred.Verify(ctx, dids)
if err != nil {
	return err
}
```

- `URL` is the endpoint of the HTTP(S) binding of DID Resolution §9.1, the DID resolver you trust to answer for every
  DID. It must be https. For another transport set `Resolver` instead, to a `DIDResolver` that returns the JSON of a
  resolution result or of the document alone; the same rules then read it. Exactly one of the two is set.
- Keys are the verification methods `assertionMethod` lists (CID §2.3.2), with the absolute URL of the method as `kid`,
  so a token's `kid` is that URL. It may be absent only while one key of the document is accepted, and a retired key
  that `AcceptKey` keeps counts, so an issuer that rotates keys sets `kid`. A method is left out when it belongs to
  another document or controller (CID §3.3), when `Config.AcceptKey` refuses it, or when it holds no single key this SDK
  reads, or a JWK whose `use`, `alg` or `key_ops` does not allow verifying with it, as in `issuermeta`. The key comes
  from the material property, whatever `type` says: `publicKeyMultibase` holding a P-256 Multikey, `publicKeyJwk`
  holding a P-256 or secp256k1 public JWK, or `publicKeyHex`, read only on `EcdsaSecp256k1VerificationKey2019` since hex
  names no curve.
- A document that does not conform has no key (CID §1.3, §3.3) and is `ErrNoUsableKey`: a method in `verificationMethod`,
  `authentication` or `assertionMethod` without `id`, `type` or `controller` as a string, with a `revoked` or `expires` that is not an XML Schema
  dateTimeStamp or whose year has more than 9 digits, with more than one material (CID §2.2, §2.2.1), or with a member this SDK reads given as null or of
  another type (`publicKeyHex`, `publicKeyMultibase`, `revocationReason`, `publicKeyJwk` and its `kty`, `crv`, `x`,
  `y`, `n`, `e`); a `verificationMethod` or one of the
  five relationships of CID §2.3 that is not an array; an entry of a relationship that is neither a string nor an object with a string `id`; or two
  different methods of one id within `verificationMethod`, `authentication` or `assertionMethod`. A method
  embedded in `assertionMethod` is read as written, whatever `verificationMethod` holds for its id: CID §3.4
  leaves two methods of one id undefined, and this is the reading chosen. But a method that any entry of its
  id says is revoked, in `verificationMethod` or embedded in any relationship of CID §2.3, or that `verificationMethod`
  lists as expired, does not verify, unless `AcceptKey` accepts that entry too. `keyAgreement`, `capabilityInvocation` and `capabilityDelegation` are read for
  this only: the methods there are not checked beyond their `id`, and a `revoked` that is no time refuses its id, not the document. An empty
  relationship reads as no method, looser than CID §2.3, which asks for one or more.
  `didresolver.CheckDocument` exports this rule. `@context` is not checked, neither its form nor which context comes
  first: DID Core 1.0 §6.3.1 binds the producer only.
- `AcceptKey` decides which keys verify. It is called once for each method left after those checks, and again for
  each other entry of its id that is revoked by now and for one in `verificationMethod` that is expired by now, with a `KeyInfo` (`ID`, `Revoked`, `Expires`,
  `RevocationReason`, `At`); the key is kept when it accepts them all. nil uses `DefaultAcceptKey`: a key verifies until its `revoked`
  or `expires` time and nothing from then on, whatever `revocationReason` the document gives (CID §2.2). That member is
  an NDA extension: CID and DID Core define none. A `revoked` in any entry of the id ends the key. An `expires` counts in
  `verificationMethod`, which defines the key, also when `assertionMethod` embeds the method again with a later `expires` or none, and
  in the entry embedded in `assertionMethod`; one in another relationship does not. CID 1.0 does not say which of two entries
  that disagree holds: this rule is the SDK's own. A `revoked` entry that `AcceptRevokedKeys` accepts is held to its own `expires` too.
- `Keys` does not see when a token was signed, and no `iat` is compared with the `revoked` time: an issuer may conceal
  it, and whoever holds the key can write any value. So once a key is revoked every token it signed fails, those signed
  before that time included (CID §5.5.1: without a reliable time of signing, only the present moment counts). A Status
  List Token that `statuslist.Checker` has cached still answers until its `ttl`, for at most 24 hours. After an
  issuer rotates its key, it issues its credentials again, or the verifier accepts the reason of the rotation as below.
- The document's `id` must equal `iss` as a string (DID Resolution §4), case included.
- Every DID the resolver answers for is accepted, as an empty trust list is. Pass the DIDs you accept to
  `WithAcceptedIssuers`.
- An `iss` that is not a conformant DID (DID Core 1.0 §3.1) is `ErrIssuerNotSupported` with no request made, and an
  https `iss` gets text that names `issuermeta`. A resolver that refuses the DID or its method (400, 501, or in a
  resolution result an error type §9.1 gives those) is `ErrIssuerNotSupported`. A DID that does not exist or is
  deactivated (404, 410, `NOT_FOUND`, or `deactivated` in the metadata, beside the document or in it), and a document
  that must not be used are `ErrNoUsableKey`. So is, in a response with no error of its own, a `didDocumentMetadata`
  that is neither an object nor null, or a `deactivated` that is not `true` or `false` (DID Resolution §4.3). A failed retrieval is
  any other error, an error type such as `INTERNAL_ERROR` in a result included, so an outage never reads as a missing
  key. It wraps the cause as in `issuermeta`: `didresolver.StatusError`, `ErrRedirectNotAllowed` for a redirect off the origin
  of `URL`, and the others the godoc of `Keys` lists.
- Nothing is cached, so a removed key stops verifying on the next call, and each `Keys` is one request. A `Verify` that
  also checks status asks twice unless the Status List Token is cached. To cache, wrap a `DIDResolver` or pass an
  `HTTPClient` that caches.
- The default client refuses addresses that are not globally reachable. A DID resolver inside your network needs
  `HTTPClient`, which is trusted code as above.

CID §5.5, guidance and not normative, leaves accepting a proof by a revoked key to the verifier. To keep accepting keys
the issuer retired, name the reasons. A `didv2` rotation revokes the old key as `superseded`:

```go
accept, err := didresolver.AcceptRevokedKeys("superseded")
if err != nil {
	return err
}
dids, err := didresolver.New(didresolver.Config{
	URL:       "https://resolver.example/1.0/identifiers/",
	AcceptKey: accept,
})
if err != nil {
	return err
}
```

Such a key verifies until its `expires`, and for good when it has none, tokens signed after it was revoked included: name
only reasons that say the issuer still holds the key. The reason is compared as written. An empty list, `keyCompromise`
and `""` are refused with `jose.ErrInvalidArgument`.

To read both kinds of issuer, join the two resolvers with `Multi`. A Verifier that meets only one kind needs only that
one.

`issuerkey.Multi(r1, r2, …)` asks resolvers in order and moves to the next only on `ErrIssuerNotSupported`, so a
failed retrieval never sends an issuer to another key source. When no resolver accepts the `iss`, the error keeps what
each one said. `issuerkey.Select(keys, header)` picks the key the JWS
header names: a `kid` must match exactly one key, and a token without `kid` needs exactly one key; keys are never
tried in turn.

For some issuers of a shared origin, list the origin and pass the issuers to `Verify`:

```go
saas, err := issuermeta.NewResolver(issuermeta.Config{TrustedIssuerOrigins: []string{"https://vc.example"}})
if err != nil {
	return err
}
res, err := cred.Verify(ctx, saas, dc.WithAcceptedIssuers("https://vc.example/bank-a/"))
if err != nil {
	return err
}
```

`iss` must equal an entry byte for byte, so `https://vc.example/bank-a` is another issuer. An `iss` outside the list
is `ISSUER_NOT_ACCEPTED`, and the resolver is not asked.

For issuers enabled per tenant in a database, load the tenant's list and pass it with `WithAcceptedIssuers` on each
`Verify`. A tenant with no issuer has nothing to verify: refuse before `Verify`, since an empty list is `ErrPolicy`.

For a rule you can judge only per `iss`, wrap the outermost resolver, `issuerkey.Multi` included: inside `Multi`,
`ErrIssuerNotSupported` means "not this source", and a later resolver may accept the `iss`. Return
`issuerkey.ErrIssuerNotSupported` for an `iss` you refuse, which `Verify` reports as `ISSUER_NOT_SUPPORTED`; an error of
your own check is `ISSUER_KEY_UNAVAILABLE`, or the ctx error once ctx is done. Compare `iss` as it came, and keep it
out of the error text. A `typemeta.Resolver` is wrapped the same way, outside `typemeta.Multi`, refusing with
`typemeta.ErrNotFound`.

```go
type tenantIssuers struct {
	next    issuerkey.Resolver
	enabled func(ctx context.Context, iss string) (bool, error)
}

func (t tenantIssuers) Keys(ctx context.Context, iss string) ([]issuerkey.PublicKey, error) {
	ok, err := t.enabled(ctx, iss)
	if err != nil {
		return nil, fmt.Errorf("checking the tenant's issuers: %w", err)
	}
	if !ok {
		return nil, fmt.Errorf("%w: iss not enabled for this tenant", issuerkey.ErrIssuerNotSupported)
	}
	return t.next.Keys(ctx, iss)
}
```

An origin in `RedirectTo` may answer for every `iss` the resolver trusts; it is not scoped to one issuer, and
`WithAcceptedIssuers` filters `iss` without narrowing it. Tenants of one origin that must not share a redirect target
each get their own resolver, picked by `iss` in a resolver that wraps them all and refuses any other `iss` with
`issuerkey.ErrIssuerNotSupported`. `issuerkey.Multi` cannot pick between resolvers whose trust lists overlap: the first
one takes every `iss` both cover. The same holds for `typemeta`, by `vct`, with `typemeta.ErrNotFound`.

## HAIP

This module does not meet HAIP 1.0: §6.1.1 requires issuer key resolution through an `x5c` certificate chain and
every SD-JWT VC to carry that chain. Keys come only from an `issuerkey.Resolver` by `iss` and `kid`, and `Issue` writes
no `x5c`.
