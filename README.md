# Go Credential SDK

[![Go Reference](https://pkg.go.dev/badge/github.com/pilacorp/go-credential-sdk.svg)](https://pkg.go.dev/github.com/pilacorp/go-credential-sdk)
[![Go Report Card](https://goreportcard.com/badge/github.com/pilacorp/go-credential-sdk?style=flat-square)](https://goreportcard.com/report/github.com/pilacorp/go-credential-sdk)
[![Release](https://img.shields.io/github/v/release/pilacorp/go-credential-sdk?include_prereleases&style=flat-square)](https://github.com/pilacorp/go-credential-sdk/releases)
[![License](https://img.shields.io/github/license/pilacorp/go-credential-sdk.svg?style=flat-square)](https://github.com/pilacorp/go-credential-sdk/blob/main/LICENSE)

This repository provides a Go SDK for working with W3C Verifiable Credentials (VCs), Verifiable Presentations (VPs), and encrypted messages. It enables you to create, manage, and verify Verifiable Credentials and Presentations, as well as encrypt and decrypt messages between two secp256k1 key holders.

## Table of Contents

- [Overview](#overview)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Upgrading from piprate/json-gold](#upgrading-from-pipratejson-gold)
- [Behaviour changes since v1.15.0](#behaviour-changes-since-v1150)
- [Verifiable Credential (VC) Package](#verifiable-credential-vc-package)
  - [Features](#vc-features)
  - [Usage](#vc-usage)
  - [SD-JWT (Selective Disclosure)](#sd-jwt-selective-disclosure)
  - [vc-jose-cose (VC 2.0 secured as a JWT)](#vc-jose-cose)
  - [Presentations secured as a JWT (vp+jwt)](#vp-jose-cose)
  - [Credentials and presentations secured with COSE (vc+cose, vp+cose)](#vc-cose)
  - [ecdsa-sd-2023 (Selective Disclosure for JSON-LD)](#ecdsa-sd-2023)
  - [Render methods](#render-methods)
  - [Example](#vc-example)
- [Verifiable Presentation (VP) Package](#verifiable-presentation-vp-package)
  - [Features](#vp-features)
  - [Usage](#vp-usage)
  - [Example](#vp-example)
- [DIDComm Package](#didcomm-package)
  - [Features](#didcomm-features)
  - [Usage](#didcomm-usage)
  - [API](#didcomm-api)
- [On-Chain VC Verification (vccontract) Package](#vccontract-package)
  - [Features](#vccontract-features)
  - [Usage](#vccontract-usage)
  - [API](#vccontract-api)
- [License](#license)

## Overview

- **Verifiable Credential (VC) Package**: Create, sign, serialize, and verify W3C Verifiable Credentials in Go.
- **Verifiable Presentation (VP) Package**: Create, sign, serialize, and verify W3C Verifiable Presentations containing one or more VCs.
- **DIDComm Package**: A shared secret from two secp256k1 keys, and AES-GCM encryption and decryption of messages under it, in this SDK's own JSON form.
- **DID Core (didcore) Package**: the DID document model, the W3C DID Core, DID Resolution v1.0 and Controlled Identifiers 1.0 rules, the signing-key selection, the EC key codec and the key-identity rule. The root module and `digitalcredential` both read it; `credential/common/verification-method` re-exports every name it held before, and `digitalcredential/issuerkey/didresolver` keeps the exported names of the former `digitalcredential/didresolver`.
- **DID keys for digital credentials (didkeys) Package**: Turns a `verificationmethod.ResolverProvider` into the `issuerkey.Resolver` the `digitalcredential` module verifies with, reading the document by `didresolver`'s rules. A `publicKeyJwk` on P-256 or secp256k1 whose `use`, `alg` or `key_ops` does not allow verifying gives no key.
- **On-Chain VC Verification (vccontract) Package**: Read-only client to verify that a VC hash is anchored on-chain in the Credential Registry smart contract (no private key, no gas).

## Prerequisites

- Go 1.27 or higher
- For VC/VP: Secure private key generation using `crypto/ecdsa` package and verification method for signing/verifying
- Internet access for DID resolution. JSON-LD contexts are never fetched: see [`vc.WithContextLoader`](#vcwithcontextloaderload--vpwithcontextloaderload)
- Dependencies:
  - `github.com/santhosh-tekuri/jsonschema/v6`
  - `github.com/pilacorp/json-gold/ld` (a fork of `piprate/json-gold` that follows JSON-LD 1.1)
  - `github.com/piprate/json-gold/ld` (the types `processor` exports, and documents of earlier releases)
  - `crypto/ecdsa` (standard library)
  - `crypto/elliptic` (standard library)
  - `crypto/rand` (standard library)

## Installation

Install the package using:

```bash
go get github.com/pilacorp/go-credential-sdk
```

Ensure dependencies are installed:

```bash
go get github.com/santhosh-tekuri/jsonschema/v6
go get github.com/pilacorp/json-gold/ld
go get github.com/piprate/json-gold/ld@v0.7.0
```

## Upgrading from piprate/json-gold

This release needs Go 1.27: update Docker images, CI, and golangci-lint (built with Go 1.27
or later) before bumping the SDK.

`errors.As` with the `*ld.JsonLdError` of `piprate/json-gold` still finds the JSON-LD errors the
SDK returns, and `processor.ErrContextLoad` and `processor.ErrContextOverflow` still have that
type. A context that could not be loaded has the code `loading remote context failed`; one whose
URL answers without a context, `invalid remote context`. Some codes differ from v1.15.1: an
invalid context inside a term definition, for one, is `invalid scoped context`. The deprecated
`processor.WithDocumentLoader` takes that library's `DocumentLoader` and has no effect, as before.

`processor.CanonicalizeNQuadsWithIdMap` reads the N-Quads `ToRDFNQuads` writes, and refuses other
spacing, blank lines and a last line without a line break, which v1.15.1 read. Its error for a line
it cannot read is no `*ld.JsonLdError` now.

Canonicalization now follows JSON-LD 1.1 and RDFC-1.0, so the canonical N-Quads, and with
them signatures and `Hash()`, change for documents that hold the values listed below.

The list names two paths. The multibase path is the signature of an `ecdsa-rdfc-2019`,
`ecdsa-sd-2023`, `EcdsaSecp256k1Signature2019` or `JsonWebSignature2020` proof, and the
`Hash()` of a credential whose first proof has a multibase `proofValue`; on a proof that signs
in `jws`, a `proofValue` is not the signature and no longer counts. The legacy hex path
is the signature of a hex proof from SDK v1.10.0 or earlier, and the `Hash()`
of a credential whose first proof is any other, `EcdsaSecp256k1Signature2019` and
`JsonWebSignature2020` included. A
case that names no path applies to both. Where that path drops something, only `Hash()`
does: verifying a hex proof refuses the document instead
(see [Behaviour changes since v1.15.0](#behaviour-changes-since-v1150)).

- a string with a control character other than tab, line feed and carriage return, or DEL,
  U+FFFE or U+FFFF: it is now escaped;
- an IRI that is not well-formed, such as `urn:ex:a|b`, `https://ex.com/{1}` or
  `did:example:a%zz`: vc and vp signing and `Hash()` on the multibase path refuse it, and
  the legacy hex path drops the node it names, with every statement about that node;
- an `http` or `https` IRI of 2,083 characters or more, or whose host the URL check of earlier
  releases took for invalid, such as `http://1.2.3/x` or `https://-a.example/x`: earlier
  releases dropped it, and it is now kept;
- a language tag that is not well-formed: now refused on the multibase path; the legacy hex
  path drops it as before;
- a type its contexts do not define, on the legacy hex path
  (see [Terms of Use](#terms-of-use)). The type of the proof counts: the VC 1.1 context does
  not define `DataIntegrityProof`, so `Hash()` changes for every credential with a hex proof
  under that context alone, and for one with a `JsonWebSignature2020` or
  `EcdsaSecp256k1Signature2019` proof whose `@context` does not define that suite. The
  1.1 and 2.0 contexts do not define `JwtProof2020` either, so it changes for a credential with
  that proof unless another context defines the type or sets `@vocab`, as `examples/v2` and
  `undefined-terms/v2` do;
- a node that gives its type under two names, such as `type` and `@type`: earlier releases could
  drop one of them;
- a context named by a relative URL where an inline `@base` is in force: v1.15.1 resolved the
  URL against that `@base`. It stands before the URL in the document's `@context`; for a
  scoped context, which is read where its term is used, also after it or in the scoped context
  itself. Inside a context the loader returned, `@import` and scoped contexts included, the
  URL is now resolved against the one that context was asked for by, so another context may be
  read; in the document itself it is refused. `LegacyHash` still resolves it the earlier way,
  and asks your loader for that URL. With no `@base` in force v1.15.1 refused a relative URL;
- a context named `https://www.w3.org/ns/credentials/v2.jsonld` or
  `https://www.w3.org/ns/credentials/examples/v2.jsonld`: no longer bundled, so `Hash()` needs
  a loader that returns it; `LegacyHash` does not. `Verify` refuses it by default
  and, under `vc.WithLegacyDocuments()` or `vp.WithLegacyDocuments()`, reads it offline as the
  context it names;
- a member named by a blank node, such as `"_:x"`, on the multibase path, and a context that
  loads more than 31 others in a chain: `Hash()` now refuses both;
- for an `ecdsa-sd-2023` credential, a string with a backslash before `n`, `r` or `t`, such
  as `C:\new`, or with text like `<urn:bnid:b0>`: its base proof from an earlier release no
  longer verifies, so re-issue it;
- a derived `ecdsa-sd-2023` credential that reveals only its mandatory statements: earlier
  releases wrote its empty signature list as `null`, which VC-DI-ECDSA 1.0 §3.5.8 refuses, so
  the holder derives it again from the base proof;
- a value of an `@json` term that is an array, a string or null: earlier releases signed an
  error text in its place, so the signature did not cover the value. It is now signed in
  its JCS form, so re-issue it; until then `vc.WithLegacyDocuments` verifies a hex,
  `EcdsaSecp256k1Signature2019`, `JsonWebSignature2020` or multibase `ecdsa-rdfc-2019` proof
  over the old form. On the multibase path a fractional number that is itself the value of an
  `@json` term also changes, from `1.5E0` to `1.5`. On the legacy hex path a number or boolean
  inside the value is first written as the value object that path writes for it, so `[1]`
  is signed as `[{"@type":"http://www.w3.org/2001/XMLSchema#string","@value":"1"}]`.
  `[null]`, and some arrays that hold another array, such as `[[null]]` and `[1,[2,3]]`, cannot
  be signed again as they are, nor can `[]` or `[1]` for a term of `credentials/examples/v2`: they
  are not in compacted form (`vc.ErrNotCompactedForm`). Put the array in an object;
- on the multibase path, an integer from 2^63 up to 10^21, such as `1e20`, or one below -2^63
  and above -10^21, such as `-1e19`: earlier releases
  wrote it as an `xsd:double` (and 2^63 on arm64 as the integer 9223372036854775807), and it
  is now the exact `xsd:integer`;
- a context that JSON-LD 1.1 rejects, even in a term the document does not use, such as
  `"@container": []` or an invalid scoped context: signing and `Hash()` now refuse it;
- on the multibase path, a node with only an id directly inside a `@graph` container term:
  earlier releases dropped it, and signing and `Hash()` now refuse it.

These are the cases we know. Other credentials keep their signatures and `Hash()`; to be sure of
a stored one, compare its two hashes as below.

`vc.LegacyHash(cred)` returns the `Hash()` of v1.15.1 and earlier, for a store keyed by it.
Look a record up by `Hash()`, then by `LegacyHash` when that finds nothing, and store new
records under `Hash()`. The two are equal for every token format. A match finds a record
and proves nothing about the credential: two that differ only in what those releases left out,
such as an `@json` array, share one `LegacyHash`. `Verify` decides, and it refuses some of the
credentials above, such as one with a hex proof and an undefined type in its body. To find the
records the upgrade renames, compare the two over the stored credentials:

```go
hash, err := cred.Hash() // may refuse a document v1.15.1 hashed: see the list above
legacy, legacyErr := vc.LegacyHash(cred)
if errors.Is(legacyErr, vc.ErrEmptyCanonicalForm) {
	// Signed over nothing: the value is shared by every such credential, so it finds no record.
} else if legacyErr != nil {
	// Not compared: a context could not be loaded, or v1.15.1 refused the document too.
}
renamed := legacyErr == nil && (err != nil || legacy != hash)
```

- The time `LegacyHash` takes grows with the square of the values one property holds, so it
  refuses a credential of more than 10,000 values. Pass a lower
  limit if your credentials are smaller:
  `vc.LegacyHash(cred, processor.JSONLDLimits{MaxValues: n})`.
- It runs `piprate/json-gold` v0.7.0, the version those releases used; another version can
  give another hash. If `go list -m github.com/piprate/json-gold` in your module shows another
  one, because a dependency asks for it, pin v0.7.0 with a `replace` line.
- It needs a credential this version parses. One whose `type` lacks `VerifiableCredential`
  parses, with any proof and without an option. One whose `type` names
  `VerifiablePresentation`, or a JSON-LD credential with a missing or empty `type`, does not, so
  `LegacyHash` cannot reach it.
  It also hashed an SD-JWT with an empty part or without the final `~`; these are now refused.
- `Hash()` refuses a JSON-LD credential whose first proof has no multibase `proofValue` and
  whose canonical form holds no statement, such as one under the `credentials/v2` context alone whose `type` lacks
  `VerifiableCredential`: the hash of nothing would be shared by all of them. `LegacyHash`
  still gives the value v1.15.1 stored: it hashes the form the v1.15.1 engine made, which keeps
  an undefined type as a relative IRI where the standard engine drops it. Only when that old
  form, proof included, holds no statement, such as under the jws-2020 context alone, does `LegacyHash` refuse it, with
  `vc.ErrEmptyCanonicalForm`, and `Verify` refuses a signature over an empty form with or
  without `WithLegacyDocuments`, since that signature fits every such credential.
- SDK v1.10.0 and earlier hashed a credential with a multibase `proofValue` another way when it
  holds a number, a boolean, some `@json` values, an undefined type or a relative `id`;
  `LegacyHash` does not return that value.

JSON presentations under the `credentials/v2` context change in both directions. A
presentation with an embedded credential now signs that credential as its own named
graph, so one signed by an earlier release does not verify here unless the verifier passes
`vp.WithLegacyDocuments()` (see
[Documents an earlier release signed](#documents-an-earlier-release-signed)), and one signed
here does not verify on an earlier release: move the verifiers of a flow before its holders.
`NewJSONPresentation` now carries a vc+jwt, vc+sd-jwt or vc+cose credential as an `EnvelopedVerifiableCredential` (VCDM 2.0 §4.13);
earlier releases put a vc+jwt or vc+sd-jwt in as a bare token string, which that section
forbids. The new `vp.ErrCredentialNotCarried` refuses a credential that
cannot go in a JSON presentation: an entry that is not a JSON object, such as a token
string, when the presentation is built or signed, and when it is verified unless it is under
the VC 1.1 context and every proof on it is `JwtProof2020`; a VC 1.1 JWT at build (present it
with `NewJWTPresentation` under the VC 1.1 context, or issue it as vc+jwt with
`NewJOSECredential`);
and an enveloped credential in a presentation whose `@context` does not start with the v2
context (VCDM 2.0 §4.3), at build, parse, signing and verification.

## Behaviour changes since v1.15.0

This section lists the main changes since v1.15.0, not all of them.

**Security fix.** A hex `proofValue` of SDK v1.10.0 and earlier is refused when the document
holds something its canonical form drops: a term or a type no context defines, a relative
`id`, an IRI or a language tag that is not well-formed. The signature does not cover it, so a
holder could have added it. A document the issuer itself signed that way is refused too.
`vc.WithLegacyDocuments` lifts this for a credential, and `vp.WithLegacyDocuments` for a
presentation whose every proof is a legacy hex one, as described
[below](#vcwithlegacydocuments--vpwithlegacydocuments). `Hash()` still gives a value, though for
some of these documents another one than before (see
[Upgrading from piprate/json-gold](#upgrading-from-pipratejson-gold)). v1.15.1
refuses a member whose name no context defines, but still verifies a holder's edit that adds
a node with a relative `id`, so a verifier that accepts these proofs should upgrade.

An `EcdsaSecp256k1Signature2019` proof with s above n/2 now verifies; v1.13.0 to v1.15.1
refuse it. The SDK still signs low S.

The 65th byte of a legacy hex signature, when present, must be 0, 1, 27 or 28, as in v1.15.1. Each
segment of a detached JWS or of a `JwtProof2020` must be unpadded base64url with no other
character, line breaks included, and no stray bits; v1.15.1 checks the stray bits of the
signature only.

**Security fix.** A member whose name starts with `_:`, such as `"_:vip"`, or that its context
maps to such a name, is refused in a JSON-LD credential or presentation, when signed and when
its proof is verified; such a key inside an `@json` value is data and passes. A Data Integrity or
legacy hex proof does not sign such a member, since JSON-LD makes no statement of it, and
v1.15.1 and earlier verified a document a holder had added one to. `Hash()` refuses it too
when the first proof has a multibase `proofValue`. A JWT or a `JwtProof2020` does sign it:
there, under the 2.0 context, it is refused as an undefined term is, and
`WithLegacyDocuments` lifts that. `WithLegacyDocuments` also lifts it for a credential or a
presentation whose every proof is a legacy hex one, which then verifies as in v1.14.0.

A `JwtProof2020` proof is now verified from its signed JWT. v1.15.0 checked only the
signature over the JWT, with the key `proof.verificationMethod` named or else the `kid` in
the header of `proof.jws`, and read nothing else from the JWT. A document that verified
there may now be refused. `crypto.VerifyJwtProof`, which takes the key from its caller,
applies the header and signature rules and compares the body with the JWT as below; it
checks the type of `exp`, `nbf` and `iat` but not their values, and does not check
`proof.created`, the key's revocation or which DID signed.

- The key must belong to the DID in `iss` or, when the JWT has no `iss`, to the DID the
  signed `vc.issuer` or `vp.holder` names. A presentation that names no holder at all is signed
  by the DID of the JWT's `kid`; one whose only `holder` stands beside `vp`, where the data model
  does not put it, is refused. A `kid` or `proof.verificationMethod` naming another DID's key is
  refused. Each of the two that is there must be the full DID URL of the key, or `#key` when the JWT
  has `iss`; v1.15.1 read only `proof.verificationMethod`, as a full DID URL. With neither, as
  did-jwt-vc writes it, each key the DID lists for the purpose is tried, so a did-jwt-vc credential
  or presentation now verifies. Verifying one credential or presentation tries at most 16 keys this
  way, across all of its proofs; one more such proof past that is refused with
  `jsonmap.ErrTooManyKeyTries`. The key that verified one such proof is tried first for
  the next proof of the same DID, in the same document or in another credential of the
  same presentation, so copies and credentials of one issuer cost one check each after
  the first. Each credential embedded in a presentation has 16 tries of its own, so
  credentials from many DIDs can still cost up to 16 checks each: a presentation from an
  untrusted presenter is best verified with `vp.WithMaxCredentials`.
- A presentation is checked against the holder's `authentication` keys, a credential
  against the issuer's `assertionMethod` keys; v1.15.0 used `assertionMethod` for both.
  The call says which it is, never the JWT: `vc` reads a credential and `vp` a
  presentation. The JWT must carry the matching claim: a JWT with a `vp` claim is refused
  on a credential, one with a `vc` claim on a presentation, and one with both is refused.
  A document whose `type` names the other kind, or both, is refused, as on the `vc+jwt`,
  `vp+jwt` and COSE routes; v1.15.0 did not look. A direct `jsonmap.VerifyProof` caller
  names the kind with `jsonmap.WithDocumentKind`. Without it, and always in
  `crypto.VerifyJwtProof`, the document's `type` names it, and a `type` that names neither
  is refused too.
- The header must have `alg` `ES256K` and, when present, `typ` `JWT`; `ES256K-R`, another
  `alg`, `cty` `JWT` and `crit` are refused. The signature must be the 64-byte R‖S: a
  65-byte signature with a recovery byte is refused. `Hash()` still gives a value for such a
  document, which can differ from the one before
  (see [Upgrading from piprate/json-gold](#upgrading-from-pipratejson-gold)).
- The body must say what the JWT signs, read either by the VC Data Model 1.1 §6.3.1
  mapping or as did-jwt-vc decodes it; a member that differs is refused with
  `crypto.ErrJwtProofBinding`. A credential body must have `issuer`, and a presentation body
  `holder` when the JWT names one, whose id is `iss` when the JWT has one. An `iat` that is not a number is
  refused.
  An object did-jwt-vc returns is refused when its top level hides or contradicts
  something the JWT signs under `vc` or `vp` or in a registered claim, for example:
  - a member did-jwt-vc leaves only under `vc` or `vp`: `id` with no `jti` claim,
    `issuanceDate` with no `nbf` or `iat`, `expirationDate` with no `exp`, `issuer` with no
    `iss`, or a member it does not move up;
  - a date there at another instant than the one did-jwt-vc sets from its claim (an `exp`
    with a fraction of a second beside a `vc.expirationDate` without one);
  - an `issuer` or `holder` object there with members the top-level object lacks; when one
    of the two is a string, only the ids are compared.

  An object decoded with `removeOriginalFields: false` is refused too.
- `proof.created` is not read on a `JwtProof2020` proof, in any form: no standard defines
  it there, and did-jwt-vc does not write it.
- For a presentation, `vp.WithExpectedChallenge` reads the JWT's `nonce` and
  `vp.WithExpectedDomain` its `aud`. v1.15.0 read `proof.challenge` and `proof.domain`,
  which the JWT does not sign.
- `vc.WithExpectedProofPurpose` and `vp.WithExpectedProofPurpose` apply to the proof: a
  credential's is checked under `assertionMethod` and a presentation's under
  `authentication`, and another expected purpose is refused. The option never makes a
  credential read as a presentation or the reverse.
- **Breaking change.** `Verify` of a credential or presentation secured as a JWT or
  COSE_Sign1 refuses `WithProofVerificationMethod`, and `WithExpectedProofPurpose` with any
  other purpose than `assertionMethod` for a credential or `authentication` for a
  presentation. v1.15.1 has neither COSE_Sign1 nor `WithExpectedProofPurpose`; on a JWT it
  ignored `WithProofVerificationMethod`, so a verifier that pinned a key accepted any key of the
  signer. Leave both out for these formats; to accept one key only, pass
  `WithResolver` a resolver whose documents list that key alone.
- **Breaking change.** `Parse*` of any format refuses the same two options without
  `WithVerifyProof`, with `ErrOptionNotApplicable`: it checks no proof then, and v1.15.1 ignored
  the pinned method.
  Add `WithVerifyProof`, or pass them to `Verify`; a JWT or COSE_Sign1 refuses
  `WithProofVerificationMethod` there too, as above. On a JSON-LD document that option is still
  accepted beside `WithCheckExpiration`, where it says which `JwtProof2020` proof's `exp` and
  `nbf` count: that checks dates only, no signature. A method no proof names is an error there.
- **Breaking change.** Calls refuse more of the options they cannot use, with
  `ErrOptionNotApplicable`; v1.15.1 ignored most of these. Not every such option is refused:
  `vc.WithVerificationMethodKey` passed to `Verify` gives no error and pins no key.
  `vp.WithChallenge` and `vp.WithDomain` say what the holder signs, so `Verify`, a
  `Parse` function, verifying or not, and `NewJSONPresentation` refuse them: pass them when
  signing, and `vp.WithExpectedChallenge` and `vp.WithExpectedDomain` to check. A verifier that
  passed `WithDomain` to `Verify` checked no domain. A `vc.WithSD*` option is refused by every
  `Verify`, and by the constructors and signing calls of a format other than `vc+sd-jwt` (these
  formats answer with `vc.ErrSDJWTRequiresJOSE`). `NewJOSECredential` refuses
  `vc.WithSDHashAlgorithm` alone.
- **Breaking change.** On the VC 1.1 JWT route and on a `JwtProof2020` proof, the JWT's
  `exp` and `nbf` are checked on every `Verify` (RFC 7519 §4.1.4, §4.1.5: the verifier
  MUST NOT accept the token outside them), as on `vc+jwt`, `vp+jwt` and the COSE routes.
  v1.15.0 checked a VC 1.1 JWT's only with `vc.WithCheckExpiration` or
  `vp.WithCheckExpiration`, and never read a `JwtProof2020` JWT's. A verifier that left
  those options out to accept expired credentials, or that relied on the body's dates
  alone for a `JwtProof2020` proof, now gets `jwt.ErrExpired` or `jwt.ErrNotYetValid`.
  `vc.WithLeeway` and `vp.WithLeeway` widen the window by the duration passed, with no
  upper bound; RFC 7519 §4.1.4 allows "some small leeway, usually no more than a few
  minutes". `WithCheckExpiration` still checks the body's own validity dates, and now
  reads `issuanceDate` and `expirationDate` beside `validFrom` and `validUntil`, on every
  route and whatever `@context` says; v1.15.0 read only the last two, so a credential past
  its `expirationDate` whose JWT has no `exp` was accepted and is now refused. On a parse
  without a proof check it also reads the JWT's `exp` and `nbf`, as v1.15.0 did on the
  VC 1.1 JWT route; on a `JwtProof2020` proof that read is new. On `vc+jwt`,
  `vc+sd-jwt`, `vp+jwt`, `vp+sd-jwt`, `vc+cose` and `vp+cose` such a parse reads
  neither, since there `exp` is the signature's expiration, not the document's
  (VC-JOSE-COSE REC-20250515 §3.3.3 for COSE; §3.1.3 says the same of JOSE in a
  non-normative section); `Verify` checks them. On a VC 1.1 JWT and on a `JwtProof2020`
  proof, credential or presentation, a `Verify` of a JWT past its `exp` now fails in the
  proof step (`credential verification failed: verify proof: ...`, `failed to verify
  presentation: ...`) wrapping `jwt.ErrExpired`, even with `WithCheckExpiration` and an
  expired body; on a body past its `validUntil` v1.15.0 reported `failed to check
  expiration: credential is expired` (or `presentation is expired`) with no sentinel.
  v1.15.0 checked the dates of a VC 1.1 JWT presentation and of a JSON-LD one before the
  proof. They are now checked after the proof and the credentials, as on `vp+jwt`, so a
  forged presentation is reported as forged. A VC 1.1 JWT presentation built with
  `ValidUntil` or `ValidFrom` outside the window fails `Verify` in the proof step with
  `jwt.ErrExpired` or `jwt.ErrNotYetValid`.
- A VC 1.1 JWT whose header `typ` is present and is not `JWT` is refused, wrapping
  `jws.ErrUnsupportedHeader` (VC Data Model 1.1 §6.3.1: "typ, if present, MUST be set to
  JWT"). The value is compared as a media type (RFC 7515 §4.1.9), so `jwt` and
  `application/jwt` pass. v1.15.0 refused only a `typ` naming the other kind of document
  (`vp+jwt` on a credential, `vc+jwt` or `vc+sd-jwt` on a presentation).
- `vc.ParseJWTCredential` and `vp.ParseJWTPresentation` refuse, when they parse, a VC 1.1
  JWT whose header `cty` is `JWT`, which marks a nested JWT (RFC 7519 §5.2), wrapping
  `jws.ErrUnsupportedHeader`; and, wrapping `jose.ErrMalformed`, one whose `cty` or `kid`
  is not a string, whose `sub` or `jti` is not a string (RFC 7519 §4.1.2, §4.1.7), or that
  carries both a `vc` and a `vp` claim (RFC 8725 §3.12). An `iss`, `exp`, `nbf` or `iat` of
  the wrong type, refused by `Verify`, is refused when the token is parsed. A JWT this SDK
  issued has none of these.
- A `vc+jwt`, `vc+sd-jwt`, `vp+jwt` or `vp+sd-jwt` token is held to the same claim types
  when it is built or parsed: a `sub` or `jti` that is not a string is now refused, and an
  `iss`, `exp`, `nbf` or `iat` of the wrong type is refused there instead of by `Verify`,
  wrapping `jose.ErrMalformed`. When it is parsed, a header `cty` of `JWT`, or one that is not
  a string, is refused as on a VC 1.1 JWT; any other `cty` passes.
- `Verify` refuses, wrapping `jose.ErrMalformed`, a `vc+jwt` or `vc+sd-jwt` whose JOSE header
  has an `iss` other than the credential's issuer (VC-JOSE-COSE §4.1.2: "iss value, if
  present, MUST match issuer value"). A header `iss` on a presentation, a VC 1.1 JWT or a
  `JwtProof2020` JWT is ignored, as before, and so is a header parameter the SDK does not
  know, `Iss` or `Kid` for one (RFC 7515 §4), unless `crit` lists it.
- A JSON-LD credential or presentation, or a status list, that has a member name twice in one
  object (JSON-LD 1.1 §9), or bytes that are not UTF-8 (RFC 8259 §8.1), is refused when it is
  parsed, wrapping `jose.ErrMalformed`. v1.15.1 took the last of the two members, where another
  reader may take the first. An SDK release could write such a document from
  contents that held one as a `json.RawMessage` or through a type with its own `MarshalJSON`,
  or that held a Go map with two keys that are not UTF-8 (each is written as U+FFFD). No option
  reads it, so have it issued again. Building and signing refuse a repeated member now, in every
  format, and a `json.RawMessage` that is not UTF-8. A Go string that is not UTF-8 they still write
  with U+FFFD, except in an SD-JWT with selective paths or decoys, which refuses it. Input
  that is empty or is not a JSON object wraps `jose.ErrMalformed` too.
- `ExtractField` on a JSON credential you built returns `credentialSubject`,
  `credentialStatus`, `credentialSchema` and `termsOfUse` as the types it returns after
  parsing, `map[string]interface{}` and `[]interface{}`, not `vc.CredentialData`. A path into
  them, such as `credentialSubject.name`, now returns the value, and `WithCheckRevocation`
  works before the credential is parsed again.
- `jsonmap.AddECDSASDBaseProof` writes what `WithChallenge` and `WithDomain` set into the base
  proof; v1.15.1 dropped both. They are signed, and every derived proof shows them. Leave the
  options out if you do not want that. `vc` passes neither.
- `AddCustomProof` on a JSON credential or presentation reads a member given in `dto.Proof.Extra`
  as it reads the typed field, so a hex `proofValue` is refused there too. It refuses a proof
  without a `type`, which v1.15.1 attached; one that set only `Signature` became `{}`.
- **Breaking change.** `Verify` reads a proof member of `""`, such as `"challenge": ""`, as part of
  what the proof signs (VC DI ECDSA 1.0 §3.2.2 step 2 takes the whole proof without `proofValue`),
  and `Derive` keeps it, but leaves out one that `Verify` refuses even when it is signed, such as an
  `expires` or an `id` of `""`. v1.15.1 read it as absent, except in `domain` and `previousProof`. So a proof that another implementation signed
  with such a member now verifies, and one to which somebody added it after signing is refused.
  Remove the added member, or pass `WithLegacyDocuments`, which accepts it in the members
  v1.15.1 read as absent; `created` and `expires` of `""` stay refused. The option does not reach a
  status list: remove the member from the list. A hex or a `JwtProof2020` proof signs no such
  member and verifies as before. This SDK adds no such member itself. `jsonmap.ParseRawToProof`
  keeps the member in `Extra`: delete it there before you sign a new proof from the result.
- **Breaking change.** An empty path (`""`) among the paths of an `ecdsa-sd-2023` credential is
  refused by `AddProofByProvider` and by `Derive`, wrapping `jose.ErrInvalidArgument`. v1.15.1
  dropped it, so an issuer who passed only that got a credential with nothing mandatory. Remove
  it; to name the whole credential, list each of its top-level members except `proof`.
- **Breaking change.** `Verify` of an `ecdsa-sd-2023` base credential is refused; v1.15.1 accepted
  it, and checked every claim. A holder that checks a credential on receipt derives one that
  reveals each of its top-level members except `proof`, and verifies that. `Verify` checks only
  the claims a derived credential reveals.
- **Breaking change.** An `ecdsa-sd-2023` proof whose P-256 base signature has 65 bytes is refused.
  v1.15.1 wrote the recovery byte some signers append into the proof, and accepted it. Signing
  drops that byte now. The issuer signs a credential issued with it again, and the holder derives
  from the new one.
- **Breaking change.** A `vc+sd-jwt` that ends neither in `~` nor in a KB-JWT is refused when
  parsed, wrapping `jose.ErrMalformed` (RFC 9901 §4); v1.15.1 read it. Its issuer
  or holder adds the `~`.
- **Breaking change.** A credential enveloped in a `vp+jwt` must name the 2.0 context in its own
  `@context` (VC Data Model 2.0 §4.13); without it the presentation is refused when parsed. The
  SDK always wrote it.
- **Breaking change.** `Verify` refuses a JWT credential or presentation, VC 1.1 or 2.0, whose
  header has `crit`, with `jws.ErrUnsupportedHeader`; v1.15.1 ignored the member (RFC 7515
  §4.1.11: an extension not understood makes the JWS invalid).
- An `ecdsa-sd-2023` proof value is refused when one of its components has another CBOR type or
  a tag, when a label is not 32 bytes or is used twice, when an index lies past the
  statements, and when
  the credential holds no statement at all.
- `vcanchor`: `MarkAnchored` refuses a value that is not a transaction hash, and another hash
  than the stored one with `ErrAlreadyAnchored`; `Batch.Receipt` and `GenerateReceipt` refuse a
  batch whose stored value is not a transaction hash; `Manager` refuses a batch of another issuer
  or tree than the one it asked the store for. `VerifyReceiptLocal` is deprecated: use
  `VerifyReceiptForVC`. See [its README](credential/vcanchor/README.md#behaviour-changes).
- `vccontract`: a call without a deadline ends after 30 seconds, and the error texts leave out the
  path, the query and the credentials of the RPC URL. See
  [its README](credential/vccontract/README.md#behaviour-changes).
- A JSON-LD or VC 1.1 JWT credential whose `type` does not include `VerifiableCredential`,
  or presentation whose `type` does not include `VerifiablePresentation`, is refused with
  `jose.ErrMalformed` when it is built (`vc.NewJSONCredential`, `vc.NewJWTCredential`,
  `vp.NewJSONPresentation`, `vp.NewJWTPresentation`) and when it is verified; a presentation
  also when it is parsed (VC Data Model 1.1 §4.3, 2.0 §4.5 and §4.13). Parsing such a credential
  without `WithVerifyProof` still succeeds, as on v1.15.1, so its hash can be computed, unless
  the `type` names a presentation or, on JSON-LD, is missing or empty: call `Verify` before you
  rely on it. `vp.NewJSONPresentation` and `vp.NewJWTPresentation` do not check the credentials they
  carry, so to put one you received in a presentation, `Verify` it first or build with
  `vp.WithVCValidation()`; otherwise the verifier refuses the presentation. v1.15.0 held only `vc+jwt`, `vc+sd-jwt` and `vp+jwt` to
  it, and built, signed and verified the others under any `type`. A status list credential
  is held to it as well, beside `BitstringStatusListCredential`. A `type` that names both
  kinds is refused the same way on every route, when the document is built or parsed; v1.15.0
  took it for a credential or a presentation, whichever the caller asked for, on JSON-LD and
  the VC 1.1 JWT. A service that passes on
  the types its client sends must check them. A credential issued without the type verifies
  only with `vc.WithLegacyDocuments()`, and a JSON-LD one only when all its proofs have the hex
  `proofValue` of v1.10.0 and earlier; have the issuer re-issue any other.
- A JWT whose `iss` is present but is not a non-empty string (a number, null, an array,
  an object, `""`) is refused with `jose.ErrMalformed`: RFC 7519 §4.1.1 makes `iss` a
  StringOrURI, VC-JOSE-COSE §4.1.2 has it match `issuer`, and VC Data Model 1.1 §6.3.1
  maps it to the issuer or the holder. On VC 1.1 JWT, `vc+jwt` and `vp+jwt`, v1.15.0 read
  such an `iss` as absent and took the signer from the body; it read no `iss` from a
  `JwtProof2020` JWT. The non-normative VC-JWT example in VC Data Model 1.1 §4.5 has an
  object `iss`; a token shaped like it is refused. A CWT `iss` that is not a text string
  is refused when the message is parsed. Only the type is checked, not URI syntax.
- A `JwtProof2020` JWT whose `exp`, `nbf` or `iat` is not a NumericDate (RFC 7519 §2),
  whose `sub` or `jti` is not a string (RFC 7519 §4.1.2, §4.1.7), or whose `vc` or `vp`
  claim is present but not a JSON object (VC Data Model 1.1 §6.3.1) is refused with
  `jose.ErrMalformed`, by `vc` and `vp` `Verify` and by `crypto.VerifyJwtProof`, which
  does not compare them with the clock; v1.15.0 read nothing from the JWT but its signature and accepted
  it. The NumericDate rule is jose/jwt's on every JWT route:
  a value is read as a float64, so an integer past 2^53 is read as the nearest float64.
- An `issuer` or `holder` that the signer is read from and that is not a non-empty string
  or an object whose `id` is a non-empty string wraps `jose.ErrMalformed`, on VC 1.1 JWT,
  `vc+jwt`, `vc+sd-jwt`, `vp+jwt`, `vp+sd-jwt`, COSE and `JwtProof2020`. That is the shape
  VC Data Model 1.1 §4.5 and 2.0 §4.7 give an issuer and 2.0 §4.13 a holder; the SDK
  applies it to 1.1 presentations too. Only the shape is checked, not URI or URL syntax.
  In a `JwtProof2020` JWT, a `vc.issuer` or `vp.holder` of that kind is refused before the
  body is compared, even where the body holds the same value, and an object without `id`
  is not given the id of `iss`; v1.15.0 read nothing from the JWT but its signature. A
  `vc+jwt`, `vc+sd-jwt`, COSE or JSON credential (`JwtProof2020` included) whose `issuer`
  is null, an empty string, an empty array or an empty object is still refused first as a
  missing member.
- Malformed input now wraps `jose.ErrMalformed`: a non-empty `JwtProof2020` `jwt`, VC 1.1 JWT or
  `vc+jwt`/`vp+jwt` token that is not three dot-separated parts,
  a VC 1.1 JWT whose `vc` or `vp` claim is absent or not an object, non-empty input
  `vc.ParseCredential` or `vp.ParsePresentation` reads as none of the formats it accepts,
  a credential whose `@context`, `type`, `issuer` or `credentialSubject` is missing or
  empty (in a VC 1.1 JWT a missing `@context` or `credentialSubject` is refused by
  `Verify`, not by the parse), a
  `verifiableCredential` that is null or an empty array, a credential in a `vp+jwt`,
  `vp+sd-jwt` or `vp+cose` that is not enveloped, a `vc` or `vp` claim in a `vc-jose-cose`
  token, a `vc-jose-cose` document whose first `@context` is not the v2 one, and every CWT
  Claims header error on COSE.
- A `vc+jwt` or `vp+jwt` token whose `typ` is absent, not a string or another type wraps
  `jws.ErrUnsupportedHeader`, as the VC 1.1 JWT `typ` rule does. The text shows the value
  as JSON, or `got no typ` when `typ` is absent, where v1.15.0 wrote `got ""`.
  `vc.ParseCredential` and `vp.ParsePresentation` read a token with no `typ` as a VC 1.1
  JWT, so there it wraps `jose.ErrMalformed` for the missing `vc` or `vp` claim.

On every JWT route, `exp` and `nbf` keep their fraction of a second when compared; a null
`exp`, `nbf` or `iat` is refused, and zero and negative values are dates before or at
1970-01-01T00:00:00Z (RFC 7519 §2). On VC 1.1 JWT, `vc+jwt` and `vp+jwt`, v1.15.0 dropped
the fraction, read null as absent and refused zero and negative values as invalid;
`digitalcredential/statuslist` already read them this way.

A verification method's `expires` (W3C CID 1.0 §2.2) is now read. A proof is refused once
the key is at or past its `expires`, unless the verifier's own rule accepts it
([`WithAcceptKey`](#vcwithacceptkeyaccept--vpwithacceptkeyaccept)), and such a key is never
picked to sign with; the latest-active selectors skip it. v1.15.0 ignored the property.

A DID whose `didDocumentMetadata` says `deactivated: true` is
`verificationmethod.ErrDIDNotFound`, for signing and for verifying, and for the selectors
that pick a key to sign with (a token reads its DID when it is built, not again when it is
signed); a `deactivated`
that is not a boolean, null included, is `verificationmethod.ErrInvalidDocument`. This
holds for the HTTP resolver and for a resolver of your own that returns the document with
that metadata. v1.15.0 did not read the member.

**Breaking change.** A `vc+sd-jwt` or `vp+sd-jwt` whose signed payload has `cnf`, the holder
key it is bound to, is refused by `Verify` with `vc.ErrKeyBinding` / `vp.ErrKeyBinding` until
the verifier decides on key binding: `WithKBJWT(audience, nonce)` requires a KB-JWT, and
`WithKBJWTNotRequired()` accepts the token from anyone who has a copy. RFC 9901 §9.5 has the
verifier make that choice before it verifies, and never by whether a KB-JWT came. v1.15.0
accepted such a token without a KB-JWT and refused every token that carried one. For a
credential inside a presentation, pass the `vc` option through `vp.WithVCValidation`.

**Breaking change, security fix.** `Verify` of a presentation now verifies each credential it
carries. v1.15.1 did so only with `vp.WithVCValidation`, and checked the holder's proof alone
otherwise, so a holder could present a credential they had altered. The resolver you pass must
therefore know the issuers' DIDs too; to read them elsewhere, or to pass other options for the
credentials, use `vp.WithVCValidation`. `vp.WithSkipVCValidation()` leaves the credentials
unchecked: verify each of them yourself then. `ParsePresentation` still verifies them only with
`vp.WithVCValidation`.

**Breaking change.** `vp.WithCheckExpiration` now also holds each embedded credential, where
those are verified, to its own validity period. v1.15.0 read the dates of the presentation
alone, so an expired credential passed. To accept one, for example a diploma whose period has
ended, pass `vp.WithVCValidation(vc.WithSkipExpirationCheck())`. That lifts only
the dates of the credential itself. Every `Verify` still checks the `exp` and `nbf` of a JWT,
a CWT or a `JwtProof2020` proof (a VC 1.1 JWT carries its `expirationDate` there), the
`expires` of a Data Integrity proof, the `expires` of the issuer's key and, under
`vc.WithCheckRevocation`, the dates of a status list.

`WithBaseURL` after `WithResolver` is now used, in `vc` and in `vp`; v1.15.0 ignored it. So
`vp.WithVCValidation(vc.WithBaseURL(url))` reads the issuers' DIDs from `url` and not from
where the presentation's are read. The later of the two options wins. `WithResolver(nil)`
changes nothing; v1.15.0 went back to `WithBaseURL` or the default. An empty URL does not
replace a source given before it, and alone it fails as before, now with
`jose.ErrInvalidArgument`. **Breaking change:** `vp.WithVCValidation(vc.WithBaseURL(""))`
fails that way too when the presentation is given no source; v1.15.0 ignored the empty URL
and read the issuers' DIDs where the presentation's are read. Leave the option out for that.

**Breaking change.** `Verify` refuses a JSON credential with `vc.ErrSignerNotIssuer` when none
of its proofs is by its `issuer`: the DID of `proof.verificationMethod`, before the `#`, must
equal `issuer` or `issuer.id` letter for letter. v1.8.0 to v1.15.1 did not compare the two, so
a credential naming one organization verified with anyone else's key. This holds for a
credential inside a presentation too. Tokens and `JwtProof2020` proofs are always held to the
issuer. If you accept JSON credentials that one DID signs for another, either have them issued
again with the signer's DID as `issuer`, or pass `vc.WithIssuerMatchNotRequired()` (inside
`vp.WithVCValidation` for a presentation) and compare the DID of `proof.verificationMethod`
with the signers you accept for that issuer. Signing does not refuse such a credential, since
another party may add its proof beside the issuer's: if you sign with a key of a DID other than
`issuer`, every verifier on this release needs that option. An `issuer` that is not a DID, such as an `https`
URL, never matches, since only a DID can sign here: pass the option for those too. A credential
changes in neither its bytes nor its `Hash()`. A JSON presentation is compared with its
`holder`, when it names one, only when it has a `JwtProof2020` proof or you pass
`vp.WithRequireHolderMatch()`, which is new.

**A presentation without a holder verifies in every format.** `holder` is optional (VC Data Model
2.0 §4.13). A `vp+jwt` or VC 1.1 JWT presentation that names neither `holder` nor `iss` was refused
and now verifies, signed by the DID of its `kid`, which must be a full DID URL; `vp+sd-jwt` and
`vp+cose` follow the same rule. A JSON one already verified, but with a `JwtProof2020` proof it is
now refused unless the JWT itself has such a `kid`: `proof.verificationMethod`, which nothing signs,
is not enough. A VC 1.1 JWT or `JwtProof2020` whose only `holder` stands beside `vp` is refused.
Two of these refusals are the SDK's own rules: without `holder` and `iss` the `kid` must be a full
DID URL, since nothing else says whose key it is; and a `holder` beside `vp` alone is refused, since
it is the only name given and nothing compares it with the key.

A verifier that needs to know who presented refuses a presentation whose `holder` is empty, and on a
JSON presentation also passes `vp.WithRequireHolderMatch()`: do not read `holder` without checking
it, since a nil error does not say that it is there.
[`vp.WithRequireHolderMatch()`](#vpwithrequireholdermatch) refuses a presentation that names nobody,
but accepts a token whose `iss` alone names the signer.

**Breaking change.** A name that differs from a standard one only in letter case is another name,
and `Verify` treats it as any other name in the same place. v1.15.1 refused a credential token
with a member `Issuer` and a presentation token with a member `Holder`, except beside the `vc` or
`vp` object of a VC 1.1 JWT; that member no longer makes `Verify` refuse the token. v1.15.1 could
also refuse a JSON document whose hex or `JwtProof2020` proof has such a member, for example
`VerificationMethod` or `Type`; that member is now ignored. `Verify` still takes the signer from
the exact names only. A verifier that decodes a verified document into a Go struct has to
[read every member by exact key](#read-every-member-by-exact-key).

**Breaking change.** A DID document whose `id` is not the DID asked for is refused with
`verificationmethod.ErrInvalidDocument`, and a method without a `controller`, or with one
that is not that DID, does not verify, whichever resolver returns the document. The SDK's own HTTP resolver also refuses, with
`ErrInvalidDocument`, a document that breaks any rule listed under
[`vc.WithBaseURL`](#vcwithbaseurlurl). v1.15.1 used many of them. The publisher of the document
corrects it.

A revoked key verifies nothing from its `revoked` time on, whatever `revocationReason` the DID
document gives (W3C CID 1.0 §2.2), on every `vc`, `vp`, `jsonmap` and `jwt` route and for the status
lists `WithCheckRevocation` reads. The time a proof states it was signed (`proof.created`, `iat`)
is not read. A `didv2` rotation revokes the old key as `superseded`, so from that time on what it
signed no longer verifies: the issuer issues those credentials and status lists again as new
documents, since a proof added to the old JSON-LD one leaves the old proof there. A verifier that
still trusts such keys decides so with
[`vc.WithAcceptKey`](#vcwithacceptkeyaccept--vpwithacceptkeyaccept).

On verifying, the v1.15.0 texts `revoked with hard reason`, `; proof.created ... is not
earlier`, `; iat ... is not earlier` and `(missing iat for time-based revocation check)` are
gone, and so is `invalid proof.created timestamp ''` for a proof with no `proof.created`. A
refusal reads `was revoked at <time>`, with ` as "<reason>"` when the document gives one, and
wraps `ErrKeyRevoked`.

A key is revoked only in the verification method that says so. The same public
key left in force under another id still verifies a signature that names that id, whatever the
reason on the revoked one, `keyCompromise` included. So does a copy embedded without `revoked`
in `assertionMethod` or `authentication`, even under the revoked id. A hex proof and a `JsonWebSignature2020` one of
v1.8.0 to v1.15.1 do not sign `verificationMethod`, so whoever holds the document can change a
revoked id there to the id that is in force. Revoke every form of the key. Another DID can list
the same public key, and your revocation does not reach it. Such a proof, its id changed to one of
that DID, is refused by the comparison with `issuer` on a credential, or by
`vp.WithRequireHolderMatch()` on a presentation; where neither is made, it can verify. Under
`WithLegacyDocuments`, whoever holds a document with a hex proof can change `issuer` or `holder`
to that DID as well, and the comparison passes. The rotate and
revoke calls of `didv2` after v1.10.0 do it for every method that holds the same public key;
those of v1.10.0 revoke only the method named: see
[Revoke or rotate a key](didv2/README.md#revoke-or-rotate-a-key).

A key with a `revoked` time, past or future, or the `keyCompromise` reason is never picked to
sign with. A token reads its DID document when it is built, so one built before the key was
revoked can still be signed.

**Breaking change.** A Data Integrity proof's `expires` (VC Data Integrity 1.0 §2.1) is now
read: `vc` and `vp` `Verify` refuse a proof at or past it with `jwt.ErrExpired`, widened by
`WithLeeway`, and so do `AddCustomProof` with `WithVerifyProof` and the status list check,
with its one-minute skew. v1.15.0 verified such a proof. The SDK writes no `expires`, so this concerns proofs other software signed.
`jsonmap.VerifyProof` called directly does not check it, as it does not check a
`JwtProof2020` JWT's `exp`. A `created` or `expires` that is present but is not a date-time
with a year from 0000 to 9999, `null` and `""` included, is refused before any of the document's
proofs has its DID resolved; a `JwtProof2020` proof's are not read. §2.1 lets a verifier read either
without a time zone, as UTC. Such a `created` is accepted, since nothing is decided by it. Such an
`expires` is refused, by the SDK's own rule: the signer may have meant its local time, and east of
UTC the proof would then be accepted for up to 14 hours after its end.

No option accepts a date refused here. The signer writes the date with its time zone, or on a
`DataIntegrityProof` leaves the member out, and signs the document again without the old proof:
`Verify` checks every proof by default, so a correct one added beside the old one is not enough. A
`null`, or a `""` added after signing, is not signed: delete the member and the proof verifies as it is.

What asks for the other refusals depends on the proof:

- On a `DataIntegrityProof`, §2.1 requires a date-time string of both members, and §1.3 an error for a
  proof that breaks it. A legacy hex proof has that type and is held to the same.
- On `JsonWebSignature2020` and `EcdsaSecp256k1Signature2019`, holding both members to that form is the
  SDK's own rule, since the texts of the two suites ask for less. The first requires an ISO 8601 date
  string of `created` (§3.3.1, §5) and does not mention `expires`; the second
  sets no form for either. So `2026-01-01`, `2026-01-01T00:00Z` and `20260101T000000Z`, which ISO 8601
  allows, are refused there too.
- On every type, two refusals are the SDK's own rule: `null`, of which JSON-LD makes no statement, and a
  year outside 0000 to 9999, which XML Schema 1.1 Part 2 §5.4 lets a processor leave unsupported.

**Breaking change.** A JSON-LD credential or presentation is held to its compacted form
(VC Data Model 2.0 §6.1, "Restrictions on JSON-LD") when it is signed and when it is verified: every member, at any
depth, must be written as JSON-LD compaction writes it under the document's own `@context`,
or the SDK returns `vc.ErrNotCompactedForm` or `vp.ErrNotCompactedForm`. The credentials a
presentation carries are judged on their own. v1.15.1 signed and verified a credential with any of these in its
`credentialSubject`. It is now refused, so re-issue a stored one:

- `@type` or `@id` where the context names the keyword `type` or `id`, as the published
  `credentials` contexts do, in a value object such as `{"@value": "5", "@type": "..."}` too;
- `@nest`, a `null` in an array, and a value object with nothing but `@value`;
- as the value of an `@json` term, `[null]` and some arrays that hold another array, because
  compaction rewrites them: `[null]`, `[[null]]`, `[1,[2,3]]` and `[[1,2],3]` are refused;
  `[1,2]`, `[1,null]`, `[[1,2]]` and `{"a":[1,[2,3]]}` pass. When the document names
  `https://www.w3.org/ns/credentials/examples/v2` and the term keeps the IRI that context gives
  it (`https://www.w3.org/ns/credentials/examples#` and the term's name), an array of fewer than
  two elements is refused too: `[]`, `[1]`, `[{"a":1}]`, `[[1,2]]`. Under a term with a
  `@container`, other arrays are refused. An array inside an object avoids all of this when the
  term has no `@container`;
- a value of an `@json` term that has `@type` or `@id` at its top level. The proof signs it as
  data, but the compaction of `pilacorp/json-gold` renames the key. Deeper in the value both pass.

The case of a language tag does not matter: `vi-VN` and `vi-vn` both pass.

**Security fix.** A Data Integrity or legacy hex proof signs statements, not the place in the
JSON where they stand. A holder could move `validUntil` or `credentialStatus` out of a
credential into a second object with the credential's `id`, and `Verify` then reported an
expired or revoked credential as good. These are now refused with `ErrNotCompactedForm`,
when signed and when verified, and no option lifts it, except `WithLegacyDocuments` on a
credential or a presentation whose every proof is a legacy hex one
([below](#vcwithlegacydocuments--vpwithlegacydocuments)).
In a presentation these rules hold for its own body; a carried credential meets them in its own
check, so only while the carried credentials are verified (`Verify` does unless
`vp.WithSkipVCValidation` is passed, `ParsePresentation` only with `vp.WithVCValidation`), and
never in the JSON of an `EnvelopedVerifiableCredential` entry (vc reads the token):

- `@included` or `@reverse` anywhere in the document, also under a name of your own. VC Data
  Model has no use for either, so this is the SDK's own rule;
- an object below the root with the document's own `id` that states a member the SDK reads at
  the root, such as `validUntil`. A plain reference to that `id` passes;
- two entries of `credentialStatus`, `credentialSchema` or `renderMethod` with one `id`;
- any member, at any depth, under `@nest`, mapped to `@none`, below a `@context` inside a
  node (any such `@context`, even one that renames nothing), or under a name other than the
  one the bundled contexts give it, `id` included. A holder could add a claim nobody signed,
  or swap two signed ones, in `termsOfUse`, `evidence` or a claim under a bundled term or a
  bundled `@vocab`. A `name` or `description` in several languages is a list of language
  value objects, each with its `@language`, under that one name (VC Data Model 2.0 §11.1); one written under a term of
  the issuer's own per language is refused, since a holder could do the same to take a
  signed name away from its reader;
- `holder`, `verifiableCredential`, `termsOfUse`, `refreshService`, `renderMethod`,
  `confidenceMethod` or a validity date of a presentation under its VC Data Model IRI, or
  under another name for that IRI. An expired presentation could be read as one without a
  date. `validUntil` mapped to the IRI of `expirationDate` still passes, since the SDK reads
  both as the end date;
- a `credentialSubject`, or another node the SDK reads, written as a `@list`, `@set` or
  `@graph`.

`Verify` with `vc.WithCheckExpiration()` also refuses, with the same error, a credential under any
proof but a `JwtProof2020` that states an `issuanceDate` or `expirationDate` of its own in another
object with its `id`, or, without that name at the root, under an IRI whose last part, after `#`,
`/` or `:`, is the name. VC Data Model 2.0 defines neither term, so a 2.0 credential should
state `validFrom` and `validUntil`. A status list is held to the same rule whenever it is read.
Signing does not apply this rule: of these forms it refuses only those that `Verify` refuses without
the option.

A date that an approved `@context` of a presentation gives any other IRI can still be hidden
under another name, and so can one under `undefined-terms/v2`. Use a challenge and a domain to
keep a presentation from being used again.

A holder can still move a claim between two objects the issuer itself wrote for one `id`, for
instance from `credentialSubject` to `issuer` when they are the same party.

**Breaking change, security fix.** The SDK no longer fetches a `@context`. It bundles 14, and
any other comes from the function the caller passes to `vc.WithContextLoader` or
`vp.WithContextLoader`; without one, a call that needs it fails with
`processor.ErrNoContextLoader`, which names the URL. v1.15.1 and earlier fetched it from the
address the document named, since v1.14.1 only a public one, and signed or accepted what came back.

- A service whose credentials name a context the SDK does not bundle passes a loader to build,
  parse, sign, `Verify` and to the parse before `Hash()`. The hash stays the same as long as the
  loader returns the content v1.15.1 read. That release followed redirects. It also followed a
  `Link: rel="alternate"` header of type `application/ld+json`, unless the answer's `Content-Type`
  was exactly `application/json` or `application/<name>+json`, where the name holds letters,
  digits and `_` only and no parameter such as `charset` follows. Return what they led to. A
  context that names another by a relative URL is the exception: see
  [Upgrading from piprate/json-gold](#upgrading-from-pipratejson-gold). Credentials under bundled
  contexts only need no change.
- `processor.SetDocumentLoaderHTTPClient` is removed. A loader that fetches with the same client
  serves a build and signing. `Verify` needs another, that answers only the URLs you trust,
  since every URL it answers is approved. `credentialstatus.NewPublicOnlyHTTPClient()` returns a
  client that refuses addresses that are not public. `processor.ErrContextAddress` and
  `ErrContextRequests` are deprecated: no function returns them now. `ErrContextLoad` covers
  every context that could not be had.
- A URL the loader answers is approved at `Verify`, so `WithKnownContexts` is needed only for an
  inline context.
- Bundled now, so not asked of the loader: `https://w3id.org/security/multikey/v1`,
  `https://w3id.org/security/jwk/v1`, `https://www.w3.org/ns/cid/v1` and
  `https://www.w3.org/ns/credentials/status/v1`.
- Code that calls `jsonmap`, `ecdsasd` or `processor` directly passes the loader in
  `processor.JSONLDOptions{ContextLoader: load}`. Three take it another way: the signing calls of
  `jsonmap` with `jsonmap.WithContextLoader(load)`, its `VerifyProof` and `VerifyDetachedProof`
  with `jsonmap.WithJSONLDOptions(...)` over those options, and the status list client with
  `credentialstatus.WithContextLoader(load)`. `ecdsasd.CreateBaseProof` keeps its signature;
  `ecdsasd.CreateBaseProofWithOptions` is the one that takes those options, after the issuer's
  public key.
- Those functions but for `ecdsasd.CreateBaseProof`, and `vc.ParseCredentialWithValidation`,
  `vc.ParseRenderMethods` and `vp.ParsePresentationWithValidation`, take options at the end now.
  A call compiles as before; code that keeps one as a function value of the old type wraps it in
  a closure, and an interface that lists such a method of `jsonmap.JSONMap` lists the new type.

**Breaking change.** `JWK`, `VerificationMethodEntry` and `DIDDocument` of `verificationmethod` have
JSON methods of their own:

- A struct that embeds `JWK` or `DIDDocument` no longer writes or reads its own fields in JSON, and
  one that embeds `VerificationMethodEntry` no longer reads them, without an error. One that embeds
  a nil `*JWK` or `*DIDDocument` panics when written, and reading a JSON object into one that embeds
  a nil pointer to any of the three is an error; v1.15.1 wrote and read all of them. Hold the value
  in a named field before you upgrade a program that stores such a struct. Unless the embedded
  field has a JSON name, this changes the stored form: convert the records written before, or the
  value is read as empty from them, without an error.
- A JSON object read into one of the three that already holds values replaces all of it; v1.15.1
  kept what the JSON does not name. Decode into a new value.
- A `JWK` read from JSON keeps members such as `kid` and `alg` and writes them out again, and a
  private key is written with an empty `d` in place of its private members; v1.15.1 dropped them
  all. So it is no longer `==` to a key built in Go with the same coordinates, nor the same map key:
  compare the fields.

**Breaking change, security fix.** `Verify` holds what it uses to the digest a VC 2.0 credential
states for it in `relatedResource` (VC Data Model 2.0 §5.3, "MUST compute the digest"): every
`@context` it loads, the JSON Schema with `WithSchemaValidation` and the status list with
`WithCheckRevocation`. A digest that differs or is malformed is refused with
`vc.ErrRelatedResourceMismatch`.

- When an entry states several digests, all must match; §5.3 does not say so, it is the SDK's
  own rule. `digestSRI` takes SHA-256, SHA-384 and SHA-512, and any other hash in it is an
  error. For `digestMultibase` the SDK computes SHA3-256 and SHA3-384 too, and passes over a
  digest of another algorithm when one it computes is there and matches.
- It covers every schema `WithSchemaValidation` reads, those reached by `$ref` too. A digest
  for a JSON Schema draft is compared only when a `credentialSchema.id` names the draft: the drafts
  are built in.
- A status list is a credential too: the contexts it uses are held to its own `relatedResource`,
  not to that of the credential that names it, by `Verify` and by `VerifyStatusList`. An entry
  there without the form §5.3 gives it, such as a bare URL, is refused too. The error of either
  wraps `credentialstatus.ErrStatusVerification`; the second is not
  `vc.ErrNonConformingDocument`, which speaks of the credential you passed in.
- `Verify` does not fetch render templates. The renderers and `RenderMethod.Dereference` hold
  what they fetch to every digest the credential states for its URL, not only in
  `relatedResource`, and in a VC 1.1 credential too: a file that differs is an error (see
  [Render methods](#render-methods)). v1.15.1 and earlier checked only the `digestMultibase` of
  the template or the method itself.
- An entry for something the SDK does not read, such as an image, is yours to check. So is a
  `digestSRI` on the `credentialSchema` entry itself.
- v1.15.1 and earlier ignored `relatedResource`. Under `WithLegacyDocuments`, `Verify` still ignores
  that of the credential, not that of a status list.
- To issue one, take the digest of the exact bytes: the published file for a context the SDK
  bundles, what your loader returns for another context or a schema, and the response body of a
  status list with any content coding removed. Signing does not compare it: a wrong digest is
  signed and then refused at `Verify`.

**Breaking change, security fix.** `ParseRenderMethods` refuses, with `vc.ErrNotCompactedForm`,
a credential with an embedded proof other than `JwtProof2020` that states, for a render method
the SDK renders, a `renderProperty` or `template` which its `renderMethod` entry does not have
under that name. v1.15.1 read the entry alone, so a template could get members of the
credential that the issuer's `renderProperty` leaves out. A render method under another name
for `renderMethod`, next to one the SDK renders, is refused in the same way. [Render
methods](#render-methods) says what an issuer writes. `vc.RenderMethod` has an unexported field
now: name the fields in a literal, copy them instead of converting to or from a struct of your
own, and give `go-cmp` an option for the field. A method that went through JSON or gob, or was
copied field by field, keeps only the `digestMultibase` of the method and of its template, not a
`digestSRI` there or a digest stated elsewhere: parse the credential again.

**Breaking change, security fix.** `WithSchemaValidation` needs `vc.WithSchemaLoader`: the SDK no
longer fetches schemas. The credential names the schema, so whoever wrote it chose what the
verifier fetched and evaluated. v1.15.1 fetched with no time or size limit, from any address and
from `file://`; on the VC 1.1 JWT and JOSE routes it did so beside the proof check, so for unsigned
credentials too; and a schema that refers to itself ended the process with a stack overflow.

If you pass `WithSchemaValidation` without a loader, add one that returns the schemas you accept, as
[below](#vcwithschemavalidation). Without it a credential that names a schema is refused with
`vc.ErrNoSchemaLoader`. `vc.ParseCredentialWithValidation` takes options for this. What else changes:

- `Verify`, and `ParseCredential` with `WithVerifyProof`, ask for no schema until the proof holds. A
  credential that fails both checks always reports the proof.
- The loader is also asked for the URLs that schemas name in `$ref` and `$schema`; before, the SDK
  fetched those itself, even with a loader.
- A schema that refers to itself without end is an error, except where the reference sits under a
  keyword that accepts a failed branch, such as `not` or `if`.
- The keywords of drafts 2019-09 and 2020-12 are applied. A credential that passed because
  `unevaluatedProperties`, `dependentRequired` or `prefixItems` was ignored can now fail. A schema
  without `$schema` is still read as draft-07, which ignores them.
- Refused now: a `date-time` that holds only a date or a time, a `time` without an offset, an
  `email` with a display name, a malformed `semver`, `period` or `duration`; a schema that is
  itself malformed, with two equal `$id`, with a boolean `exclusiveMaximum` or `exclusiveMinimum`
  but no draft-04 `$schema`, or with an `items` array under 2020-12; a `$schema` that is neither
  one of drafts 4 to 2020-12 nor served by the loader; a `credentialSchema.id` that is not an
  absolute URL; a credential nested deeper than 64 levels.
- Accepted now: a value that is no string under `format`, any `idn-email`, an uppercase `uuid`, and a
  leap second in a time.
- These are the differences you are most likely to meet; `format` follows the new evaluator in the
  rest. `email`, for one, now refuses a non-ASCII address.
- A fragment in `credentialSchema.id` selects that subschema; with a loader it was ignored before. The
  sender writes it, so a loader that looks only at the rest of the URL lets the sender pick a part
  that asks for less.
- Formats added to `gojsonschema.FormatCheckers` no longer apply.
- A credential that does not conform is `vc.ErrSchemaMismatch`; any other error means that the
  schema could not be read or used. Error texts differ. They name the member and the keyword, never
  the value.

**Breaking change, security fix.** A Data Integrity or legacy hex proof is over the RDF, not
over `@context`, so a holder could rewrite a context the issuer defined and change what its
terms mean, for instance swap two claims with their IRIs, and the proof still held. `Verify`
of such a credential or presentation now runs the context validation of VC Data Integrity 1.0
§4.6 (required by §2.4.1), without recompaction: a `@context` that holds anything but the
contexts the SDK bundles and URLs the loader of `WithContextLoader` answers is refused with
`vc.ErrUnknownContext` or `vp.ErrUnknownContext`, unless it equals, as JSON, a value the
verifier passes to `vc.WithKnownContexts` or `vp.WithKnownContexts`. Pass the `@context` as
signed, after the proof suite added its own context, and only one whose definitions you trust.

The check runs before the proof is checked, so no DID is resolved for a document that names a
context you have not approved. It covers what §4.6 names, the document's
own `@context` and that of "any subtree": every member named `@context` below the root, in a
proof, in `@json` values, and in the credentials a presentation carries, their proofs and
envelopes included. Even with bundled contexts only at the root, `Verify` now refuses these
until you approve the value the error names:

- a `@json` value with a member named `@context`, such as a `JsonSchemaCredential` whose schema
  describes `@context`: pass that member's value to `vc.WithKnownContexts`, or to
  `vp.WithKnownContexts` when it is in a presentation's own node. The check cannot tell a `@json`
  value from a node;
- a `@context` in any root proof, its own or in a member of it, one you did not select with
  `WithProofVerificationMethod` included: `vc.WithKnownContexts` for a credential,
  `vp.WithKnownContexts` for a presentation. No proof the SDK verifies signs its own `@context`,
  the members of a legacy hex proof are not signed, and anyone can add a second proof, so whoever
  sent the document may have added it, not the signer. The proof suite does not use a proof's own
  `@context`, but `Hash` and other calls you make after `Verify` load it;
- a presentation verified with `vp.WithSkipVCValidation`, or parsed without
  `vp.WithVCValidation`, whose credentials name other contexts: `vp.WithKnownContexts`;
- a carried credential secured only by `JwtProof2020`, or the own `@context` of an
  `EnvelopedVerifiableCredential`: `vc.WithKnownContexts` through `vp.WithVCValidation`, or
  `vp.WithKnownContexts`;
- a `@context` in a carried proof, its own or in a member of it, when the credential has a proof
  over its RDF: `vc.WithKnownContexts` through `vp.WithVCValidation`; `vp.WithKnownContexts` is
  enough only when the credentials are not verified;
- a status list with a `@context` in its proof or in a `@json` value: `vc.WithKnownContexts` with
  `WithCheckRevocation`.

An empty `@context` (null or `[]`) is refused with `ErrEmptyContext`, approved or not, inside a
`@json` value too: approving one would approve a context reset at every node. One not approved
with an entry that is a number, a boolean or an array is refused with `ErrInvalidContextEntry`;
at a node such an entry is never a context (JSON-LD 1.1 §9.16), inside a `@json` value it is data
and an approved value passes. Both, of `vc` or `vp`, are `ErrUnknownContext` too, without the hint
to approve the value. A credential's own root without `@context` fails the data model check first.

Below the presentation's root member `verifiableCredential` the values passed to
`vc.WithKnownContexts` through `vp.WithVCValidation` count beside those of
`vp.WithKnownContexts`, while the carried credentials are verified. Each carried credential's own
check needs `vc.WithKnownContexts`. `WithLegacyDocuments` does not lift any of this.
With `WithCheckRevocation`, the values passed to `vc.WithKnownContexts` are approved for the
status lists the credential names; a list otherwise names only contexts that are bundled or that the
credential's loader answers, and is refused before its issuer's DID is resolved. A JOSE, COSE,
SD-JWT or `JwtProof2020` proof signs the `@context` of the body, so this does not apply to it.
Build, sign and attach calls do not run it, and refuse `WithKnownContexts`: §4.6 is the
verifier's step.

What this leaves to the verifier:

- Bundled contexts, and URLs your loader answers, pass in any combination, as through a loader
  that serves only approved contexts (§2.4.1). A holder can drop any context but the base one and write the
  claims it defined under their full IRIs, and the proof still holds. Only a term the base
  context (`credentials/v1` or `credentials/v2`, which must come first) defines is safe to
  read by name. A term from any other context, an approved one, `examples/v2` or
  `undefined-terms/v2` (through `@vocab`) included, is read by its IRI or after JSON-LD
  expansion. Under `WithLegacyDocuments` the data model check that keeps the base first is
  skipped, so a holder can swap `credentials/v2` for `credentials/v1` and hide the terms only
  v2 defines, such as `name` and `description`: check `@context[0]` before reading them.
- The SDK trusts what the loader returns. §4.6 checks each context file against a known value or
  hash: return a local copy, or bytes you checked against a pinned hash. `WithKnownContexts`
  approves a value and supplies no content, so a URL in that value still needs the loader.
- Approving a `@context` in the document's own body, outside its root proofs and `@json`
  values, is not enough: the compacted form check above still refuses it, unless
  `WithLegacyDocuments` lifts that check for a legacy hex proof.
- Only `Verify`, the calls that run it and the status list check approve contexts first. Every
  other call that reads a document as JSON-LD loads whatever `@context` it names, from the bundle
  or the loader: `Hash`,
  `LegacyHash`, `ParseRenderMethods`, `GetSigningInput`, `CreateProofSigning`, `AddCustomProof`,
  `Derive`, signing (a presentation over credentials you received included), building a JOSE or
  COSE document, and direct calls to the packages `jsonmap`, `ecdsasd` and `processor`. Once
  `Verify` has accepted a document with a proof over its RDF, these calls load only contexts that
  are bundled or approved, and what an approved one names in turn. One exception: a `.jsonld`
  spelling accepted under `WithLegacyDocuments` is not bundled for these calls, so one that reads
  it, such as `Hash`, asks the loader; `LegacyHash` does not.
- `Verify` gives no such assurance for a document that has no proof yet, one with `JwtProof2020`
  proofs only, or a base proof you are about to `Derive` from, which it always refuses. Before a
  call listed above on such a document from someone else, pass every member named `@context` in
  it, at any depth and those in its proof included, to `processor.ValidateContext`, with your
  loader in `processor.JSONLDOptions{ContextLoader: load}` if one of them is not bundled.
- `Verify` refuses a credential whose `type` lacks `VerifiableCredential`, which parse reads so that
  its hash can be computed. With a proof over its RDF, the error says whether `Hash` and
  `LegacyHash` load an unapproved context: `vc.ErrUnknownContext` means a `@context` in it did
  not pass, and `vc.ErrNonConformingDocument` means every one passed, since `Verify` checks them
  first. Any other error says nothing about its contexts.
- `Verify` of a JOSE, COSE or `JwtProof2020` document does not run this check. Once the signature
  holds, it asks the loader for each context the document names and the SDK does not bundle,
  approved or not, so the loader sees URLs you did not choose. A VC 1.1 JWT asks for none, only
  for those of its status lists.

**Breaking change.** `NewJSONCredential` and `NewECDSASDCredential` refuse contents whose
`@context` does not start with `https://www.w3.org/ns/credentials/v2` (VC Data Model 2.0
§4.3), as `NewJOSECredential` does. With the VC 1.1 context they built a credential without
the `issuanceDate` that VC Data Model 1.1 §4.6 requires, which other verifiers refuse. To
sign a VC 1.1 document, pass its JSON, `issuanceDate` included, to `ParseJSONCredential`, or
to `ParseECDSASDCredential` for `ecdsa-sd-2023`.

**Breaking change.** A credential or a presentation is built, signed and verified only
when it conforms to the data model its `@context` names. VC Data Model 2.0 §1.3 has a
conforming verifier "produce errors when non-conforming documents are detected"; VC Data
Model 1.1 §1.4 has a conforming processor do the same. A document that breaks a MUST of its
data model is refused with an error that wraps `vc.ErrNonConformingDocument` (the same value
as `vp.ErrNonConformingDocument`), which wraps `jose.ErrMalformed`; the text names the member
and the section. This holds on every format: Data Integrity, `ecdsa-sd-2023`, VC 1.1 JWT,
`vc+jwt`, `vc+sd-jwt`, `vc+cose` and their presentations.

Two refusals above keep their own error and do not wrap `ErrNonConformingDocument` on a JSON
document: a form that is not compacted (`ErrNotCompactedForm` alone), when the document is
signed and when its Data Integrity or legacy hex proof is verified; and a credential a
presentation cannot carry (`vp.ErrCredentialNotCarried`), when the presentation is built,
signed or so verified. `WithLegacyDocuments` does not lift them, except on a credential or a
presentation whose every proof is a legacy hex one, where it lifts the first. When the document holds only
a `JwtProof2020`, `Verify` wraps `ErrNonConformingDocument` in both, and the option lifts
them. On a token format a form that is not compacted wraps both errors, at build and at
`Verify`.

What is checked, by member name:

- `@context` starts with the VC 2.0 or the VC 1.1 URL, and each further entry is a URL or
  an object (2.0 §4.3, 1.1 §4.1);
- `id`, `issuer` (or its `id`), `holder` under 2.0, `credentialSubject.id` and the `id` of
  `credentialStatus`, `credentialSchema` and the other typed members are URLs (2.0 §4.4,
  1.1 §4.2). A string the URL Standard only repairs, such as one with a space or a
  backslash, is not one, and neither is one with a username or a password in it;
- `type` is a non-empty string or strings, and names `VerifiableCredential` or
  `VerifiablePresentation` (2.0 §4.5, 1.1 §4.3);
- `credentialSubject` is there, and no subject is empty (2.0 §4.8, 1.1 §4.4);
- under 2.0, `validFrom` and `validUntil` are `dateTimeStamp` values and `validFrom` is not
  after `validUntil` (§4.9). A value with no time zone is refused when it is signed and read
  as UTC when it is verified;
- under 1.1, `issuanceDate` is there and is a `dateTime` (§4.6), and so is `expirationDate`
  when present (§4.8);
- `credentialStatus`, `credentialSchema`, `evidence`, `termsOfUse` and `refreshService`
  state a `type`; `credentialSchema` states an `id`, and under 1.1 so do `credentialStatus`
  and `refreshService`. Under 2.0 `renderMethod` and `confidenceMethod` state a `type` on a
  credential, on each of its subjects and on a presentation (§5.10);
- under 2.0, the `name` and `description` of the credential and of its issuer are strings
  or language value objects (§4.6 and §11.1), and each `relatedResource` has a unique URL
  `id` and a `digestSRI` or `digestMultibase` that holds a digest or a list of digests
  (§5.3);
- under 2.0, each `verifiableCredential` is an object (§4.13).

A date-time string whose year is outside 0000 to 9999 is refused as one the SDK does not
read, with an error that wraps `vc.ErrUnsupportedYear` (the same value as
`vp.ErrUnsupportedYear`) and not `ErrNonConformingDocument`, since XML Schema allows such a
year. Of the rules of this check, it is returned only when no other refuses the document. In
a VC 1.1 JWT such a date is not compared with its claim.

A VC 1.1 JWT is judged as the credential or presentation it decodes to (1.1 §6.3.1, "JWT
Decoding"): `jti` is its `id`, `iss` its `issuer` or `holder`, `sub` the `id` of its first
subject, and for a credential `nbf` its `issuanceDate` and `exp` its `expirationDate` (1.1
§4.10 gives a presentation no date). A claim fills a member the `vc` or `vp` claim leaves out
or holds as `null`, except that a `null` `issuer` or `holder` is refused. When both are there they must say the same, or the token is refused: an
`exp` that differs from `expirationDate` is refused even when both lie ahead. That refusal is
the SDK's own rule. §6.3.1 has the claim represent the member and does not say what a
verifier does when they differ; the SDK does not choose between two values the same issuer
signed. The `jti`, `sub` or `iss` of a credential that is not a URL is refused, and so is the
`jti` of a presentation; 1.1 §4.10 puts no such rule on a holder. An
`iss` that differs from `issuer` or `holder` is refused earlier, when the signer is looked
up, by an error that wraps `jose.ErrMalformed` alone. `WithLegacyDocuments` does not change
that: the token would be signed by one party and name another.

A JSON credential under the 1.1 context states its own `issuanceDate`. The `nbf` in the JWT
of a `JwtProof2020` proof does not stand for it, at signing or at `Verify`.

The payload of a `vc+jwt`, `vc+sd-jwt`, `vc+cose`, `vp+jwt`, `vp+sd-jwt` or `vp+cose` must
also be well-formed compacted JSON-LD: VC-JOSE-COSE §5.4 requires it of the verified
document, and
VC Data Model 2.0 §5.2 has a document whose contexts do not define every term name
`undefined-terms/v2` last. The SDK expands the payload in safe mode, which refuses a term
or a type no context defines, a protected term redefined and a relative identifier. Then it
compares the payload with its compacted form on the members the SDK reads by name:
`validUntil` written as its full IRI, under another name or under `@nest` is refused, with an
error that also wraps `ErrNotCompactedForm`. So is any other member of the data model at the
root, such as `relatedResource`, and any member a context the SDK bundles names in
`credentialStatus`, `credentialSchema` or `renderMethod`. That is the SDK's own rule: inside
those three, a term of your own for an IRI such a context names is refused, though it is
JSON-LD too. At the root `name_vi` for `https://schema.org/name`, the IRI of `name`, passes.
The signature covers the JSON, so all this is less than a Data Integrity proof asks: how the
signer writes a claim of their own is not judged. `vp` `Verify` verifies and counts only the
credentials under `verifiableCredential`; one in a claim of the holder's own is not looked at.
The claims of the token are left out of that expansion, since they are not terms of the
document: `iss`, `sub`, `aud`, `exp`, `nbf`, `iat` and `jti` (RFC 7519), `cnf` (RFC 7800)
and `nonce` (OpenID Connect Core) on the JWT and SD-JWT formats; `nonce` and `aud`, where
the SDK writes the challenge and the domain, on `vp+cose`; none on `vc+cose`, whose claims
are in the CWT Claims header. No section states this; it is the SDK's reading of
VC-JOSE-COSE §3.1.3.

Another claim at the root of a JWT or SD-JWT payload that no context defines, such as `azp`,
`client_id`, `status` or one named by a URI (RFC 7519 §4.2), is ignored at `Verify`: "All
claims that are not understood MUST be ignored" (§5.4). VC Data Model 2.0 §5.2 says of the
document: "If a conforming document does not use JSON-LD Contexts that define all terms used, it
MUST include the `https://www.w3.org/ns/credentials/undefined-terms/v2` as the last value in the
`@context` property." Neither says how the two fit together. The SDK reads an undefined name at the
root as a claim (RFC 7519 §4) and one below it as part of the document. That split is the SDK's own
reading, so another verifier may refuse the token. `GetContents` returns an ignored claim too.

So a misspelt member at the root of a received token is ignored as well, `ValidUntil` for
`validUntil` and `Issuer` for `issuer` included:
[read every member by exact key](#read-every-member-by-exact-key). Go's `encoding/json` does not
do that for a struct field. A member named by a full IRI of the VC vocabulary is no claim: it is
judged as the member it stands for, under another name, and refused. On a presentation that
holds for the members the SDK reads there, the validity dates included, and another such IRI
passes. An undefined term deeper in the document, in `credentialSubject` for one, and an
undefined type are refused. When the SDK builds a token it refuses an undefined
root member as well.

Where `@context` names `undefined-terms/v2`, a context does define every name but one made of `@`
and letters, such as `@Context`. Such a claim is then a term of the document and is not ignored:
`"act": {"sub": "x"}` is refused, since the 2.0 context gives `sub` an IRI as its value and `x`
is none.

Two kinds of error come out of the expansion, and only the first wraps
`ErrNonConformingDocument`:

- the document is at fault (an undefined term or type, a protected term redefined, a
  relative identifier, a form that is not compacted);
- the document could not be judged: a context could not be loaded
  (`processor.ErrContextLoad`; `ErrNoContextLoader` and `ErrContextScheme` say why), the loader
  returned something that holds no `@context`, or a limit passed with `WithJSONLDLimits` was reached. The error is the processor's alone, and
  the same call may succeed later.

The expansion loads the contexts the payload names, and asks the loader of `WithContextLoader`
for one the SDK does not bundle: at `Verify`, after the signature and what bounds it (`exp`,
`nbf`, `aud`, the key binding JWT) have been checked; and when a token is built, from the
contents the caller passed. A verifier of tokens from issuers it does not know bounds the work
with `vc.WithJSONLDLimits` or
`vp.WithJSONLDLimits`. The limits hold for each embedded credential and each status list
fetched too, every document counted on its own. A context has fixed limits of its own (the number of terms, the length of an
IRI, the bytes loaded). On how a document uses its contexts the SDK sets one limit by default: the
types at the root of a `vc+jwt`, `vc+sd-jwt`, `vp+jwt` or `vp+sd-jwt` may apply 1,024 scoped context
entries in all, the contexts loaded for the document included. A token over it is refused with
`processor.ErrContextOverflow`, when it is built and at `Verify`. A token needed no JSON-LD
processing before, and its signer can now make it costly: 42 KB that define a scoped context
of 900 terms and use it 1,000 times took 1.8 seconds of one core, and 78 KB with 4,000 uses
took 7.

A `DataIntegrityProof`, `JsonWebSignature2020` or `EcdsaSecp256k1Signature2019` proof is
itself created and verified over the expanded document, so an undefined term is refused
there at `Verify`, by the proof step's error, which does not wrap `ErrNonConformingDocument`
and which `WithLegacyDocuments` does not lift, except on a credential or a presentation whose
every proof is a legacy hex one.

`NewJSONCredential`, `NewECDSASDCredential` and `NewJSONPresentation` process no JSON-LD and
load no context: they do not look for an undefined term or a form that is not compacted.
The calls that sign or attach a proof, `AddCustomProof` included, refuse both: an undefined
term in a 2.0 document with `ErrNonConformingDocument`, and a form that is not compacted with
`ErrNotCompactedForm`.

At `Verify` the conformance check expands a 2.0 document itself in two cases, leaving every
`proof` out, and refuses an undefined term with `ErrNonConformingDocument`:

- it names `undefined-terms/v2` elsewhere than last;
- its only proofs are `JwtProof2020`, which signs a JWT and so refuses no such term.

In the second case it also compares the document with its compacted form where no earlier
step did. Expanding a presentation expands what it carries: an undefined term in a credential
it carries is refused with it, a VC 1.1 one included. The loader is asked for the
contexts a document names, unless the SDK bundles them.

VC Data Model 1.1 has no such rule, so a 1.1 document is not expanded for it.

Who has to change:

- **Issuers of VC 1.1 JWTs under the 2.0 context.** `NewJWTCredential` and
  `NewJWTPresentation` refuse contents whose `@context` starts with
  `https://www.w3.org/ns/credentials/v2`: a 2.0 document is not carried in a `vc` or `vp`
  claim (VC-JOSE-COSE §1.1.2.1). v1.15.0 built these tokens. Change the code no later than
  the SDK version, one of two ways: name the VC 1.1 context, which keeps the token format and
  can ship on the old version first, or move to `NewJOSECredential` and `NewJOSEPresentation`, which issue `vc+jwt` and
  `vp+jwt`. The second is a new format: those tokens have no `vc` or `vp` claim, so every
  reader that looks for one has to change first, and a `vp+jwt` carries only `vc+jwt`,
  `vc+sd-jwt` and `vc+cose` credentials, not a JSON credential or a VC 1.1 JWT.
- **Every issuer.** An `id` is a URL: write `urn:uuid:<uuid>`, not a bare UUID.
- **Issuers of `vc+jwt`, `vc+sd-jwt` and `vc+cose`.** A custom claim or type needs a
  context that defines it, also inside `credentialSubject`: add your own context and pass a
  loader that returns it (`WithContextLoader`), or add
  `https://www.w3.org/ns/credentials/undefined-terms/v2`, which is bundled, as the last entry
  (2.0 §5.2).
  `PresentationContents.ValidFrom` and `ValidUntil` are written as `validFrom` and
  `validUntil`, which the 2.0 context defines for a credential only: a `vp+jwt` or
  `vp+cose` that sets them needs a context that defines them.
- **Verifiers that still receive such documents.** `Verify` refuses them by default.
  Pass `vc.WithLegacyDocuments()`, or `vp.WithLegacyDocuments()` for a presentation and
  the credentials it carries, until the issuer has moved.
  [Documents an earlier release signed](#documents-an-earlier-release-signed) says which
  documents need the option, which stay refused, and what the option leaves unsigned. The
  dates, the status and the audience are checked as without it. SDK releases from v1.2.0 to
  v1.15.1 built a VC 1.1 JWT or presentation under the 2.0 context when asked to; tokens built
  that way by eleven of them (v1.2.1, v1.4.1, v1.5.1, v1.5.8, v1.6.0, v1.7.0, v1.9.1, v1.12.0,
  v1.13.1, v1.14.0, v1.15.1) verify with the option and are refused without it.
- **Verifiers of tokens from issuers they do not know.** Pass `WithJSONLDLimits` with a
  `MaxScopedContextUses`. A credential with ten evidence entries, three status entries and a
  schema needs 6; a limit of 200 stopped the second token above in 0.2 seconds.
  A verifier of presentations also passes `vp.WithMaxCredentials`: parsing and verifying one
  `vc+jwt` or `vc+sd-jwt` of 500 bytes takes about 3 ms and allocates about 2 MB, against
  0.1 ms and under 0.1 MB on v1.15.1, because the document is now checked against its contexts.
- **Order of the upgrade.** Upgrade the verifiers with the option first, then move the
  issuers. Keep the option until the last token issued the old way has expired; a verifier
  that drops it earlier refuses tokens that are still valid.
- **Holders.** A holder who presents a VC 1.1 JWT with `NewJWTPresentation` names the VC 1.1
  context in the presentation. `Derive` refuses to leave out a member the data model requires,
  such as `credentialSubject` or the `issuanceDate` of a 1.1 credential: reveal it. It also refuses
  a base whose `type` lacks `VerifiableCredential`: have it re-issued. `Present`
  does not judge what it produces; a presentation that withholds such a member is refused when
  it is parsed or verified.

A parse that verifies nothing (`ParseCredential`, `ParsePresentation` without
`WithVerifyProof`) checks less, and a document it refuses for a member below wraps
`ErrNonConformingDocument`. A JSON credential and a `vc+jwt`, `vc+sd-jwt` or `vc+cose` must
hold `@context`, `type`, `issuer` and `credentialSubject`. The `type` of a JSON credential and
of a VC 1.1 JWT's `vc` claim must not name `VerifiablePresentation`; that it names
`VerifiableCredential` waits for `Verify`. A presentation of any format must name
`VerifiablePresentation`. Every format of VC-JOSE-COSE must also name its type and the 2.0
context first. Every other rule waits for `Verify`: a parsed credential is read, not checked,
so do not act on its content before `Verify` accepts it.
A status list credential fetched for a revocation check is verified by the status check's own
rules and is not held to this check, but for the form of its `relatedResource`.

**Security fix.** The members of a `DataIntegrityProof`, `JsonWebSignature2020` or
`EcdsaSecp256k1Signature2019` proof must now say what the proof signs, or the proof is
refused, when signed and when verified: `type`, `cryptosuite`, `created`, `expires`,
`verificationMethod`, `proofPurpose`, `challenge`, `domain`, `nonce` and `previousProof`.
The SDK reads no other member, and does not compare `id` or one it does not know. v1.15.1
and earlier do not make this comparison, so a verifier that passes an expected challenge or
domain for a JSON-LD presentation should upgrade. The refusal wraps `vp.ErrNotCompactedForm`
(`vc.ErrNotCompactedForm` on a credential). A member name is now read exactly, so one that
differs only by case is another member: in such a proof it is refused when no `@context` defines
it, as any other is. A document whose own
`@context` gives a proof member another meaning, or a proof with a member under `@nest` or
under its full IRI, is refused. So are a proof that contains another proof of its type, a proof
whose type no context defines by name (`@vocab` alone), and a `cryptosuite` on
`JsonWebSignature2020` or `EcdsaSecp256k1Signature2019` under `undefined-terms/v2` or
`examples/v2`. Any other proof under the published contexts verifies as before. A
legacy hex `proofValue` still signs no member.

**Breaking change.** The status list check (`WithCheckRevocation`) holds the list to what
its proof signs, as `vc` `Verify` holds the credential: a list whose `@context` gives
`issuer`, `encodedList`, `statusPurpose` or a validity date a meaning the proof does not
sign is refused with `ErrStatusVerification`, wrapping `processor.ErrNotCompactedForm`.
A list whose proof is a `JwtProof2020`, which signs a JWT, is not held to this.

**Breaking change.** `WithCheckRevocation` refuses more than v1.15.1 did, and in a `vc+jwt` or
`vc+sd-jwt` credential it reads fewer types:

- A list in the older form, whose `encodedList` has no `u` prefix, is
  refused with `ErrMalformedValue`. Pass `vc.WithLegacyStatusList()` to read it.
- A `credentialStatus` entry whose `type` is neither `BitstringStatusListEntry` nor
  `StatusList2021Entry` is skipped in a `vc+jwt`, `vc+sd-jwt` or `vc+cose` credential (VC-JOSE-COSE
  §5.4: "If the extension mechanism type is not understood, this property MUST be ignored"), so
  such a credential passes also when its bit is set; a verifier that requires a status checks the
  type itself. In every other form an entry is read whatever its type, as v1.15.1 did, and one that
  is not in the form of a `BitstringStatusListEntry`, such as `RevocationList2020Status`, is
  refused with `ErrMalformedValue`; v1.15.1 refused that one too, with an untyped error. No option
  skips it: verify such a credential without `WithCheckRevocation` and check its status yourself.
- The list needs a proof by the credential's issuer, or by an issuer named with
  `vc.WithStatusListIssuers`; v1.15.1 and earlier verified no proof on it. A
  `JsonWebSignature2020` proof made by v1.8.0 to v1.15.1 is refused, and
  `WithLegacyDocuments` does not reach a list: make the list again and sign it before you
  upgrade its verifiers. A proof added to the old list leaves the old proof there.
- A list served as the credential itself is read. v1.15.1 read only one wrapped as
  `{"data": <credential>}`, and let every credential on any other list pass.
- A list whose `type` does not name `BitstringStatusListCredential`, or whose
  `credentialSubject.type` does not name `BitstringStatusList`, is refused, with
  `vc.WithLegacyStatusList()` too; v1.15.1 read any type. Its publisher serves a
  `BitstringStatusListCredential` instead. For a `StatusList2021Credential` that means making the
  list again, not only changing its types: the 2023-01-02 report of StatusList2021 states no bit
  order, and the 2023-04-27 draft puts index 0 leftmost.
- An expired or not yet valid list is refused, and so is one whose `statusPurpose` does not
  include the purpose of the entry; v1.15.1 checked neither. A list, or a credential's
  `credentialStatus` entry, without a `statusPurpose` is refused too. No option reads such an
  entry, and the v1.15.1 builder wrote one when the caller left the purpose out: issue the
  credential again.
- `Verify` and the `Parse` functions take it. A constructor, `AddProofByProvider`, `AddProof`
  and `AddCustomProof` refuse it with `vc.ErrOptionNotApplicable`: a status is read only for a
  credential whose signature is verified.
- On a `Parse` function it needs `vc.WithVerifyProof()`, and fails without it; v1.15.1 read the
  list of a credential whose proof nobody had checked.
- A `credentialStatus` array is read, entry by entry; v1.15.1 refused it.
- A set `suspension` bit refuses the credential; v1.15.1 let it pass. A `refresh` or `message`
  entry passes without its list being read, once its fields are checked: a verifier that acts on
  messages reads the entry itself. v1.15.1 never looked at the entry's purpose, so it refused one
  that pointed into a `revocation` list where the bit was set. Any other purpose is refused with
  `ErrUnsupported`, since the SDK cannot tell what its bit means.
- A revocation or suspension entry with a `statusSize` above 1 is refused with `ErrUnsupported`;
  v1.15.1 never looked at the size and read one bit. An entry without `statusSize` has a size of 1
  (Bitstring Status List v1.0 §2.1). So in a JSON-LD credential under any proof but a
  `JwtProof2020`, a `statusSize` stated in another object with the `id` of the entry, or in an entry
  without that name under an IRI whose last part, after `#`, `/` or `:`, is `statusSize`, is refused
  with `ErrNotCompactedForm`. A reference to that `id` passes. The SDK cannot know a size under an
  IRI with another last part. Signing does not apply this rule: of these forms it refuses only
  those that `Verify` refuses without the option.
- The default HTTP client refuses an address that is not public and ignores the proxy settings of
  the environment. A verifier that reaches the list on a private address or through a proxy
  passes `vc.WithStatusListHTTPClient`.
- The error of a set bit wraps `credentialstatus.ErrStatusSet`; its text was
  `credential is revoked`.

These refusals can be told apart with `errors.Is`, so match on the error, not its text:

- an expired or not-yet-valid token wraps `jwt.ErrExpired` or `jwt.ErrNotYetValid` from
  `jose/jwt`, on every JWT and COSE route; the text now contains `jwt: expired at <exp>`
  or `jwt: not yet valid: valid from <nbf>`, with the time as Go prints a `time.Time`
  (not RFC 3339). So does a Data Integrity proof at or past its `expires`;
- a revoked key wraps `verificationmethod.ErrKeyRevoked` on every `vc`, `vp`, `jsonmap`
  and `jwt` route that verifies, and when the key picked or pinned to sign with is revoked
  or carries the `keyCompromise` reason; v1.15.0 signed with a `keyCompromise` key that had
  no revoked time, and every SDK `vc` and `vp` verifier refused the result. When no key is pinned, such a key
  is skipped and another active one signs, and `verificationmethod.SelectLatestActiveVMForPurpose`
  and `SelectLatestActiveVMForKey` skip it too. When the DID is active and no listed key may sign, the error of
  these two selectors still starts with `no active`, now followed by the reason the latest
  listed key was refused, wrapping `ErrKeyRevoked` when that key was revoked or marked
  `keyCompromise`; v1.15.0 gave no reason and no sentinel. On verifying by the default rule, the error of
  a key revoked for a reason a verifier may name, and not expired too, names `WithAcceptRevokedKeys`;
  `digitalcredential` does not use this error: a key its DID resolver drops is reported as
  `ISSUER_KEY_NOT_FOUND`;
- a presentation whose challenge or domain is not the expected one wraps
  `vp.ErrChallengeMismatch` or `vp.ErrDomainMismatch`, on the JWT, `vp+cose` and JSON-LD
  paths, and one whose proof does not sign them wraps `vp.ErrChallengeUnsigned`;
- in a `JwtProof2020` header, an `alg` other than `ES256K` wraps `jose.ErrUnsupportedAlg`,
  a refused `typ` or `cty`, or a `typ` that is not a string, wraps
  `jws.ErrUnsupportedHeader`, and an `alg`, `cty` or `kid` that is not a string wraps
  `jose.ErrMalformed`;
- a key the DID document does not list, or does not list for the purpose it signs or is
  checked under, wraps `verificationmethod.ErrMethodNotFound`, and so do a
  `verificationMethod` that is not a DID URL or has no fragment (not in `JwtProof2020`,
  whose JWT names the signer), a listed method whose own `id` has no fragment, and a
  `JwtProof2020` proof that names no key when the document lists none for that purpose;
  when the document lists several and none verifies, the cause of each key's refusal is
  wrapped;
- a proof under another purpose than `WithExpectedProofPurpose` names wraps
  `jsonmap.ErrProofPurposeMismatch`;
- an `iss` that is not the document's `issuer` or `holder`, a token that names neither (on a
  presentation, one whose signed `kid` is no full DID URL either, or whose only `holder` stands
  beside `vp`; a `vp+sd-jwt` that may be withholding one of them is refused without this error), a
  relative `kid` or `JwtProof2020` `proof.verificationMethod` without `iss` wrap `jose.ErrMalformed`
  (the error for a token or COSE message without a `kid` does not);
  on a `JwtProof2020` proof a JWT that differs from the body wraps
  `crypto.ErrJwtProofBinding`;
- a document whose `type` names both a credential and a presentation, or neither, where
  its kind is read from `type`, wraps `jose.ErrMalformed`, and so does a `JwtProof2020`
  document whose `type` names both, or the other kind than the caller reads it as.

With schema validation, a `vc+jwt`, `vc+sd-jwt` or `vc+cose` credential passes over a
`credentialSchema` entry whose `type` is a well-formed value other than `JsonSchema` or
`JsonSchemaValidator2018` (VC-JOSE-COSE §5.4); v1.15.1 validated every entry as a JSON Schema, and
every other form still does. A credential whose entries are all passed over passes schema
validation, so a verifier that requires a schema checks the type itself.

A presentation whose `verifiableCredential` is present but null or empty is refused (VC
Data Model 1.1 §4.10, 2.0 §4.13). A holder with nothing to present leaves the property
out. did-jwt-vc's decoder returns `verifiableCredential: []` for a presentation without
credentials, so the object it decodes does not verify.

**Breaking change.** Three calls on a JWT that v1.15.1 let through are refused:

- `NewJWTCredential` under the 1.1 context without `ValidFrom`: VC Data Model 1.1 §4.6 requires
  `issuanceDate`, which the SDK states as `nbf`. Set it.
- Building a presentation that carries a VC 1.1 JWT nobody has signed yet. Sign the credential
  first.
- `WithReplaceProof` on a parsed credential or presentation. v1.15.1 signed it again, with any
  key. Build it again with `New*`.

A VC 1.1 JWT credential or presentation the SDK builds now states its build time as `iat`
(RFC 7519 §4.1.6), as `vc+jwt` and `vp+jwt` do, with or without `validFrom`; `nbf` still
carries `validFrom` (for a credential, VC Data Model 1.1 §6.3.1 maps `issuanceDate` to
`nbf`). v1.15.0 wrote `validFrom` into `iat` too, so the token stated as its issue time
a date that may lie on either side of when it was built, and wrote no `iat` without
`validFrom`. The SDK checks only the type of `iat`, so tokens already issued verify as
before. `iat` is in whole seconds, so building the same contents in another second gives
another payload, and another token (and, for a credential,
another `Hash()`) even with a deterministic signature such as the SDK's ES256K signer makes
(RFC 6979).

Building an SD-JWT with selective paths or decoys refuses a string or an object key that is
not UTF-8 with `jose.ErrInvalidArgument`; v1.15.0 signed it, with U+FFFD in place of the
bytes. Inside a Go type that `jose.EncodeJSON` does not look into, such as a struct or a
`map[string][]string`, it is still signed that way.

### Documents an earlier release signed

"The option" is `vc.WithLegacyDocuments()` on a credential, and `vp.WithLegacyDocuments()` on a
presentation and the credentials it carries. The table is for a document whose every `@context`
is bundled or answered by your loader, which is signed, a credential by its issuer, with a key
[not revoked since](#vcwithacceptkeyaccept--vpwithacceptkeyaccept),
and whose dates, status and audience pass. The option turns none of those checks off, but on a
document whose proofs are all hex ones the
[values they read may be unsigned](#legacy-documents-unsigned), and on a JSON-LD credential of any
suite the [status is not to be relied on](#legacy-documents-status). A row is for a document that
keeps the MUSTs of its data model, unless it names the one broken. A presentation with a hex or
an old `JsonWebSignature2020` proof is refused with the option too when the verifier passes
`vp.WithExpectedChallenge` or `vp.WithExpectedDomain` without
[`vp.WithAcceptUnsignedChallenge`](#vpwithacceptunsignedchallenge).

| Document | By default | With the option |
|---|---|---|
| JSON-LD credential whose every proof has a hex `proofValue` (v1.10.0 and earlier) | verifies, unless it holds a value from the lists below, or a term, a type or a relative `id` no context defines | verifies; a value from the first list, and such a term, type or `id`, is not signed |
| JSON-LD credential, `JsonWebSignature2020` (v1.8.0 to v1.15.1) | refused | verifies, but stays refused with a term, a type or a relative `id` no context defines: have it issued again. The values from the first list below and the proof options are not signed |
| JSON-LD credential, `EcdsaSecp256k1Signature2019` or multibase `ecdsa-rdfc-2019` (v1.11.0 to v1.15.1) | verifies, unless it holds a value from the lists below | verifies; a value from the first list is not signed |
| JSON-LD credential with a hex proof beside any other | verifies, unless it has a `JsonWebSignature2020` proof or holds a value from the lists below | verifies, but one with such a value can stay refused: have it issued again |
| `ecdsa-sd-2023` derived credential | verifies, unless it holds a value from the lists below, or one its [upgrade entry](#upgrading-from-pipratejson-gold) names, or its P-256 base signature has 65 bytes | refused where it is refused by default: when the only reason is that it reveals only its mandatory statements, derive it again from the base proof; have any other issued again |
| JSON-LD credential under the VC 1.1 context without `issuanceDate`, any suite | refused | verifies, by the row of its suite |
| JSON-LD credential to whose proof a member of `""`, such as `"challenge": ""`, was added after signing; not `created`, `expires`, `domain`, `previousProof` or a member the SDK does not know | refused, unless the proof is a hex or a `JwtProof2020` one | verifies, by the row of its suite; the member is not signed |
| JSON-LD, `vc+jwt` or `vc+sd-jwt` credential that breaks another MUST of its data model, such as an `id` that is no URL, a `credentialStatus` without an `id` under the 1.1 context, or a `credentialSchema` or `evidence` without a `type` | refused | verifies, by the row of its suite or format; a JSON-LD one with `"type": ""`, which v1.15.1 wrote for an empty `vc.Schema.Type`, stays refused: have it issued again |
| JSON-LD credential not in compacted form, or with a `type` that lacks `VerifiableCredential` | refused | verifies only when every proof is a hex one |
| VC 1.1 JWT, credential or presentation, under the 2.0 context | refused | verifies |
| VC 1.1 JWT under the 1.1 context | verifies when it has an `issuanceDate` or `nbf`, its `type` names `VerifiableCredential`, and its `credentialStatus`, if any, has an `id` | verifies |
| `vc+jwt`, `vc+sd-jwt` | verifies when its contexts define every term and type | verifies |
| SD-JWT with the credential in a `vc` claim (v1.8.0 to v1.12.1), alone or in a presentation | refused | refused: have it issued again as `vc+sd-jwt` |
| JSON presentation under the 2.0 context that embeds a JSON credential | refused | verifies when it and its credentials pass the rows above; what its proof leaves unsigned is under [`vp.WithLegacyDocuments()`](#vcwithlegacydocuments--vpwithlegacydocuments) |
| JSON presentation under the 1.1 context that embeds a JSON credential | verifies when it and its credentials pass the rows above | the same, with the option |
| JSON presentation that embeds no JSON credential | by the row of its own suite, read as for a credential | by the same row |
| JSON presentation that embeds a credential of v1.8.0 to v1.10.0 whose contexts do not define the type of its proof: `JsonWebSignature2020` is in neither the 1.1 nor the 2.0 context, `DataIntegrityProof` not in the 1.1 one | refused, as by v1.15.1 | refused, unless the presentation's own proof is a hex one: have the credential issued again |
| JSON presentation with a Data Integrity or hex proof that carries a JWT as a string | refused | refused: have the holder present the JWT again |
| JSON presentation with a `JwtProof2020` proof that carries a JWT as a string | verifies under the 1.1 context, refused under the 2.0 one | verifies |
| Status list with a `JsonWebSignature2020` proof (v1.8.0 to v1.15.1) | refused | refused: have the list made again and signed |
| Status list whose `encodedList` has no `u` prefix | refused | refused: pass `vc.WithLegacyStatusList()` |

The old forms do not sign these values, so anyone holding the document can change them. They are
the cases we know:

- an `@json` term that holds an array, null or a string. A string that itself holds a JSON
  object or array is signed, but it shares one signature with the object it holds;
- an `http` or `https` IRI, a `statusListCredential` or an `id` included, that the URL check of
  those releases rejects: one of 2,083 characters or more, or with a space, a malformed `%` or an
  invalid host such as `1.2.3` or `-a.example`. With the option, check that the URL of a
  status list is the one its issuer uses;
- on a hex proof, an IRI of another scheme with `//` that does not parse as a URL, such as
  `ipfs://x/a%zz` or `ftp://a b/x`. A `JsonWebSignature2020` credential with one stays refused;
- a value whose language tag is not well-formed.

On hex and `JsonWebSignature2020` proofs the signature also does not say whether a number outside
an `@json` term was a number or a string: `30` and `"30"` have one signature. A number alone does
not make a hex credential need the option, and the rewritten copy verifies without it too, so
check the type before you use such a value.

A document with one of these values needs the option as well, though its proof signs the value:

- a string with a control character;
- any other IRI that is not well-formed, such as `urn:ex:a|b` or `https://ex.com/{1}`;
- on `EcdsaSecp256k1Signature2019`, multibase `ecdsa-rdfc-2019` and `ecdsa-sd-2023`, an integer
  of 2^63 or more, or below -2^63, up to 10^21 either way, and a fractional number, or one of
  10^21 or more either way, that is itself the value of an `@json` term.

### The method that signs when none is pinned

**Breaking change** for a DID that publishes a `JsonWebKey`, lists one key twice, or whose latest
method cannot sign.
A pinned method, and a DID with one form per key and no `JsonWebKey`, sign as before.

- JOSE and COSE (`vc+jwt`, `vc+sd-jwt`, `vc+cose` and the `vp` ones) sign with the latest
  `JsonWebKey`, while JSON-LD and VC-JWT 1.1 pass over a `JsonWebKey` that repeats a key published
  in another form. The `kid`, `alg` and proof suite can change, and differ between formats. The
  rules are under [`vc.WithVerificationMethodKey`](#vcwithverificationmethodkeykey).
- A DID whose latest method cannot sign (an unsupported or unreadable key, or another DID as its
  controller) signs with the latest one that can, where signing failed.
- A key that one method reports lost is taken from another method only when nothing else is left.
- `verificationmethod.SelectLatestActiveVMForPurpose`, `SelectLatestActiveVMForKey`,
  `SelectVMForPurpose` with an empty kid and `ResolveVerificationMethodURLForKey` apply the
  preference of JSON-LD, so they can return another method for such a DID. A verifier that uses
  them for a token without a `kid` can read another key.
- A caller that signs JOSE or COSE itself uses the new
  `verificationmethod.SelectDefaultJOSESigningVM` or `ResolveJOSESigningVM`, or
  `jwt.ResolveJOSESigningKey`.

Before you publish a `JsonWebKey`, pin the method wherever the signer holds one key of several,
and when you replace a key, revoke every form of the old one.

### `JsonWebSignature2020` proofs sign their options

**Breaking change.** A `JsonWebSignature2020` proof now signs its own options beside the document,
with ES256 or PS256; v1.15.1 signed the document alone, with RS256 by default. An earlier release
does not verify a proof made now, and this one verifies an earlier proof only with
`WithLegacyDocuments`. An RSA key under 2048 bits is refused. See
[JsonWebSignature2020](#jsonwebsignature2020).

### Modules `digitalcredential`, `jose` and `did`

- **Breaking change.** Text that is not UTF-8 is refused with `jose.ErrInvalidArgument` by `Issue`,
  `IssueToken`, `Present`, `jws.Sign` (in the header; it signs the payload as given),
  `sdjwt.Conceal`, `sdjwt.NewKBJWT` and `jose.EncodeJSON`, which signed or wrote it before.
  Correct the data.
- **Breaking change.** A `sub` or an `aud` that RFC 7519 does not allow is refused by `Issue`, and
  by `Verify` as `MALFORMED`: a number, or a string with a colon that is no URI, such as the `aud`
  `x509_san_dns:client.example.org`. So is a `jti` that is not a string.
- A token whose `alg` is not allowed is `ALG_NOT_ALLOWED` before its issuer key is fetched.
- **Breaking change.** A key in a DID document whose `use`, `alg` or `key_ops` does not allow
  verifying is passed over, and a document that does not conform gives no key. The publisher of
  the document corrects it.
- `jwk.ToPublicKey` refuses a JWK with any private member, such as `p` or `k`, not only `d`.
- `typemeta` refuses to encode a type that extends itself, with `ErrCycle`.
- `did` changes only its dependencies.

### New module `didcore`

The W3C DID Core, DID Resolution v1.0 and Controlled Identifiers 1.0 rules, the DID document model,
the signing-key selection, the EC key codec and the key-identity rule moved into a new module,
`github.com/pilacorp/go-credential-sdk/didcore`, which the root module and `digitalcredential` both
read. Before, `digitalcredential`'s `didresolver` held half of the rules and
`credential/common/verification-method` the other half, and the root module imported
`digitalcredential` to reach the first.

**Nothing to do for the root module.** `credential/common/verification-method` keeps every name it
exported, with the same type, through re-exports; a program that compiles against v1.15.1
compiles against this release unchanged, including `vc.WithAcceptKey` with a
`didresolver.AcceptKeyFunc`. Every sentinel keeps its value and its text, so `errors.Is` and log
matching are unaffected.

The issuer-key adapter moved from `digitalcredential/didresolver` to
`digitalcredential/issuerkey/didresolver`; it keeps its exported names, so update the import path.
`didcore` also holds the HTTP(S) binding of DID Resolution §9.1: `didcore.NewHTTPResolver` is the
default `DIDResolver` of a resolver endpoint, returning a document as it came or a
`*didcore.ResolutionError` carrying the answer §9.1 gives its status. The SSRF-safe HTTP client
and the RFC 3986 check are `didcore/safehttp` and `didcore/uri`. `digitalcredential`'s
`issuerkey/didresolver` builds on `didcore.NewHTTPResolver` and keeps only the issuer-key adapter.

New code should import `didcore` directly: `didcore.DIDDocument`, `didcore.ResolverProvider`,
`didcore.ECPubFromVM`, `didcore.Config`, `didcore.AcceptKeyFunc` and the rest. The re-exporting paths stay
and are not deprecated in this release; only `digitalcredential/didresolver` moved to
`digitalcredential/issuerkey/didresolver`.

Three changes, each making existing godoc true:

- **Two keys are the same key when they are the same point**, whatever library read them. A
  `JwtProof2020` with no `kid` matches a key read through another secp256k1 library instead of
  skipping it. A proof that verified still verifies.
- **secp256k1 is recognised by all five curve parameters** (P, N, B, Gx, Gy), not by the `Curve`
  value alone. A curve sharing only some of secp256k1's parameters is refused; a bare
  `*elliptic.CurveParams` stating all five is read, and the key comes back on a real secp256k1
  curve.
- **A secp256k1 key read by this SDK comes back on decred's `Curve` value**, not go-ethereum's.
  Code that compares `pub.Curve == ethcrypto.S256()` by identity would take the other branch with
  no error; compare `pub.Curve.Params().N` instead, or use `didcore.SamePublicKey`.

### Audience (`aud`) is checked on every JWT and CWT

**Breaking change.** `vc` and `vp` `Verify`, and the status list check, now read `aud` on
every JWT and CWT they verify. `aud` is optional (RFC 7519 §4.1.3), but a verifier must
refuse a token whose `aud` does not name it. A presentation verifier that names itself
with `vp.WithExpectedDomain` asks for the binding RFC 8725 §3.9 describes, so it also
refuses a presentation with no `aud`, as Data Integrity 1.0 §4.4 does for `proof.domain`.
v1.15.0 did the same for a `vp+jwt` or VC 1.1 JWT presentation, but accepted any `aud`
when the verifier named no domain, and never read a `JwtProof2020` JWT's `aud`:
`vp.WithExpectedDomain` compared the unsigned `proof.domain`.

| Presentation (`vp+jwt`, `vp+sd-jwt`, VC 1.1 JWT, `vp+cose`, `JwtProof2020`) | no `vp.WithExpectedDomain` | `vp.WithExpectedDomain(id)` |
|---|---|---|
| no `aud` | accepted | `vp.ErrDomainMismatch` |
| `aud` lists `id` | `vp.ErrAudienceUnbound` | accepted |
| `aud` does not list `id` | `vp.ErrAudienceUnbound` | `vp.ErrDomainMismatch` |

A `vp+sd-jwt` that leaves a top-level digest undisclosed is first held, in every row, to
the withheld-claim rule below: when it lacks a claim that rule lists, it is refused with no
sentinel before `aud` is compared. With every top-level digest disclosed, the table applies
as written.

What clients change:

- **Verifiers of presentations** that name no domain and receive presentations carrying
  `aud` now get `vp.ErrAudienceUnbound` (v1.15.0 accepted them). They pass
  `vp.WithExpectedDomain(<this verifier's identity>)`, taken from their own request or
  configuration and never from the token's `aud`. A party that verifies a presentation
  addressed to another verifier, for example to store or forward it, passes that
  verifier's identity. Both refusals that come from `aud` also wrap `jwt.ErrAudience`
  from `jose/jwt`. A verifier that names no domain and receives presentations without `aud`
  changes nothing. Holders change nothing, `vp.WithDomain` writing `aud` (`proof.domain` on a
  Data Integrity presentation) as before, except one that checks the credentials it
  carries (`vp.WithVCValidation`) when one of them carries `aud`: it passes
  `vp.WithDomain` in the same call (see below), or, to leave the presentation unbound,
  `vp.WithVCValidation(vc.WithExpectedAudience(<the identity aud names>))`.
- A `JwtProof2020` presentation is now checked against its signed `aud`, not the unsigned
  `proof.domain`, by the table above.
- **Verifiers of credentials** that carry `aud` (`vc+jwt`, `vc+sd-jwt`, VC 1.1 JWT,
  `vc+cose`, a `JwtProof2020` proof) pass `vc.WithExpectedAudience(<this verifier's
  identity>)`. Without it such a credential is refused; with it, one whose `aud` does not
  list the value is. Both wrap `jwt.ErrAudience`. A credential without `aud` verifies as
  before; the SDK never adds `aud` to a credential it issues.
- Inside a presentation, `vp.WithExpectedDomain` is passed to every embedded credential
  as `vc.WithExpectedAudience`. A `vc.WithExpectedAudience` given in `vp.WithVCValidation`
  takes its place. A holder that passes `vp.WithVCValidation` and `vp.WithDomain` in
  the same build or signing call checks the credentials it carries for that domain the
  same way; a domain given in an earlier call is not read back, so a credential that
  carries `aud` is refused there.
- A status list credential whose `JwtProof2020` JWT carries `aud` is read only when the
  credential's verifier names itself with `vc.WithExpectedAudience` (or
  `vp.WithExpectedDomain`) and the `aud` lists it; otherwise it is refused, wrapping
  `credentialstatus.ErrStatusVerification` and `jwt.ErrAudience`. A caller of
  `credentialstatus` directly passes `credentialstatus.WithExpectedAudience`.
- A `vc+sd-jwt` or `vp+sd-jwt` that leaves a top-level digest undisclosed is refused by
  `Verify` when it lacks a claim the checks about to run read, since the digest may hide
  that claim (RFC 9901 §9.7): `exp`, `nbf` and `aud`, and under `WithCheckExpiration`
  each of `validFrom`, `validUntil`, `issuanceDate` and `expirationDate`. A `vp+sd-jwt` is also
  held to `holder` and `iss` when it has neither, and to `holder` under
  `vp.WithRequireHolderMatch`; §9.7 leaves it to the verifier which claims it needs and lists `iss`,
  and that the SDK also counts `holder` is its own rule. A `vc+sd-jwt`
  is also held to `credentialStatus` under `vc.WithCheckRevocation` and to
  `credentialSchema` under `vc.WithSchemaValidation`, and a `vp+sd-jwt` to
  `verifiableCredential` unless `vp.WithSkipVCValidation` is passed (on a parse, only
  under `vp.WithVCValidation`). An entry withheld inside a `verifiableCredential` that
  holds others is not refused: `Verify` checks the entries it sees. Nor is a withheld
  `relatedResource`: the digests in it are then not checked. Nor is a withheld `cnf`, unless
  `WithKBJWT` is passed. A `vp+sd-jwt` verified with
  `vp.WithExpectedDomain` is not held to `aud`: one that lacks `aud` and no other claim
  listed here gets `vp.ErrDomainMismatch` from the table above. The refusal has no sentinel yet. A
  credential or presentation the SDK builds never conceals a top-level claim.
- On `vc+cose` and `vp+cose`, `aud` (key 3) in the protected CWT Claims header is read
  (RFC 8392 §3.1.3) and held to the same rule. One that is neither a text string nor an
  array of text strings is refused when the message is parsed.
- An `aud` claim of another type, or an array holding a member that is not a string, is
  refused with `jose.ErrMalformed`; when matching `vp.WithExpectedDomain`, v1.15.0 skipped
  such members, so `["x", 1]` matched `x`.
- On `vp+cose`, `aud` may sit in the CWT Claims header, in the payload, or in both; each
  one present must list the verifier, and a verifier that names itself needs one of them.
  This combination rule is the SDK's own, not taken from a standard.
- `vp.WithRequireAudience` without `vp.WithExpectedDomain` now fails with
  `vp.ErrAudienceUnbound` on every presentation, before any DID is resolved or any
  signature checked, since it depends on the options alone. v1.15.0 returned it after the
  signature check, so a token that was also badly signed now fails with this error instead.
- `vp.WithExpectedChallenge("")` is now refused with `jose.ErrInvalidArgument`; v1.15.1 read it
  as no challenge given.
- `vp.WithExpectedDomain("")` is now refused with `jose.ErrInvalidArgument` and
  `vp.ErrAudienceUnbound` on every presentation, before any DID is resolved. v1.15.1 read it
  as the option left out and checked no domain. A verifier whose domain can be empty passes
  its identity, or leaves the option out when it means to name no verifier.
- `credential/common/jwt.JWTVerifier.VerifyJWT` checks the signature and the signer only,
  as before: it checks neither `aud` nor `exp` and `nbf`. A caller of it checks those
  claims itself. A presentation that names neither `holder` nor `iss` now passes with the key of
  the DID in its `kid`, so a caller that needs the signer named checks that too. It does not see the
  disclosures of a `vp+sd-jwt`, so one that conceals its `holder` passes as one without a holder;
  `vp` `Verify` refuses it.
- `vp.ErrAudienceUnbound` now reads `the presentation's audience cannot be checked: pass
  WithExpectedDomain with this verifier's identity` (it read `WithRequireAudience needs
  WithExpectedDomain`). Match it with `errors.Is`, not its text.

Data Integrity presentations are bound by `proof.domain`: the Verify Proof algorithm of Data
Integrity 1.0 checks the domain only when the verifier gives one, and then compares the two as
sets.
**Breaking change.** A `proof.domain` that lists another domain beside the one
`vp.WithExpectedDomain` names is now refused with `vp.ErrDomainMismatch`; v1.15.1 accepted it.
`vp.WithDomain` writes one domain, so only a presentation signed elsewhere is affected: its
holder signs one for this verifier alone.
For JWT and CWT presentations, the table above is the rule; `vp.WithRequireAudience`
turns leaving out `vp.WithExpectedDomain` into an error on every format.

### Read every member by exact key

Names are compared exactly, letter case included (RFC 7515 §10.13, RFC 7519 §7.3, JSON-LD 1.1
§1.7). So `Issuer`, `Holder`, `VerifiableCredential`, `Iss` and `Kid` are other names than
`issuer`, `holder`, `verifiableCredential`, `iss` and `kid`. `Verify` takes no signer, issuer,
holder, credential or key from them, and treats each as any other name in the same place. A
document that passes `Verify` can hold one:

- in a JOSE or COSE header, where it is ignored (RFC 7515 §4, VC-JOSE-COSE §3.3.3). One that
  `crit` lists is refused (RFC 7515 §4.1.11, RFC 9052 §3.1);
- at the root of the payload of a `vc+jwt`, `vc+sd-jwt`, `vp+jwt` or `vp+sd-jwt`, where it is
  ignored when no `@context` defines it (RFC 7519 §4, VC-JOSE-COSE §5.4);
- in the payload of a VC 1.1 JWT, where it is ignored: beside `vc` or `vp` it is a claim (RFC
  7519 §4), and inside them VC Data Model 1.1 has no rule against a name no `@context` defines;
- in a document whose `@context` defines it: `undefined-terms/v2` defines every name but one made
  of `@` and letters, such as `@Context`, and `credentials/v1` and `credentials/v2` define
  `VerifiableCredential`, as a type;
- in a VC Data Model 1.1 document with a `JwtProof2020`, when the JWT holds it as well;
- in a proof with a hex `proofValue`, or a `JwtProof2020`. Neither signs its other members, so
  whoever holds the document can add one;
- under [`WithLegacyDocuments()`](#vcwithlegacydocuments--vpwithlegacydocuments), where no
  `@context` defines it, in three more places: anywhere in a document whose every proof is a hex
  one, which [leaves the name unsigned](#legacy-documents-unsigned); in a `JsonWebSignature2020`
  proof, which signs none of its own members; and in a token, a COSE message or a document with a
  `JwtProof2020` whose JWT holds it as well, where the signature covers the name.

A reader that ignores case can take such a name for the real one. Go's `encoding/json` does: it
matches object keys to struct fields in any letter case and keeps the last match. A struct decoded
after `Verify` can then show an issuer or a holder that did not sign, or a credential that was
never verified. Read the issuer, the holder and every other member you use by exact key: from
`ExtractField`, or from a map decoded from `GetContents`. Do not rely on the order of the keys. In
the bytes as received, and in what `GetContents` returns for COSE, the sender chose it; for every
other format `GetContents` sorts the keys, and the exact name need not come last.

The exact name in another place does not name the signer either. In a VC 1.1 JWT, a top-level
`issuer` beside `vc`, or `holder` beside `vp`, is a private claim, not the issuer or holder, and
is left in place; so is `iss` in the payload of a COSE message, whose `iss` is in the CWT Claims
header. Only a presentation that has neither
`vp.holder` nor `iss` is refused when it carries a `holder` beside `vp`. did-jwt-vc
5.0.2 builds its decoded credential or presentation from a copy of the whole payload, so take
the issuer from `vc.issuer` and the holder from `vp.holder`, or when that is absent from the
`iss` beside the `vc` or `vp` object. `GetContents` and `ExtractField` read inside that object and
do not return this `iss`: decode it from the payload of the token you verified.

These name no signer either and are left in place, so do not read one from them. Where
`Verify` refuses a term that `@context` does not define, it still does:

- `iss`, `vc` and `vp` in a JSON document, or inside the `vc` or `vp` object of a 1.1 JWT, from
  where `GetContents` returns them at its root. With a `JwtProof2020` proof they are left in place
  too when the JWT has the same member in its `vc` or `vp` object; a body that differs from the JWT
  is refused;
- `proof` in a token or a COSE message: no proof there is checked;
- `iss` in the JOSE header of a presentation, a 1.1 JWT or a `JwtProof2020` JWT; `iss` and `kid`
  in the header of a KB-JWT, whose key is the one in `cnf`, or of the `jws` in a
  `JsonWebSignature2020` proof, whose key `verificationMethod` names; `iss` and `kid` as text
  labels in a COSE header, which the SDK reads by number;
- in an `EnvelopedVerifiableCredential` entry of a presentation, every member but `@context`,
  `type` and `id`. The presenter writes them; the credential and its issuer are in the token in
  `id`.

---

# Verifiable Credential (VC) Package

## Render methods

Experimental: this API follows the W3C VC Render Method Working Draft
WD-20261013 and changes when the draft does. Under a Data Integrity proof,
`Verify` refuses a `@context` that is neither bundled, nor answered by your
`vc.WithContextLoader`, nor approved with `vc.WithKnownContexts`. The proof does
not cover which context names a term, so a render-method term can stand under its
full IRI (see the context validation notes above): when you read the JSON
yourself, read such a term by its IRI.

Render methods are signed JSON-LD VC metadata. The SDK does not add a JSON-LD
context automatically; provide a context that defines the render-method terms.
In a VC 1.1 credential with a proof over the RDF, that context can only be
`undefined-terms/v2` or `examples/v2`: `Verify` refuses a `renderMethod` that
another context defines. Create methods with the common `vc.RenderMethod` model
and attach them before signing. When you issue one:

- Write every render method under `renderMethod`, and `renderProperty` and
  `template` in its entry, under those names.
- Give it an `id` for which no other object in the credential states a
  `renderProperty` or `template`, or none when it has a `template`.
- State the digest of a file to be fetched on the template or method itself, as
  a `digestMultibase` with SHA-256 in base64url multibase (`u…`; the draft allows
  no other there, and `z…` is refused), or in `relatedResource`.
- With `ecdsa-sd-2023`, make `/renderMethod` mandatory, and `/relatedResource`
  or any other object that has such a digest. In a `vc+sd-jwt`, make none of
  these selectively disclosable. A holder can leave out the rest: without
  `renderProperty` the template gets the whole credential, and without a digest
  any file is accepted.

`Verify` runs the context validation of VC Data Integrity 1.0 §4.6 for a Data
Integrity proof: `@context` names only contexts that are bundled or that the
loader of `vc.WithContextLoader` answers, or equals a value passed to
`vc.WithKnownContexts`, in the proof too, and no node of the body contains `@context`
outside a `@json` value.
Then read the methods with
`vc.ParseRenderMethods`, which takes plain data and so needs `vc.WithContextLoader` again when
the credential names a context the SDK does not bundle.
`RenderSummary` resolves JSON Pointers,
`WrapHTMLTemplate` returns a `SrcDoc` that the host must load in an iframe with
`sandbox="allow-scripts"`, never `allow-same-origin`, on a page whose CSP
includes `frame-src 'none'` (WD-20261013 §2.2.2.2),
and `ResolveStatic` returns the static bytes. All three accept
`vc.RenderOptions` for template retrieval. External templates require an
injected `Fetcher`.

A fetched template or render method is held to every `digestSRI` and
`digestMultibase` the credential states for its URL, the fragment left out. VC
Data Model 2.0 §5.3 requires that for those in `relatedResource`. That the
digests in any other object count, a carried credential included, and those of
a VC 1.1 credential or one without an embedded proof, are rules of the SDK:
otherwise whoever serves the URL could answer with another file than the one the
issuer stated a digest of. What a proof of the credential states does not count.

All must match; this too is the SDK's rule. `digestSRI` takes only SHA-256,
SHA-384 and SHA-512. A `digestMultibase` of an algorithm the SDK does not
compute is passed over when another digest matches. The error wraps
`vc.ErrRelatedResourceMismatch`, except for the `digestMultibase` of the
template or method itself, which must be SHA-256 in base64url multibase and is
compared first. Render the value `ParseRenderMethods` returned: of these digests
its JSON has only the `digestMultibase` of the method and of its template. Of the
digests that a fetched render method states itself, only a `digestMultibase` is
compared.

A template for which the credential states no digest is accepted. Referenced templates
are then validated with the same rules as embedded ones; when a fetched
reference omits `mediaType`, the suite's default media type is assumed. A
`data:` URL in `template.id` carries its own media type, read with the steps
of the Fetch `data:` URL processor: `text/plain;charset=US-ASCII` when it names
none. Unlike Fetch, a malformed media type parameter is an error.
`ParseRenderMethods` skips render method types and suites the SDK does not
support, and returns an error for an entry without a `type`, or a
`SuiteRenderMethod` without a string `renderSuite`; member names are
case-sensitive. It checks the format of each entry; template content is checked
when a method is rendered, and by `Validate` before signing. Each renderer
accepts only its own suite.

Under an embedded proof other than `JwtProof2020`, which signs members by name,
`ParseRenderMethods` returns an error that wraps `vc.ErrNotCompactedForm`, and
no methods, when the credential states for one the SDK renders a
`renderProperty` or `template` that its entry does not have under that name: in
the entry under another name, or in another object with its `id`, a named graph
excepted. A render method under another name for `renderMethod` is refused in
the same way. This is a rule of the SDK: such a proof covers the values, not the
object or the name they are written under. An entry with neither `template` nor
`id` under those names is skipped, not refused. Other members, such as the
`mediaType` of a template, are read from the entry only.

In a credential that embeds a proof, both checks know `renderProperty`,
`template`, `digestSRI` and `digestMultibase` by the last part of their IRI, in
any vocabulary, and `renderMethod` too in a VC 1.1 credential, whose context
does not define it. One with another ending is not compared, nor do these checks
look inside an `@json` value, so check these IRIs in a context you approve. The
entry itself is read by name: approve only contexts that agree on the IRI of
`renderProperty` and of `template`. Without an embedded proof only the digests
are checked, by the last part of their name in the JSON.

A member of your own vocabulary with such an ending can be taken for the SDK's.
Under an embedded proof other than `JwtProof2020`, a `renderProperty` or
`template` of your own in a `renderMethod` entry is accepted only when the entry
has the SDK's member by name, and not when it has all the values of that member
and more; in another object, only when that object does not have the `id` of a
render method. Under such a proof, a `renderMethod` of your own at the root is
accepted in a VC 2.0 credential, not in a VC 1.1 one. Give a member that is
refused another ending.

A referenced template or render method is a network request to an address the
issuer chose, so the issuer can see when and from where a credential is shown.
`HTTPFetcher` does not check that address and follows redirects, so it can
reach internal hosts; for credentials from issuers you do not trust, pass a
`Fetcher` that limits schemes and hosts, and refuses an empty
`DigestMultibase` if the template must be covered by the signature. That also
refuses a template whose digest is a `digestSRI` or stands elsewhere.

`renderProperty` holds JSON Pointers (RFC 6901). When it is absent the whole
credential is passed to the template; `[]` passes nothing; `[""]` is the pointer
to the whole document and passes everything.

A proof over the RDF, such as `ecdsa-rdfc-2019`, covers `[]`, and the order of
an array, only when the `@context` defines the term as a list or as JSON. To
limit what a template gets under such a proof, sign a pointer to a member that
is no claim, such as `["/type"]`, instead of `[]`. Do not select by index, here
or in a summary template: `/credentialSubject/0/name` can name another subject
than you meant. Point to the whole array, or give the value a member of its own.
A pointer to an object with an `id` can give the template anything the
credential states of that `id`, in any object, since such a proof does not cover
in which one it stands: to limit it, point to a single plain value. A pointer
reads a member by its name (see the context validation notes above).

`RenderMethod.ID` is an optional reference to a complete remote render method.
Rendering uses `Template`, even when `ID` is present. To render from `ID`, call
`RenderMethod.Dereference` with the caller's `Fetcher`, then render the returned
method. The fetched method must have the same `Type` and `RenderSuite`, and the
same `RenderProperty` when the credential sets one, so a fetched method cannot
widen the claims the issuer chose to show. An entry with `ID` but no `Template`
is retained by `ParseRenderMethods` for this purpose.

```go
summary := vc.RenderMethod{
	Type: "SuiteRenderMethod", RenderSuite: "summary",
	Template: &vc.Template{Embedded: &vc.EmbeddedTemplate{
		MediaType: "application/json",
		Bytes: []byte(`{"name":"Degree","description":"Summary","fields":[{"label":"Name","value":"/credentialSubject/name"}]}`),
	}},
}
```

## <a name="vc-features"></a>Features

- Create W3C Verifiable Credentials in both JSON and JWT formats
- **SD-JWT** (RFC 9901): issue and parse credentials with selective disclosure; Holder can reveal only chosen claims to Verifiers
- **COSE** (`vc+cose`, RFC 9052 COSE_Sign1): issue and parse VC 2.0 credentials secured with COSE
- Add ECDSA cryptographic proofs via pluggable signer providers (Vault/HSM/local)
- Support for credential status (revocation/suspension)
- Serialize credentials to their native format (JSON object, JWT string, or COSE_Sign1 bytes)
- Parse and verify credentials with DID resolution
- Custom field support in credential subjects
- Flexible options for validation and verification

## <a name="vc-usage"></a>Usage

### Prerequisites for Creating a VC

To create a Verifiable Credential, you need:

1. **Issuer Private Key**: Generate securely using `crypto/ecdsa` package, then convert to hex format
2. **Verification Method**: DID identifier with key fragment (e.g., `"did:nda:testnet:0x8b3b1dee8e00cb95f8b2a1d1a9a7cb8fe7d490ce#key-1"`)
3. **DID Resolution Endpoint**: Initialize the VC package with a DID resolver URL

### Creating a Verifiable Credential

1. Initialize the VC package with a DID resolver endpoint
2. Define credential contents using `vc.CredentialContents`
3. Create the credential using `vc.NewJSONCredential()`, or `vc.NewJOSECredential()` for a
   compact `vc+jwt`. `vc.NewJWTCredential()` issues VC 1.1 JWTs: its contents name the VC
   1.1 context
4. Add a cryptographic proof using `AddProofByProvider()` with a signer provider
5. Serialize and verify the credential

### Terms of Use

`CredentialContents.TermsOfUse` maps to the W3C `termsOfUse` property, which lets an
issuer state the conditions under which a credential may be used. `Type` is required,
`ID` is optional:

```go
vcc := vc.CredentialContents{
	// ... other contents ...
	TermsOfUse: []vc.TermsOfUse{
		{Type: "PresentationRequiredPolicy"},
		{ID: "https://example.com/policies/credential/4", Type: "IssuerPolicy"},
	},
}
```

Produces:

```json
"termsOfUse": [
  { "type": "PresentationRequiredPolicy" },
  {
    "id": "https://example.com/policies/credential/4",
    "type": "IssuerPolicy"
  }
]
```

Unlike `credentialStatus` and `credentialSchema`, a single entry is **not** collapsed into
a bare object — `termsOfUse` always serializes as an array. An entry with an empty `Type`
is rejected with an error. The property is omitted entirely when the slice is empty.

The spec does not define any concrete terms-of-use types; `IssuerPolicy` and `HolderPolicy`
are illustrative.

#### Declaring your policy type

Your policy type **must** be declared in `@context`: by a context you publish that defines
it, returned by the loader of `WithContextLoader`, by an absolute IRI as the type, or, when no
context defines it, by ending `@context` with
`https://www.w3.org/ns/credentials/undefined-terms/v2` (VCDM 2.0 §5.2). The base context
`https://www.w3.org/ns/credentials/v2` defines the `termsOfUse` *property*, but it defines
no policy types and carries **no `@vocab`**, so an undeclared type has nothing to resolve
against. Do not add an inline `@vocab` of your own: §5.2 says a document SHOULD NOT use
`@vocab` in production.

```
// @context: ["https://www.w3.org/ns/credentials/v2"]
// signing refuses the type, and so does verifying a legacy hex proof

// @context: ["https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2"]
_:c14n1 <...#type> <https://www.w3.org/ns/credentials/undefined-term#PresentationRequiredPolicy> .
```

This is **mandatory** for the `ecdsa-rdfc-2019` and `ecdsa-sd-2023` proof suites, which sign
over canonicalized RDF. An undeclared type is a relative IRI, which has no RDF form: signing
refuses it, and so does verifying a legacy hex proof.
Credentials signed by SDK releases before the `pilacorp/json-gold` fork kept such a type as
a relative IRI in the signed bytes; their legacy hex proofs and `Hash()` no longer match, and
`vc.LegacyHash` returns the old hash.
`vc+jwt`, `vc+sd-jwt` and `vc+cose` refuse such a type too, when building and when verifying.
Only a VC 1.1 JWT takes it.

#### Selective disclosure and `mandatoryPointers`

Under `ecdsa-sd-2023` a holder can leave out every member that is not in the mandatory paths
given to `AddProofByProvider`, and the SDK adds nothing to that list on your behalf. The
verifier sees a correctly signed credential, with no sign that a member was removed: without
`credentialStatus` there is no status to check, without `validUntil` the credential does not
expire, and without `termsOfUse` there was never a condition. So list each of these the
credential has:

- `/validFrom` and `/validUntil` (`/issuanceDate` and `/expirationDate` under VC 1.1);
- `/credentialStatus`, `/credentialSchema` and `/termsOfUse`;
- `/relatedResource` and `/renderMethod`.

A path to a member the credential does not have fails the signing, and so does an empty path
(`""`). To make the whole credential mandatory, list each of its top-level members.

### Parsing a Verifiable Credential

1. Use `vc.ParseCredential()` to parse both JSON and JWT credentials
2. Use `vc.ParseCredentialWithValidation()` with `vc.WithSchemaLoader(load)` for automatic validation and verification
3. Access credential data using the `Credential` interface methods

### Extracting Fields from a Credential

Use `ExtractField(path string)` to extract any field from a credential using dot-notation path:

```go
// Parse a credential (works for JSON, JWT, or SD-JWT)
cred, err := vc.ParseCredential(credentialBytes)

// Extract nested fields using dot notation
name := cred.ExtractField("credentialSubject.name")
city := cred.ExtractField("credentialSubject.address.city")

// Returns nil if field doesn't exist
email := cred.ExtractField("credentialSubject.email")
if email != nil {
    fmt.Println("Email:", email)
}
```

**Supported paths:**
- `"credentialSubject.name"` - nested object fields
- `"credentialSubject.address.city"` - deeply nested fields
- Returns `nil` for array indices (e.g., `"credentialSubject.emails[0]"` is not supported)

### Adding Proofs/Signatures

The SDK signs via a single pluggable signer provider — anything that can sign a
digest (local key, Vault, HSM, KMS):

```go
type SignerProvider interface {
    Sign(digest []byte) ([]byte, error)
}
```

The cryptosuite is chosen from the **key type of the bound verification method**
(read from the resolved DID document at signing time), together with the
credential type:

| Credential / method | VM key type | Proof suite |
|---|---|---|
| `JSONCredential` / `JSONPresentation` | P-256 | `DataIntegrityProof` / `ecdsa-rdfc-2019` |
| `JSONCredential` / `JSONPresentation` | secp256k1 | `EcdsaSecp256k1Signature2019` (detached JWS — see below) |
| `ECDSASDCredential` | P-256 | `ecdsa-sd-2023` (selective disclosure) |
| `JWTCredential` / `JWTPresentation` | secp256k1 | `ES256K` (JWT) |
| `JWTCredential` / `JWTPresentation` | P-256 | `ES256` (JWT) |

Any other combination is rejected at signing time (`unsupported key kind ...`).
The caller never names the suite: there is no option for it, because the key
already decides which suites apply.

**secp256k1 signs under `EcdsaSecp256k1Signature2019`.**
[`vc-di-ecdsa`](https://www.w3.org/TR/vc-di-ecdsa/) defines its cryptosuites for
P-256 and P-384 only — it says of the third curve that it "is not used by this
specification" — so a secp256k1 key has no Data Integrity cryptosuite. What it
does have is the suite the CCG published for it,
[`EcdsaSecp256k1Signature2019`](https://w3c-ccg.github.io/lds-ecdsa-secp256k1-2019/):
URDNA2015 canonicalization, SHA-256 digests, `ES256K`, and the signature in a
detached JWS in `jws` rather than in `proofValue`.

The suite names itself in `type`, so the proof carries no `cryptosuite`
property. Data Integrity allows this: `cryptosuite` is required only when
`type` is `DataIntegrityProof`.

The suite needs its terms defined, and `credentials/v2` defines Data Integrity
only. So the SDK appends `https://w3id.org/security/suites/secp256k1-2019/v1`,
the narrow context for this suite alone, after the base context. The document
keeps every 2.0 property it had, `BitstringStatusListEntry` included. Nothing
is appended to a document that already defines the suite, such as one built on
the VC 1.1 base context elsewhere: those terms are `@protected`, and a second
definition is a redefinition error rather than a no-op. This SDK itself issues
VC 2.0 documents only.

The suite is a CCG report, not a W3C Recommendation, and it says of itself that
it "is not fit for production deployment". Outside this deployment, expect
verifiers to reject a secp256k1 embedded proof whichever suite it names — P-256
with `ecdsa-rdfc-2019` is the interoperable path.

P-384 is **not supported yet**: the ECDSA cryptosuites spec also defines a P-384
profile (SHA-384, 96-byte signature), and the key-material helpers already parse
P-384 JWKs and Multikeys, but signing and verification are wired for P-256
(SHA-256, 64-byte signature) only — a P-384 verification method is reported as
an unrecognized key type. `JsonWebSignature2020` is signed only through the
low-level `jsonmap` layer (see below).

Built-in providers: `NewDefaultProvider(hex)` (secp256k1);
`NewP256Provider` / `NewP256ProviderFromHex` / `NewP256Func` (P-256);
`NewRSAProvider(key, alg...)` / `NewRSAFunc(fn, alg)` (RSA, verification-side
helpers and low-level `jsonmap` use only).

> **A resolver is required when signing a JSON VC/VP**, even when the VM is
> pinned — the SDK reads the VM key type from the DID document to pick the
> cryptosuite. Pass `vc.WithResolver(...)` (a default HTTP resolver is used
> otherwise).

```go
prov, err := signer.NewP256ProviderFromHex(p256PrivateKeyHex) // P-256, local/dev
if err != nil { /* handle */ }
// Or keep the key in an HSM/KMS: signFn receives the 32-byte digest and must
// return the 64-byte r||s signature.
// prov, err = signer.NewP256Func(func(digest []byte) ([]byte, error) { return kms.SignP256(digest) })

cred, _ := vc.ParseJSONCredential(rawJSON)
err = cred.AddProofByProvider(prov, vc.WithResolver(resolver)) // → ecdsa-rdfc-2019
```

##### `ecdsa-rdfc-2019` proof format

The suite follows [Data Integrity ECDSA Cryptosuites v1.0 § 3.2](https://www.w3.org/TR/vc-di-ecdsa/#ecdsa-rdfc-2019),
**P-256 profile only** (SHA-256, 64-byte `r||s`); the P-384 profile is not
supported yet.
The signature is computed over `proofConfigHash || transformedDocumentHash`
(§ 3.2.4), so the proof options — `created`, `proofPurpose`,
`verificationMethod`, `type` and `cryptosuite` — are covered by the signature
alongside the credential body, and the canonicalization preserves JSON number
types (`"age": 30` and `"age": "30"` no longer produce the same digest).

No proof over JSON-LD statements signs the `@direction` of a text: the conversion to RDF
leaves it out, and VC Data Model 2.0 §11.1 lets an issuer write it. A holder can add, change
or remove it and the document still verifies, so use it for display only. The same holds for
a member whose value is `null` or an empty array, which says nothing.

`proofValue` is **multibase base58btc** (§ 3.2.1 step 6), i.e. a string starting
with `z`:

```json
"proof": {
  "type": "DataIntegrityProof",
  "cryptosuite": "ecdsa-rdfc-2019",
  "created": "2026-01-01T00:00:00Z",
  "verificationMethod": "did:example:issuer#key-1",
  "proofPurpose": "assertionMethod",
  "proofValue": "z3PLC7..."
}
```

Signing also appends `https://w3id.org/security/data-integrity/v2` to `@context`
when the document does not already define the Data Integrity terms (VC 1.1
documents carrying only the 2018 credentials context). A context adds no RDF
triples, so this does not change the statements being signed.

> **Migration.** Credentials issued before this change carry a bare hex
> `proofValue`. Verification picks the format from the first character — `z`
> selects the new path, anything else the previous one, and the two cannot
> collide because the hex alphabet has no `z` — so already-issued credentials keep
> verifying with no re-issuance, **except** one that holds something its signature does
> not cover, such as an undefined term or a relative `id`
> (see [Behaviour changes since v1.15.0](#behaviour-changes-since-v1150)). There is no option to
> issue in the old format. Because an older SDK will reject the new format,
> **upgrade every verifying component before any issuing component.**

#### JsonWebSignature2020

`JSONCredential` / `JSONPresentation` **verify** `JsonWebSignature2020` proofs
(W3C CCG, CG-FINAL 2022-07-21): a detached JWS (`b64:false`, RFC 7797) over the
Linked Data Proofs input, SHA-256 of the canonical proof options followed by
SHA-256 of the canonical document, so `proofPurpose`, `created`, `challenge`
and `domain` are signed. The algorithm is ES256 or PS256, the two of the
suite's table this SDK implements; RS256/384/512 and PS384/512 are refused. The
signer DID must expose a `JsonWebKey2020` verification method with a P-256 or
RSA (2048 bits or more) `publicKeyJwk` that carries no private member (`d`,
`p`, `k` or another of the IANA private class, CID 1.0 §2.2.3).

> **Breaking change.** Before this, the SDK signed only the document hash, and
> defaulted to RS256. A `JsonWebSignature2020` proof made by an older SDK does
> not verify now by default, and one made now does not verify on an older SDK.
> Re-issue such proofs with ES256 or PS256. A PS256 signature whose salt is not
> 32 bytes (RFC 7518 §3.5) is refused. Until then `vc.WithLegacyDocuments`
> verifies a proof SDK v1.8.0 to v1.15.1 made, but not one on a status list, over
> the payload those releases signed; the key rules above and the `@context` check still apply (see
> [`vc.WithLegacyDocuments()`](#vcwithlegacydocuments--vpwithlegacydocuments)).

The public signing API does **not** issue them: `AddProofByProvider` on a JSON
credential/presentation binds to a P-256 or secp256k1 VM and returns
`unsupported key kind RSA for JSON-LD signing` for an RSA signer. If you need to
produce a JWS proof (e.g. test fixtures for interop), go through the low-level
`jsonmap` layer directly:

```go
var m jsonmap.JSONMap
_ = json.Unmarshal(rawJSON, &m)
rsaProvider, _ := signer.NewRSAProvider(rsaPrivateKey) // PS256; refuses another alg or a key under 2048 bits
err := m.AddJWSProof(rsaProvider, "did:example:issuer#key-2", "assertionMethod")
signed, _ := json.Marshal(m)
cred, _ := vc.ParseJSONCredential(signed) // verifies like any other proof
```

> **Pin the VM on mixed-key DIDs.** The suite comes from the bound VM's key type,
> NOT from the provider. If the issuer DID holds keys of different types (e.g. a
> secp256k1 key and a P-256 key, which select different JSON-LD suites), pin the
> right one
> with `vc.WithVerificationMethodKey("key-2")`; otherwise the SDK picks one
> (see [`vc.WithVerificationMethodKey`](#vcwithverificationmethodkeykey)) and a mismatched
> signer is rejected at signing time.

For selective disclosure of a JSON-LD credential (issuer → holder → verifier), see
[ecdsa-sd-2023](#ecdsa-sd-2023).

#### Multiple proofs (proof set)

Calling `AddProofByProvider` more than once appends to a **proof set** — the
credential keeps every proof instead of replacing it. Each proof is independent
(it signs the unsecured document), so a credential can carry several
`ecdsa-rdfc-2019` proofs under different P-256 verification methods:

```go
cred, _ := vc.ParseJSONCredential(rawJSON)
cred.AddProofByProvider(p256SignerA, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver)) // ecdsa-rdfc-2019
cred.AddProofByProvider(p256SignerB, vc.WithVerificationMethodKey("key-2"), vc.WithResolver(resolver)) // ecdsa-rdfc-2019
```

A proof set may also mix in a `JsonWebSignature2020` proof produced through
`jsonmap.AddJWSProof` (see above); `Verify` handles each proof by its own type.

On `Verify`, **every** proof must pass (AND), each checked against the DID
document resolved from its own `verificationMethod`. A derived `ecdsa-sd-2023`
document carries only its derived proof (VC DI ECDSA v1.0 §3.6.6 step 4), and
`AddECDSASDBaseProof` refuses a document that already has a proof. A proof
added after derivation, over the revealed document, forms a proof set with the
derived proof (Data Integrity 1.0 §4.3); `Verify` checks every member (§4.5).

A proof set has no size limit by default. A verifier that serves untrusted
callers bounds it with `vc.WithMaxProofs` / `vp.WithMaxProofs` (below).

### Available Options

The VC package provides several options to customize behavior:

#### **vc.WithSchemaValidation()**

Validates the credential against the JSON Schemas its `credentialSchema` names, at creation, parsing
and `Verify`. In a `vc+jwt`, `vc+sd-jwt` or `vc+cose` credential an entry of a type other than
`JsonSchema` and `JsonSchemaValidator2018` is skipped, as VC-JOSE-COSE §5.4 requires, so one whose
every entry has such a type passes. In every other form an entry is validated as a JSON Schema
whatever its type: to accept a JSON-LD or VC 1.1 JWT credential with another kind of schema, such as
`JsonSchemaCredential`, leave the option out and check every entry of its `credentialSchema`
yourself. An entry with no type,
an empty one (which v1.15.1 and earlier wrote when `vc.Schema.Type` was empty; every builder now
refuses it) or one that is not a string or array of strings is validated in every form.

For a JSON-LD credential, a schema lists in `required` every claim it constrains. A rule such as
`minimum` holds only for a member that is there by its name, and the proof does not fix the name of a
claim no bundled context defines.

It needs `vc.WithSchemaLoader`: the credential names the schema, so the SDK does not fetch it, and
refuses the credential with `vc.ErrNoSchemaLoader` when there is no loader. At `Verify` the loader is
asked once the proof holds. It is asked for the schemas named by `$ref` and `$schema` too; the drafts
published at json-schema.org are built in, and asked for only when a `credentialSchema.id` names one:
the credential is then held to the built-in copy, whatever the loader returned. Return the same
document for every fragment of a URL: the first one returned is used for all of them.
A schema whose digest the credential states in
`relatedResource` is checked against it at `Verify`.

Return only schemas you trust, and compare the id whole: its fragment selects a subschema. The SDK
does not limit how long a schema takes to evaluate, and one of a few hundred bytes can take longer
than you will wait. Nor should you accept one that refers to itself more than once for the same
member, as from two branches of `anyOf`, from `if` and `then`, from `properties` and
`patternProperties`, or by a `$ref` beside them: time and memory then at least double with each level
the sender nests, up to 64. Limit the size of the credential too: under `uniqueItems` the sender can
make an array cost the square of its length (40,000 items in 1.2 MB: several seconds).

A credential that does not conform is refused with `vc.ErrSchemaMismatch`; any other error means that
it could not be judged. A reference without end counts as a branch that failed under `not` or `if`,
and in `anyOf`, `oneOf` or `contains` when what else matches is enough.
Know these limits:

- `format` is checked under every draft. JSON Schema 2020-12 (Validation §7.2.1) leaves that off
  unless it is turned on; the SDK turns it on, because VC JSON Schema §4.2.2 shows a malformed
  `email` as a failure. `idn-email`, `idn-hostname` and names it does not know are not checked.
- `pattern` is a Go regular expression: a schema that uses lookahead or a backreference is refused.
- Numbers are compared as IEEE 754 doubles (RFC 8259 §6): beyond 2^53, two integers next to each
  other can count as equal. Write a long id as a string.
- A schema without `$schema` is read as draft-07, which ignores the keywords of later drafts. VC JSON
  Schema §4 says such a schema MUST NOT be processed; refuse it in your loader to follow that.

```go
schemas := map[string][]byte{"https://issuer.example/schemas/person.json": personSchema}
loadSchema := func(url string) ([]byte, error) {
	if schema, ok := schemas[url]; ok {
		return schema, nil
	}
	return nil, fmt.Errorf("schema %q is not one we accept", url)
}
err := credential.Verify(vc.WithSchemaValidation(), vc.WithSchemaLoader(loadSchema))
```

```go
// Create credential with schema validation
credential, err := vc.NewJSONCredential(contents, vc.WithSchemaValidation(), vc.WithSchemaLoader(loadSchema))

// Parse credential with schema validation
credential, err := vc.ParseCredential(data, vc.WithSchemaValidation(), vc.WithSchemaLoader(loadSchema))
```

#### **vc.WithVerifyProof()**

Enables proof verification during credential parsing.

```go
// Parse credential with proof verification
credential, err := vc.ParseCredential(data, vc.WithVerifyProof())

// Parse credential with both validation and verification
credential, err := vc.ParseCredential(data, vc.WithSchemaValidation(), vc.WithSchemaLoader(loadSchema), vc.WithVerifyProof())
```

**Who signed.** On a VC 1.1 JWT, `vc+jwt`, `vc+sd-jwt`, `vc+cose` and a `JwtProof2020` proof,
the key is looked up in the DID document of `issuer` (`holder` on a presentation), so the
signer is that party. A VC 1.1 JWT without `vc.issuer`, and a presentation token or COSE message
without `holder`, is signed by the DID in its `iss`. In a `vp+jwt` or `vp+sd-jwt` that is the `iss`
at the root of the payload, which `GetContents` returns. In a 1.1 JWT it is the `iss` beside `vc`
or `vp`, and in a `vp+cose` the one in the CWT Claims header; no accessor returns these two. An
`iss` in the payload of a `vp+cose`, or inside `vp`, is not the signer, though `ExtractField`
returns it. A presentation token, COSE message or `JwtProof2020` with
neither `holder` nor that `iss` is signed by the DID of the `kid` in its signed header, which must
be a full DID URL; no accessor returns it. So when you need to know who signed one of these, refuse
it when its `holder` is empty. For a JSON presentation with another proof that is not enough: also
pass `vp.WithRequireHolderMatch()`. An `iss` in a JSON presentation names no signer either, with
or without `holder`. Every other proof on a JSON document is checked with the key its own
`verificationMethod` names. `Verify` then requires one of the proofs on a credential to be by
its `issuer`, and refuses with `vc.ErrSignerNotIssuer` when none is; proofs of other DIDs may
stand beside it, and each must verify. With `vc.WithProofVerificationMethod` the selected
proof is the one compared. `vc.WithIssuerMatchNotRequired()` turns the comparison off: anyone
with a DID can then sign a credential that names any issuer, so compare the signers with
those you accept for that issuer. On a JSON credential a signer is the DID before the `#` in the
`verificationMethod` of a proof. `Verify` checked every proof in `proof`, one object or an
array, so each has a signer; with `vc.WithProofVerificationMethod` it checked only the
selected one, and any other may be forged. A `JwtProof2020` proof is always by the issuer, and its
`verificationMethod` may be absent or name no DID (`#key-1`). A JSON presentation
without a `JwtProof2020` proof is not compared with its `holder` unless you pass
[`vp.WithRequireHolderMatch()`](#vpwithrequireholdermatch).

On a JSON-LD `AddCustomProof` it also checks **the proof being attached**, before attaching it: the DID in `proof.verificationMethod` is resolved and the signature checked against that key, so a proof signed over the wrong digest or by the wrong key fails where it is added rather than at whoever receives the credential. A proof at or past its `expires` is refused there too. A `created` without a time zone passes, as it does at `Verify`; VC Data Integrity 1.0 §2.1 requires the zone of whoever writes the proof. The DID is not compared with `issuer`, since a proof of another party may be added.

```go
// External signing: sign, then attach with the proof checked
docHash, _ := credential.GetSigningInput()
proofHash, _ := credential.CreateProofSigning(docHash, proof) // SHA-256 digest to sign
sig := sign(proofHash)                                        // raw 64-byte r||s, P-256
proof.ProofValue = verificationmethod.EncodeMultibaseKey(sig) // "z..." base58btc

err := credential.AddCustomProof(proof, vc.WithVerifyProof(), vc.WithResolver(resolver))
// refused -> the credential is unchanged, no proof attached
```

Import: `verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"`. `proofValue` must be the multibase `z…` string, not the raw signature: a raw or hex value is refused by the prefix check before the signature is ever looked at.

Costs one DID resolution and one canonicalization, and only when you pass the option — without it the proof is attached unchecked, as before. Only `ecdsa-rdfc-2019` can be checked this way (the suite the external signing flow produces); with the option set, another suite is refused rather than checked against bytes nobody signed — attach it without the option and call `Verify()`. The signing calls that make their own signature (`AddProof`, `AddProofByProvider`) already check it against the verification method, so the option changes nothing there.

#### **vc.WithLegacyDocuments()** / **vp.WithLegacyDocuments()**

`Verify` refuses a document that does not conform to its data model, with
`vc.ErrNonConformingDocument` (see [Behaviour changes](#behaviour-changes-since-v1150)).
This option skips the conformance check; on a legacy hex credential it also changes the three
checks listed below, on other credentials it adds the second proof check described after them,
on a VC 1.1 JWT it accepts a `type` without `VerifiableCredential`, and it does not check the
digests a credential states in `relatedResource`: a context, a schema or a status list that
differs from its digest is accepted. Those a status list states for its own contexts are still
checked, and so is everything else this release checks. It is for a verifier whose issuers have
not yet moved, for example to credentials issued as a VC 1.1 JWT under the 2.0 context.
[Documents an earlier release signed](#documents-an-earlier-release-signed) lists which
documents need it and which values no old proof signs.

For a JSON-LD credential whose every proof is a `DataIntegrityProof` with cryptosuite
`ecdsa-rdfc-2019` and the hex `proofValue` of SDK v1.10.0 and earlier,
`vc.WithLegacyDocuments` (directly, through `vp.WithLegacyDocuments` or through
`vp.WithVCValidation`) also verifies what v1.14.0 verified:

- `Verify` accepts a `type` without `VerifiableCredential`, though not a missing or empty one,
  nor one whose JSON names `VerifiablePresentation`;
- a proof that does not verify over the standard canonical form is checked once more against
  the form v1.15.1 and earlier hashed, which drops a term, a type or a relative `id` no context
  defines instead of refusing it;
- the JSON is not held to its compacted form (`ErrNotCompactedForm`): a member the signed form
  does not hold, such as `issuer` or `validUntil` under a `type` without
  `VerifiableCredential`, a member named `_:…`, or `validUntil` or `credentialStatus` moved
  into another node, passes as in v1.14.0.

Parsing alone, and computing `Hash()` or `LegacyHash`, needs no option.

<a name="legacy-documents-unsigned"></a>The signature does not cover what that form drops, so
anyone holding the credential can add or change it and `Verify` still passes: with the option,
read only what your own issuer contract tells you its signature covers. Beside the values [no
old proof signs](#documents-an-earlier-release-signed), that form keeps only what the
`@context` defines for the credential. Under the bare `https://www.w3.org/ns/credentials/v2` or
`https://www.w3.org/2018/credentials/v1` context it drops every `credentialSubject` member the
context does not define, such as `fullName`. When the `type` also lacks `VerifiableCredential`,
it drops `issuer`, the dates and `credentialSubject` as well, since those contexts define them
only under that type: the signature then covers the credential's `id` and type and nothing else
(only the type when it has no `id`). The signature does not cover how a name is spelled either,
so anyone holding any credential whose proofs are all hex can bring it there: write its `type`,
`issuer`, dates and `credentialSubject` as full IRIs, and add others under the plain names. So
with the option, a hex proof vouches for no subject, no date and no status: a holder can hide
`credentialStatus` the same way, and `WithCheckRevocation` then finds nothing to check. Of the
issuer it says only that `issuer` is a DID whose document lists the signing key, since
`verificationMethod` is unsigned as well: another DID that lists the same key, and members such
as `issuer.name`, pass. With `vc.WithIssuerMatchNotRequired()` any issuer passes.
`vc.LegacyHash` can give the same value for the changed credential, so a record found by it
does not vouch for them either. Read those values only from a source the issuer vouches for,
and have the issuer re-issue such credentials. In the same way anyone holding a presentation
with a hex proof can write its `type` as the full IRI
`https://www.w3.org/2018/credentials#VerifiablePresentation`, write `holder` and
`verifiableCredential` in the equivalent expanded form (full IRI keys, the holder as an object
with an `id`, the credentials inside `@graph`), add a `credentialSubject` and an `issuer`
naming the holder's own DID, and set `proofPurpose` to `assertionMethod`. `Verify` then passes
with the holder's key, as a credential issued by the holder or by any DID whose document lists
that key; with `vc.WithIssuerMatchNotRequired()`, by any DID at all. Require the `type` you
expect, and an `issuer` you trust. A credential with any other proof, beside the hex ones or
alone, gets none of these three changes. Whoever holds it can remove a proof that stands
beside a hex one first, and [its status is not to be relied on](#legacy-documents-status) either
way. Under `vp.WithLegacyDocuments` a presentation whose
own proofs are all hex gets the last two. There, anyone holding a
credential or a presentation with a hex proof can also send it as a new presentation whose
`holder` is its signer, or any DID whose document lists the signer's key: the form drops the type
and `holder` of a presentation whose `id` is relative, and what is left is the signed document.
`vp.WithRequireHolderMatch()` passes then, so under `vp.WithLegacyDocuments` a hex proof does not
show that the holder made a presentation. A hex proof does not sign `challenge` or `domain`,
so with or without the option it is refused when `vp.WithExpectedChallenge` or
`vp.WithExpectedDomain` is passed
([`vp.WithAcceptUnsignedChallenge`](#vpwithacceptunsignedchallenge)). Every `@context`
is held to the bundled ones, those your loader answers and those
`WithKnownContexts` approves before the proof is checked, as without the option. The
`credentials/v2.jsonld` and `credentials/examples/v2.jsonld` spellings count as bundled and
load offline. A signature over a form that holds no statement is refused under the option as
without it. `processor.JSONLDLimits` bounds that canonical form; its engine is slower, as the
paragraph below says.

A legacy hex proof signs the body only, with or without `WithLegacyDocuments`. Whoever holds the
credential can change or add members of the proof such as `created` and `nonce`, list the proof
twice or re-spell `proofValue`, and it still verifies, often with another `Hash()`. A `Hash()`
that matches a stored one vouches only for the body statements the proof signs, and only when
`Verify` passes without `WithLegacyDocuments`: it leaves out whatever the `@context` does not
define, in the body and in the proof (`created`, under `credentials/v1` alone).

Other credentials can have more than one `Hash()` too. An ECDSA signature (r, s) has a valid twin
(r, n-s), and the SDK's verifiers accept both on every credential suite. A holder can also list a
proof of a JSON-LD credential twice, and a `JwtProof2020` signs no member of the proof but `jwt`,
so `created` can be added or changed. So for no credential take a `Hash()` that matches no stored
one for a different credential.

On any credential, an `EcdsaSecp256k1Signature2019` or multibase `ecdsa-rdfc-2019` proof that
does not verify over the standard canonical form is checked once more over the form SDK v1.11.0
to v1.15.1 signed (piprate/json-gold v0.7.0), provided the `@context` is bundled, answered by
your loader or approved by `WithKnownContexts`. That form refuses an undefined term, as the standard form does, but writes
an error text in place of an `@json` array, null or string (except a string holding a JSON
object or array that JCS accepts, which is signed in that form), and drops an `http` or `https`
IRI the old URL check rejects (2,083 characters or more, a space, an invalid host) and a value
whose language tag is not well-formed. The
signature does not cover what it loses: anyone holding the credential can add, change or remove
such a value and `Verify` still passes. A `JsonWebSignature2020` proof that does not verify
is checked once more as SDK v1.8.0 to v1.15.1 made it: over the digest of the document's lossy
canonical form (the form of the legacy hex path above, which loses the same values) without the
proof options, with any of ES256, RS256/384/512 and PS256/384/512 and a PSS salt of any length. Its proof options
(`created`, `proofPurpose`, `challenge`, `domain`) are then not signed either. Under
`vp.WithLegacyDocuments` a presentation's own proof gets the same second check, so an old
`JsonWebSignature2020` presentation proof does not sign its `challenge` or `domain` either and is
refused as a hex one is when the verifier expects them. An
`ecdsa-sd-2023` proof gets no check over an old form. A proof of any suite with a `challenge`,
`nonce`, `id`, `jws`, `cryptosuite` or `proofValue` of `""` that nobody signed is checked again
without it, as v1.15.1 read it: with the option, take such a member as absent, not as the signer's
word. The old forms (the hex path above and the second
check) also do not keep a carried credential in its own graph, so anyone holding a presentation
signed over one can move a member between the presentation and a credential it carries, or between
two carried credentials (under `@included`, for example), and its proof still verifies: `holder`
or `termsOfUse` into a carried credential, a carried credential's `credentialSubject` or `issuer`
into another one, and, on the hex path only, out to the presentation (the second check still holds
the presentation's own members to their compacted form). A whole carried credential can be moved
the same way, into another one or, on the hex path, out to the presentation, so the presentation
lists fewer credentials than its holder signed. `Verify` then passes when the carried credentials
are not verified (`vp.WithSkipVCValidation`, or `ParsePresentation` with `WithVerifyProof` and
without `WithVCValidation`). When they are verified, it still passes for a presentation member or
a whole carried credential moved into an `EnvelopedVerifiableCredential` entry, since vc checks
the token, not the entry's JSON, and on the hex path for a whole carried credential moved out to
the presentation. An embedded credential that is verified and lost or gained a member is refused:
it no longer parses or fails its own proof. Under `vp.WithLegacyDocuments`, treat a member missing
from a presentation or from a credential it carries, and a credential missing from its
`verifiableCredential`, as unknown, not as absent. The SDK does not refuse these moves: a verifier
that turns the option on takes that risk for the old documents it accepts. They run
piprate/json-gold v0.7.0, whose time grows with the square of the values one property holds:
10,000 values, the most they accept, cost about 2 s there against about 20 ms on the standard
form. They refuse a credential of more than 10,000 values with
`processor.ErrLegacyTooManyValues`, whatever limits you pass: under the option such a
credential verifies only if its proof verifies over the standard form.
`MaxScopedContextUses` does not bound this; set it and a lower `MaxValues` when you use the
option on credentials from issuers you do not control. With `MaxScopedContextUses`
set, the old forms also need every scoped context the `@context` defines to load, used or not,
so a credential whose unused term points at a context that does not load is refused.

For a VC 1.1 JWT (`typ` `JWT`, credential in the `vc` claim) the option also accepts a
`type` without `VerifiableCredential`, or no `type` at all (releases up to v1.10.0 could issue
one without), as v1.15.1 and earlier did; a `type` naming `VerifiablePresentation` is still
refused. The JWT signature covers the whole payload, so nothing goes unsigned.

```go
// A credential an earlier release issued
cred, err := vc.ParseCredential(data, vc.WithVerifyProof(), vc.WithLegacyDocuments())

// A presentation, and the credentials it carries
err = pres.Verify(vp.WithExpectedDomain(verifierID), vp.WithLegacyDocuments())

// Only the carried credentials
err = pres.Verify(vp.WithExpectedDomain(verifierID), vp.WithVCValidation(vc.WithLegacyDocuments()))
```

It is a verifier's option: a build or a signing call refuses it, since the SDK issues
conforming documents only.

#### **vc.WithContextLoader(load)** / **vp.WithContextLoader(load)**

Gives the SDK the `@context` documents it does not bundle. The SDK never fetches one: without a
loader, a call that needs such a context fails with `processor.ErrNoContextLoader`, which names
the URL. Pass it to the parse or the build; the credential keeps it for `Hash()`, signing,
`Derive`, `Present` and `Verify`. `vc.ParseRenderMethods` takes plain data, so pass it there again.

```go
//go:embed contexts/membership-v1.jsonld
var membershipV1 []byte

func loadContext(_ context.Context, url string) ([]byte, error) {
	if url == "https://example.org/contexts/membership/v1" {
		return membershipV1, nil
	}
	return nil, errors.New("not an approved context")
}

cred, err := vc.ParseCredential(raw, vc.WithContextLoader(loadContext))
if err != nil { /* ... */ }
if err := cred.Verify(); err != nil { /* ... */ }
hash, err := cred.Hash()
```

At `Verify` a URL the loader answers is approved (VC Data Integrity 1.0 §4.6), alone or beside
others. So the loader is the verifier's list of trusted contexts:

- Return a local copy, or bytes checked against a pinned hash. A loader that fetches whatever URL
  it is given accepts every context: whoever holds a credential can then change what its terms
  mean without breaking the proof, and can point the loader at an internal address (SSRF).
- An issuing service that loads more than it trusts passes `Verify` another loader, or
  `vc.WithContextLoader(nil)`.
- An inline context does not reach the loader and still needs `WithKnownContexts`.
- The loader of `vp.WithContextLoader` serves the presentation and the credentials it carries;
  one inside `vp.WithVCValidation(vc.WithContextLoader(...))` serves the credentials' own checks
  instead. Signing or checking the presentation's own JSON-LD proof reads the contexts of the
  credentials too, so the presentation's loader must answer those as well.
- One call asks for each URL once, at most 1,024 URLs, 4 MiB and 30 seconds in all, and 1 MiB for
  one context. The loader may be called from several goroutines.

The godoc of `vc.WithContextLoader` lists the rest of what a loader decides.

#### **vc.WithExpectedAudience(audience)**

Names this verifier, for a credential secured as a JWT or CWT (`vc+jwt`, `vc+sd-jwt`, VC 1.1 JWT, `vc+cose`, a `JwtProof2020` proof). RFC 7519 §4.1.3 makes a verifier refuse a token whose `aud` does not name it, so a credential that carries `aud` is refused unless `aud` lists this value, byte for byte; without the option, any `aud` is refused. A credential without `aud` is not affected. Refusals wrap `jwt.ErrAudience` from `jose/jwt`. Implies `WithVerifyProof`. The status lists the credential points to get the same rule: one secured by a `JwtProof2020` proof whose `aud` does not list this value is refused. `vp.WithExpectedDomain` passes its value here for every credential a presentation carries. The option writes no `aud`: a constructor, a signing call or `AddCustomProof` refuses it with `vc.ErrOptionNotApplicable`.

```go
err := cred.Verify(vc.WithResolver(r), vc.WithExpectedAudience("https://verifier.example"))
if errors.Is(err, jwt.ErrAudience) {
    // the credential was issued for another verifier
}
```

#### **vc.WithMaxProofs(n)**

Refuses a JSON-LD credential that carries more than `n` proofs, before any DID
is resolved; the error wraps `jsonmap.ErrTooManyProofs`. With
`vc.WithCheckRevocation()` the same cap applies to each status list credential
`Verify` fetches, as `vc.WithJSONLDLimits` does. `n <= 0` leaves the proof set unbounded, which is the default.

```go
err := credential.Verify(vc.WithResolver(resolver), vc.WithMaxProofs(2))
if errors.Is(err, jsonmap.ErrTooManyProofs) {
    // the credential carries more than 2 proofs
}
```

Each proof costs one DID resolution (shared by proofs from one DID) and one
signature check; an `ecdsa-sd-2023` derived proof costs one signature check per
non-mandatory revealed statement plus the base signature, so its cost grows with the credential, not with the count.

#### **vc.WithAcceptKey(accept)** / **vp.WithAcceptKey(accept)**

The verifier's own rule for the key that signed. `accept` decides over both the `revoked` and the
`expires` of the key, in place of the default, which refuses it from either time on with, when it
is revoked, `verificationmethod.ErrKeyRevoked`. End the rule with `didresolver.DefaultAcceptKey`
to keep refusing an expired key:

```go
// The registry told us that it retired this key and still holds it, so it still
// verifies: until its expires, or for good when it has none.
rule := func(k didresolver.KeyInfo) bool {
    if k.ID == "did:web:registry.example#key-2024" && k.RevocationReason == "" {
        k.Revoked = time.Time{}
    }
    return didresolver.DefaultAcceptKey(k)
}
err := cred.Verify(vc.WithResolver(resolver), vc.WithAcceptKey(rule))
```

W3C CID 1.0 §2.2 says that a method "MUST NOT be used" from its `revoked` time on, and that systems
"are expected to not verify any proofs associated with the verification method at or after the
time of revocation". That is the default. §5.5, in a section that is guidance and not normative,
lets verifiers "still choose to accept or reject any such proofs or signatures at their own
discretion". That is this option. At `expires` a method "SHOULD cease to be used"
(§2.2), with the same expectation on systems, and §5.3, guidance too, lets a verifier ignore it.

- Name the method, not the DID: a document that gives no reason does not tell a retired key from a
  leaked one.
- `accept` sees the id of a method. The same public key under another id is asked about on its own,
  so a rule that is to block a key must block every id the document lists it under.
- The key also verifies what is signed after it was revoked. The SDK has no reliable time of
  signing to compare: `proof.created` and `iat` are written by the signer (§5.5.1).
- A verifier that does have one, such as an anchor on a chain or a time-stamp authority, cannot use
  it here: `accept` sees the key and the time of verifying, not the signature.
- `accept` is called from several goroutines when calls that share the option run at once.
- Whatever `accept` says, the key must be listed for the proof's purpose in the document of a DID
  that is not deactivated.
- The rule holds for every format and for the status lists `WithCheckRevocation` reads. That of `vp`
  holds for the credentials in the presentation too, unless `vp.WithVCValidation` is given another;
  `vc.WithAcceptKey(didresolver.DefaultAcceptKey)` there keeps the default for them.
- Of this option and the next one the later is used. Build, sign and attach calls refuse both with
  `ErrOptionNotApplicable`.

#### **vc.WithAcceptRevokedKeys(reasons...)** / **vp.WithAcceptRevokedKeys(reasons...)**

The short form of `WithAcceptKey` for documents that give a `revocationReason`, a property NDA
documents add; CID 1.0 and DID Core define none. A key revoked for one of `reasons` verifies until
its `expires`, and for good when it has none.

```go
// Credentials signed before the issuer rotated its key still verify.
err := cred.Verify(vc.WithResolver(resolver), vc.WithAcceptRevokedKeys("superseded"))

// In a presentation, for the issuers' keys but not for the holder's.
err = pres.Verify(vp.WithResolver(resolver),
    vp.WithVCValidation(vc.WithAcceptRevokedKeys("superseded")))
```

Name only reasons that say the owner retired the key and still holds it. Reasons are compared as
written, so `Superseded` is another reason, and repeated calls add reasons. An empty list, `""` and
`keyCompromise` are refused with `jose.ErrInvalidArgument`; inside `vp.WithVCValidation`, when a
carried credential is verified.

For `digitalcredential` and `didkeys`, set `AcceptKey` to a rule like the one above, or to what
`didresolver.AcceptRevokedKeys` returns (`digitalcredential` v0.2.2 and later).

#### **vc.WithMaxStatusLists(n)**

With `vc.WithCheckRevocation()`, refuses a credential whose `credentialStatus`
names more than `n` status lists, before any list is fetched; the error wraps
`vc.ErrTooManyStatusLists`. Lists are counted by URL: entries on one list
share one fetch, whatever `statusPurpose` each names (Bitstring Status List
v1.0 §2.2, §3.2 step 5; example in Appendix A.4). A `refresh` or `message` entry is not counted and
its list is not read: §2.1 says a refresh status "does not invalidate the verifiable
credential", and a message status carries the issuer's own message, which the SDK does not
read. Each list costs a fetch of up to 16 MiB and a proof check.
`n <= 0` leaves the number unbounded, which is the default.

```go
err := credential.Verify(vc.WithResolver(resolver), vc.WithCheckRevocation(),
    vc.WithMaxStatusLists(2), vc.WithMaxProofs(2))
```

#### **vc.WithStatusListIssuers(credentialIssuer, listIssuers...)** and **vc.WithStatusListHTTPClient(client)**

With `vc.WithCheckRevocation()`, a status list must be issued by the
credential's issuer. `WithStatusListIssuers(credentialIssuer, listIssuers...)`
also trusts, for that issuer's credentials only, lists issued by the DIDs
given: Bitstring Status List v1.0 §2.2 lets the two issuers differ and leaves
that trust to the verifier. `WithStatusListHTTPClient` sets the client lists
are fetched with; §3.2 says verifiers SHOULD cache lists and SHOULD use
proxies, which a caching or proxying transport does. Start from
`credentialstatus.NewPublicOnlyHTTPClient()` and wrap its `Transport`, so the
client still refuses non-public addresses.

`vc.WithLegacyStatusList()` also reads lists in an older form: an
`encodedList` without the multibase prefix `u`, least significant bit first. Such a list is
refused without it. Pass it only while the issuer still serves them, and only when they count
from the least significant bit. The two orders look the same in a list, so one that puts index 0
leftmost, as the first W3C working drafts of Bitstring Status List do, is misread, and a revoked
credential can pass. Ask the issuer which order its lists use. A list typed
`StatusList2021Credential` is refused either way.

<a name="legacy-documents-status"></a>With `vc.WithLegacyDocuments()`, do not rely on `vc.WithCheckRevocation()` for a JSON-LD
credential: values read under that option may be unsigned, the status among them, whatever the
suite of the proof and also when this release signed it.
Verify without the option first, and rely on the status only when that passes. Issuing a credential
again helps only at a verifier that no longer passes the option for it.

Status errors wrap the error types of Bitstring Status List v1.0 §3 and §3.5
in `credentialstatus`: `ErrStatusRetrieval`, `ErrStatusVerification`,
`ErrStatusListLength`, `ErrMalformedValue` and `ErrRange`. Two SDK kinds sit
beside them: `ErrUnsupported` (a purpose other than revocation, suspension, refresh and message,
or a revocation or suspension entry with statusSize above 1) and `ErrStatusListTooLarge` (over
the 16 MiB limit; retrying does not help). A set bit is none of them: it wraps
`credentialstatus.ErrStatusSet`, so the status was read and the credential is revoked or
suspended.

```go
err := credential.Verify(vc.WithResolver(resolver), vc.WithCheckRevocation(),
    vc.WithStatusListIssuers("did:example:issuer", "did:example:status-authority"),
    vc.WithStatusListHTTPClient(cachingClient))
switch {
case errors.Is(err, credentialstatus.ErrStatusSet):
    // revoked or suspended: the status was read, so refuse; a suspension can be lifted later
case errors.Is(err, credentialstatus.ErrStatusRetrieval):
    // the list could not be fetched; retry later
}
```

#### **vc.WithBaseURL(url)**

Sets a custom DID resolver base URL for proof verification. Of this option and
`vc.WithResolver` the later one is used. An empty URL does not replace a source given before
it; alone it makes every DID lookup fail, and the default is not used. The default is the URL
given to `vc.Init`, or the SDK's own. The resolver behind both is
`verificationmethod.HTTPResolver`, which reads the HTTP(S) binding of DID Resolution v1.0 (CRD 28 November 2026) §9.1:

- 404, 410, a deactivated DID and `NOT_FOUND` are `ErrDIDNotFound`; 400, 501 and
  their error types are `ErrDIDNotSupported`; any other status or error type, and a
  body over 1 MiB, are a failed retrieval. The error text leaves out the resolver
  URL, which can hold a key, and with it the DID; the error in the chain still has
  both. Text the resolver wrote itself, such as its status line, is shown, cut; a
  resolver that repeats the URL there shows it. A transport of your own that names
  the URL in its own text is not reworded. A base URL without a scheme, such as
  `localhost:8080`, is refused.
- In the body of a 200 answer, `deactivated: true` answers before an error in
  `didResolutionMetadata`. It is read in the `didDocumentMetadata` at the top level and in
  one inside a result's `didDocument`, where some resolvers put it. Then the error answers
  by its type, even when a `didDocumentMetadata` is malformed. Then a `didDocumentMetadata`, in
  either place, that is neither an object nor null, or whose `deactivated` is not a
  boolean, null included, is `ErrInvalidDocument`.
- A body that breaks the rule of `didresolver.CheckDocument` (CID 1.0 §2.2,
  §2.3: each method with `id`, `type` and `controller` strings, `revoked` and
  `expires` as XML Schema dateTimeStamps but for 24:00:00 and years outside
  0000-9999, at most one material; lists given as arrays, not null; an empty
  `authentication` or `assertionMethod` read as no method, looser than CID
  §2.3.1 and §2.3.2; no two different methods of one id within one list) is
  `ErrInvalidDocument`, and no VC of that DID verifies. So is a document whose
  `id` is not the DID asked. `@context` is not checked (DID Core 1.0 §6.3.1
  binds the producer only); `DIDDocument.Context` holds the strings in it.
- A method embedded in `authentication` or `assertionMethod` is read as written
  for that relationship (`DIDDocument.MethodFor`), whatever `verificationMethod`
  holds for its id: CID 1.0 §3.4 leaves two methods of one id undefined, and
  this is the reading `didresolver` takes.
- A JWK's `x`, `y`, `n` and `e` are read as module jose reads them: a line
  break, padding or non-zero pad bits refuse the key.
- A key past its `expires` time does not verify, unless the rule of `WithAcceptKey` accepts it.

```go
// Read DIDs from another resolver. The option holds for this call only.
err := credential.Verify(vc.WithBaseURL("https://custom-did-resolver.com/api/v1/did"))
```

#### **vc.WithVerificationMethodKey(key)**

Sets the verification method key to sign with (e.g. `"key-2"`). When omitted, the SDK resolves the DID and uses its only verification method, or else the latest one (the highest `#key-N`) listed for the proof purpose (`assertionMethod` for VCs, `authentication` for VPs) that can sign: it may sign now (no revoked time, a future one included, not expired, not marked `keyCompromise`), its controller is the DID, and it holds one secp256k1 or P-256 key. When the DID publishes a `JsonWebKey` (`publicKeyJwk`), the format decides:

| Format | Method used when none is pinned |
|---|---|
| `vc+jwt`, `vc+sd-jwt`, `vc+cose`, `vp+jwt`, `vp+sd-jwt`, `vp+cose` | the latest `JsonWebKey` that can sign (VC-JOSE-COSE §4.2 requires a `JsonWebKey` when the key comes from a controlled identifier document); without one, the method of the next row, which does not meet §4.2 |
| JSON-LD, VC-JWT 1.1 | the latest method that can sign, passing over a `JsonWebKey` whose key another such method publishes in another form |

No standard defines a default: this is the SDK's policy, VC-JWT 1.1 included. It has these consequences:

- **Pin the method when the DID has keys on two curves.** Publishing a secp256k1 `JsonWebKey` moves unpinned JOSE and COSE from `ES256` to `ES256K`; a signer that holds the P-256 key then gets an error.
- A new key does not sign JOSE or COSE by default while an older `JsonWebKey` can sign, unless it is published as a later `JsonWebKey`.
- When the other form of a `JsonWebKey` is retired or expires, unpinned JSON-LD and VC-JWT 1.1 can move to that `JsonWebKey`.
- A later `JsonWebKey` that holds another key signs unpinned JSON-LD even when an older `Multikey` can sign. With a P-256 key the proof (`ecdsa-rdfc-2019`, or `ecdsa-sd-2023` for an `ECDSASDCredential`) then names a `JsonWebKey`, while VC DI-ECDSA §2.1.1 expresses the keys of these suites as `Multikey`, so another verifier can refuse it. Pin the `Multikey`.
- A P-256 `JsonWebKey` whose `use`, `alg` or `key_ops` rules signing out can still be the default; `vc` and `vp` check those members on secp256k1 only, `didkeys` on P-256 too. Do not list such a key for the purpose.
- A key that one method reports lost (`keyCompromise`, or revoked with no reason) is passed over in its other forms too, when the SDK can read that method's key, but its other form still signs when nothing else can. Revoke every form of a key you lose or replace: a `JsonWebKey` left active keeps signing JOSE and COSE.
- The SDK compares curve and point. It cannot see that a P-256 key was made from the same secret as a secp256k1 key, as on a generated DID: when that secret is lost, revoke that method too.
- Only the number right after `#key-` orders a method: `#key-2026-01` counts as 2026, and an id without such a number as 0. Pin a method whose id is not `#key-N`.

On a JSON document a full DID URL may name a key of another DID, to add that party's proof. A credential that its `issuer` did not sign as well is refused by `Verify` unless the verifier passes `vc.WithIssuerMatchNotRequired()`.

For JSON credentials pass it when signing (`AddProofByProvider`); `NewJSONCredential` / `ParseJSONCredential` ignore it. For JWT credentials pass it to `NewJWTCredential`; the JWT signing calls refuse it, since the header's `kid` is already fixed.

```go
// Use custom verification method key
err := credential.AddProofByProvider(signer, vc.WithVerificationMethodKey("key-2"), vc.WithResolver(resolver))
```

#### **vc.WithReplaceProof()**

Lets a signing call replace a signature the credential already carries. Without it, signing an already-signed JWT credential (`vc+jwt` or VC 1.1 JWT) is refused.

It works only on a credential built with `New*`. A parsed JWT credential cannot be signed at all, with or without the option: build it again with `New*`.

A JWT holds one signature, so signing again always throws the old one away. Even with the same key and the same claims the new signature is different (ECDSA is randomized), so the token and its `Hash()` change too. The option makes that a choice instead of a side effect.

```go
err := cred.AddProofByProvider(signer)                         // refused: "credential is already signed"
err  = cred.AddProofByProvider(signer, vc.WithReplaceProof())  // replaces the signature
```

JSON-LD credentials add proofs to a list instead of replacing one, so their signing calls (`AddProof`, `AddProofByProvider`, `AddCustomProof`, and the `ecdsa-sd-2023` base proof) refuse the option rather than silently appending. One exception: an `ecdsa-sd-2023` base proof replaces the whole list, so it is refused on a document that already has a proof.

> A signing call that fails leaves the credential exactly as it was: no proof, no added `@context`, and any signature it already had still in place.

#### **vp.WithChallenge(nonce)** / **vp.WithDomain(domain)**

Set when **signing**: the nonce the verifier handed out, and who the presentation is
for. A JWT presentation writes them as the `nonce` and `aud` claims; a JSON-LD one
writes them into `proof.challenge` and `proof.domain`.

```go
err = pres.AddProofByProvider(holderSigner,
    vp.WithChallenge(nonceFromVerifier),
    vp.WithDomain("https://verifier.example"))
```

#### **vp.WithExpectedChallenge(nonce)** / **vp.WithExpectedDomain(domain)**

The verifying halves. `WithExpectedChallenge` refuses a presentation whose nonce is not
the one this verifier issued — that is what makes it fresh. An empty challenge is refused: it
is a nonce the verifier lost, and v1.15.1 checked none then. `WithExpectedDomain` names
this verifier and refuses a presentation not addressed to it — that is what stops one made for
another verifier from being replayed here. A second use of one made for this verifier is stopped
by a challenge you accept once: the SDK does not remember the ones it has seen. On a presentation
secured as a JWT or CWT `WithExpectedDomain` compares `aud`, and refuses
one with no `aud` (Data Integrity 1.0 §4.4 does the same for `proof.domain`). `aud` may list
others beside this verifier; `proof.domain` must name it alone. Without
the option, a presentation with no `aud` is accepted and one that carries `aud` fails
with `vp.ErrAudienceUnbound`: a verifier that does not name itself cannot be the one
`aud` names (RFC 7519 §4.1.3). An empty domain is refused, as an empty
challenge is. Both imply `WithVerifyProof`, since neither value means anything on an
unverified proof.

```go
err = pres.Verify(
    vp.WithExpectedChallenge(nonceFromVerifier),
    vp.WithExpectedDomain("https://verifier.example"))
```

> On a JSON-LD presentation `ecdsa-rdfc-2019`, `ecdsa-sd-2023`, `EcdsaSecp256k1Signature2019` and
> `JsonWebSignature2020` proofs sign their challenge and domain. Two older proofs sign the
> document alone: a hex one, of v1.10.0 and earlier, and a `JsonWebSignature2020` one of v1.8.0 to
> v1.15.1, which needs `vp.WithLegacyDocuments`. Whoever holds the presentation can write the values
> you expect there, so either option refuses such a proof with `vp.ErrChallengeUnsigned`, before
> comparing. In a proof set, one such proof among those checked is enough.
>
> On a JSON-LD proof other than `JwtProof2020` the two options show that the owner of
> `proof.verificationMethod` answered, not that this is `holder`: whoever holds the
> presentation can sign it again under a DID of their own. Pass
> [`vp.WithRequireHolderMatch`](#vpwithrequireholdermatch) too to require a proof by `holder`.
>
> If your key rule accepts a revoked key, whoever holds that key can answer a fresh challenge too.
> To accept old issuer keys only, pass the rule through `vp.WithVCValidation`.

#### **vp.WithAcceptUnsignedChallenge()**

Accepts, beside `vp.WithExpectedChallenge` or `vp.WithExpectedDomain`, a proof that does not sign
the challenge and the domain. **Anyone who holds the presentation can then replay it**, to this
verifier and to others: the two values are still compared, but they can be written by whoever
sends it. Pass it only when something else prevents replay or says who presents.
`vp.WithRequireHolderMatch` does neither: a replayed presentation still carries its holder's old
proof. Beside `vp.WithLegacyDocuments` not even an old presentation is needed: whoever holds a
credential its issuer signed with a hex proof can send it as a presentation by that issuer. Without
the waiver the holder makes a new presentation and signs it with a current release.

It concerns the JSON-LD proofs of the presentation. A verifier may pass it with every format, and it
changes nothing on a token, whose `nonce` and `aud` are signed. An old `JsonWebSignature2020` proof
still needs `vp.WithLegacyDocuments`. A constructor or a signing call refuses it with
`vp.ErrOptionNotApplicable`.

#### **vp.WithRequireAudience()**

Requires a presentation of any format to be bound to this verifier — and **must be
paired with `vp.WithExpectedDomain`**, which does the checking. Alone it is a
configuration error: verification fails with `vp.ErrAudienceUnbound` before any DID is
resolved. Its use is to make a verifier that forgot `vp.WithExpectedDomain` fail instead
of accepting a presentation that names no verifier.

```go
err = pres.Verify(
    vp.WithRequireAudience(),
    vp.WithExpectedDomain("https://verifier.example"))

// ErrAudienceUnbound means this verifier did not name itself. With an empty
// WithExpectedDomain, or WithRequireAudience and none, it is a configuration error;
// otherwise the presentation carries an aud addressed to some verifier.
if errors.Is(err, vp.ErrAudienceUnbound) {
    // name this verifier with vp.WithExpectedDomain
}
```

Why it cannot stand alone: checking that *some* audience exists checks nothing worth
having, because a presentation minted for a different verifier carries one too. Binding
needs both halves — the claim in the presentation, and the identity of whoever reads it.

The Verify Proof algorithm of Data Integrity 1.0 checks `proof.domain` only when the
verifier gives one, so this option is what makes the domain required there.

Note: Setup DID resolver baseURL for resolve DID by call vc.Init(url), vp.Init(url)

- Default: https://api.ndadid.vn/api/v1/did

Supported Proof:

- type: DataIntegrityProof
  - cryptosuite: ecdsa-rdfc-2019 (standard signing, P-256 only; `proofValue` is multibase base58btc — see above), ecdsa-sd-2023 (selective disclosure for JSON-LD, P-256 only — see below)
- type: EcdsaSecp256k1Signature2019 (secp256k1, detached JWS in `jws`; either data model — see above)
- type: JsonWebSignature2020 (ES256 or PS256, detached JWS over the proof options and the document — see above)

### <a name="sd-jwt-selective-disclosure"></a>SD-JWT (Selective Disclosure)

The SDK supports **SD-JWT** (Selective Disclosure for JWT) as per [RFC 9901](https://www.rfc-editor.org/rfc/rfc9901). SD-JWT lets the Issuer issue a single credential where some claims can be **selectively disclosed** by the Holder when presenting to a Verifier. The Verifier only sees the disclosed claims (and any always-visible claims).

Selective disclosure is issued as **`vc+sd-jwt`**, the media type [vc-jose-cose](https://www.w3.org/TR/vc-jose-cose/) defines for it: a VC 2.0 credential, built with `NewJOSECredential` and parsed with `ParseJOSECredential` (or `ParseCredential`, which routes on the `typ` header).

> **Not on VC 1.1 JWT.** `NewJWTCredential` refuses every `WithSD*` option, and contents that already carry SD-JWT digests, with `vc.ErrSDJWTRequiresJOSE`. A VC 1.1 JWT that carries digests or arrives in the `~` combined form is refused by `ParseJWTCredential` and `ParseCredential` with the same error. A VC 1.1 token typed itself `JWT`, so a verifier outside this SDK had no way to know it carried disclosures.
>
> The digest check reads the credential's own data, so ordinary data shaped like a digest is refused too: an `_sd` key at any depth, or an array element that is an object whose only key is `...`. A VC 1.1 JWT issued by v1.13.1 or earlier with such data used to parse and is now refused.

**Roles:**

- **Issuer**: Creates a `vc+sd-jwt` credential and marks which claims are selectively disclosable; the SDK builds disclosures and outputs an SD-JWT string (`<JWT>~<D1>~<D2>~...~`).
- **Holder**: Receives the SD-JWT, can present it as-is or omit some disclosures so the Verifier sees fewer claims.
- **Verifier**: Parses and verifies the SD-JWT; after verification, credential data reflects only the disclosed claims.

**Format:** An SD-JWT is a single string: the issuer-signed JWT, then `~`, then zero or more disclosure strings (base64url-encoded), ending with `~`. Example: `eyJ...header.eyJ...payload.sig~Wy...D1~Wy...D2~`

#### Issuer: Creating an SD-JWT credential

1. Build credential contents with `vc.CredentialContents`, using the VC 2.0 context `https://www.w3.org/ns/credentials/v2`.
2. Create the credential with `vc.NewJOSECredential` and **selective disclosure paths** in `vc.WithSDSelectivePaths(paths)`.
3. Add proof and serialize; `Serialize()` returns the SD-JWT string.

**Selective paths** are dot-notation and array-index paths into `credentialSubject`. Examples:

| Path | Meaning |
|------|---------|
| `credentialSubject.firstname` | Top-level subject field `firstname` |
| `credentialSubject.person.address.city` | Nested field `person.address.city` |
| `credentialSubject.tags[0]` | First element of array `tags` |
| `credentialSubject.person.children[0].name` | Nested array element |

Only the claims at these paths are put into disclosures; all other claims remain in the JWT payload. The Issuer signs the payload that contains digests (e.g. `_sd`) for those claims; the actual values are in the disclosure strings. Claims a verifier decides on may not be disclosable (vc-jose-cose §3.2.1, RFC 9901 §9.7): `@context`, `type`, `issuer`, both validity pairs, `credentialStatus`, `credentialSchema`, `relatedResource`, `iss`, `exp`, `nbf`, `cnf`, and `aud` as a whole (its entries may be). The SDK refuses a path to or inside one of them (except `aud` entries), at build and at parse. Other claims may be disclosable, below the top level for credentials this SDK builds. A token from another issuer may conceal top-level claims; a withheld top-level digest cannot be told from one of the claims above, so `Verify` then refuses a credential that lacks `exp`, `nbf` or `aud`, or a claim a requested check reads (both validity pairs for `WithCheckExpiration`, `credentialStatus` for `WithCheckRevocation`, `credentialSchema` for `WithSchemaValidation`). `Verify` also holds what is left after a withheld claim to the data model, and `Present` does not check it: do not make disclosable alone a `type` whose context defines other claims, the `type` of a `termsOfUse` entry, or the only claim of a subject without `id`.

```go
// Issuer: create a vc+sd-jwt with selective disclosure
paths := []string{
    "credentialSubject.firstname",
    "credentialSubject.family_name",
    "credentialSubject.email",
}
cred, err := vc.NewJOSECredential(contents, // contents.Context names https://www.w3.org/ns/credentials/v2
    vc.WithSDSelectivePaths(paths),
    vc.WithVerificationMethodKey("key-1"),
)
if err != nil {
    log.Fatal(err)
}
issuerSigner, err := signer.NewDefaultProvider(privateKeyHex) // local/dev only
if err != nil {
    log.Fatal(err)
}
if err := cred.AddProofByProvider(issuerSigner); err != nil {
    log.Fatal(err)
}
sdJWT, err := cred.Serialize()
if err != nil {
    log.Fatal(err)
}
// sdJWT is a string: "<issuer-signed-JWT>~<D1>~<D2>~...~", typ vc+sd-jwt
```

**Advanced Options:** The SDK supports additional security features for SD-JWT:

```go
// Issue with a custom hash algorithm and decoy digests
cred, err := vc.NewJOSECredential(contents,
    vc.WithSDSelectivePaths(paths),
    // Use sha-384 instead of default sha-256
    vc.WithSDHashAlgorithm("sha-384"),
    // Add decoy digests: 3 in credentialSubject, 1 in the emails array
    vc.WithSDDecoyDigests([]vc.Decoy{
        {Path: "credentialSubject", Count: 3},      // 3 decoys in credentialSubject object
        {Path: "credentialSubject.emails", Count: 1}, // 1 decoy in emails array, at a random position
    }),
)
```

> **Decoys go inside `credentialSubject`, not at the root.** A root decoy writes `_sd`
> beside `issuer`, `type` and `credentialStatus`, and the builder refuses it: a digest
> there cannot be told from a withheld `exp`, `nbf` or `aud`, and the builder writes
> none of them, so `Verify` would refuse the credential.

**Alternative (advanced):** If you build the disclosures yourself, put the processed claims — digests and all — into the contents and pass the matching disclosures with `vc.WithSDDisclosures(disclosures)`:

```go
res, err := sdjwt.BuildDisclosures(sdjwt.BuildDisclosuresInput{
    VC:             draft,
    SelectivePaths: []string{"credentialSubject.bloodType"},
})
// res.ProcessedVC["credentialSubject"] now holds the digests; carry it into
// Subject.CustomFields, then hand the disclosures back:
cred, err := vc.NewJOSECredential(contents,
    vc.WithSDDisclosures(res.Disclosures),
    vc.WithVerificationMethodKey("key-1"))
```

The builder validates them against the digests in the payload before signing: a disclosure that matches nothing, the same one twice, or a digest referenced twice fails with `invalid SD-JWT disclosures`. Do not combine this with `WithSDSelectivePaths` for the same claim — those paths make the builder generate its own digests with a fresh salt, which no previously built disclosure can match. Combining them for other claims works: the digests already in the contents are kept beside the new ones. Both must use the same hash: pass the same `WithSDHashAlgorithm` you gave `BuildDisclosuresInput.HashAlgorithm`, or the build is refused. The builder also holds the credential to the data model twice, with your claims concealed and with them disclosed, since `Verify` may meet either. One that does not conform both ways is refused with `vc.ErrNonConformingDocument`.

#### Holder: Presenting an SD-JWT

The Holder parses the SD-JWT into a credential, inspects what is disclosable, and presents only a chosen subset — keeping the issuer's signature intact:

```go
cred, err := vc.ParseJOSECredential(sdJWTString)
if err != nil { ... }

// Inspect available disclosures (field name, value, salt)
discs, _ := cred.DecodedDisclosures()
for _, d := range discs {
    fmt.Printf("Field: %s, Value: %v\n", d.FieldName, d.Value)
}

// Present only the chosen disclosure strings (keeps the issuer signature)
presented, _ := cred.Present(selectedDisclosures)
out, _ := presented.Serialize() // SD-JWT string to send to the Verifier
```

- **Present the full SD-JWT** — pass the original string to the Verifier (all disclosures).
- **Present a subset** — `cred.Present(selectedDisclosures)` builds a new SD-JWT with only the chosen disclosures. (`sdjwt.BuildSDJWTPresentation` only joins the strings. It skips the RFC 9901 §7.2 check that `Present` runs, so a nested disclosure selected without its parent yields a token verifiers reject.)

#### Verifier: Parsing and verifying an SD-JWT

`vc.ParseCredential` reads the `typ` header and sends a `vc+sd-jwt` to the vc-jose-cose parser. The `~` separators say where the disclosures are in the string; whether the token is an SD-JWT is decided by its media type. The SDK reconstructs the **processed payload** (only disclosed claims) before returning a `Credential`.

```go
// Verifier (or Holder): parse and verify SD-JWT
raw := []byte(sdJWTString) // e.g. from HTTP body or QR
cred, err := vc.ParseCredential(raw,
    vc.WithSchemaValidation(), vc.WithSchemaLoader(loadSchema),
    vc.WithVerifyProof(),
)
if err != nil {
    log.Fatal(err)
}
// cred.GetContents() / GetType() etc. reflect only disclosed claims
contents, _ := cred.GetContents()
```

- **Detection:** `vc.ParseCredential` accepts JSON credentials, plain JWTs, and `vc+jwt` / `vc+sd-jwt`. A `vc+jwt` followed by disclosures (`~`) is refused, and so is a VC 1.1 JWT that carries SD-JWT machinery (see the note at the top of this section). In a `vc+jwt` payload, `_sd` and `_sd_alg` are ordinary claims.
- **Verification:** Signature and standard claims (`exp`, `nbf`, etc.) are verified on the issuer-signed JWT. Schema validation, if enabled, runs on the **reconstructed** payload (disclosed claims only).
- **Validation:** The SDK validates:
  - Duplicate digest detection
  - Disclosure context validation (object vs array)
  - Hash algorithm support
- **Key Binding (RFC 9901 §4.3):** the issuer binds a holder with `vc.WithConfirmationKey(holderPub)` (written as `cnf.jwk`). The credential is issued as `vc+sd-jwt` even when no path is disclosable, since a KB-JWT rides only on an SD-JWT; the other formats refuse the option. The holder presents with `cred.PresentWithKBJWT(ctx, disclosures, holderSigner, audience, nonce)`, where `holderSigner` is a `jws.Signer` (from `jose/jws`; `jws.PrivateKeySigner(holderPriv)` wraps a private key); the holder key is read from `cnf.jwk`, so a signer for another key is refused. A credential that already carries a KB-JWT cannot be presented again: `Present` and `PresentWithKBJWT` refuse it, as a holder that receives an SD-JWT+KB rejects it (RFC 9901 §7.2). The verifier checks it with `cred.Verify(vc.WithResolver(r), vc.WithKBJWT(audience, nonce))`, or passes the same options to `vc.ParseCredential`. Whether binding is required is the verifier's choice, made before verifying and not by what the presenter sent (§7.3 step 1, §9.5). With `WithKBJWT` a token without a KB-JWT is refused; with `WithKBJWTNotRequired` any KB-JWT is left unchecked, and whoever has a copy of the token can present it. With neither, a token whose signed payload has `cnf` is refused, with or without a KB-JWT, and a token without `cnf` passes. Both refusals, that of a missing KB-JWT and that of a visible `cnf`, come before any DID is resolved. A `cnf` that the issuer concealed and the presenter left undisclosed cannot be seen, so that token is read as one without `cnf`; `WithKBJWT` refuses it. §9.7 tells verifiers not to rely on issuers keeping `cnf` in the open, so pass `WithKBJWT` wherever a presenter must prove holding the key. The `vp` options do the same for a `vp+sd-jwt`; they do not reach the credentials inside, which take the `vc` ones through `vp.WithVCValidation`. A `cnf` in a `vc+jwt`, a VC 1.1 JWT or a COSE message is not checked: those formats carry no KB-JWT. Every refusal of the KB-JWT itself (missing, bad signature, wrong `aud`, `nonce` or `sd_hash`) wraps `vc.ErrKeyBinding` (`vp.ErrKeyBinding` for a presentation). `WithKBJWT`, `WithKBJWTMaxAge` and `WithKBJWTClockSkew` belong to verification: a constructor, a signing call, or a format that carries no KB-JWT (VC/VP 1.1 JWT, JSON-LD) refuses them with `ErrOptionNotApplicable` instead of returning success without key binding; a `vc+jwt` or `vp+jwt` verified with `WithKBJWT` fails with `ErrKeyBinding`, since the presenter picks that format and it carries no KB-JWT. `WithKBJWTNotRequired` is accepted by `Verify` on every format, so one list of options serves mixed credentials, and is refused with `ErrOptionNotApplicable` beside `WithKBJWT` or when building and signing. A non-zero `WithKBJWTMaxAge` or `WithKBJWTClockSkew` without `WithKBJWT` is refused with `ErrOptionNotApplicable` too. The KB-JWT's `iat` may be up to 6 minutes old (a maximum age of 5 plus a skew of 1) and up to 1 minute ahead unless these two set other bounds, so one KB-JWT passes during 7 minutes: remember a used nonce for the maximum age plus twice the skew; `WithKBJWTClockSkew(0)` allows no skew. `Hash()` leaves the KB-JWT out: a presented token hashes the same as the SD-JWT without a KB-JWT that carries the same disclosures in the same order. Presenting fewer disclosures, or reordering them, changes the hash.

#### Summary

| Role | Action |
|------|--------|
| **Issuer** | `vc.NewJOSECredential(contents, vc.WithSDSelectivePaths(paths))` → `AddProofByProvider` → `Serialize()` → SD-JWT string |
| **Holder** | `vc.ParseJOSECredential(sdJWT)` → `DecodedDisclosures()` → `Present(selectedDisclosures)` → `Serialize()` |
| **Verifier** | `vc.ParseCredential(raw, vc.WithVerifyProof(), ...)` → use returned `Credential` (disclosed claims only) |

### <a name="vc-jose-cose"></a>vc-jose-cose (VC 2.0 secured as a JWT)

The data models in this SDK differ in **where the proof lives**, and that decides which
constructor to call:

| Constructor | Data model | Proof | Token |
|---|---|---|---|
| `NewJSONCredential` | VC 2.0 | embedded (`proof` inside the document) | JSON object |
| `NewJWTCredential` | VC 1.1 | the JWT signature, document under a `vc` claim | `header.payload.sig` |
| `NewJOSECredential` | **VC 2.0** | the JWS signature, document **is** the payload | `header.payload.sig`, `typ: vc+jwt` |

`NewJOSECredential` is [vc-jose-cose](https://www.w3.org/TR/vc-jose-cose/): a VC 2.0
document carried as the JWT payload itself, with no `vc` wrapper. Use it when the
consumer wants a compact token but the document must be 2.0.

```go
cred, err := vc.NewJOSECredential(vc.CredentialContents{
    Context:   []interface{}{"https://www.w3.org/ns/credentials/v2"},
    ID:        "urn:uuid:" + uuid.NewString(),
    Issuer:    issuerDID,
    Types:     []string{"VerifiableCredential"},
    ValidFrom: time.Now(),
    Subject:   []vc.Subject{{ID: holderDID, CustomFields: map[string]interface{}{"name": "A"}}},
}, vc.WithVerificationMethodKey("key-1"))
if err != nil {
    return err
}
if err := cred.AddProofByProvider(signerProvider); err != nil {
    return err
}
token, err := cred.Serialize() // "eyJ...vc+jwt...", a string

// Verifying: ParseCredential auto-detects the media type from the typ header.
parsed, err := vc.ParseCredential([]byte(token.(string)))
err = parsed.Verify()
```

Selective disclosure works here too, and then the media type becomes `vc+sd-jwt`:

```go
// Issuer: make a claim disclosable, sign, serialize.
cred, err := vc.NewJOSECredential(contents,
    vc.WithSDSelectivePaths([]string{"credentialSubject.bloodType"}),
    vc.WithVerificationMethodKey("key-1"))
if err != nil {
    return err
}
if err := cred.AddProofByProvider(signerProvider); err != nil {
    return err
}
// typ is now vc+sd-jwt and Serialize() appends the disclosures after a "~".
sdJWT, err := cred.Serialize()
if err != nil {
    return err
}

// Holder: parse the token that arrived, pick what to reveal, present that subset.
// The holder has the token, not the issuer's credential object — and Present
// needs a signature, so it must come after AddProofByProvider either way.
holderCred, err := vc.ParseJOSECredential(sdJWT.(string))
if err != nil {
    return err
}
discs, err := holderCred.DecodedDisclosures()
if err != nil {
    return err
}
presented, err := holderCred.Present([]string{discs[0].Disclosure})
```

A disclosure nested inside another concealed claim (issued with both `credentialSubject.address` and `credentialSubject.address.city`) can only be presented together with that claim's disclosure, which reveals the claim's other members. `Present` refuses such a selection with a `*vc.ParentDisclosureError`, which matches `vc.ErrParentDisclosureNotSelected`; `vp.JOSEPresentation.Present` runs the same check on a `vp+sd-jwt` and refuses with the same type, also named `*vp.ParentDisclosureError` and `vp.ErrParentDisclosureNotSelected`. Its `Missing` field holds every disclosure the selection lacks, each chain innermost first, and the message names their claims; presenting again with them added passes this check.

What this path enforces that the 1.1 path does not:

- The payload must really be a **VC 2.0** credential — `@context` naming
  `https://www.w3.org/ns/credentials/v2` first, and a `type` that names a credential.
  A signature proves who wrote the bytes, not that the bytes are a credential.
- The payload must be well-formed compacted JSON-LD (vc-jose-cose §5.4): a term or a type
  that no context defines is refused at build and at `Verify`, except that `Verify` ignores
  an unknown claim at the root of a JWT or SD-JWT payload (see
  [Behaviour changes](#behaviour-changes-since-v1150) for what it still refuses). Define your
  terms in a context of your own, or end `@context` with `https://www.w3.org/ns/credentials/undefined-terms/v2`.
- The `typ` header must match the format: a `vc+jwt` followed by disclosures is
  refused, and so is a `vc+sd-jwt` that does not end in `~`.
- `vc` and `vp` claims are forbidden in the payload (vc-jose-cose §1.1.2.1).

### <a name="vp-jose-cose"></a>Presentations secured as a JWT (`vp+jwt`)

`NewJOSEPresentation` is the presentation half. Credentials inside it are carried
**enveloped**, as vc-jose-cose §3.1.2 requires — the SDK wraps them for you:

```go
pres, err := vp.NewJOSEPresentation(vp.PresentationContents{
    Context:               []interface{}{"https://www.w3.org/ns/credentials/v2"},
    Types:                 []string{"VerifiablePresentation"},
    Holder:                holderDID,
    VerifiableCredentials: []vc.Credential{joseCred}, // a *vc.JOSECredential or *vc.COSECredential
}, vp.WithVerificationMethodKey("key-1"))
if err != nil {
    return err
}
err = pres.AddProofByProvider(holderSigner,
    vp.WithChallenge(nonceFromVerifier),
    vp.WithDomain("https://verifier.example"))
```

Each credential appears as an `EnvelopedVerifiableCredential` whose `id` is a data URL —
`data:application/vc+jwt,<token>`, `data:application/vc+sd-jwt,<token>` or, for a
`*vc.COSECredential`, `data:application/vc+cose;base64,<bytes>`. A bare credential, or a
Data Integrity one, is refused: it is not an enveloping scheme.

Pass `vp.WithSDSelectivePaths(paths)` (and, if you want another hash than sha-256,
`vp.WithSDHashAlgorithm`) to `NewJOSEPresentation` to issue a `vp+sd-jwt` instead. A
path to a claim the verifier decides on is refused (`@context`, `type`, `holder`,
`verifiableCredential`, `iss`, `aud`, `exp`, `nbf`, `cnf`, `nonce`, `iat`, the validity
window, `credentialStatus`, `credentialSchema`, `relatedResource`), and so is a
top-level path: the builder writes no `exp` or `nbf`. A parsed token is
refused when a disclosure supplies `type`, `holder`, `iss` or `cnf`, which the proof and
key-binding checks read from the signed payload. A token from another holder may
conceal top-level claims; a withheld top-level digest cannot be told from a claim
`Verify` checks, so `Verify` refuses a presentation that lacks one of those listed under
[Behaviour changes](#behaviour-changes-since-v1150). `cnf` is not one of them: only
`vp.WithKBJWT` refuses a presentation that may withhold it. The holder reveals a subset with
`pres.Present(disclosures)`.
A verifier requires a KB-JWT with `vp.WithKBJWT(audience, nonce)`, checked against the
`cnf.jwk` in the signed payload; the SDK has no option to write that `cnf` nor a call
to sign a KB-JWT for a presentation, so the holder puts
`cnf` in `CustomFields` and signs the KB-JWT with `jose/sdjwt.NewKBJWT`. A presentation
with `cnf` is refused until the verifier passes that option or `vp.WithKBJWTNotRequired()`.
Without `vp.WithKBJWT`, `WithExpectedChallenge` and `WithExpectedDomain` bind the presentation
to the verifier through `nonce` and `aud`; `aud` follows the rule of `vp+jwt` either way.

#### Binding a presentation to the verifier

A presentation made for one verifier should not verify at another. Both data models
carry that binding, in different places:

| Data model | Where | Verify with |
|---|---|---|
| `vp+jwt`, `vp+sd-jwt`, VC 1.1 JWT, `vp+cose`, `JwtProof2020` | the `aud` claim: must list the verifier when it names itself, must be absent when it does not | `WithExpectedDomain`, plus `WithRequireAudience` to require it |
| JSON-LD Data Integrity | `proof.domain`, checked when the verifier names itself | `WithExpectedDomain`, plus `WithRequireAudience` to require it |

```go
err = pres.Verify(
    vp.WithRequireAudience(),                            // refuse an unbound presentation
    vp.WithExpectedDomain("https://verifier.example"),   // ...bound to me
    vp.WithExpectedChallenge(nonceFromVerifier),         // ...and fresh
)
```

`WithRequireAudience` **must** be paired with `WithExpectedDomain`. Alone it is a
configuration error and verification fails with `vp.ErrAudienceUnbound` — checking that
*some* audience exists checks nothing worth having, because a presentation minted for a
different verifier carries one too. `WithExpectedDomain` is also passed to every
embedded credential as `vc.WithExpectedAudience`.

### <a name="vc-cose"></a>Credentials and presentations secured with COSE (`vc+cose`, `vp+cose`)

`NewCOSECredential` and `NewCOSEPresentation` secure a VC 2.0 document as a COSE_Sign1
message ([vc-jose-cose](https://www.w3.org/TR/vc-jose-cose/) §3.3, RFC 9052). The document
is the payload. The SDK writes the signing time as `iat` (VC-JOSE-COSE §3.3.3) in the
protected CWT Claims header and no other claim there; it reads `iss`, `aud`, `exp` and
`nbf` another issuer puts there, and holds `aud` to the rule of a JWT's (RFC 8392
§3.1.3). On a presentation, `WithChallenge` and `WithDomain` go
into the payload as `nonce` and `aud`, as on `vp+jwt` (see below for why). The
protected header carries
`alg` (ES256 for P-256, ES256K for secp256k1), the verification method as `kid`, the
content type `application/vc` or `application/vp`, `typ` `application/vc+cose` or
`application/vp+cose`, and the CWT Claims header (label 15, RFC 9597) with the signing
time as `iat` (key 6, an integer). `Serialize` returns the message as a `[]byte` (CBOR
tag 18), and `GetType` reports `vc.TypeCOSE` / `vp.TypeCOSE`. `GetContents` returns the
payload byte for byte as signed (or as it will be signed, before `AddProofByProvider`). A
builder keeps none of the maps it was given, only those bytes and one decode of them that
every check reads. On `vc+cose` and `vp+cose`, `ExtractField` returns a copy of the value
it finds in that decode: changing it changes neither `GetContents` nor what `Verify`
decides.

Readers require `typ`: RFC 9596 §2 makes it OPTIONAL and VC-JOSE-COSE §3.3.1 and §3.3.2
say it SHOULD be the media type, but the SDK requires it on purpose, so a `vc+cose` is
never read as a `vp+cose` or the reverse. `typ` must name the full media type
(`application/vc+cose`, not `vc+cose`), in any case; media type parameters are ignored.
Whitespace is allowed only before a `;` (RFC 9110 §5.6.6), so `"application/vc+cose "` is
refused.

```go
cred, err := vc.NewCOSECredential(vc.CredentialContents{
    Context:   []interface{}{"https://www.w3.org/ns/credentials/v2"},
    ID:        "urn:uuid:" + uuid.NewString(),
    Issuer:    issuerDID,
    Types:     []string{"VerifiableCredential"},
    ValidFrom: time.Now(),
    Subject:   []vc.Subject{{ID: holderDID, CustomFields: map[string]interface{}{"name": "A"}}},
}, vc.WithVerificationMethodKey("key-1"))
if err != nil {
    return err
}
if err := cred.AddProofByProvider(signerProvider); err != nil {
    return err
}
serialized, err := cred.Serialize()
if err != nil {
    return err
}
msg := serialized.([]byte) // COSE_Sign1 bytes

// Verifying: ParseCredential recognises COSE_Sign1 input by its tag.
parsed, err := vc.ParseCredential(msg)
if err != nil {
    return err
}
err = parsed.Verify()
```

A presentation carries its credentials enveloped, as on `vp+jwt`: a `*vc.COSECredential`
becomes `data:application/vc+cose;base64,<bytes>` and a `*vc.JOSECredential` its
`vc+jwt` or `vc+sd-jwt` data URL. `WithChallenge` and `WithDomain` go into the signed
payload as `nonce` and `aud`, as on `vp+jwt`, passed to `NewCOSEPresentation` or to
`AddProofByProvider`. `nonce` stays in the payload because every nonce claim in the CWT
registry is a byte string (key 10, RFC 9711 §4.1, 8 to 64 bytes) and `WithChallenge` is
a text string; `aud` stays beside it so a verifier reads the challenge and domain from
one place on both envelopes.

```go
pres, err := vp.NewCOSEPresentation(vp.PresentationContents{
    Context:               []interface{}{"https://www.w3.org/ns/credentials/v2"},
    Types:                 []string{"VerifiablePresentation"},
    Holder:                holderDID,
    VerifiableCredentials: []vc.Credential{cred},
}, vp.WithVerificationMethodKey("key-1"))
if err != nil {
    return err
}
err = pres.AddProofByProvider(holderSigner,
    vp.WithChallenge(nonceFromVerifier),
    vp.WithDomain("https://verifier.example"))
if err != nil {
    return err
}
serializedVP, err := pres.Serialize()
if err != nil {
    return err
}

// Verifier: Verify checks the holder's proof, then every enclosed credential.
parsedVP, err := vp.ParsePresentation(serializedVP.([]byte))
if err != nil {
    return err
}
err = parsedVP.Verify(
    vp.WithExpectedChallenge(nonceFromVerifier),
    vp.WithExpectedDomain("https://verifier.example"))
```

What these routes enforce:

- The payload must be a **VC 2.0** credential or presentation, as on `vc+jwt` and
  `vp+jwt`, and carry no `vc` or `vp` claim. vc-jose-cose §1.1.2.1 forbids `vc` and `vp` in a JWT
  Claims Set only; the SDK refuses them in a COSE payload too, because its signer rule
  reads a nested `vc` or `vp` object as the VC 1.1 document. The builders run
  the parser on the message before resolving the DID, so a document the parser would
  refuse is refused at build.
- `iss` (1), `aud` (3), `exp` (4), `nbf` (5) and `iat` (6) are read from the CWT Claims
  header in the protected header only, and play the roles their `vc+jwt` namesakes play:
  `iss` must match `issuer` (or `issuer.id`; `holder` on a presentation), `aud` is held
  to the rule in [Audience (`aud`) is checked on every JWT and CWT](#audience-aud-is-checked-on-every-jwt-and-cwt),
  `exp` and `nbf` bound the signature and are checked by `Verify` with the same leeway,
  and `iat` is the issuance time of the signature (vc-jose-cose §3.3.3), whose type is
  checked; a key is not judged by it. Members of
  those names in the payload are document data and are not read, except a presentation's
  `aud`, which `WithDomain` writes there and which is held to the same rule (see the
  `vp+cose` bullet under Audience). A CWT Claims header in
  the unprotected header must be a map but is not read (RFC 9597 §1, §2); one in both
  headers is refused (RFC 9597 §2). `iss` must be a text string, non-empty when the
  message is verified, `aud` a text string or an array of text strings, and `exp`,
  `nbf`, `iat` an integer or a floating-point number, with no CBOR tag (RFC 8392 §4, §5); other claims are ignored
  (RFC 8392 §3).
- The key is looked up as on the JWT routes: the resolved document must be the
  issuer's (or holder's) DID document, and the `kid` must be granted `assertionMethod`
  (or `authentication`) there.
- The `kid`, a byte string, is read from the protected header, or from the unprotected
  header when the protected one has none (RFC 9052 §3.1 allows either). An unprotected
  `kid` is only a hint: the key it names must still pass the lookup above, and it does not name
  the signer of a `vp+cose` that has neither `holder` nor `iss`.
- `alg` must be in the protected header, so the signature covers it: a message without
  it there, or with `alg` in the unprotected header, is refused (RFC 9052 §3.1).
- A header label this SDK does not read, integer or text, is ignored
  (vc-jose-cose §3.3.3). A label of another CBOR type, a repeated label, a `crit` or
  `typ` in the unprotected header, or a `crit` label it does not process is refused
  (RFC 9052 §3, §3.1; RFC 9596 §2).
- `Hash` is the SHA-256 of the COSE_Sign1 bytes, so a re-encoded message is another
  credential.
- Selective disclosure, `WithKBJWT` and `WithConfirmationKey` are JOSE-only and are
  refused here. `GetSigningInput` and `AddCustomProof` return an error: a COSE signature
  covers the `Sig_structure` (RFC 9052 §4.4), not the payload. To sign with a key held
  in an HSM, pass a `signer.SignerProvider` that calls it to `AddProofByProvider`.

### <a name="ecdsa-sd-2023"></a>ecdsa-sd-2023 (Selective Disclosure for JSON-LD)

While **SD-JWT** (above) provides selective disclosure for **JWT** credentials, the SDK also supports **`ecdsa-sd-2023`** — selective disclosure for **JSON-LD / Data Integrity** credentials. It follows the W3C [Data Integrity ECDSA Cryptosuites](https://www.w3.org/TR/vc-di-ecdsa/) `ecdsa-sd-2023` mechanism, signing with **P-256 (secp256r1)** as mandated by the spec — both the issuer base signature and the per-statement ephemeral key are P-256. The issuer's P-256 key is published in its DID document as a `Multikey` (VC DI-ECDSA §2.1.1); the SDK also reads a `publicKeyJwk` with `crv: P-256`. The implementation is **byte-exact conformant** with the W3C worked example — the canonical N-Quads, HMAC label map, `proofValue` (CBOR + base64url multibase), and base58btc `Multikey` encoding all match the published vectors — so proofs interoperate with conformant `ecdsa-sd-2023` verifiers, not just other instances of this SDK.

**How it differs from SD-JWT:** SD-JWT uses salted-hash disclosures on a JWT; `ecdsa-sd-2023` produces a JSON-LD `DataIntegrityProof` and works by RDF-canonicalizing the credential into individual statements, signing each non-mandatory statement with an ephemeral key, and letting the Holder derive a proof that reveals only a chosen subset.

**Roles:**

- **Issuer**: Signs the credential and declares which claims are **mandatory** (always disclosed). Every other claim becomes selectively disclosable. Output is a *base proof* (cryptosuite `ecdsa-sd-2023`).
- **Holder**: Derives a new credential that reveals the mandatory claims plus a chosen subset; hidden claims are removed from the credential entirely.
- **Verifier**: Verifies the derived proof using the issuer's public key resolved from its DID document.

#### Issuer: creating a base credential

```go
// ecdsa-sd-2023 signs with P-256. Provide a P-256 key (in-memory, hex, or HSM):
issuerSigner, _ := signer.NewP256Provider(issuerP256PrivateKey)  // *ecdsa.PrivateKey
// or: signer.NewP256ProviderFromHex(hexScalar)
// or: signer.NewP256Func(func(digest []byte) ([]byte, error) { return hsm.SignP256(digest) })

cred, _ := vc.ParseECDSASDCredential(credentialJSON)

// Mandatory paths are always disclosed; everything else is selectable, and a verifier cannot
// see what the holder left out. Add "validUntil", "credentialStatus" and the other members
// listed under "Selective disclosure and mandatoryPointers" when the credential has them.
err := cred.AddProofByProvider(
    issuerSigner,
    []string{"issuer", "validFrom", "credentialSubject.id"}, // mandatory paths
    vc.WithVerificationMethodKey("key-1"),
    vc.WithResolver(resolver), // or rely on vc.Init(baseURL)
)
baseVC, _ := cred.Serialize()
```

#### Holder: deriving a selective-disclosure credential

```go
// Check every @context in baseVCBytes first: see "What this leaves to the verifier".
base, _ := vc.ParseECDSASDCredential(baseVCBytes)

// Reveal only name + dob (plus the issuer's mandatory claims); hide the rest.
derived, _ := base.Derive([]string{
    "credentialSubject.name",
    "credentialSubject.dob",
})
derivedVC, _ := derived.Serialize()
```

#### Verifier: verifying a derived credential

```go
cred, _ := vc.ParseJSONCredential(derivedVCBytes)
if err := cred.Verify(vc.WithResolver(resolver)); err != nil {
    // invalid / tampered
}
// Hidden claims are absent:
cred.ExtractField("credentialSubject.email") // -> nil
```

**Notes:**

- **Paths** use dot-notation (`"credentialSubject.name"`), the same style as SD-JWT.
- **Keys:** P-256 (secp256r1). VC DI-ECDSA §2.1.1 expresses the issuer's key as a `Multikey`; the SDK also accepts a P-256 `publicKeyJwk` (`kty: EC`, `crv: P-256`). The per-statement ephemeral key embedded in the proof is also P-256.
- **Proof format:** `type: DataIntegrityProof`, `cryptosuite: ecdsa-sd-2023`. The `proofValue` is a multibase-base64url CBOR structure with a base (`0xd95d00`) or derived (`0xd95d01`) header.
- **Repeated values:** a value written twice in two forms, such as `["a", {"type": "http://www.w3.org/2001/XMLSchema#string", "@value": "a"}]`, signs, but no credential derived from it verifies. Write it once.
- **Blank nodes:** handled via the spec's HMAC blank-node label map. Internal `urn:bnid:` skolemization is only a canonicalization aid and does **not** appear in the issued or derived credential body.

#### Summary

| Role | Action |
|------|--------|
| **Issuer** | `vc.ParseECDSASDCredential(json)` → `AddProofByProvider(signer, mandatoryPaths, ...)` → `Serialize()` → base VC |
| **Holder** | `vc.ParseECDSASDCredential(baseVC)` → `Derive(selectivePaths)` → `Serialize()` → derived VC |
| **Verifier** | `vc.ParseCredential(derivedVC)` → `Verify(vc.WithResolver(...))` → revealed claims only |

## <a name="vc-example"></a>Example

```go
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

func main() {
	const issuerDID = "did:nda:testnet:0x8b3b1dee8e00cb95f8b2a1d1a9a7cb8fe7d490ce"

	// The issuer's P-256 key. In production it lives in a KMS or Vault and the
	// SDK signs through a signer.SignerProvider backed by it.
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatalf("Failed to generate private key: %v", err)
	}
	issuerSigner, err := signer.NewP256Provider(privateKey)
	if err != nil {
		log.Fatalf("Failed to create signer: %v", err)
	}

	// Resolve the issuer's DID. In production vc.Init("https://api.ndadid.vn/api/v1/did")
	// sets the resolver once; a static DID document keeps this example offline.
	vm, err := verificationmethod.NewP256VM(issuerDID, "key-1", &privateKey.PublicKey)
	if err != nil {
		log.Fatalf("Failed to build verification method: %v", err)
	}
	resolver := verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(issuerDID, vm))

	// Define credential contents
	vcc := vc.CredentialContents{
		Context: []interface{}{
			"https://www.w3.org/ns/credentials/v2",
			map[string]interface{}{
				// Map custom terms to IRIs in a namespace you control.
				"VerifiableAttestation":      "https://example.com/ns#VerifiableAttestation",
				"VerifiableEducationalID":    "https://example.com/ns#VerifiableEducationalID",
				"eduPersonScopedAffiliation": "https://example.com/ns#eduPersonScopedAffiliation",
				"identifier":                 "https://example.com/ns#identifier",
			},
			// VCDM 2.0 §5.2: undefined-terms/v2 must be the last @context entry
			// when the document uses terms no other context defines.
			"https://www.w3.org/ns/credentials/undefined-terms/v2",
		},
		ID: "urn:uuid:db2a23dc-80e2-4ef8-b708-5d2ea7b5deb6",
		Types: []string{
			"VerifiableCredential",
			"VerifiableAttestation",
			"VerifiableEducationalID",
		},
		Issuer:     issuerDID,
		ValidFrom:  time.Date(2025, 11, 11, 0, 0, 0, 0, time.UTC),
		ValidUntil: time.Date(2030, 11, 11, 0, 0, 0, 0, time.UTC),
		Subject: []vc.Subject{
			{
				ID: "did:nda:testnet:0x1f9090aae28b8a3dceadf281b0f12828e676c326",
				CustomFields: map[string]interface{}{
					"identifier":                 "c305487c-52ae-459e-b3d9-2a8d0a1b96e3",
					"eduPersonScopedAffiliation": []interface{}{"student"},
					"isActive":                   true,
				},
			},
		},
		CredentialStatus: []vc.Status{
			{
				ID:                   "https://university.example/credentials/status/3#94567",
				Type:                 "BitstringStatusListEntry",
				StatusPurpose:        "revocation",
				StatusListIndex:      "94567",
				StatusListCredential: "https://university.example/credentials/status/3",
			},
		},
	}

	// Create the credential (JSON format) and add a Data Integrity proof
	credential, err := vc.NewJSONCredential(vcc)
	if err != nil {
		log.Fatalf("Failed to create credential: %v", err)
	}
	err = credential.AddProofByProvider(issuerSigner,
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		log.Fatalf("Failed to add proof: %v", err)
	}

	// Serialize the credential to JSON
	vcSerialized, err := credential.Serialize()
	if err != nil {
		log.Fatalf("Failed to serialize VC: %v", err)
	}
	vcJSON, err := json.Marshal(vcSerialized)
	if err != nil {
		log.Fatalf("Failed to marshal VC: %v", err)
	}
	fmt.Printf("VC with Embedded Proof:\n%s\n\n", vcJSON)

	// Parse the credential and verify its proof
	verifyVC, err := vc.ParseCredential(vcJSON, vc.WithVerifyProof(), vc.WithResolver(resolver))
	if err != nil {
		log.Fatalf("Failed to parse VC: %v", err)
	}
	fmt.Println("Parsed VC type:", verifyVC.GetType())
	fmt.Println("Proof verified successfully")

	// The same contents as a compact token (vc+jwt)
	jwtCredential, err := vc.NewJOSECredential(vcc,
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		log.Fatalf("Failed to create vc+jwt credential: %v", err)
	}
	err = jwtCredential.AddProofByProvider(issuerSigner, vc.WithResolver(resolver))
	if err != nil {
		log.Fatalf("Failed to add proof to vc+jwt credential: %v", err)
	}
	jwtSerialized, err := jwtCredential.Serialize()
	if err != nil {
		log.Fatalf("Failed to serialize vc+jwt credential: %v", err)
	}
	fmt.Printf("vc+jwt Credential:\n%s\n", jwtSerialized)
}
```

**Notes:**

- The example runs offline: a static DID document stands in for the resolver that `vc.Init` configures.
- The signing key must be the one the issuer's DID document lists under the key you name with `vc.WithVerificationMethodKey`.
- The package assumes you are familiar with W3C Verifiable Credentials standards.
- Use `vc.WithSchemaValidation()` with `vc.WithSchemaLoader(load)` to enable schema validation during creation/parsing.
- Use `vc.WithVerifyProof()` to enable proof verification during parsing.
- The `Credential` interface works with both JSON and JWT formats seamlessly.

---

# Verifiable Presentation (VP) Package

## <a name="vp-features"></a>Features

- Create W3C Verifiable Presentations in both JSON and JWT formats, and as COSE_Sign1 (`vp+cose`)
- Add ECDSA cryptographic proofs using holder's private key
- Parse and verify presentation structure and proofs
- Support for custom contexts and presentation types
- DID resolution for proof verification
- Flexible options for validation and verification

## <a name="vp-usage"></a>Usage

### Prerequisites for Creating a VP

To create a Verifiable Presentation, you need:

1. **Holder Private Key**: Generate securely using `crypto/ecdsa` package, then convert to hex format
2. **Verification Method**: DID identifier with key fragment for the holder
3. **Verifiable Credentials**: Array of VCs to include in the presentation
4. **DID Resolution Endpoint**: Initialize the VP package with a DID resolver URL

### Creating a Verifiable Presentation

1. Initialize the VP package with a DID resolver endpoint
2. Create or obtain Verifiable Credentials to include
3. Define presentation contents using `vp.PresentationContents`
4. Create the presentation using `vp.NewJSONPresentation()`, or `vp.NewJOSEPresentation()`
   for a compact `vp+jwt`. `vp.NewJWTPresentation()` issues VC 1.1 JWT presentations: its
   contents name the VC 1.1 context.
   `vp.NewJSONPresentation()` carries a signed vc+jwt or vc+sd-jwt (`vc.JOSECredential`)
   or vc+cose (`vc.COSECredential`) as a VCDM 2.0 §4.13 `EnvelopedVerifiableCredential`,
   a `data:application/vc+jwt,…`, `data:application/vc+sd-jwt,…` or
   `data:application/vc+cose;base64,…` URL that the presentation's proof covers; the
   presentation's `@context` must then start with the v2 context (VCDM 2.0 §4.3). A credential that cannot go
   in a JSON presentation (a VC 1.1 JWT, an enveloped credential in a presentation whose
   `@context` does not start with the v2 context, or any credential that serializes to a
   non-object) is refused with `vp.ErrCredentialNotCarried`.
   Present VC 1.1 JWT credentials with `vp.NewJWTPresentation()`.
5. Add a cryptographic proof using `AddProofByProvider()` with a signer provider
6. Serialize and verify the presentation

### Parsing a Verifiable Presentation

1. Use `vp.ParsePresentation()` to parse both JSON and JWT presentations
2. Use `vp.ParsePresentationWithValidation()` for automatic validation and verification
3. Access presentation data using the `Presentation` interface methods

### Adding Proofs/Signatures

The SDK signs via a pluggable signer provider (Vault/HSM/local).

```go
holderSigner, err := signer.NewDefaultProvider(privateKeyHex) // local/dev only
if err != nil { /* handle */ }

// Add cryptographic proof (works for both JSON and JWT)
err = presentation.AddProofByProvider(holderSigner)
```

### Available Options

The VP package provides several options to customize behavior:

#### **vp.WithVCValidation(opts ...vc.CredentialOpt)**

Verifies every credential embedded in the presentation. With no arguments
each credential's proof is verified, and its validity period under
`vp.WithCheckExpiration`. Any `vc.CredentialOpt` passed in is
forwarded to each credential's `Verify`, so the same checks available on a
standalone credential apply here — schema, revocation, and so on.

What the verifier sets on the presentation to say who it is, where to read from and how
much to accept holds for the credentials too: `WithResolver`, `WithBaseURL`,
`WithContextLoader`, `WithLeeway`, `WithCheckExpiration`, `WithJSONLDLimits`,
`WithMaxProofs`, `WithLegacyDocuments`, `WithAcceptKey`, `WithAcceptRevokedKeys` and
`WithExpectedDomain`. A `vc` option passed here overrides it for the credentials; either option
for keys replaces either one of the presentation. With neither `WithResolver` nor `WithBaseURL`, their DIDs
are read from the URL given to `vp.Init`; `vc.Init` does not reach them. Every other option
stays with the presentation:
`WithKnownContexts` and the key-binding options need their `vc` counterpart here.

`vc.WithKBJWT` passed here is required of every credential, and refuses one of a format that
carries no KB-JWT. To require it of some of them only, pass `vp.WithSkipVCValidation()` and
call `Verify` on each credential with its own options, resolver, audience and date check
included. `vc.WithKBJWTNotRequired()` here waives it for all of them.

`Presentation.Verify` verifies the embedded credentials' proofs by default,
after the presentation's own proof; `vp.WithSkipVCValidation()` turns that off. On
`ParsePresentation` and the `New*Presentation` constructors they are verified
only when `WithVCValidation` is passed. A presentation without
`verifiableCredential` is accepted (VCDM 2.0 §4.13: the property MAY be
present), except a `vp+sd-jwt` that leaves a top-level digest undisclosed, which may
hide it; `"verifiableCredential": []` or `null` is refused when parsed, since
a present value MUST hold one or more credentials. `vp.WithMaxCredentials`
bounds how many are verified.

```go
// Proof only
presentation, err := vp.ParsePresentation(data, vp.WithVCValidation())

// Proof + credentialSchema + revocation status
presentation, err := vp.ParsePresentation(data,
    vp.WithVCValidation(vc.WithSchemaValidation(), vc.WithSchemaLoader(loadSchema), vc.WithCheckRevocation()))
```

> Before this change `WithVCValidation()` always validated `credentialSchema`
> and rejected credentials without one. `credentialSchema` is optional in the
> VC Data Model, so schema validation is now opt-in via
> `vc.WithSchemaValidation()`.

#### **vp.WithMaxProofs(n)**

Refuses a JSON-LD presentation that carries more than `n` proofs, before its
embedded credentials are verified and before any DID is resolved, and holds each
embedded credential to the same `n`. Pass `vc.WithMaxProofs` through
`vp.WithVCValidation` to give the credentials another cap, or none with 0.

```go
err := presentation.Verify(vp.WithResolver(resolver), vp.WithMaxProofs(1),
    vp.WithVCValidation(vc.WithMaxProofs(2)))
```

#### **vp.WithMaxCredentials(n)**

Refuses a presentation that holds more than `n` credentials with
`vp.ErrTooManyCredentials`, before its own proof is checked, any DID is
resolved or any enclosed credential is parsed as a credential. It applies only
where the enclosed credentials are verified: `Presentation.Verify` unless
`vp.WithSkipVCValidation()` is passed, and `ParsePresentation` or a
`New*Presentation` constructor with `vp.WithVCValidation`. VCDM 2.0 sets no
limit, so none is set by default; `n <= 0` leaves the count unbounded. One `vc+jwt` or
`vc+sd-jwt` of 500 bytes costs about 3 ms and 2 MB of allocation, and a `vc+cose` nearly as much, so set `n` when you verify
presentations from holders you do not know.

```go
err := presentation.Verify(vp.WithResolver(resolver), vp.WithMaxCredentials(10))
if errors.Is(err, vp.ErrTooManyCredentials) {
    // refuse the request: the holder sent more credentials than this verifier accepts
}
```

#### **vp.WithVerifyProof()**

Enables proof verification during presentation parsing.

```go
// Parse presentation with proof verification
presentation, err := vp.ParsePresentation(data, vp.WithVerifyProof())

// Parse presentation with both VC validation and proof verification
presentation, err := vp.ParsePresentation(data, vp.WithVCValidation(), vp.WithVerifyProof())
```

On a JSON presentation with a proof other than `JwtProof2020`, this does not show that
`holder` signed: pass [`vp.WithRequireHolderMatch()`](#vpwithrequireholdermatch) for that.

On a JSON-LD `AddCustomProof` it also checks **the proof being attached**, before attaching it — same rule as `vc.WithVerifyProof()`. Here the check covers `proof.challenge` and `proof.domain` as well, since both are part of the proof configuration the signature commits to: a proof whose challenge or domain was edited after signing is refused where it is attached, and so is one at or past its `expires`. This is not replay protection: an old proof with its original nonce still verifies, and the verifier rejects it with `vp.WithExpectedChallenge` / `vp.WithExpectedDomain`. `AddCustomProof` compares nothing with those two options, so compare the proof's challenge and domain with the ones you asked to be signed yourself.

```go
err := presentation.AddCustomProof(proof, vp.WithVerifyProof(), vp.WithResolver(resolver))
// refused -> the presentation is unchanged, no proof attached
```

#### **vp.WithRequireHolderMatch()**

Requires a JSON presentation to carry a proof by its `holder`, and refuses with
`vp.ErrSignerNotHolder` when none is or when it names no `holder`, which VCDM 2.0 §4.13 allows
it to leave out. Proofs of other DIDs may stand beside it, and each must verify. It enables
proof verification. It does not compare `holder` with the subject of a credential. The
token formats and a `JwtProof2020` proof are always held to `holder`, or to `iss` when the token
names no `holder`. One that names neither is signed by the DID of its `kid`: `Verify` accepts it,
and this option refuses it. A token whose `iss` alone names the signer passes, so still check that
`holder` is not empty before you read it. A `vp+sd-jwt` that may be withholding its `holder` is
refused. Under `vp.WithLegacyDocuments` a hex proof by
`holder` does not show that `holder` made the presentation (see
[there](#legacy-documents-unsigned)): pass `vp.WithExpectedChallenge` too, as below, without
`vp.WithAcceptUnsignedChallenge`.

```go
err = presentation.Verify(vp.WithRequireHolderMatch(), vp.WithExpectedChallenge(nonce))
```

#### **vp.WithBaseURL(url)**

Sets a custom DID resolver base URL for proof verification. It reads the resolver's answers as
`vc.WithBaseURL` describes.

```go
// Verify presentation using custom resolver
err = presentation.Verify(vp.WithBaseURL("https://did-resolver.prod.company.com/api/v1/did"))
```

#### **vp.WithVerificationMethodKey(key)**

Sets the verification method key to sign with (e.g. `"key-2"`). When omitted, the SDK resolves the holder's DID and picks a method listed for `authentication`, by the rules under [`vc.WithVerificationMethodKey`](#vcwithverificationmethodkeykey). A presentation without a `holder` needs the full DID URL of the key (e.g. `"did:example:123#key-2"`), in every format.

For JSON presentations pass it when signing (`AddProofByProvider`); `NewJSONPresentation` / `ParseJSONPresentation` ignore it. For JWT presentations pass it to `NewJWTPresentation`; the JWT signing calls refuse it, since the header's `kid` is already fixed.

```go
// Use custom verification method key
err := presentation.AddProofByProvider(signer, vp.WithVerificationMethodKey("key-2"), vp.WithResolver(resolver))
```

#### **vp.WithReplaceProof()**

Lets a signing call replace a signature the presentation already carries. Without it, signing an already-signed JWT presentation (`vp+jwt` or VC 1.1 JWT) is refused.

It works only on a presentation built with `New*`. A parsed JWT presentation cannot be signed at all, with or without the option: build it again with `New*`.

The usual reason to need it: the verifier hands out a new challenge and the holder signs again.

```go
err := pres.AddProofByProvider(signer, vp.WithChallenge(newNonce), vp.WithReplaceProof())
```

> If that re-sign fails, the presentation keeps its old signature and its old
> nonce — the new challenge is only written once a signature covering it exists.

JSON-LD presentations add proofs to a list instead of replacing one, so their signing calls (`AddProof`, `AddProofByProvider`, `AddCustomProof`) refuse the option rather than silently appending.

Note: Setup DID resolver baseURL for resolve DID by call vc.Init(url), vp.Init(url)

- Default: https://api.ndadid.vn/api/v1/did

Supported Proof:

- type: DataIntegrityProof
- cryptosuite: ecdsa-rdfc-2019 (`proofValue` is multibase base58btc)

## <a name="vp-example"></a>Example

```go
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

func main() {
	const holderDID = "did:nda:testnet:0x8b3b1dee8e00cb95f8b2a1d1a9a7cb8fe7d490ce"

	// The holder's P-256 key. In production it lives in the wallet's key store.
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatalf("Failed to generate private key: %v", err)
	}
	holderSigner, err := signer.NewP256Provider(privateKey)
	if err != nil {
		log.Fatalf("Failed to create signer: %v", err)
	}

	// Resolve the holder's DID. In production vp.Init("https://api.ndadid.vn/api/v1/did")
	// sets the resolver once; a static DID document keeps this example offline.
	vm, err := verificationmethod.NewP256VM(holderDID, "key-1", &privateKey.PublicKey)
	if err != nil {
		log.Fatalf("Failed to build verification method: %v", err)
	}
	resolver := verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(holderDID, vm))

	// The credential to present. Here the holder issues one to itself to keep
	// the example short; usually it comes from vc.ParseCredential.
	credential, err := vc.NewJSONCredential(vc.CredentialContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
		Types:   []string{"VerifiableCredential"},
		Issuer:  holderDID,
		Subject: []vc.Subject{{ID: holderDID}},
	})
	if err != nil {
		log.Fatalf("Failed to create credential: %v", err)
	}
	err = credential.AddProofByProvider(holderSigner,
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		log.Fatalf("Failed to sign credential: %v", err)
	}
	vcList := []vc.Credential{credential}

	// Define presentation contents
	vpc := vp.PresentationContents{
		Context: []interface{}{
			"https://www.w3.org/ns/credentials/v2",
		},
		ID:                    "urn:uuid:abcd1234-5678-90ab-cdef-1234567890ab",
		Types:                 []string{"VerifiablePresentation"},
		Holder:                holderDID,
		VerifiableCredentials: vcList,
	}

	// Create the presentation (JSON format) and add a proof made with the holder's key
	presentation, err := vp.NewJSONPresentation(vpc)
	if err != nil {
		log.Fatalf("Failed to create presentation: %v", err)
	}
	err = presentation.AddProofByProvider(holderSigner,
		vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
	if err != nil {
		log.Fatalf("Failed to add proof: %v", err)
	}

	// Serialize the presentation to JSON
	presentationSerialized, err := presentation.Serialize()
	if err != nil {
		log.Fatalf("Failed to serialize presentation: %v", err)
	}
	presentationJSON, err := json.Marshal(presentationSerialized)
	if err != nil {
		log.Fatalf("Failed to marshal presentation: %v", err)
	}
	fmt.Printf("VP with Embedded Proof:\n%s\n\n", presentationJSON)

	// Parse the presentation, verify its proof and the credentials it holds
	parsedPresentation, err := vp.ParsePresentation(presentationJSON,
		vp.WithVCValidation(vc.WithResolver(resolver)),
		vp.WithVerifyProof(),
		vp.WithResolver(resolver))
	if err != nil {
		log.Fatalf("Failed to parse presentation: %v", err)
	}
	contents, err := parsedPresentation.GetContents()
	if err != nil {
		log.Fatalf("Failed to get presentation contents: %v", err)
	}
	fmt.Printf("Parsed Presentation Contents:\n%s\n", contents)
	fmt.Println("Proof verified successfully in the presentation")

	// A compact token instead (vp+jwt). It carries its credentials enveloped,
	// so the credential is issued as vc+jwt.
	jwtCredential, err := vc.NewJOSECredential(vc.CredentialContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
		Types:   []string{"VerifiableCredential"},
		Issuer:  holderDID,
		Subject: []vc.Subject{{ID: holderDID}},
	}, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		log.Fatalf("Failed to create vc+jwt credential: %v", err)
	}
	err = jwtCredential.AddProofByProvider(holderSigner, vc.WithResolver(resolver))
	if err != nil {
		log.Fatalf("Failed to sign vc+jwt credential: %v", err)
	}
	vpc.VerifiableCredentials = []vc.Credential{jwtCredential}
	jwtPresentation, err := vp.NewJOSEPresentation(vpc,
		vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
	if err != nil {
		log.Fatalf("Failed to create vp+jwt presentation: %v", err)
	}
	// The challenge and the domain come from the verifier's request.
	err = jwtPresentation.AddProofByProvider(holderSigner, vp.WithResolver(resolver),
		vp.WithChallenge("n-0S6_WzA2Mj"), vp.WithDomain("https://verifier.example"))
	if err != nil {
		log.Fatalf("Failed to add proof to vp+jwt presentation: %v", err)
	}
	jwtSerialized, err := jwtPresentation.Serialize()
	if err != nil {
		log.Fatalf("Failed to serialize vp+jwt presentation: %v", err)
	}
	fmt.Printf("vp+jwt Presentation:\n%s\n", jwtSerialized)
}
```

**Notes:**

- The example runs offline: a static DID document stands in for the resolver that `vp.Init` configures.
- The package assumes you are familiar with W3C Verifiable Presentations standards.
- Ensure your DID resolver endpoint is accessible and supports the DID methods you're using.
- VCs included in the presentation should be valid and properly signed.
- Use `vp.WithVCValidation()` to enable VC validation during presentation parsing.
- Use `vp.WithVerifyProof()` to enable proof verification during parsing.
- The `Presentation` interface works with both JSON and JWT formats seamlessly.

---

# DIDComm Package

## <a name="didcomm-features"></a>Features

- Key derivation from one party's public key and the other party's private key (secp256k1 ECDH)
- Encryption of messages with AES-GCM under that shared secret
- Decryption of those messages

Messages have the members of a flattened JWE, but they are this SDK's own form: use `didcomm` on both sides.

- The shared secret encrypts directly, although the header says `"alg":"ECDH-ES"`. A JWE or DIDComm library does not read
  these messages.
- The `protected` header is not authenticated. `DecryptJWE` ignores it, and an application must not rely on it.
- Both parties derive one key, used in both directions. A message sent back to its author decrypts, and so does one
  delivered twice. If that matters, put the sender, the recipient and an identifier in the plaintext and check them.
- The key of two key pairs never changes. Whoever gets either private key reads every message between the two, past ones
  included, and can write as either. Use key pairs made for this, not ones that sign, and change one before 2^32 messages.
- Take the other party's public key from a source you trust, not from the message. A message that decrypts was then
  written by one of the two parties; the key does not say which.
- `DecryptJWE` does not limit the size of a message and takes several times that size in memory. Limit it before the call.
- **A malformed message can stop the program.** `DecryptJWE` ends the process, which `recover` cannot prevent, when `iv`,
  `ciphertext` or `tag` is not unpadded base64url, and panics when `iv` is missing or not 12 bytes. Before you pass in a
  message from outside, unmarshal it into `didcomm.JWE` with `encoding/json`, decode its `IV`, `Ciphertext` and `Tag` with
  `base64.RawURLEncoding`, and check that `IV` gives 12 bytes. Use that type, not a map: `DecryptJWE` also reads a member
  named `IV` or `Iv`, and the last one counts.

## <a name="didcomm-usage"></a>Usage Example

```go
package main

import (
	"encoding/hex"
	"fmt"
	"log"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/pilacorp/go-credential-sdk/didcomm"
)

func main() {
	// secp256k1 key pairs of the sender and the recipient.
	senderKey, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		log.Fatalf("Failed to generate sender key: %v", err)
	}
	recipientKey, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		log.Fatalf("Failed to generate recipient key: %v", err)
	}

	// Each side combines its own private key with the other side's public key.
	senderSecret, err := didcomm.GetFromKeys(
		hex.EncodeToString(recipientKey.PubKey().SerializeCompressed()),
		hex.EncodeToString(senderKey.Serialize()))
	if err != nil {
		log.Fatalf("Failed to derive the sender's secret: %v", err)
	}
	recipientSecret, err := didcomm.GetFromKeys(
		hex.EncodeToString(senderKey.PubKey().SerializeCompressed()),
		hex.EncodeToString(recipientKey.Serialize()))
	if err != nil {
		log.Fatalf("Failed to derive the recipient's secret: %v", err)
	}

	message := `{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"]}`

	jweOutput := didcomm.Encrypt(senderSecret, message)
	fmt.Printf("JWE Output: %s\n", jweOutput)

	plaintext, err := didcomm.DecryptJWE(jweOutput, recipientSecret)
	if err != nil {
		log.Fatalf("Failed to decrypt: %v", err)
	}
	fmt.Printf("Plaintext: %s\n", plaintext)
}
```

## <a name="didcomm-api"></a>API

- `GetFromKeys(senderPubHex, receiverPrivHex string) ([]byte, error)`: Returns the 32-byte shared secret of one party's public key and the other party's private key. Both are hex without `0x`; the private key must be 32 bytes holding a number from 1 to n-1, where n is the order of secp256k1 (`secp256k1.S256().N`). The function does not check that: an empty or zero private key gives 32 zero bytes, a secret everyone knows, and no error.
- `Encrypt(key []byte, plaintext string) string`: Encrypts plaintext under the shared secret and returns the message. A key that is not 16, 24 or 32 bytes ends the process.
- `DecryptJWE(jweStr string, sharedKey []byte) (string, error)`: Decrypts a message `Encrypt` wrote under the same shared secret. Text that is not JSON, a member that is not a string, a wrong key, a key that is not 16, 24 or 32 bytes, and a missing or changed `ciphertext` or `tag` are errors. The malformed messages described under Features end the process or panic instead. Messages written by a release before v1.5.10 do not decrypt as they are: set their `tag` to an empty string first. That `tag` held the first 16 bytes of the shared secret, so treat those messages as sensitive and change the key pairs.

---

# <a name="vccontract-package"></a>On-Chain VC Verification (vccontract) Package

`credential/vccontract` is a lightweight, **read-only** client for the Credential
Registry smart contract. It lets a holder or any third party verify that a
Verifiable Credential (VC) hash is anchored on-chain — without a private key and
without spending gas.

The issuer service groups VC hashes per issuer into Merkle trees and anchors each
tree's **root** on-chain. A VC hash is a **leaf**; membership is proven with a
Merkle **proof** (the ordered sibling hashes). This package folds the proof into a
root locally and asks the chain whether that issuer anchored it — it does not
build trees or submit transactions.

**The contract keeps no roots in storage.** An anchoring is the log its
transaction emitted, and logs are never overwritten — so a proof, once issued,
stays checkable however the issuer's trees grow afterwards. It also means
verification needs the transaction hash the proof was issued against.

## <a name="vccontract-features"></a>Features

- Verify a VC hash against the transaction that anchored it, by reading that
  transaction's logs
- Reads five event shapes: the three the current contract emits and the two its
  predecessor did, so credentials anchored before the upgrade keep verifying
- Checks which contract emitted a log — anyone can deploy one emitting the same
  event signatures
- Read-only: no private key, no gas, no transactions
- Self-contained (only depends on `go-ethereum`); the contract ABI is embedded

## <a name="vccontract-usage"></a>Usage

You supply the proof components directly (this package calls no service but the
chain's node). They typically come from the service that anchored the credential,
with the `TxHash` of the anchoring.

```go
import "github.com/pilacorp/go-credential-sdk/credential/vccontract"

registry, err := vccontract.NewCredentialRegistry(
    "https://rpc-testnet-new.pila.vn",
    "0x...CurrentDeployment",
    // Every earlier deployment whose anchorings must keep verifying. Leave one
    // out and every credential anchored by it reads as never anchored.
    "0x...PreviousDeployment",
)
if err != nil {
    log.Fatal(err)
}
defer registry.Close() // reuse one registry across calls; Close on shutdown

ok, err := registry.VerifyVCHashByTx(context.Background(), &vccontract.VerifyByTxRequest{
    IssuerAddress:   "0x...Issuer",
    Leaf:            "0x...vcHash",              // 32-byte hex
    Proof:           []string{"0x...", "0x..."}, // sibling hashes (empty for a single-leaf tree)
    TxHash:          "0x...",                    // from the service that anchored it — store it with the VC
    ContractAddress: "0x...",                    // optional; pins the lookup to one deployment
})
if errors.Is(err, vccontract.ErrTxNotFound) {
    // unknown or not yet mined — worth retrying
}
```

> **`TxHash` is part of the proof, not metadata.** Store it alongside the VC: a
> proof without it cannot be checked. If it is lost, ask the service that anchored the
> credential for it.

A runnable example lives in [`credential/examples/vccontract/verifybytx`](credential/examples/vccontract/verifybytx).

### What a `true` proves — and what the verifier must supply itself

A `true` means exactly one thing:

> **an anchoring of this root was recorded under this issuer address — by the issuer itself or by a WRITER of a trusted deployment — and this leaf is in it.**

Two of the inputs decide what that sentence is *about*, and neither can be taken
from whoever is presenting the credential.

- **`Leaf` — hash the VC yourself.** The tree hashes sibling pairs but does not
  hash leaves, so a leaf and an inner node are both just 32 bytes and the fold
  cannot tell them apart. An inner node, presented with the rest of its path,
  reproduces the anchored root one step shorter — and verification says true,
  correctly: that value really is in the tree. It says nothing about any
  credential. Only hashing the document in front of you ties the answer to that
  document. For one anchored by v1.15.1 or earlier, when `cred.Hash()` gives false,
  try `vc.LegacyHash(cred)`: [some hashes changed](#upgrading-from-pipratejson-gold).
  Two credentials that differ only in what those releases left unsigned share it.
- **`IssuerAddress` — derive it from the VC's own `issuer`, and check it against
  the issuers you trust.** The contract lets any address anchor roots under itself
  (`anchorTreeRoot` and `batchAnchorIssuerTreeRoots` accept the caller as its own
  issuer). So anyone can build a tree containing anything, anchor it under an
  address they control, and hand over a valid proof. `true` then means "that
  address anchored this" — true, and worthless.

`TxHash` and `ContractAddress` are safe to take from the bundle: they cannot make
a false claim verify. A bad one yields `false`, or an error — `ErrTxNotFound` for
an unknown hash, `ErrUntrustedContract` for an untrusted pin — so cap retries on
`ErrTxNotFound` when the hash came from the holder.

`Proof` is as safe as the way the issuer made its leaves. An issuer that anchors a
hash someone handed it may be anchoring `keccak256(a, b)`: `a` then verifies, with
`b` as its first sibling, though the issuer never saw it. The contract records no
leaf count, so this package cannot tell. An issuer prevents it by computing every
leaf from the credential it signed. A verifier that has the tree's leaf count from
the issuer, not from the holder, can check it too: `IsRootAnchored`, then
[`vcanchor.VerifyReceiptForVC`](credential/vcanchor/README.md#receipt), which refuses a proof of the wrong length.

### Reading the result

`(true, nil)` means the chain attests the leaf. `(false, nil)` means **the chain
was asked and it does not** — the proof folds to no root this transaction anchored
for this issuer, or the transaction reverted and so anchored nothing. Both are
verdicts, not failures.

An error means **the chain could not be asked**, and nothing was established
either way. Errors worth branching on: `ErrTxNotFound` (unknown or not yet mined),
`ErrUntrustedContract` (a pinned `ContractAddress` this client was not configured
to trust).

A caller that needs to tell a reverted transaction apart from a proof that simply
does not match calls `IsRootAnchored` directly — the layer below, which returns
`ErrTxReverted` unchanged. It is keyed on the root rather than the leaf, so fold
first with the exported `FoldProof`; reimplementing that rule risks a fold that
differs in some detail and produces a different root with nothing to signal it.

### Why the transaction hash is required

There is no tree index any more. The contract records an anchoring as
`(issuer, root)` and nothing else, so "what root did tree 7 get?" has no single
answer: one transaction anchors many of an issuer's trees and nothing in the log
tells them apart.

Folding the proof first removes the need for a tiebreaker. Every root in the log
is one the issuer really anchored, so finding your folded root among them proves
exactly what verification is for.

### Trusting the right contract

Reading a root from a log means trusting whoever emitted it, and anyone can deploy
a contract emitting these exact event signatures. The client therefore only
believes logs from the addresses passed to `NewCredentialRegistry`. Setting
`ContractAddress` narrows that further to the one deployment that anchored the
proof; it must already be trusted, or the call returns `ErrUntrustedContract` —
pinning can only narrow what is believed, never widen it.

## <a name="vccontract-api"></a>API

- `NewCredentialRegistry(rpcURL, contractAddress string, alsoTrust ...string) (*CredentialRegistry, error)` — a `ws` or IPC endpoint is connected here, an `http` one is contacted by the first call. `alsoTrust` names earlier deployments whose anchoring logs are still to be believed.
- `(*CredentialRegistry) VerifyVCHashByTx(ctx, *VerifyByTxRequest) (bool, error)` — verify a VC hash against the transaction that anchored it. **This is the one to use.**
- `(*CredentialRegistry) IsRootAnchored(ctx, txHash common.Hash, issuer common.Address, root [32]byte) (bool, error)` — whether a transaction records this issuer anchoring this root. Reports the chain's state rather than a verdict: returns `ErrTxNotFound` and `ErrTxReverted` instead of folding them into `false`.
- `(*CredentialRegistry) IsRootAnchoredAtContract(ctx, txHash, issuer, root, contractAddress common.Address) (bool, error)` — the same, restricted to one deployment.
- `(*CredentialRegistry) Close()` — release the RPC connection.

**Deprecated.** These call contract functions the current deployment does not
have, so against it they can only fail; they work solely against an older one that
still keeps roots in storage.

- `(*CredentialRegistry) VerifyVCHashOnChain(ctx, *VerifyRequest) (bool, error)`
- `(*CredentialRegistry) GetTreeRoot(ctx, issuer string, treeIndex uint64) ([32]byte, error)`
- `(*CredentialRegistry) HasTree(ctx, issuer string, treeIndex uint64) (bool, error)`
- `(*CredentialRegistry) GetAnchoredRoot(ctx, txHash, issuer, treeIndex uint64) ([32]byte, error)` — kept for source compatibility with v1.9.x. Reads the legacy `BatchTreesUpdated` event only, so a root anchored by the current contract is never found through it (`ErrRootNotAnchored`). Use `IsRootAnchored`.

A call whose context has no deadline ends after 30 seconds, and so does connecting.
What an error text shows of the RPC URL and of the node's answer is described in
[the package README](credential/vccontract/README.md#timeouts-and-error-texts).

> Reuse a single `CredentialRegistry` across calls (it holds a live,
> concurrency-safe RPC client) and `Close()` it on shutdown rather than creating
> one per request.

---


## Key Differences from Previous Version

### Verifiable Credentials (VC)

- **Unified Interface**: Single `Credential` interface for both JSON and JWT formats
- **Constructor Pattern**: Use `vc.NewJSONCredential()`, `vc.NewJOSECredential()` (`vc+jwt`) or `vc.NewJWTCredential()` (VC 1.1 JWT) to create credentials
- **Simplified API**: `AddProofByProvider()`, `Serialize()`, `Verify()` methods work consistently across formats (ecdsa-sd-2023 also takes mandatory pointers)
- **Flexible Parsing**: `vc.ParseCredential()` automatically detects and parses JSON, JWT, and SD-JWT (selective disclosure) formats
- **Options Pattern**: Use `vc.WithSchemaValidation()`, `vc.WithVerifyProof()` for configuration
- **Uses hex-encoded private keys** instead of `*ecdsa.PrivateKey` objects
- **Requires initialization** with DID resolver endpoint via `vc.Init()`
- **Supports flexible JSON-LD contexts** with custom vocabulary mappings
- **Includes credential status support** for revocation/suspension
- **Enhanced schema support** with `vc.Schema` type
- **Verification uses DID resolution** instead of requiring public key parameter

### Verifiable Presentations (VP)

- **Unified Interface**: Single `Presentation` interface for both JSON and JWT formats
- **Constructor Pattern**: Use `vp.NewJSONPresentation()`, `vp.NewJOSEPresentation()` (`vp+jwt`) or `vp.NewJWTPresentation()` (VC 1.1 JWT) to create presentations
- **Simplified API**: `AddProofByProvider()`, `Serialize()`, `Verify()` methods work consistently across formats
- **Flexible Parsing**: `vp.ParsePresentation()` automatically detects and parses both JSON and JWT formats
- **Options Pattern**: Use `vp.WithVCValidation()`, `vp.WithVerifyProof()` for configuration
- **Similar initialization pattern** with `vp.Init()` for DID resolution
- **Support for multiple VCs** within a single presentation
- **Holder-based proof model** (holder signs the presentation)
- **Comprehensive parsing and verification capabilities**

### General Improvements

- **Consistent API Design**: Both VC and VP packages follow the same patterns
- **Better error handling** and logging patterns throughout
- **Support for custom fields** in credential subjects
- **Enhanced JSON serialization and parsing**
- **Integration with DID resolution services** for cryptographic proof verification
- **Type Safety**: Strong typing with `CredentialData` and `PresentationData` types

## Quick Reference

### VC API

```go
// Create credentials
jsonCred, err := vc.NewJSONCredential(contents)
jwtCred, err := vc.NewJWTCredential(contentsV1) // VC 1.1 JWT: contents under the VC 1.1 context
sdJwtCred, err := vc.NewJOSECredential(contentsV2, vc.WithSDSelectivePaths([]string{"credentialSubject.email"})) // vc+sd-jwt

// Parse credentials (works for JSON, JWT, or SD-JWT)
cred, err := vc.ParseCredential(data)
cred, err := vc.ParseCredentialWithValidation(data, vc.WithSchemaLoader(loadSchema))

// Add proof, serialize and verify
issuerSigner, err := signer.NewDefaultProvider(privateKeyHex) // secp256k1, local/dev only
err = jsonCred.AddProofByProvider(issuerSigner, vc.WithVerificationMethodKey("key-1"))
result, err := jsonCred.Serialize()
err = cred.Verify()
```

### VP API

```go
// Create presentations
jsonPres, err := vp.NewJSONPresentation(contents)
jwtPres, err := vp.NewJWTPresentation(contentsV1) // VC 1.1 JWT: contents under the VC 1.1 context

// Parse presentations
pres, err := vp.ParsePresentation(data)
pres, err := vp.ParsePresentationWithValidation(data)

// Create a VC 2.0 presentation secured as a JWT (vc-jose-cose)
josePres, err := vp.NewJOSEPresentation(contents)

// Add proof, serialize and verify
holderSigner, err := signer.NewDefaultProvider(privateKeyHex) // secp256k1, local/dev only
err = jsonPres.AddProofByProvider(holderSigner, vp.WithVerificationMethodKey("key-1"))
result, err := jsonPres.Serialize()
err = pres.Verify() // a JWT or CWT presentation that carries aud also needs WithExpectedDomain

// Bind the presentation to this verifier
err = pres.Verify(
	vp.WithRequireAudience(),                          // needs WithExpectedDomain
	vp.WithExpectedDomain("https://verifier.example"),
	vp.WithExpectedChallenge(nonceFromVerifier))
```

### Options Usage Examples

#### **Combining Multiple Options**

```go
// Create credential with multiple options
credential, err := vc.NewJSONCredential(contents, vc.WithSchemaValidation(), vc.WithSchemaLoader(loadSchema))
// WithVerificationMethodKey applies where the proof is made: AddProofByProvider
// for JSON credentials, NewJWTCredential for JWT credentials.
err = credential.AddProofByProvider(signer, vc.WithVerificationMethodKey("key-2"))

// Parse a credential and check its schema and proof
credential, err := vc.ParseCredential(data,
    vc.WithSchemaValidation(), vc.WithSchemaLoader(loadSchema),
    vc.WithVerifyProof(),
    vc.WithBaseURL("https://custom-resolver.com/api/v1/did"))

// Create presentation with VC validation
presentation, err := vp.NewJSONPresentation(contents, vp.WithVCValidation())
err = presentation.AddProofByProvider(signer, vp.WithVerificationMethodKey("key-3"))

// Verify a presentation that is bound and fresh
err = presentation.Verify(
    vp.WithVCValidation(),
    vp.WithRequireAudience(),
    vp.WithExpectedDomain("https://verifier.example"),
    vp.WithExpectedChallenge(nonceFromVerifier))
```

#### **Using ParseCredentialWithValidation and ParsePresentationWithValidation**

```go
// These enable the schema and proof checks of a credential, and the proof checks of a
// presentation and its credentials. Dates, revocation and key binding need their own options.
credential, err := vc.ParseCredentialWithValidation(data, vc.WithSchemaLoader(loadSchema))
// Equivalent to: vc.ParseCredential(data, vc.WithSchemaValidation(), vc.WithSchemaLoader(loadSchema), vc.WithVerifyProof())

presentation, err := vp.ParsePresentationWithValidation(data, vp.WithExpectedDomain(verifierID))
// Equivalent to: vp.ParsePresentation(data, vp.WithVCValidation(), vp.WithVerifyProof(), vp.WithExpectedDomain(verifierID))
// Without WithExpectedDomain a JWT or CWT presentation that carries aud fails with
// vp.ErrAudienceUnbound, and one carrying a credential with aud with jwt.ErrAudience.
```

#### **vc.WithSDSelectivePaths(paths)** / **vc.WithSDDisclosures(disclosures)**

Used when **issuing** a `vc+sd-jwt` with `NewJOSECredential` (selective disclosure). `NewJWTCredential` (VC 1.1) refuses them with `vc.ErrSDJWTRequiresJOSE`.

- **WithSDSelectivePaths(paths)**: SDK builds disclosures for the given claim paths (e.g. `"credentialSubject.email"`, `"credentialSubject.tags[0]"`). When you call `Serialize()`, the result is an SD-JWT string.
- **WithSDDisclosures(disclosures)**: Attach disclosure strings you built yourself, against digests you put in the contents (advanced; normally use `WithSDSelectivePaths`). Validated against the payload before signing — see above.

```go
// Issue a vc+sd-jwt with selective disclosure (contents use the VC 2.0 context)
cred, err := vc.NewJOSECredential(contents,
    vc.WithSDSelectivePaths([]string{"credentialSubject.firstname", "credentialSubject.email"}),
)
// ... AddProofByProvider(...); then Serialize() returns the SD-JWT string
```

Parsing a `vc+sd-jwt` uses the same API as any JWT: `vc.ParseCredential(sdJWTBytes, vc.WithVerifyProof(), ...)` routes on the `typ` header.

#### **Options Summary**

```go
// VC options
vc.WithSchemaValidation()                    // Enable schema validation; needs WithSchemaLoader
vc.WithSchemaLoader(load)                   // Supply the schemas to validate against
vc.WithVerifyProof()                        // Enable proof verification
vc.WithContextLoader(load)                  // Supply the @context documents the SDK does not bundle
vc.WithBaseURL(url)                         // Set custom DID resolver URL
vc.WithVerificationMethodKey(key)           // Set custom verification method key
vc.WithSDSelectivePaths(paths)              // Issue SD-JWT: claims at these paths are selectively disclosable
vc.WithSDDisclosures(disclosures)           // Issue SD-JWT: disclosures you built, matching digests already in the contents
vc.WithReplaceProof()                       // Allow signing to replace a signature already present
vc.WithMaxProofs(n)                         // Refuse more than n proofs on the credential and its status lists
vc.WithJSONLDLimits(limits)                 // Bound the JSON-LD work of the credential and of each status list
vc.WithCheckExpiration()                    // Check validFrom, validUntil, issuanceDate and expirationDate
vc.WithSkipExpirationCheck()                // In vp.WithVCValidation: undo vp.WithCheckExpiration for the credentials
vc.WithKBJWT(audience, nonce)               // Require a KB-JWT: the presenter holds the key in cnf
vc.WithKBJWTNotRequired()                   // Accept a credential with cnf from anyone who has a copy
vc.WithIssuerMatchNotRequired()             // Accept a JSON credential signed by a DID other than its issuer
vc.WithAcceptKey(accept)                    // Decide which revoked or expired keys still verify
vc.WithAcceptRevokedKeys(reasons...)        // Accept a key revoked for one of reasons until it expires
vc.WithMaxStatusLists(n)                    // With WithCheckRevocation: refuse more than n status lists
vc.WithStatusListIssuers(iss, dids...)      // With WithCheckRevocation: also trust lists by dids for iss's credentials
vc.WithStatusListHTTPClient(client)         // With WithCheckRevocation: fetch lists with client (cache, proxy)
vc.WithLegacyStatusList()                   // With WithCheckRevocation: also read lists without the multibase prefix, least significant bit first

// VP options
vp.WithVCValidation()                       // Enable VC validation within presentation
vp.WithVerifyProof()                        // Enable proof verification
vp.WithContextLoader(load)                  // Supply the @context documents the SDK does not bundle
vp.WithBaseURL(url)                         // Set custom DID resolver URL
vp.WithVerificationMethodKey(key)           // Set custom verification method key
vp.WithReplaceProof()                       // Allow signing to replace a signature already present
vp.WithMaxProofs(n)                         // Refuse more than n proofs on the presentation, and on each credential in it
vp.WithJSONLDLimits(limits)                 // Bound the JSON-LD work of the presentation and of each credential in it
vp.WithCheckExpiration()                    // Check the validity period of the presentation and of each credential in it
vp.WithAcceptKey(accept)                    // Decide which revoked or expired keys still verify, the holder's and the issuers'
vp.WithAcceptRevokedKeys(reasons...)        // Accept a key revoked for one of reasons, the holder's and the issuers'
vp.WithAcceptUnsignedChallenge()            // Accept a proof that does not sign the challenge and domain expected of it
vp.WithKBJWT(audience, nonce)               // Require a KB-JWT on the presentation
vp.WithKBJWTNotRequired()                   // Accept a presentation with cnf from anyone who has a copy
vp.WithRequireHolderMatch()                 // Require a presentation signed by its holder, or on a token by the iss it names
```

---

## License

This package is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
