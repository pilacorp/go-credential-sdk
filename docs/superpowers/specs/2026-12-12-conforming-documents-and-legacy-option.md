# Conforming documents only, with an option for documents of older releases

Feature issue: https://github.com/pilacorp/go-credential-sdk/issues/241
Issue body SHA-256: d33eb59468b63bb7aa8dedf56a79539529b3fc812fc7446b1c82db15c20a3c50
Code revision read: pilacorp/go-credential-sdk `0353da0f` (PR #239)

## Problem and current behavior

Up to v1.15.1 the SDK builds, signs and verifies documents that break their data model
(issue #241 lists the kinds). VC Data Model 2.0 §1.3 and 1.1 §1.4 require a conforming
processor to refuse them. Credentials and presentations signed by those releases are stored by
go-auth-sdk, authen-service and other consumers, and clients still sign presentations with them.
A strict verifier alone would refuse all of them on the day consumers upgrade.

## Goal and non-goals

The SDK builds, signs and verifies conforming documents only. A verifier that passes
`vc.WithLegacyDocuments()` or `vp.WithLegacyDocuments()` accepts what the default accepts, plus
what the release up to v1.15.1 that signed a document accepted for it (INV-02, INV-03), until its
issuers have re-issued.

Non-goals:
- The release that removes the option. It is not named in code, godoc or README.
- Old status-list credentials. `WithLegacyStatusList` covers them separately.
- Changing what `processor.CanonicalizeDocument` returns. authen-service relies on its result.

## Decisions

- The option is a verifier switch, not a mode of the data. Build, sign and attach refuse it.
  Reason: an issuer that could pass it would keep producing documents other implementations refuse.
- Under the option every proof is checked as without it first; only a proof that fails gets a
  second check over the form the release that signed it used. "That release" is the one that
  produced the proof's form, read from the proof (REQ-05 to REQ-07); no check compares a document
  with a release by version. Where that release signed less than the document shows, the option
  signs no more. README section
  "vc.WithLegacyDocuments() / vp.WithLegacyDocuments()" lists what stays unsigned.
- The option refuses no document the default path accepts (INV-02).
  A hex proof is checked over the standard form first, and over the old lossy form only when
  that fails (D5).
- The guards of the standard path hold on the old paths too:
  - proof members are compared on the old form as on the standard one;
  - every `@context` is checked before any DID is resolved, over every JSON node VC Data
    Integrity 1.0 §4.6 names ("any subtree"): the root, every node below it, the root proofs,
    `@json` values, and the credentials a presentation carries, their proofs included. A root
    proof's own `@context` counts: the suite replaces it, but the document keeps the proof, and
    `Hash()` and the other calls after `Verify` load it (§2.4.1: the contexts of the secured
    document). The check is laxer than §4.6 read literally: bundled contexts pass in any
    combination, a bundled or approved `@context` below the root passes, and what an approved
    URL serves is not checked against a known value. §2.4.1 allows equivalent protection, so refusing where no engine reads (a hex proof's members, a
    `@json` value) is a choice: the #240 decision, which keeps the literal §4.6 scope. A
    failure refuses the document whatever its proof, with or without the option.
- Decided cases, each with its reason:
  - D1: a hex credential whose `type` lacks `VerifiableCredential` verifies, as v1.8.0–v1.15.0
    did. Its issuer, subject and dates are not signed.
  - D2: a hex credential with no `type`, `""` or `[]` is refused. Its proof signs nothing,
    `id` included.
  - D3: an `@json` array, null or string verifies when its proof is checked over the
    v1.11.0–v1.15.1 form (REQ-06) or the lossy form (REQ-05, REQ-07). Those forms write an error
    text in its place, so the value is not signed; a string holding a JSON object or array that
    JCS accepts is the exception and is signed.
  - D6: a presentation's own old proof verifies like a credential's. A hex or
    `JsonWebSignature2020` own proof does not sign `challenge` or `domain`, so such a
    presentation can be replayed under a new challenge. An old `EcdsaSecp256k1Signature2019` or
    multibase `ecdsa-rdfc-2019` own proof does sign them: its old form hashes the proof
    configuration.
  - D7: the #89 form (key taken from the proof) stays refused. No SDK release produced it.
  - D8: a signature or hash over a form with no statement is refused everywhere, with or
    without the option. One such signature fits every document of that shape.
  - D9: the `credentials/v2.jsonld` and `credentials/examples/v2.jsonld` spellings that v1.15.1
    bundled load offline, under the option only.
  - D10: a presentation proof checked over an old form (hex, or the second check of an old
    `EcdsaSecp256k1Signature2019`, multibase `ecdsa-rdfc-2019` or `JsonWebSignature2020` own
    proof) runs piprate/json-gold v0.7.0, which does not keep a carried credential in its own
    graph (VCDM 2.0 §5.12). A node in the presentation or in any carried credential (under
    `@included`, for example) can then state what another of them states, so a member can be moved
    between them without changing the old form: a presentation member (`holder`, `termsOfUse`, one
    from the presenter's own context) into a carried credential, or a carried credential's member
    (`credentialSubject`, `issuer`) into another carried credential, or out to the presentation on
    the hex path (the second check keeps the presentation's compacted-form check); a whole carried
    credential can be moved the same way, into another or, on the hex path, out to the
    presentation, so the presentation lists fewer credentials. Such a presentation verifies when
    the carried credentials are not verified, or when a presentation member or a whole carried
    credential was moved into an `EnvelopedVerifiableCredential` entry (vc checks the token, not
    the entry's JSON), or, on the hex path, when a whole carried credential was moved out to the
    presentation; an embedded credential that is verified and lost or gained a member is refused
    (it no longer parses or fails its own proof). A carried credential's `type` cannot be moved
    alone, nor an entry's `type`; its `proof` can, on a node that repeats the type (the credential
    left behind then has no proof, so a verified one is refused). v1.15.1 signed and checked the
    same bytes, so the rule of D1 and D6 applies: documented, not refused; the verifier that sets
    the option takes the risk. A consumer treats a member missing from such a presentation or from
    a credential it carries, and a carried credential missing from its `verifiableCredential`, as
    unknown.
  - D11 (2026-12-23): the lossy form does not hold how a name is spelled, and drops an `issuer`
    and a `credentialSubject` under a `type` without `VerifiableCredential`. So anyone holding a
    presentation with hex proofs can write its `type` as the full IRI (or an alias an approved
    `@context` gives it), write `holder` and `verifiableCredential` in the equivalent expanded form
    (full IRI keys, the holder as an object with an `id`, the credentials inside `@graph`), add a
    `credentialSubject` and an `issuer` naming any DID, and set `proofPurpose`, which a hex proof
    does not sign, to `assertionMethod`. The result verifies as a credential with the holder's
    key: `Verify` does not compare `issuer` with the signer. v1.14.0 and v1.15.0 accepted it too.
    Refusing by the signed form would refuse old credentials that embed a presentation, for
    example in `evidence`, which verify under the option, so the rule of D1 applies: documented,
    not refused. A verifier compares the DID of `proof.verificationMethod` with `issuer` and
    requires the `type` it expects.
- The old engine reads at most `processor.LegacyMaxValues` (10,000) values, whatever limits the
  caller passes. Reason: its time grows with the square of the values one property holds (about
  2 s at 10,000 against 34 ms on the standard engine), and a verifier must not need a limit to stay
  bounded. The caller's `JSONLDLimits` bound it further.
- The option code is listed where it is removed: `vc/legacy_documents.go`,
  `vp/legacy_documents.go`, `internal/legacydoc`, `internal/legacyctx`,
  `internal/diproof.LegacyCanonicalConfig`, the exports whose godoc marks them legacy
  (`processor.Legacy*`, `vc.LegacyHash`), and unexported jsonmap code: `legacyView`, `orLegacy`,
  `orLegacyForm`, `verifyLegacyJWSProof`, `legacyProofHashData`.

Largest risk: under D1, D3, D6, D10 and D11 an attacker can change content that still verifies. The
release notes tell consumers to have issuers re-issue and holders' clients upgrade, and until
then to compare a credential with the issuer's stored copy and to treat a member missing from a
presentation or from a credential it carries, and a carried credential missing from the
presentation's list, as unknown (D10).

## Contract

### Invariants

- INV-01: Without the option, `Verify` of `vc` and `vp` accepts no document that breaks its data
  model, never uses the old forms and never loads the `.jsonld` spellings.
- INV-02: With the option, every document accepted without it is still accepted: the `@context`
  check of REQ-08 is the same on both paths, but for the two `.jsonld` spellings the option adds.
- INV-03: With the option, no document is accepted that the release which signed it refused.
- INV-04: Build, sign and attach given the option return an error and no signed document.

### Requirements

Terms. A *hex* proof is a `DataIntegrityProof` with cryptosuite `ecdsa-rdfc-2019` whose
`proofValue` starts with neither `z` nor `u`. A *multibase* `ecdsa-rdfc-2019` proof is one whose
`proofValue` starts with `z` (base58btc, the only encoding that suite defines); a `u` proof is
neither and gets no second check. A document's *values* are counted as
`processor.JSONLDLimits.MaxValues` counts them: every object member and every array element;
the hex forms do not count the root proof.

- REQ-01: Build and sign refuse a credential or presentation that breaks a MUST of its data
  model, in every format, with `ErrNonConformingDocument`; signing a JSON credential whose form
  is not compacted JSON-LD returns `ErrNotCompactedForm` alone. `NewJWTCredential` refuses a
  `@context` that starts with the VC 2.0 context (VC-JOSE-COSE §1.1.2.1).
- REQ-02: `Verify` without the option refuses a non-conforming document with
  `ErrNonConformingDocument`, or `ErrNotCompactedForm` alone when a JSON credential's form is not
  compacted and its proof is a Data Integrity or hex proof.
- REQ-03: With the option, `Verify` skips the data-model conformance check of JSON-LD, VC 1.1
  JWT (a VC 2.0 credential in the `vc` claim included), `vc+jwt`, `vc+sd-jwt`, `vc+cose` and
  derived `ecdsa-sd-2023` credentials. Every signature check still runs, and so do the checks
  made at parse: the required members `@context`, `type`, `issuer` and `credentialSubject` of a
  JSON-LD credential, a `type` that names no presentation, and the v2 context and type of
  `vc+jwt`, `vc+sd-jwt` and `vc+cose`. With or without the option, a parse that verifies nothing
  reads a JSON-LD or VC 1.1 JWT credential whose `type` lacks `VerifiableCredential` (changed
  2026-12-23: parse refused it before, so the option was needed to hash an old credential);
  `Verify` refuses it, except as REQ-04 and REQ-05 say, and `Derive` refuses an `ecdsa-sd-2023`
  base with such a `type`, since `Verify` refuses the result with or without the option.
- REQ-04: With the option, a VC 1.1 JWT whose `type` lacks `VerifiableCredential`, or that has no
  `type`, verifies. A `type` that names `VerifiablePresentation`, alone or beside
  `VerifiableCredential`, is still refused.
- REQ-05: With the option, when every proof is hex, each is checked over the standard form, then
  over the v1.15.1 lossy form; `Verify` accepts a `type` without `VerifiableCredential` (D1, not an
  empty one, D2, nor one whose JSON names a presentation, D11); and the compacted form check (`ErrNotCompactedForm`) is skipped. A hex proof
  beside any other proof gets none of these.
- REQ-06: With the option, `EcdsaSecp256k1Signature2019` and multibase `ecdsa-rdfc-2019` proofs
  that fail over the standard form are checked over the v1.11.0–v1.15.1 form, only when every
  `@context` REQ-08 checks is bundled or approved.
- REQ-07: With the option and under the same `@context` condition as REQ-06, a
  `JsonWebSignature2020` proof that fails the standard check is checked as v1.8.0–v1.15.1 made it:
  over the digest of the lossy form of REQ-05 without the proof options, with ES256, RS256/384/512
  or PS256/384/512 and a PSS salt of any length. Its proof options (`created`, `proofPurpose`,
  `challenge`, `domain`) are then not signed.
- REQ-08: With or without the option, on a document with a proof over its RDF, a `@context` in the
  scope listed in Decisions that is neither bundled nor approved is refused with
  `ErrUnknownContext` before any DID is resolved or any context requested.
  A presentation's own nodes are approved by `vp.WithKnownContexts`; a node below its root member
  `verifiableCredential` (a carried credential, its proofs, an envelope) by that list or by
  `vc.WithKnownContexts` passed through `vp.WithVCValidation`, which counts only while the carried
  credentials are verified (not under `vp.WithSkipVCValidation`). A refusal below the root names
  the node by its JSON Pointer, cut to its first 256 bytes. An empty `@context` (null or `[]`)
  is refused with `ErrEmptyContext` before any approval, inside a `@json` value too; one not
  approved with an entry that is a number, a boolean or an array with `ErrInvalidContextEntry`.
  Both are `ErrUnknownContext` (exported from `processor`, `vc` and `vp`) and carry no hint to
  approve the value. A `@context` built in Go is judged as the JSON it encodes to.
- REQ-09: `vp.WithLegacyDocuments()` gives the presentation's own proofs REQ-05's two checks and
  its skip of the compacted form check, and REQ-06 to REQ-08; its parse rules stay those of a
  presentation. It passes the option to every carried credential. With
  `vp.WithVCValidation(vc.WithLegacyDocuments())` alone, the carried credentials get the option
  and the presentation's own proofs get nothing. D1 and D11 hold for a carried credential either
  way.
- REQ-10: A signature over a form with no statement is refused on every verify path, with or
  without the option, with `vc.ErrEmptyCanonicalForm` once that form is made; `vc.LegacyHash` and
  `Hash()` return `vc.ErrEmptyCanonicalForm` for it.
- REQ-11: `vc.LegacyHash(c)` returns the `Hash()` that v1.15.1 returned for `c`, with no option,
  except as REQ-10 and REQ-12 say. When `Hash()` returns `ErrEmptyCanonicalForm` for a credential
  whose `type` lacks `VerifiableCredential` under a v1 or v2 first context, the error names that
  cause and points to `LegacyHash`.
- REQ-12: The old forms refuse a document with more than 10,000 values with
  `processor.ErrLegacyTooManyValues`, whatever limits the caller passes. The standard form keeps
  the caller's limits.

### Compatibility

- Verifiers of stored credentials and presentations (go-auth-sdk#44, authen-service#650) pass
  the option when they upgrade. Without it those documents are refused. Verifiers upgrade
  before issuers.
- Issuers re-issue with this release. Building a non-conforming document now fails, and
  `NewJWTCredential` with a VC 2.0 context fails: that content moves to `NewJOSECredential`.
- Stores keyed by `Hash()` look a record up by `Hash()`, then by `vc.LegacyHash`.
- Error texts change where the PR description lists them.
- API against `sq3-revoc` is additions only (apidiff). Nothing is written to stored data, so
  rollback is a downgrade.

## Implementer freedom and review boundary

- Free: internal function names, the order of checks that refuse anyway, test file layout.
- Reuse: the `@context` check is `processor.ValidateContext` behind `internal/contextgate.Check`,
  which the status list check calls too; a second gate in `vc` or `vp` is refused. The old engine is piprate/json-gold v0.7.0 behind
  `processor.LegacyCanonicalize` and `processor.LegacyCanonicalizeDocument`; the standard engine
  stays the `pilacorp/json-gold` fork.
- Back to review first:
  - anything that widens what the option accepts beyond INV-03;
  - anything that lets the option refuse a document the default path accepts (INV-02);
  - the scope of REQ-08 and the 10,000 cap;
  - D1, D2, D3, D6, D8, D9, D10 and D11;
  - turning the `.jsonld` spellings on outside the option.
- Start reading at: `credential/vc/legacy_documents.go`, `credential/internal/legacydoc`,
  `Verify` in `credential/vc/json_credential.go`.

## Acceptance

Unit tests in this repository unless the row says manual.

| AC | Covers | Given | When | Then | Test |
| --- | --- | --- | --- | --- | --- |
| AC-01 | REQ-01, INV-01 | credential or presentation breaking a data-model MUST; JSON credential not in compacted form; VC 2.0 contents to `NewJWTCredential` | build, then sign | `ErrNonConformingDocument`; `ErrNotCompactedForm` for the second; `ErrNonConformingDocument` for the third | `TestBuild_RefusesANonConformingCredential`, `TestBuildAndParse_TheFirstChecksNameTheDocumentNonConforming`, `TestBuild_RefusesANonConformingPresentation`, `TestSign_HoldsTheDocumentToItsDataModel`, `TestJSONPresentation_SignAndVerifyHoldTheDocumentToTheDataModel`, `TestIssuanceAfterJoseMove_SameButIat` |
| AC-02 | REQ-02, REQ-03 | non-conforming `vc+jwt`, `vc+cose` | verify without, then with the option | refused, then accepted | `TestToken_TheDocumentIsInCompactedForm`, `TestCOSECredential_VerifyHoldsThePayloadToTheDataModel` |
| AC-03 | REQ-03 | derived ecdsa-sd credential an old SDK's base proof allowed | verify with the option | accepted | `TestDerive_KeepsWhatTheDataModelRequires` |
| AC-03b | REQ-03 | JSON-LD or VC 1.1 JWT credential whose `type` lacks `VerifiableCredential` | parse with no proof check; verify; on JSON-LD also sign, and derive from an ecdsa-sd-2023 base | parsed; `ErrNonConformingDocument` for the rest | `TestParse_ReadsAnUntypedCredentialAndVerifyRefusesIt`, `TestParse_AnUntypedCredentialIsNotSigned`, `TestDerive_RefusesAnUntypedBase` |
| AC-04 | REQ-03 | JSON-LD VC 1.1 credential with no `issuanceDate` | verify without, then with | refused, then accepted | `TestVerify_StoredCredentialWithoutIssuanceDateNeedsLegacyDocuments` |
| AC-05 | REQ-03 | VC 1.1 JWT carrying a VC 2.0 credential in `vc`, as main issued before the JOSE move | verify without, then with | `ErrNonConformingDocument`, then accepted with bytes and `Hash()` unchanged | `TestTokensSignedBeforeJoseMove_KeepBytesAndHash` |
| AC-06 | REQ-04 | VC 1.1 JWT without `VerifiableCredential`, without `type`, typed as a presentation | verify with the option | first two accepted, last refused | `TestUntypedJWT_TypeUnderLegacyDocuments` |
| AC-07 | REQ-05 | JSON-LD hex credential typed as a presentation | verify with the option | refused | `TestVC_LegacyDocumentsRefusesAPresentationType` |
| AC-07b | REQ-05, REQ-09, D11 | hex presentation, `type` and `holder` written as full IRIs, another DID's `issuer` and a `credentialSubject` added, `proofPurpose` changed | verify without; with the option on the credential, through `vp.WithLegacyDocuments()`, through `vp.WithVCValidation(vc.WithLegacyDocuments())` | `ErrNonConformingDocument`; accepted all three times | `TestVerify_LegacyDocumentsAcceptsARetypedHexPresentation` |
| AC-08 | REQ-05, INV-02 | hex credential of 10,009 values that verifies over the standard form | verify with the option | accepted | `TestVC_LegacyDocumentsChecksAHexProofOverTheStandardFormFirst` |
| AC-09 | REQ-05 | hex credential typed without `VerifiableCredential`; hex with no `type` | verify with the option | first accepted (D1), second refused (D2) | `TestVC_LegacyHexUntypedUndefinedTermsVerifyUnderLegacyDocuments`, `TestVC_LegacyHexMissingTypeRefusedUnderLegacyDocuments` |
| AC-10 | REQ-05 | hex proof beside a multibase proof, or beside a proof with no `proofValue` | verify with the option | hex checked over the standard form only | `TestVC_LegacyDocumentsLeavesAMultibaseCredentialStrict`, `TestJSONCredential_ALegacyHexProofLeavesNoTermUndefined` |
| AC-11 | REQ-06 | Secp256k1Signature2019 and multibase rdfc proofs over the v1.15.1 form | verify without, then with | refused, then accepted | `TestVC_LegacyDocumentsVerifiesAProofOverTheOldCanonicalForm`, `TestVC_LegacyDocumentsVerifiesAMultibaseProofOverTheOldCanonicalForm` |
| AC-12 | REQ-07 | old JsonWebSignature2020 proof | verify without, then with | refused, then accepted | `TestVC_LegacyDocumentsVerifiesALegacyJWS2020Proof` |
| AC-13 | REQ-06, INV-03 | proof member `expires` moved under `@nest`, old form | verify with the option | refused | `TestVC_LegacyDocumentsChecksTheProofMembersOverTheOldForm` |
| AC-14 | REQ-08, INV-02 | hex credential or presentation with an unknown `@context` at the root, below it, in a root proof member, or inside the value of a term typed `@json`; a resolver that knows no DID; a transport refusing every request | verify with and without the option | `ErrUnknownContext`; the `@json` case is accepted once its value is approved | `TestVerify_RefusesAnUnapprovedContextBeforeActingOnIt`, `TestVC_LegacyDocumentsChecksTheContextBeforeTheProof`, `TestVC_LegacyDocumentsChecksNestedContextsBeforeTheProof`, `TestVC_LegacyDocumentsRefusesAContextInsideAJSONValue`, `TestVP_LegacyDocumentsNestedContextsAndOldSpellings`, `TestCheck_RefusedOnAnUnknownContext`, `TestCheck_RefusedOnAnUnknownContextInsideTheProof` |
| AC-14b | REQ-08, INV-02 | hex presentation carrying a hex credential with an unknown `@context` in its proof (the proof's own, or in `@included`), at its root, or in its body; with and without `vp.WithVCValidation`; a resolver that knows no DID; a transport refusing every request | verify with and without `vp.WithLegacyDocuments()` | `ErrUnknownContext`, no request | `TestVP_LegacyDocumentsRefusesAnUnknownContextInACarriedProof`, `TestVerifyPresentation_RefusesAnUnapprovedContextBeforeActingOnIt` |
| AC-14c | REQ-08 | hex presentation carrying a hex credential with `@context` C at its root, in its body, in a proof member (`@included`), as a list or one object, or an envelope with `@context` [v2, C]; C approved only through `vp.WithVCValidation(vc.WithKnownContexts(..))` | verify with `vp.WithLegacyDocuments()` | accepted | `TestVP_LegacyDocumentsApprovesACarriedContextThroughTheCredentialList`, `TestJSONPresentation_LegacyDocumentsApprovesAnEnvelopeContextThroughTheCredentialList`, `TestVerifyPresentation_ACarriedContextIsApprovedThroughTheCredentialList`, `TestCheck_CarriedCredentialsMeetTheCarriedList` |
| AC-14d | REQ-08 | as AC-14c with `vp.WithSkipVCValidation()`; C in a presentation's own node, or under a `verifiableCredential` that is not the root member | verify with the option | `ErrUnknownContext`, no request | `TestVP_LegacyDocumentsApprovesACarriedContextThroughTheCredentialList`, `TestCheck_CarriedListDoesNotReachThePresentation`, `TestCheck_CarriedListAppliesAtTheRootMemberOnly` |
| AC-14e | REQ-06, REQ-08 | multibase presentation proof over the v1.11.0–v1.15.1 form carrying a credential with C | verify with the option, C in the vc list; then in no list | accepted; `ErrUnknownContext` | `TestVP_LegacyDocumentsChecksAnOldFormProofCarryingAnApprovedContext` |
| AC-14f | REQ-08, INV-02 | hex credential whose `@json` value holds `"@context": null` or `[]` | verify with and without the option, that value in the vc list | `ErrEmptyContext`, no hint | `TestVC_LegacyDocumentsEmptyContextInsideJSONValueIsRefused` |
| AC-15 | REQ-08 | hex credential whose only unknown `@context` is the root proof's own; then one equal to a bundled or approved value | verify with and without the option | `ErrUnknownContext`, no request; then accepted | `TestVerify_RefusesAnUnapprovedContextBeforeActingOnIt`, `TestCheck_RefusesARootProofsOwnContext`, `TestVerify_AnApprovedContextInTheRootProofPasses`, `TestVerify_LeavesNoUnapprovedContextForLaterCalls` |
| AC-16 | REQ-09 | presentation carrying an old credential | verify with `vp.WithLegacyDocuments()`; with `WithVCValidation(vc.WithLegacyDocuments())` only | accepted both times, a carried credential typed without `VerifiableCredential` included; without the option its `Verify` refuses it | `TestWithLegacyDocuments_ReachesTheCarriedCredentials`, `TestVP_CarriedLegacyHexUntypedCredential` |
| AC-17 | REQ-09 | presentation with an old own proof | verify with `vp.WithLegacyDocuments()`; with `WithVCValidation(vc.WithLegacyDocuments())` only | accepted; refused | `TestVP_LegacyDocumentsVerifiesAnOldOwnProof` |
| AC-18 | REQ-10 | hex credential whose form has no statement; derived ecdsa-sd proof revealing none | verify without and with the option; `LegacyHash`, `Hash()` | refused; `ErrEmptyCanonicalForm` once the form is made (jws-2020 context, option), from `LegacyHash` and `Hash()`, and for the derived proof | `TestVC_EmptySignedFormRefused`, `TestVC_EmptySignedFormError`, `TestVerifyDerivedProof_RefusesAnEmptyRevealedForm` |
| AC-19 | REQ-11 | credentials hashed by v1.15.1 | `LegacyHash`, `Hash()` | the v1.15.1 value; `Hash()` names the cause | `TestLegacyHash_IsTheHashOfV1_15_1`, `TestVC_LegacyHexUntypedHash` |
| AC-20 | REQ-12 | old form above 10,000 values; `LegacyHash` under a caller `MaxValues` of 9 | old engine; `LegacyHash` | `ErrLegacyTooManyValues`; `ErrTooManyValues` | `TestLegacyCanonicalize_RefusesMoreThanTenThousandValues`, `TestLegacyHash_StopsAtMaxValues` |
| AC-21 | INV-04 | option passed to build, sign, attach of vc and vp | call | error, one row per call | `TestCredentialOptionRefusedWhereItCannotApply`, `TestPresentationOptionRefusedWhereItCannotApply` |
| AC-22 | D9, INV-01 | `.jsonld` spellings, transport refusing every request | verify with, then without the option; zero-value token | accepted offline, then refused as unapproved; zero token turns nothing on | `TestVC_LegacyDocumentsReadsTheOldContextSpellingsOffline`, `TestLegacyContextSpellings_ZeroTokenTurnsNothingOn` |
| AC-23 | INV-02, INV-03 | credentials issued by each release (manual) | verify with this branch, with and without the option | see Verified facts | manual |

## Verified facts

| Fact | How checked | Version, date |
| --- | --- | --- |
| Every credential that v1.1.3, v1.1.7 and each release v1.2.0–v1.15.1 issued, from nine shapes in JSON-LD and VC 1.1 JWT, verifies under the option, with `WithKnownContexts` for inline contexts. Without the option the non-conforming ones are refused. A shape a release refused to issue is not counted (v1.11.0–v1.12.1 sign no JSON-LD with secp256k1; v1.13.0–v1.15.1 refuse some shapes at signing). A tampered `@json` array verifies under the option (D3) | each tag built from `git archive`, issued against a local DID server, verified with this branch. The v1.3.1 tag does not compile | `c6088877`, 2026-12-12 (not on this branch; its code outside tests equals ancestor `0353da0f`; not rerun since) |
| v1.1.0 proofs carry no `cryptosuite`. v1.15.1 and this branch both refuse them, with or without the option | same harness, plus v1.15.1 `ParseCredential(..., WithVerifyProof())` | 2026-12-12 |
| Every bundled context, alone or with one other, under a v1 or v2 base, and the two `.jsonld` spellings, load with zero network requests on the standard and the old engines, but the two `.jsonld` spellings load offline only under the option (the old engines, or `vc`/`vp` with `WithLegacyDocuments`): the standard engines called directly make one request for them | probe with a transport that refuses and counts requests; an unknown URL as control made one request | the commit that adds this text, 2026-12-21 |
| No bundled context uses `@import` or a remote scoped context | scan of `credential/common/processor/w3c.*.json` | the commit that adds this text, 2026-12-21 |
| authen-service `refuseUnloadableContexts` relies on `CanonicalizeDocument` returning nil for an empty form | read code, not run | 2026-12-12 |
| Before #240: a hex presentation carrying a hex credential whose proof holds an unknown `@context` is accepted without the option when the URL is served, and refused on the fetch when it is not; each makes 1 request. With the option it is refused with `ErrUnknownContext` and makes none | probes with a serving transport and a refusing one, fresh loader cache each run | the commit that adds this text, 2026-12-21 |
| Before #240: without the option, a hex credential with an unknown `@context` in a root proof member (`@included`) is accepted with no request, and a hex presentation carrying a credential with an unknown `@context` at its root or in its body is accepted when the URL is served and the carried credentials are not verified (1 request); with `WithVCValidation` it is refused. With the option each is refused with `ErrUnknownContext` and no request | probes with serving and refusing transports, fresh loader cache each run | the commit that adds this text, 2026-12-21 |
| Under the option, a presentation signed over an old form (hex; second check of `EcdsaSecp256k1Signature2019`, multibase `ecdsa-rdfc-2019`, `JsonWebSignature2020` ES256) with `holder` (also `termsOfUse`, a member from an inline context) moved into `@included` of a carried credential verifies with `vp.WithSkipVCValidation`, with `ParsePresentation` and `WithVerifyProof` alone, and under `Verify`'s default for an envelope entry. An embedded credential that is verified refuses it (`invalid proof`). Without the option, or over the standard form, it is refused. v1.15.1 `Verify` accepts the moved hex presentation (D10) | probes on this change; the v1.15.1 part on tag v1.15.1 | the commit that adds this text, 2026-12-21; v1.15.1 part 2026-12-20 |
| Under the option, with `vp.WithSkipVCValidation`, a hex presentation verifies when a carried credential's `credentialSubject` or `issuer` is moved out to the presentation's `@included`, or `credentialSubject` into another carried credential's `@included`; `Verify`'s default refuses both (the credential no longer parses or fails its proof). Adding a member that was not signed, or changing a value, fails (`invalid proof`). v1.15.1 `Verify` accepts the subject moved out (D10) | probes on this change; the v1.15.1 part on tag v1.15.1 | the commit that adds this text, 2026-12-21; v1.15.1 part 2026-12-20 |
| Under the option, a hex presentation, and one with a `JsonWebSignature2020` second-check proof, carrying an embedded hex credential and an `EnvelopedVerifiableCredential` entry verifies under `Verify`'s default when the embedded credential is moved into the entry's `@included` inside a node that restates the presentation (`{"id": <presentation id>, "type": "VerifiablePresentation", "verifiableCredential": [<credential>]}`; the presentation then lists one credential); so does a hex one carrying two entries with one moved into the other the same way. Moved bare, without that node, the old form changes and the proof is refused. Over the standard form (hex, the embedded credential moved into the entry) it is refused with and without the option (`invalid proof`). Under the second check of `JsonWebSignature2020` and `EcdsaSecp256k1Signature2019`, a carried credential's member moved out to the presentation (root `@included`, `@included` under `holder`) is refused (not in compacted form); put on the `holder` node itself, it changes the old form and the proof is refused; moved into another carried credential it verifies under `vp.WithSkipVCValidation`. A carried credential's `type` moved out alone changes the old form, and the presentation's proof is refused (hex and `JsonWebSignature2020`; an error while the form is built). Its `proof` moved alone, on a node that repeats `"type":"VerifiableCredential"`, to the presentation's root `@included` (hex) or into another carried credential (hex and `JsonWebSignature2020`), leaves the old form unchanged and verifies with `vp.WithSkipVCValidation` and with `ParsePresentation` and `WithVerifyProof`; `Verify`'s default refuses it, because the credential left behind fails its check; an entry whose `type` was moved out is refused at parse | probes on this change | the commit that adds this text, 2026-12-21 |
| Under the option, a hex presentation verifies under `Verify`'s default when a whole carried credential, embedded or an `EnvelopedVerifiableCredential` entry, is moved out to the presentation's root `@included` inside a node that restates the presentation (`{"id": <presentation id>, "type": "VerifiablePresentation", "verifiableCredential": [<credential>]}`; `[vc1,vc2]`, `[vc1,E1]`, `[E1,vc1]` each become a one-credential list); the old form's bytes are unchanged. Moved bare, without that node, the old form loses the presentation-to-credential statement and the proof fails | probe on this change | the commit that adds this text, 2026-12-21 |

## Open questions

- A presentation's own proof from a real old client has not been verified: the holder DID does
  not resolve on the test environment. Owner: SDK maintainers. Blocks nothing; AC-12 covers it
  with fixtures.
