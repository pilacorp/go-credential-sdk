package didcore

import "errors"

// The text of these five keeps the prefix "verificationmethod:" they had in
// credential/common/verification-method, which they were moved from: consumers
// match on it in logs and ARCHITECTURE.md counts a sentinel's text as part of
// the contract. A sentinel this module states for the first time reads
// "didcore:" instead.

// ErrDIDNotFound is returned by a ResolverProvider when the DID does not
// exist or has been deactivated. RequireDocumentOf and the selectors return it
// for the document of a deactivated DID, but SelectVMForPurpose with a kid does
// not check that. Callers can distinguish this from a
// transport failure using errors.Is.
var ErrDIDNotFound = errors.New("verificationmethod: DID not found or deactivated")

// ErrMethodNotFound is returned when the DID document does not list the key
// asked for, to sign or to verify: the key named is not in it or not under the
// verification relationship used (assertionMethod for a credential,
// authentication for a presentation), or a signing call or a JwtProof2020 proof
// names no key and the relationship lists none. It is also returned when the
// verificationMethod of a proof is not a DID URL or has no fragment, before the
// DID is resolved; a JwtProof2020 proof names its signer in its JWT, so its
// verificationMethod is not read that way. And it is returned when the id of the
// listed method has no fragment. A listed key that may not be used is another
// error, as ErrKeyRevoked. Use errors.Is to test.
var ErrMethodNotFound = errors.New("verificationmethod: no such verification method")

// ErrDIDNotSupported is returned by a ResolverProvider when the DID resolver
// refuses the DID or its method: HTTP 400 or 501, or an error of a type DID
// Resolution §9.1 gives one of those statuses (INVALID_DID, INVALID_DID_URL,
// INVALID_OPTIONS, METHOD_NOT_SUPPORTED, FEATURE_NOT_SUPPORTED).
var ErrDIDNotSupported = errors.New("verificationmethod: the DID resolver does not resolve this DID")

// ErrInvalidDocument is returned by a ResolverProvider when the response was
// received but its body is not a DID document this SDK reads: JSON
// didresolver.ReadResolution refuses, or a document didresolver.CheckDocument
// refuses (CID 1.0 §2.2, §2.3; a method with no material is not refused), or one
// that does not decode as a DIDDocument. RequireDocumentOf returns it too, for
// no document, for the document of another DID and for a deactivated that is not
// a boolean; the selectors that refuse a deactivated DID return it for the last
// of these. Callers can distinguish this from a transport failure.
var ErrInvalidDocument = errors.New("verificationmethod: invalid DID document")

// ErrKeyRevoked is returned when a verification method is revoked: on signing,
// when the key to sign with was revoked at any time or carries a hard reason
// (with no key pinned: the only key, or the latest listed key when no listed
// key may sign; see SelectDefaultSigningVM); on picking a key to sign with
// by the same rule, when no listed key may sign (SelectLatestActiveVMForPurpose,
// SelectLatestActiveVMForKey, and SelectVMForPurpose with no kid, so there it
// can name a key a verifier would still accept); on verifying, when the key
// was revoked at or before the time of verifying and the verifier did not accept
// it with WithAcceptKey or WithAcceptRevokedKeys (the time a proof states
// it was signed is not read).
// Use errors.Is to test.
var ErrKeyRevoked = errors.New("verificationmethod: key revoked")
