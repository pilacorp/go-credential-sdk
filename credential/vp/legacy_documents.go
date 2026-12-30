package vp

import (
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/internal/legacydoc"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcknown"
)

// This file holds WithLegacyDocuments and the checks it lifts on a
// presentation an older release signed. Code elsewhere reads the option only
// through acceptsLegacyDocuments, so removing this file makes the compiler
// name every call site left to simplify; the legacyDocuments field of
// presentationOptions is then deleted by hand.

// WithLegacyDocuments makes Verify accept the presentations and credentials
// SDK releases before the conformance check signed: a document that breaks a
// MUST of its data model (VC Data Model 2.0 §4 to §6, VC Data Model 1.1 §4 to
// §6), such as a VC 1.1 JWT under the 2.0 context or an id that is no URL.
// Without it Verify refuses such a document with ErrNonConformingDocument, as
// VC Data Model 2.0 §1.3 and 1.1 §1.4 require. The dates and the other checks
// run either way, except the relatedResource digests of the credentials
// (vc.WithLegacyDocuments); the signature check changes only as the last
// paragraph says.
//
// It covers the presentation and every credential Verify verifies inside it,
// as vc.WithLegacyDocuments does for one credential, whose godoc says which
// members of an old hex credential are then unsigned, such as, for one whose
// type lacks VerifiableCredential, its subject, issuer and dates. It applies to Verify and
// the Parse functions. A build or a sign refuses it: the SDK signs conforming
// documents only; a holder that checks old credentials while it signs passes
// WithVCValidation(vc.WithLegacyDocuments()), which covers the carried
// credentials alone.
//
// It also checks the presentation's own proof as vc.WithLegacyDocuments checks
// a credential's: one whose every proof has the hex proofValue of SDK v1.10.0
// and earlier is checked over the lossy canonical form too, without
// ErrNotCompactedForm, and an EcdsaSecp256k1Signature2019, multibase
// ecdsa-rdfc-2019 or JsonWebSignature2020 proof over the form v1.8.0 to
// v1.15.1 signed, once every @context is bundled or approved.
// What those forms drop is then unsigned, and Verify can accept a document that nobody signed as a whole. A hex proof, and a
// JsonWebSignature2020 proof checked that way, do not sign challenge and
// domain either, so they are still refused with ErrChallengeUnsigned when
// WithExpectedChallenge or WithExpectedDomain is passed: this option does not
// lift that, WithAcceptUnsignedChallenge does. Without an expected challenge or
// domain, or with that waiver, a hex proof does not show that the holder made a
// presentation: anyone holding a document with a hex proof can send it as one
// whose holder is its signer, or any DID whose document lists the signer's key,
// with a relative id, which makes the form drop the presentation's type and
// holder, and WithRequireHolderMatch passes. Those forms also do
// not keep a carried credential in its own graph: anyone holding such a
// presentation can move a member between it and a carried credential, or
// between two carried credentials (holder into a credential, a credential's
// credentialSubject into another, or out to the presentation on the hex path
// only), or move a whole carried credential into another or, on the hex
// path, out to the presentation. Verify still passes when the carried
// credentials are not verified, when a presentation member or a whole
// carried credential was moved into an EnvelopedVerifiableCredential entry,
// or, on the hex path, when a whole carried credential was moved out to the
// presentation. Treat a member missing from such a presentation or from a
// credential it carries, and a carried credential missing from its list, as
// unknown: the SDK does not refuse all these moves, and a verifier that sets
// this option takes that risk. Every @context in it is held to the bundled
// and approved ones as WithKnownContexts says, with the same two old
// spellings counted as bundled.
//
// A proof member of "" that nobody signed, such as a challenge, is taken as
// absent, as vc.WithLegacyDocuments does.
//
// It serves only documents of SDK v1.15.1 and earlier, and is removed in a
// later minor release, together with what only it uses.
func WithLegacyDocuments() PresentationOpt {
	return func(p *presentationOptions) {
		p.legacyDocuments = true
	}
}

func (o *presentationOptions) acceptsLegacyDocuments() bool { return o.legacyDocuments }

// liftsLegacyHex reports whether WithLegacyDocuments lifts what v1.14.0 did
// not check for the presentation m: only when every proof is a legacy hex
// one, so adding one does not strip a multibase proof of its checks.
func liftsLegacyHex(o *presentationOptions, m PresentationData) bool {
	return o.acceptsLegacyDocuments() && legacydoc.OnlyLegacyHexProofs((*jsonmap.JSONMap)(&m))
}

// carriedContexts returns the @context values the caller approved for the
// credentials o verifies: those of vc.WithKnownContexts passed through
// WithVCValidation. It returns nil when the carried credentials are not
// verified, since then no credential option is in force.
func carriedContexts(o *presentationOptions) []interface{} {
	if !o.isValidateVC {
		return nil
	}
	return vcknown.Contexts(o.vcOpts)
}
