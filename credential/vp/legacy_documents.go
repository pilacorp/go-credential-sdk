package vp

import (
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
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
// VC Data Model 2.0 §1.3 and 1.1 §1.4 require. The dates and every other check
// run either way; the signature check changes only as the last paragraph says.
//
// It covers the presentation and every credential Verify verifies inside it,
// as vc.WithLegacyDocuments does for one credential, whose godoc says which
// members of an old hex credential are then unsigned, such as, for one whose
// type lacks VerifiableCredential, its subject, issuer and dates. It applies to Verify and
// the Parse functions. A build or a sign refuses it: the SDK signs conforming
// documents only; a holder that checks old credentials while it signs passes
// WithVCValidation(vc.WithLegacyDocuments()), which still refuses a carried
// credential whose type lacks VerifiableCredential: only this option lets
// that one past parsing.
//
// It also checks the presentation's own proof as vc.WithLegacyDocuments checks
// a credential's: one whose every proof has the hex proofValue of SDK v1.10.0
// and earlier is checked over the lossy canonical form too, without
// ErrNotCompactedForm, and an EcdsaSecp256k1Signature2019, multibase
// ecdsa-rdfc-2019 or JsonWebSignature2020 proof over the form v1.8.0 to
// v1.15.1 signed, once every @context is bundled or approved.
// What those forms drop is then unsigned. A hex proof, and a
// JsonWebSignature2020 proof checked that way, do not sign challenge and
// domain either: anyone holding such a presentation can present it again
// under a new challenge, and the verifier cannot tell. Those forms also do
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
// unknown: the SDK does not refuse these moves, and a verifier that sets
// this option takes that risk. Its @context, at the root and below, is held
// to the bundled and approved ones as a credential's is, with the same two
// old spellings counted as bundled. Before the proof is checked,
// WithKnownContexts approves them everywhere; below the presentation's root
// member verifiableCredential, vc.WithKnownContexts passed through
// WithVCValidation approves them too, while the carried credentials are
// verified (not under WithSkipVCValidation). Each carried credential's own
// check still needs vc.WithKnownContexts.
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
	return o.acceptsLegacyDocuments() && (*jsonmap.JSONMap)(&m).OnlyLegacyHexProofs()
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
