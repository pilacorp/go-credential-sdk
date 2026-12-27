package vc

import (
	"github.com/pilacorp/go-credential-sdk/credential/internal/relatedresource"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

// ErrRelatedResourceMismatch is wrapped by the error of a Verify that used a
// resource whose bytes do not match a digest stated for it in the
// relatedResource of the credential, or of the status list for the contexts of
// that list (VC Data Model 2.0 §5.3). It is also the error when a digest is
// malformed, and when none of those stated is of an algorithm this SDK
// computes. A renderer and RenderMethod.Dereference wrap it too, for a template or
// render method whose bytes do not match a digest stated for its URL in any
// object of the credential; the digestMultibase a renderer reads on the template
// or the method itself keeps an error of its own.
var ErrRelatedResourceMismatch = relatedresource.ErrMismatch

// relatedDigests returns the digests the credential states for what Verify uses.
// It returns nil, which holds nothing, unless the credential is held to its
// data model (verifiesConformance) and that is VC Data Model 2.0: a 1.1
// credential, which 1.1 lets name the 2.0 context after its own, states none.
// CredentialContents has no relatedResource, so the member is always as decoded
// from JSON, the form Of reads.
func (o *credentialOptions) relatedDigests(m CredentialData) relatedresource.Digests {
	if !o.verifiesConformance() || !vcdm.StartsWithV2(m["@context"]) {
		return nil
	}
	return relatedresource.Of(m)
}
