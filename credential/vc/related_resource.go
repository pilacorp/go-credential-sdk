package vc

import (
	"errors"

	"github.com/pilacorp/go-credential-sdk/credential/internal/relatedresource"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

// ErrRelatedResourceMismatch is wrapped by the error of a Verify that used a
// resource whose bytes do not match a digest stated for it in the
// relatedResource of the credential, or of the status list for the contexts of
// that list (VC Data Model 2.0 §5.3). It is also the error when a digest is
// malformed, and when none of those stated is of an algorithm this SDK
// computes.
var ErrRelatedResourceMismatch = relatedresource.ErrMismatch

// ErrRelatedResourceUnchecked is wrapped by the error of a Verify that would
// use a JSON Schema named by relatedResource without seeing its bytes: only
// WithSchemaLoader hands them to the SDK.
var ErrRelatedResourceUnchecked = errors.New("the relatedResource digest of the credential's schema cannot be checked")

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
