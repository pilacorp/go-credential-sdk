package vp_test

import (
	"errors"
	"strings"
	"testing"

	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// The error for a holder whose DID does not resolve names no issuer.
func TestVerify_UnresolvedHolderIsNotCalledIssuer(t *testing.T) {
	const holder = "did:example:unresolved-holder"
	resolver, provider := joseVPFixture(t, holder)
	pres, err := vp.NewJOSEPresentation(joseVPContents(holder), vp.WithResolver(resolver))
	if err != nil {
		t.Fatal(err)
	}
	if err := pres.AddProofByProvider(provider); err != nil {
		t.Fatal(err)
	}
	err = pres.Verify(vp.WithResolver(vmpkg.NewStaticResolver()))
	if !errors.Is(err, vmpkg.ErrDIDNotFound) || strings.Contains(err.Error(), "issuer") || !strings.Contains(err.Error(), `signer "`+holder+`"`) {
		t.Fatalf("err = %v, want ErrDIDNotFound for the signer", err)
	}
}
