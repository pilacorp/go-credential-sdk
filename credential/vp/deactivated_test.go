package vp_test

import (
	"context"
	"errors"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// A credential of a DID deactivated since it was signed is refused in every
// format, also when a resolver of the caller's own hands over the document
// (DID Resolution §4.3), and that DID signs nothing more.
func TestVerify_DeactivatedIssuer(t *testing.T) {
	const did = "did:example:deactivated-issuer"
	resolver, prov := joseVPFixture(t, did)
	doc, err := resolver.ResolveDocument(context.Background(), did)
	if err != nil {
		t.Fatal(err)
	}
	gone := *doc
	gone.DIDDocumentMetadata = map[string]interface{}{"deactivated": true}
	goneResolver := vmpkg.NewStaticResolver(&gone)

	type signable interface {
		vc.Credential
		AddProofByProvider(signer.SignerProvider, ...vc.CredentialOpt) error
	}
	v1 := joseVPCredentialContents(did)
	v1.Context = []interface{}{"https://www.w3.org/2018/credentials/v1"}
	for format, build := range map[string]func(...vc.CredentialOpt) (signable, error){
		"JSON-LD": func(o ...vc.CredentialOpt) (signable, error) {
			return vc.NewJSONCredential(joseVPCredentialContents(did), o...)
		},
		"VC 1.1 JWT": func(o ...vc.CredentialOpt) (signable, error) { return vc.NewJWTCredential(v1, o...) },
		"vc+jwt": func(o ...vc.CredentialOpt) (signable, error) {
			return vc.NewJOSECredential(joseVPCredentialContents(did), o...)
		},
		"COSE": func(o ...vc.CredentialOpt) (signable, error) {
			return vc.NewCOSECredential(joseVPCredentialContents(did), o...)
		},
	} {
		pinned := vc.WithVerificationMethodKey("key-1")
		cred, err := build(pinned, vc.WithResolver(resolver))
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		signOpts := []vc.CredentialOpt{}
		if format == "JSON-LD" {
			signOpts = append(signOpts, pinned, vc.WithResolver(resolver))
			if err := cred.AddProofByProvider(prov, pinned, vc.WithResolver(goneResolver)); !errors.Is(err, vmpkg.ErrDIDNotFound) {
				t.Errorf("%s, signing: err = %v, want ErrDIDNotFound", format, err)
			}
		}
		if err := cred.AddProofByProvider(prov, signOpts...); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if err := cred.Verify(vc.WithResolver(resolver)); err != nil {
			t.Errorf("%s, active: %v", format, err)
		}
		if err := cred.Verify(vc.WithResolver(goneResolver)); !errors.Is(err, vmpkg.ErrDIDNotFound) {
			t.Errorf("%s, deactivated: err = %v, want ErrDIDNotFound", format, err)
		}
	}
}
