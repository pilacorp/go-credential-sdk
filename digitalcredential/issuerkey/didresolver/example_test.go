package didresolver_test

import (
	"github.com/pilacorp/go-credential-sdk/digitalcredential/issuerkey/didresolver"
)

// Keeps what an issuer signed before it rotated its key verifying: the old key
// is revoked as superseded, and this verifier accepts that reason until the key
// expires.
func ExampleAcceptRevokedKeys() {
	accept, err := didresolver.AcceptRevokedKeys("superseded")
	if err != nil {
		return // a reason no verifier may accept
	}
	_, _ = didresolver.New(didresolver.Config{
		URL:       "https://resolver.example/1.0/identifiers/",
		AcceptKey: accept,
	})
}
