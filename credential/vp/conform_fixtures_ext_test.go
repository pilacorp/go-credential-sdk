package vp_test

import (
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

const (
	contextV1 = "https://www.w3.org/2018/credentials/v1"
	contextV2 = "https://www.w3.org/ns/credentials/v2"
	// examplesV2 gives the terms and types of the fixtures a definition, which
	// a vp+jwt or vp+cose payload owes (VC-JOSE-COSE §5.4).
	examplesV2 = "https://www.w3.org/ns/credentials/examples/v2"
)

func v1First(contexts []interface{}) []interface{} {
	if len(contexts) > 0 && (contexts[0] == contextV2 || contexts[0] == contextV1) {
		contexts = contexts[1:]
	}
	return append([]interface{}{contextV1}, contexts...)
}

// vp11 returns c as a VC Data Model 1.1 presentation: the 1.1 context in
// place of the 2.0 one. NewJWTPresentation issues 1.1 only, and the tests
// that share contents between formats write them for 2.0.
func vp11(c vp.PresentationContents) vp.PresentationContents {
	c.Context = v1First(c.Context)
	return c
}

// vc11 is vp11 for the contents of a credential NewJWTCredential issues.
func vc11(c vc.CredentialContents) vc.CredentialContents {
	c.Context = v1First(c.Context)
	return c
}
