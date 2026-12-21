package vc_test

import "github.com/pilacorp/go-credential-sdk/credential/vc"

const (
	contextV1 = "https://www.w3.org/2018/credentials/v1"
	contextV2 = "https://www.w3.org/ns/credentials/v2"
	// examplesV2 gives the terms and types of the fixtures a definition, which
	// a vc+jwt or vc+cose payload owes (VC-JOSE-COSE §5.4).
	examplesV2 = "https://www.w3.org/ns/credentials/examples/v2"
)

// vc11 returns c as a VC Data Model 1.1 credential: the 1.1 context in place
// of the 2.0 one. NewJWTCredential issues 1.1 only, and the tests that share
// contents between formats write them for 2.0.
func vc11(c vc.CredentialContents) vc.CredentialContents {
	rest := c.Context
	if len(rest) > 0 && (rest[0] == contextV2 || rest[0] == contextV1) {
		rest = rest[1:]
	}
	c.Context = append([]interface{}{contextV1}, rest...)
	return c
}
