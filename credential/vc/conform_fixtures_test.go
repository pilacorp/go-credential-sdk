package vc

import "github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"

// vc11 returns c as a VC Data Model 1.1 credential: the 1.1 context in place
// of the 2.0 one. NewJWTCredential issues 1.1 only, and the tests that share
// contents between formats write them for 2.0.
func vc11(c CredentialContents) CredentialContents {
	rest := c.Context
	if len(rest) > 0 && (rest[0] == vcdm.ContextV2 || rest[0] == vcdm.ContextV1) {
		rest = rest[1:]
	}
	c.Context = append([]interface{}{vcdm.ContextV1}, rest...)
	return c
}
