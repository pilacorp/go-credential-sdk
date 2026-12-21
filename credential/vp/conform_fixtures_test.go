package vp

import "github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"

// vp11 returns c as a VC Data Model 1.1 presentation: the 1.1 context in
// place of the 2.0 one. NewJWTPresentation issues 1.1 only, and the tests
// that share contents between formats write them for 2.0.
func vp11(c PresentationContents) PresentationContents {
	rest := c.Context
	if len(rest) > 0 && (rest[0] == vcdm.ContextV2 || rest[0] == vcdm.ContextV1) {
		rest = rest[1:]
	}
	c.Context = append([]interface{}{vcdm.ContextV1}, rest...)
	return c
}
