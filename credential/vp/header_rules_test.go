package vp_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
)

// The header of a vp+jwt and vp+sd-jwt: a cty of "JWT" is refused at parse. A
// header iss is not compared with holder: VC-JOSE-COSE §4.1.2 names the
// issuer only.
func TestJOSEPresentation_HeaderRules(t *testing.T) {
	did, priv, resolver := vpJoseSetup(t)
	payload := strings.Split(signedJOSEPresentation(t, did, priv, resolver), ".")[1]
	for typ, end := range map[string]string{"vp+jwt": "", "vp+sd-jwt": "~"} {
		withHeader := func(member string) []byte {
			header := fmt.Sprintf(`{"alg":"ES256","typ":%q,"kid":%q%s}`, typ, did+"#key-1", member)
			return []byte(resignES256VP(t, priv, []byte(header), payload) + end)
		}
		for _, cty := range []string{`"JWT"`, `"application/jwt"`} {
			if _, err := vp.ParsePresentation(withHeader(`,"cty":` + cty)); !errors.Is(err, jws.ErrUnsupportedHeader) {
				t.Errorf("%s, cty %s: err = %v, want jws.ErrUnsupportedHeader", typ, cty, err)
			}
		}
		for _, member := range []string{``, `,"cty":"vp"`, `,"iss":"did:example:other"`} {
			p, err := vp.ParsePresentation(withHeader(member))
			if err != nil {
				t.Fatalf("%s, header %s: parse: %v", typ, member, err)
			}
			if err := p.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
				t.Errorf("%s, header %s: %v", typ, member, err)
			}
		}
	}
}
