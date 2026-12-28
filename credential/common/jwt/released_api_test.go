package jwt

import (
	"testing"

	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
)

// v1.15.1 released JWTVerifier as a type == works on, and two verifiers with
// the same resolver as equal.
func TestJWTVerifier_Comparable(t *testing.T) {
	a, b := &countingResolver{}, &countingResolver{calls: 1}
	if *NewJWTVerifier(a) != *NewJWTVerifier(a) {
		t.Error("two verifiers with one resolver differ")
	}
	if *NewJWTVerifier(a) == *NewJWTVerifier(b) {
		t.Error("verifiers with different resolvers are equal")
	}
	// A verifier with a rule for keys compares without a panic.
	accept := WithAcceptKey(didresolver.DefaultAcceptKey)
	if *NewJWTVerifier(a, accept) == *NewJWTVerifier(a) {
		t.Error("a verifier with a rule equals one without")
	}
	// nil takes the rule away again.
	if *NewJWTVerifier(a, accept, WithAcceptKey(nil)) != *NewJWTVerifier(a) {
		t.Error("WithAcceptKey(nil) left a rule")
	}
}
