package joseenv

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/jose"
)

// SDHash computes sd_hash only under an algorithm Recreate would accept, so
// a holder and a verifier never agree on a digest the token's own
// disclosures could not be checked with.
func TestSDHashRefusesAnAlgorithmRecreateDoesNot(t *testing.T) {
	seg := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for _, alg := range []string{`"md5"`, `"SHA-256"`, `256`} {
		tok := Token{SigningInput: seg(`{"alg":"ES256"}`) + "." + seg(`{"_sd_alg":`+alg+`}`), Signature: "c2ln"}
		if _, err := tok.SDHash(); err == nil || !strings.Contains(err.Error(), "_sd_alg") {
			t.Errorf("_sd_alg %s: err = %v, want it refused", alg, err)
		}
	}
	tok := Token{SigningInput: seg(`{"alg":"ES256"}`) + "." + seg(`{"_sd_alg":"sha-384"}`), Signature: "c2ln"}
	if _, err := tok.SDHash(); err != nil {
		t.Errorf("_sd_alg sha-384: %v", err)
	}
}

// The refusal quotes the token's _sd_alg, which an attacker chooses, so it
// is cut to a bounded length.
func TestSDHashRefusalBoundsTheEchoedValue(t *testing.T) {
	seg := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	long := strings.Repeat("a", 10000)
	tok := Token{SigningInput: seg(`{"alg":"ES256"}`) + "." + seg(`{"_sd_alg":"`+long+`"}`), Signature: "c2ln"}
	_, err := tok.SDHash()
	if err == nil || len(err.Error()) > 512 {
		t.Fatalf("err = %d bytes, want a refusal under 512 bytes", len(fmt.Sprint(err)))
	}
}

// A typ that is not a string is shown as the JSON the header carries, and an
// absent one as absent.
func TestOpenTypRefusalShowsTheValue(t *testing.T) {
	seg := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	p := Profile{Kind: "credential", TypeName: "JOSECredential", PlainTyp: "vc+jwt", SDTyp: "vc+sd-jwt"}
	for header, want := range map[string]string{
		`{"alg":"ES256","typ":7}`:          "got 7,",
		`{"alg":"ES256","typ":{"a":true}}`: `got {"a":true},`,
		`{"alg":"ES256"}`:                  "got no typ,",
	} {
		_, _, err := Open(seg(header)+"."+seg(`{}`)+".c2ln", p)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("header %s: err = %v, want it to show %q", header, err, want)
		}
	}
}

// sub and jti are strings (RFC 7519 §4.1.2, §4.1.7) on a vc+jwt and a
// vc+sd-jwt as on a VC 1.1 JWT.
func TestOpenChecksTheTypeOfSubAndJti(t *testing.T) {
	seg := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	p := Profile{Kind: "credential", TypeName: "JOSECredential", PlainTyp: "vc+jwt", SDTyp: "vc+sd-jwt"}
	for typ, end := range map[string]string{"vc+jwt": "", "vc+sd-jwt": "~"} {
		for payload, want := range map[string]error{
			`{"sub":"did:example:a","jti":"urn:uuid:1"}`: nil,
			`{"sub":7}`:     jose.ErrMalformed,
			`{"sub":null}`:  jose.ErrMalformed,
			`{"jti":["a"]}`: jose.ErrMalformed,
		} {
			if _, _, err := Open(seg(`{"alg":"ES256","typ":"`+typ+`"}`)+"."+seg(payload)+".c2ln"+end, p); !errors.Is(err, want) {
				t.Errorf("%s %s: err = %v, want %v", typ, payload, err, want)
			}
		}
	}
}
