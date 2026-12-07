package crypto

import (
	"errors"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtbind"
)

// These cases call jwtbind.Bind on decoded claims: the binding reads only
// the payload, so no signature is needed to show what it accepts.

func v1VC(members map[string]interface{}) map[string]interface{} {
	m := map[string]interface{}{
		"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
		"type":              []interface{}{"VerifiableCredential"},
		"credentialSubject": map[string]interface{}{"name": "Alice"},
	}
	for k, v := range members {
		m[k] = v
	}
	return m
}

func v1VP(members map[string]interface{}) map[string]interface{} {
	m := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"},
		"type":     []interface{}{"VerifiablePresentation"},
	}
	for k, v := range members {
		m[k] = v
	}
	return m
}

func TestBind_IssuerAndHolder(t *testing.T) {
	const iss = "did:example:issuer"
	acme := map[string]interface{}{"name": "Acme"}
	for _, c := range []struct {
		name     string
		vp       bool
		claims   map[string]interface{}
		body     map[string]interface{}
		wantName string // "" accepts
	}{
		{"VC body without issuer while iss is signed", false,
			map[string]interface{}{"iss": iss, "vc": v1VC(nil)}, v1VC(nil), "issuer"},
		{"VP body without holder while iss is signed", true,
			map[string]interface{}{"iss": iss, "vp": v1VP(nil)}, v1VP(nil), "holder"},
		{"issuer string from iss", false,
			map[string]interface{}{"iss": iss, "vc": v1VC(nil)}, v1VC(map[string]interface{}{"issuer": iss}), ""},
		{"issuer object holding only the id from iss", false,
			map[string]interface{}{"iss": iss, "vc": v1VC(nil)},
			v1VC(map[string]interface{}{"issuer": map[string]interface{}{"id": iss}}), ""},
		{"issuer object with an unsigned name", false,
			map[string]interface{}{"iss": iss, "vc": v1VC(nil)},
			v1VC(map[string]interface{}{"issuer": map[string]interface{}{"id": iss, "name": "Acme"}}), "issuer"},
		{"vc.issuer holds the name, iss the id", false,
			map[string]interface{}{"iss": iss, "vc": v1VC(map[string]interface{}{"issuer": acme})},
			v1VC(map[string]interface{}{"issuer": map[string]interface{}{"id": iss, "name": "Acme"}}), ""},
		{"vc.issuer name changed in the body", false,
			map[string]interface{}{"iss": iss, "vc": v1VC(map[string]interface{}{"issuer": acme})},
			v1VC(map[string]interface{}{"issuer": map[string]interface{}{"id": iss, "name": "Evil"}}), "issuer"},
		{"vc.issuer name kept, id other than iss", false,
			map[string]interface{}{"iss": iss, "vc": v1VC(map[string]interface{}{"issuer": acme})},
			v1VC(map[string]interface{}{"issuer": map[string]interface{}{"id": "did:example:other", "name": "Acme"}}), "issuer"},
		{"vc.issuer name dropped from the body", false,
			map[string]interface{}{"iss": iss, "vc": v1VC(map[string]interface{}{"issuer": acme})},
			v1VC(map[string]interface{}{"issuer": iss}), "issuer"},
		{"holder object holding only the id from iss", true,
			map[string]interface{}{"iss": iss, "vp": v1VP(nil)},
			v1VP(map[string]interface{}{"holder": map[string]interface{}{"id": iss}}), ""},
		{"holder object with another id", true,
			map[string]interface{}{"iss": iss, "vp": v1VP(nil)},
			v1VP(map[string]interface{}{"holder": map[string]interface{}{"id": "did:example:other"}}), "holder"},
		{"holder object with an unsigned member", true,
			map[string]interface{}{"iss": iss, "vp": v1VP(nil)},
			v1VP(map[string]interface{}{"holder": map[string]interface{}{"id": iss, "name": "n"}}), "holder"},
		{"id null with no jti signed", false,
			map[string]interface{}{"iss": iss, "vc": v1VC(nil)}, v1VC(map[string]interface{}{"issuer": iss, "id": nil}), "id"},
		{"issuer with no iss signed", false,
			map[string]interface{}{"vc": v1VC(nil)}, v1VC(map[string]interface{}{"issuer": iss}), "issuer"},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := jwtbind.Bind(c.body, c.claims, c.vp)
			if c.wantName == "" {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if !errors.Is(err, ErrJwtProofBinding) || !strings.Contains(err.Error(), `"`+c.wantName+`"`) {
				t.Fatalf("err = %v, want ErrJwtProofBinding naming %q", err, c.wantName)
			}
		})
	}
}

// When the body is neither the mapping form nor the did-jwt-vc form, the
// error says both were tried and why the mapping form failed.
func TestBind_ErrorNamesBothForms(t *testing.T) {
	// The mapping form fails only at iat; the did-jwt-vc form would also
	// hold the issuanceDate it takes from iat.
	claims := map[string]interface{}{"iss": "did:example:issuer", "sub": "did:example:subject", "iat": 1700000000.0, "vc": didJwtVcClaim()}
	body := didJwtVcBody(map[string]interface{}{"iat": 1700000000.0})
	err := jwtbind.Bind(body, claims, false)
	if !errors.Is(err, ErrJwtProofBinding) {
		t.Fatalf("err = %v, want ErrJwtProofBinding", err)
	}
	for _, want := range []string{"did-jwt-vc", `"iat"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %q, want it to contain %q", err, want)
		}
	}
}

// A presentation body is checked against the did-jwt-vc form only when the
// JWT holds as many credentials as the body: the body count is bounded by
// WithMaxCredentials, the JWT's is not, and decoding each one costs a JWT
// parse.
func TestBind_CredentialCountGatesTheDidJwtVcForm(t *testing.T) {
	vcJWT := signJWT(t, testSecp256k1PrivHex, jwtHeader(), map[string]interface{}{
		"iat": 1700000100.0, "nbf": 1700000000.0, "iss": "did:example:issuer", "sub": "did:example:subject", "vc": didJwtVcClaim(),
	})
	const signed = 4000
	creds := make([]interface{}, signed)
	for i := range creds {
		creds[i] = vcJWT
	}
	claims := map[string]interface{}{"iss": "did:example:holder", "vp": v1VP(map[string]interface{}{"verifiableCredential": creds})}
	body := v1VP(map[string]interface{}{"holder": "did:example:holder", "verifiableCredential": []interface{}{vcJWT, vcJWT}})

	var err error
	allocs := testing.AllocsPerRun(3, func() { err = jwtbind.Bind(body, claims, true) })
	if !errors.Is(err, ErrJwtProofBinding) || !strings.Contains(err.Error(), `"verifiableCredential"`) {
		t.Fatalf("err = %v, want ErrJwtProofBinding naming verifiableCredential", err)
	}
	// Decoding one VC-JWT allocates dozens of objects; comparing the member
	// as JSON allocates about one per entry.
	if perEntry := allocs / signed; perEntry > 8 {
		t.Fatalf("%.0f allocations per signed credential: the did-jwt-vc form was decoded", perEntry)
	}
}

// did-jwt-vc drops null credentials and adds the payload's top-level ones,
// so the count that gates its form is the count it decodes.
func TestBind_CountedAsTheDecoderCounts(t *testing.T) {
	vcJWT := signJWT(t, testSecp256k1PrivHex, jwtHeader(), map[string]interface{}{
		"iat": 1700000100.0, "nbf": 1700000000.0, "iss": "did:example:issuer", "sub": "did:example:subject", "vc": didJwtVcClaim(),
	})
	decodedVC := didJwtVcBody(map[string]interface{}{"iat": 1700000100.0, "issuanceDate": "2023-11-14T22:13:20.000Z"})
	decodedVC["proof"] = map[string]interface{}{"type": "JwtProof2020", "jwt": vcJWT}
	claims := map[string]interface{}{
		"iss": "did:example:holder", "verifiableCredential": vcJWT,
		"vp": v1VP(map[string]interface{}{"verifiableCredential": []interface{}{nil, vcJWT}}),
	}
	body := v1VP(map[string]interface{}{"holder": "did:example:holder", "verifiableCredential": []interface{}{decodedVC, decodedVC}})
	if err := jwtbind.Bind(body, claims, true); err != nil {
		t.Fatalf("err = %v", err)
	}
}
