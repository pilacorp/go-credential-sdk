package jwt

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/jose"
)

func encodePayload(t *testing.T, payload map[string]interface{}) string {
	t.Helper()
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

func TestJWTProofPurpose(t *testing.T) {
	cases := []struct {
		name        string
		header      map[string]interface{}
		payload     map[string]interface{}
		wantPurpose string
		wantErr     string
		wantIs      error
	}{
		{
			name:        "vc+jwt header",
			header:      map[string]interface{}{"typ": "vc+jwt"},
			payload:     map[string]interface{}{"id": "urn:uuid:1"},
			wantPurpose: "assertionMethod",
		},
		{
			name:        "application/vc+jwt header",
			header:      map[string]interface{}{"typ": "application/vc+jwt"},
			payload:     map[string]interface{}{"id": "urn:uuid:1"},
			wantPurpose: "assertionMethod",
		},
		{
			name:        "vp+jwt header",
			header:      map[string]interface{}{"typ": "vp+jwt"},
			payload:     map[string]interface{}{"id": "urn:uuid:1"},
			wantPurpose: "authentication",
		},
		{
			name:        "legacy vc claim",
			header:      map[string]interface{}{"typ": "JWT"},
			payload:     map[string]interface{}{"vc": map[string]interface{}{}},
			wantPurpose: "assertionMethod",
		},
		{
			name:        "legacy vp claim",
			header:      map[string]interface{}{"typ": "JWT"},
			payload:     map[string]interface{}{"vp": map[string]interface{}{}},
			wantPurpose: "authentication",
		},
		{
			name:        "type array VerifiableCredential",
			header:      map[string]interface{}{},
			payload:     map[string]interface{}{"type": []interface{}{"VerifiableCredential", "AlumniCredential"}},
			wantPurpose: "assertionMethod",
		},
		{
			name:        "type array VerifiablePresentation",
			header:      map[string]interface{}{},
			payload:     map[string]interface{}{"type": []interface{}{"VerifiablePresentation"}},
			wantPurpose: "authentication",
		},
		{
			name:    "unknown payload and header",
			header:  map[string]interface{}{"typ": "JWT"},
			payload: map[string]interface{}{"foo": "bar"},
			wantErr: "cannot determine proofPurpose",
			wantIs:  jose.ErrMalformed,
		},
		{
			name:    "type names neither kind",
			header:  map[string]interface{}{},
			payload: map[string]interface{}{"type": []interface{}{"Other"}},
			wantErr: "cannot determine proofPurpose",
			wantIs:  jose.ErrMalformed,
		},
		// The header is written by the signer while the parsers route on the
		// payload, so a typ that contradicts the payload is refused: honouring
		// it would let an authentication-only key sign a credential.
		{
			name:    "vp+jwt typ over a legacy credential payload",
			header:  map[string]interface{}{"typ": "vp+jwt"},
			payload: map[string]interface{}{"vc": map[string]interface{}{}},
			wantErr: `implies proofPurpose "authentication" but its payload is a credential`,
		},
		{
			name:    "vp+jwt typ over a flat credential payload",
			header:  map[string]interface{}{"typ": "vp+jwt"},
			payload: map[string]interface{}{"type": []interface{}{"VerifiableCredential"}},
			wantErr: `implies proofPurpose "authentication" but its payload is a credential`,
		},
		{
			name:    "vc+jwt typ over a legacy presentation payload",
			header:  map[string]interface{}{"typ": "vc+jwt"},
			payload: map[string]interface{}{"vp": map[string]interface{}{}},
			wantErr: `implies proofPurpose "assertionMethod" but its payload is a presentation`,
		},
		{
			name:        "vc+jwt typ agreeing with a flat credential payload",
			header:      map[string]interface{}{"typ": "vc+jwt"},
			payload:     map[string]interface{}{"type": []interface{}{"VerifiableCredential"}},
			wantPurpose: "assertionMethod",
		},
		{
			name:        "vp+jwt typ agreeing with a flat presentation payload",
			header:      map[string]interface{}{"typ": "application/vp+jwt"},
			payload:     map[string]interface{}{"type": "VerifiablePresentation"},
			wantPurpose: "authentication",
		},
		{
			name:    "both vc and vp claims",
			header:  map[string]interface{}{"typ": "JWT"},
			payload: map[string]interface{}{"vc": map[string]interface{}{}, "vp": map[string]interface{}{}},
			wantErr: "its kind is ambiguous",
		},
		// An SD-JWT credential is still a credential. vc.isJOSECredentialTyp
		// routes these two, so this function has to know them: a typ it does not
		// recognise leaves the decision to the payload, which the signer writes.
		{
			name:        "vc+sd-jwt header",
			header:      map[string]interface{}{"typ": "vc+sd-jwt"},
			payload:     map[string]interface{}{"id": "urn:uuid:1"},
			wantPurpose: "assertionMethod",
		},
		{
			name:        "application/vc+sd-jwt header",
			header:      map[string]interface{}{"typ": "application/vc+sd-jwt"},
			payload:     map[string]interface{}{"id": "urn:uuid:1"},
			wantPurpose: "assertionMethod",
		},
		{
			name:    "vc+sd-jwt typ over a presentation payload",
			header:  map[string]interface{}{"typ": "vc+sd-jwt"},
			payload: map[string]interface{}{"type": []interface{}{"VerifiablePresentation"}},
			wantErr: `implies proofPurpose "assertionMethod" but its payload is a presentation`,
		},
		{
			name:    "vc+sd-jwt over a type array naming both kinds",
			header:  map[string]interface{}{"typ": "vc+sd-jwt"},
			payload: map[string]interface{}{"type": []interface{}{"VerifiablePresentation", "VerifiableCredential"}},
			wantErr: "names both a credential and a presentation",
		},
		// A type array naming both kinds is refused rather than resolved by
		// order. Taking the first match let a credential be judged a
		// presentation, so its signer passed as the holder and issuer was never
		// compared.
		{
			name:    "type array names a presentation before a credential",
			header:  map[string]interface{}{},
			payload: map[string]interface{}{"type": []interface{}{"VerifiablePresentation", "VerifiableCredential"}},
			wantErr: "names both a credential and a presentation",
		},
		{
			name:    "type array names a credential before a presentation",
			header:  map[string]interface{}{},
			payload: map[string]interface{}{"type": []interface{}{"VerifiableCredential", "VerifiablePresentation"}},
			wantErr: "names both a credential and a presentation",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b64 := encodePayload(t, tc.payload)
			purpose, err := jwtProofPurpose(tc.header, mustPayload(t, b64))
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error, got purpose %q", purpose)
				}
				if tc.wantIs != nil && !errors.Is(err, tc.wantIs) {
					t.Fatalf("err = %v, want one wrapping %v", err, tc.wantIs)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if purpose.String() != tc.wantPurpose {
				t.Fatalf("got purpose %q, want %q", purpose, tc.wantPurpose)
			}
		})
	}
}

// countingResolver fails every lookup and counts them, so a test can show a
// refusal happened before any DID was resolved.
type countingResolver struct{ calls int }

func (r *countingResolver) ResolveDocument(context.Context, string) (*verificationmethod.DIDDocument, error) {
	r.calls++
	return nil, fmt.Errorf("resolver must not be reached")
}

// An alg the SDK cannot verify with is refused from the header, before any
// DID is resolved, with an error naming the algorithm (#209 review).
func TestVerifyJWT_UnsupportedAlgRefusedBeforeResolving(t *testing.T) {
	payload := encodePayload(t, map[string]interface{}{
		"iss": "did:example:issuer", "vc": map[string]interface{}{"issuer": "did:example:issuer"},
	})
	for _, alg := range []string{"none", "HS256", "RS256"} {
		t.Run(alg, func(t *testing.T) {
			header := base64.RawURLEncoding.EncodeToString([]byte(
				`{"alg":"` + alg + `","typ":"JWT","kid":"did:example:issuer#key-1"}`))
			token := header + "." + payload + "." + base64.RawURLEncoding.EncodeToString([]byte("sig"))
			r := &countingResolver{}
			err := NewJWTVerifier(r).VerifyJWT(token)
			if err == nil || !strings.Contains(err.Error(), "unsupported algorithm") {
				t.Fatalf("err = %v, want unsupported algorithm", err)
			}
			if r.calls != 0 {
				t.Fatalf("resolver called %d times before refusing alg %s", r.calls, alg)
			}
		})
	}
}

func mustPayload(t *testing.T, b64 string) map[string]interface{} {
	t.Helper()
	body, err := decodePayload(b64)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// docResolver answers every DID with one document.
type docResolver struct {
	doc *verificationmethod.DIDDocument
}

func (r docResolver) ResolveDocument(context.Context, string) (*verificationmethod.DIDDocument, error) {
	return r.doc, nil
}

// A resolver that answers for iss with the document of another DID gives no
// key for iss, even when the kid names a method of that other document.
func TestVerifyJWT_RefusesTheDocumentOfAnotherDID(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := verificationmethod.NewP256VM("did:example:other", "key-1", &priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"JWT","kid":"did:example:other#key-1"}`))
	payload := encodePayload(t, map[string]interface{}{
		"iss": "did:example:issuer", "vc": map[string]interface{}{"issuer": "did:example:issuer"},
	})
	token := header + "." + payload + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	err = NewJWTVerifier(docResolver{verificationmethod.NewDIDDocument("did:example:other", vm)}).VerifyJWT(token)
	if !errors.Is(err, verificationmethod.ErrInvalidDocument) {
		t.Fatalf("err = %v, want ErrInvalidDocument", err)
	}
}
