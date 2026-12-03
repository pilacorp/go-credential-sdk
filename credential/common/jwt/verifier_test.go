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
	"time"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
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
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if purpose != tc.wantPurpose {
				t.Fatalf("got purpose %q, want %q", purpose, tc.wantPurpose)
			}
		})
	}
}

func TestJWTSigner(t *testing.T) {
	const (
		vcPurpose = "assertionMethod"
		vpPurpose = "authentication"
	)

	cases := []struct {
		name       string
		purpose    string
		payload    map[string]interface{}
		wantSigner string
		wantErr    string
	}{
		{
			name:       "iss claim alone",
			purpose:    vcPurpose,
			payload:    map[string]interface{}{"iss": "did:example:iss"},
			wantSigner: "did:example:iss",
		},
		{
			name:       "issuer string field alone",
			purpose:    vcPurpose,
			payload:    map[string]interface{}{"issuer": "did:example:issuer-string"},
			wantSigner: "did:example:issuer-string",
		},
		{
			name:       "issuer object field with id",
			purpose:    vcPurpose,
			payload:    map[string]interface{}{"issuer": map[string]interface{}{"id": "did:example:issuer-obj"}},
			wantSigner: "did:example:issuer-obj",
		},
		{
			name:       "holder string field alone",
			purpose:    vpPurpose,
			payload:    map[string]interface{}{"holder": "did:example:holder-string"},
			wantSigner: "did:example:holder-string",
		},
		{
			name:       "holder object field with id",
			purpose:    vpPurpose,
			payload:    map[string]interface{}{"holder": map[string]interface{}{"id": "did:example:holder-obj"}},
			wantSigner: "did:example:holder-obj",
		},
		{
			name:       "iss agrees with issuer",
			purpose:    vcPurpose,
			payload:    map[string]interface{}{"iss": "did:example:a", "issuer": "did:example:a"},
			wantSigner: "did:example:a",
		},
		{
			name:       "iss agrees with issuer.id",
			purpose:    vcPurpose,
			payload:    map[string]interface{}{"iss": "did:example:a", "issuer": map[string]interface{}{"id": "did:example:a"}},
			wantSigner: "did:example:a",
		},
		{
			name:       "VC 1.1: iss agrees with the nested vc.issuer",
			purpose:    vcPurpose,
			payload:    map[string]interface{}{"iss": "did:example:a", "vc": map[string]interface{}{"issuer": "did:example:a"}},
			wantSigner: "did:example:a",
		},

		// The rule this function exists for: signing with one key while
		// naming another party as the issuer must not verify.
		{
			name:    "iss contradicts issuer",
			purpose: vcPurpose,
			payload: map[string]interface{}{"iss": "did:example:attacker", "issuer": "did:example:victim"},
			wantErr: `iss "did:example:attacker" does not match issuer "did:example:victim"`,
		},
		{
			name:    "iss contradicts issuer.id",
			purpose: vcPurpose,
			payload: map[string]interface{}{"iss": "did:example:attacker", "issuer": map[string]interface{}{"id": "did:example:victim"}},
			wantErr: `iss "did:example:attacker" does not match issuer "did:example:victim"`,
		},
		{
			name:    "iss contradicts holder",
			purpose: vpPurpose,
			payload: map[string]interface{}{"iss": "did:example:attacker", "holder": "did:example:victim"},
			wantErr: `iss "did:example:attacker" does not match holder "did:example:victim"`,
		},
		{
			name:    "VC 1.1: iss contradicts the nested vc.issuer",
			purpose: vcPurpose,
			payload: map[string]interface{}{"iss": "did:example:attacker", "vc": map[string]interface{}{"issuer": "did:example:victim"}},
			wantErr: `iss "did:example:attacker" does not match issuer "did:example:victim"`,
		},

		// A presentation never takes its signer from issuer: doing so would
		// let anyone name a holder the presentation never had.
		{
			name:    "presentation does not fall back to issuer",
			purpose: vpPurpose,
			payload: map[string]interface{}{"issuer": "did:example:attacker"},
			wantErr: "both iss and holder are absent",
		},
		{
			name:    "credential does not fall back to holder",
			purpose: vcPurpose,
			payload: map[string]interface{}{"holder": "did:example:someone"},
			wantErr: "both iss and issuer are absent",
		},
		{
			name:    "no signer named at all",
			purpose: vcPurpose,
			payload: map[string]interface{}{"id": "urn:uuid:1"},
			wantErr: "both iss and issuer are absent",
		},
		// A field that is present but holds no DID is a document naming a signer
		// this function cannot compare. Treating that as absent let the mismatch
		// branch — which needs claimed != "" — never run, so an attacker signed
		// with its own key, named itself in iss, and named the victim in issuer.
		{
			name:    "issuer as an array",
			purpose: vcPurpose,
			payload: map[string]interface{}{
				"iss":    "did:example:attacker",
				"issuer": []interface{}{"did:example:victim"},
			},
			wantErr: "issuer must be a string or an object with a string id",
		},
		{
			name:    "issuer as an object without an id",
			purpose: vcPurpose,
			payload: map[string]interface{}{
				"iss":    "did:example:attacker",
				"issuer": map[string]interface{}{"name": "did:example:victim"},
			},
			wantErr: "issuer must be a string or an object with a string id",
		},
		{
			name:    "issuer as an object whose id is not a string",
			purpose: vcPurpose,
			payload: map[string]interface{}{
				"iss":    "did:example:attacker",
				"issuer": map[string]interface{}{"id": 123},
			},
			wantErr: "issuer must be a string or an object with a string id",
		},
		{
			name:    "holder as an array on a presentation",
			purpose: vpPurpose,
			payload: map[string]interface{}{
				"iss":    "did:example:attacker",
				"holder": []interface{}{"did:example:victim"},
			},
			wantErr: "holder must be a string or an object with a string id",
		},
		{
			// The VC 1.1 shape: the document lives under vc, so that is the map
			// both presence and value are read from.
			name:    "vc.issuer as an array",
			purpose: vcPurpose,
			payload: map[string]interface{}{
				"iss": "did:example:attacker",
				"vc":  map[string]interface{}{"issuer": []interface{}{"did:example:victim"}},
			},
			wantErr: "issuer must be a string or an object with a string id",
		},
		{
			// Absent is still fine: iss alone names the signer.
			name:       "no issuer at all, iss alone",
			purpose:    vcPurpose,
			payload:    map[string]interface{}{"iss": "did:example:attacker"},
			wantSigner: "did:example:attacker",
		},

		// A key differing only by case is absent to doc[field] and present to a
		// consumer's encoding/json, so the signer fell back to iss while the
		// victim's DID travelled on in the document. Each of these used to
		// return the attacker with no error.
		{
			name:    "Holder on a presentation",
			purpose: vpPurpose,
			payload: map[string]interface{}{
				"iss": "did:example:attacker", "Holder": "did:example:victim"},
			wantErr: `carries "Holder", which differs from holder only by case`,
		},
		{
			name:    "HOLDER on a presentation",
			purpose: vpPurpose,
			payload: map[string]interface{}{
				"iss": "did:example:attacker", "HOLDER": "did:example:victim"},
			wantErr: `carries "HOLDER", which differs from holder only by case`,
		},
		{
			name:    "Issuer on a credential",
			purpose: vcPurpose,
			payload: map[string]interface{}{
				"iss": "did:example:attacker", "Issuer": "did:example:victim"},
			wantErr: `carries "Issuer", which differs from issuer only by case`,
		},
		{
			// The VC 1.1 shape again: the case check reads the same nested map
			// presence and value come from.
			name:    "vc.Issuer on a VC 1.1 credential",
			purpose: vcPurpose,
			payload: map[string]interface{}{
				"iss": "did:example:attacker",
				"vc":  map[string]interface{}{"Issuer": "did:example:victim"}},
			wantErr: `carries "Issuer", which differs from issuer only by case`,
		},
		{
			// U+017F LATIN SMALL LETTER LONG S. encoding/json folds it to s, so
			// a struct field reads this key as issuer; a byte comparison would
			// not catch it, and strings.EqualFold does.
			name:    "vc.iſſuer with the long s",
			purpose: vcPurpose,
			payload: map[string]interface{}{
				"iss": "did:example:attacker",
				"vc":  map[string]interface{}{"iſſuer": "did:example:victim"}},
			wantErr: `which differs from issuer only by case`,
		},
		{
			// The exact key is not a case variant of itself: the ordinary
			// mismatch error still comes from the switch below.
			name:    "the exact key still reports a plain mismatch",
			purpose: vcPurpose,
			payload: map[string]interface{}{
				"iss": "did:example:attacker", "issuer": "did:example:victim"},
			wantErr: `iss "did:example:attacker" does not match issuer "did:example:victim"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b64 := encodePayload(t, tc.payload)
			signer, err := jwtSigner(mustPayload(t, b64), tc.purpose)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error, got signer %q", signer)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if signer != tc.wantSigner {
				t.Fatalf("got signer %q, want %q", signer, tc.wantSigner)
			}
		})
	}
}

func TestJWTIssuedAt(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// Test with iat integer
	p1 := map[string]interface{}{"iat": now.Unix()}
	tm1, err := jwtIssuedAt(mustPayload(t, encodePayload(t, p1)))
	if err != nil || tm1 == nil || tm1.Unix() != now.Unix() {
		t.Fatalf("iat failed: got %v, err %v", tm1, err)
	}

	// validFrom is when the document starts being true, not when it was
	// signed, so it must not stand in for iat: the soft-revocation check
	// would then answer a different question without saying so.
	p2 := map[string]interface{}{"validFrom": now.Format(time.RFC3339)}
	tm2, err := jwtIssuedAt(mustPayload(t, encodePayload(t, p2)))
	if err != nil || tm2 != nil {
		t.Fatalf("validFrom must not stand in for iat: got %v, err %v", tm2, err)
	}

	// A malformed iat is an error, not a silently absent signing time.
	p2b := map[string]interface{}{"iat": "yesterday"}
	if _, err := jwtIssuedAt(mustPayload(t, encodePayload(t, p2b))); err == nil {
		t.Fatal("expected an error for a non-numeric iat")
	}

	// Test when absent
	p3 := map[string]interface{}{"id": "urn:uuid:1"}
	tm3, err := jwtIssuedAt(mustPayload(t, encodePayload(t, p3)))
	if err != nil || tm3 != nil {
		t.Fatalf("absent failed: got %v, err %v", tm3, err)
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

// TC-03 (jwt path): a verification method whose Expires is at or before the
// verification time is refused; one still ahead is accepted.
func TestStrictPurposeCheckExpiredVM(t *testing.T) {
	did := "did:example:purpose"
	vmID := did + "#key-1"
	iat := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name    string
		expires string
		wantErr string
	}{
		{"expired VM is refused", "2020-01-01T00:00:00Z", "expired at"},
		{"VM not yet expired is accepted", "2099-01-01T00:00:00Z", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exp, err := time.Parse(time.RFC3339, tc.expires)
			if err != nil {
				t.Fatal(err)
			}
			vm := verificationmethod.VerificationMethodEntry{
				ID:         vmID,
				Type:       "EcdsaSecp256k1VerificationKey2019",
				Controller: did,
				Expires:    &exp,
			}
			doc := &verificationmethod.DIDDocument{
				ID:                 did,
				VerificationMethod: []verificationmethod.VerificationMethodEntry{vm},
				AssertionMethod:    []string{"#key-1"},
			}
			err = StrictPurposeCheck(doc, &vm, "assertionMethod", &iat)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("accepted proof was refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("accepted, want an error mentioning %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want one mentioning %q", err, tc.wantErr)
			}
		})
	}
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
