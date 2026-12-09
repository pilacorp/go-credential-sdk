package signerkey

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/eckey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// claimsOf is payload as a verifier reads it: encoded, then decoded by the
// rules every route decodes a payload with.
func claimsOf(t *testing.T, payload map[string]interface{}) map[string]interface{} {
	t.Helper()
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := jwtutil.DecodeJSONObject(data)
	if err != nil {
		t.Fatal(err)
	}
	return claims
}

func TestSignerOf(t *testing.T) {
	const (
		vcPurpose = AssertionMethod
		vpPurpose = Authentication
	)

	cases := []struct {
		name       string
		purpose    Purpose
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
			wantErr: "issuer must be a non-empty string or an object whose id is a non-empty string",
		},
		{
			name:    "issuer as an object without an id",
			purpose: vcPurpose,
			payload: map[string]interface{}{
				"iss":    "did:example:attacker",
				"issuer": map[string]interface{}{"name": "did:example:victim"},
			},
			wantErr: "issuer must be a non-empty string or an object whose id is a non-empty string",
		},
		{
			name:    "issuer as an object whose id is not a string",
			purpose: vcPurpose,
			payload: map[string]interface{}{
				"iss":    "did:example:attacker",
				"issuer": map[string]interface{}{"id": 123},
			},
			wantErr: "issuer must be a non-empty string or an object whose id is a non-empty string",
		},
		{
			name:    "holder as an array on a presentation",
			purpose: vpPurpose,
			payload: map[string]interface{}{
				"iss":    "did:example:attacker",
				"holder": []interface{}{"did:example:victim"},
			},
			wantErr: "holder must be a non-empty string or an object whose id is a non-empty string",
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
			wantErr: "issuer must be a non-empty string or an object whose id is a non-empty string",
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
			claims := claimsOf(t, tc.payload)
			signer, err := SignerOf("JWT", claims, claims, tc.purpose)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error, got signer %q", signer)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want containing %q", err, tc.wantErr)
				}
				// A member that is not a non-empty string or an object whose id
				// is one (jwtutil.Party) is a malformed token, on every route
				// that reads the signer here.
				if strings.Contains(tc.wantErr, "must be a non-empty string or an object") && !errors.Is(err, jose.ErrMalformed) {
					t.Fatalf("error = %v, want one wrapping jose.ErrMalformed", err)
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

func TestIssuedAt(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// Test with iat integer
	p1 := map[string]interface{}{"iat": now.Unix()}
	tm1, err := issuedAt(claimsOf(t, p1))
	if err != nil || tm1 == nil || tm1.Unix() != now.Unix() {
		t.Fatalf("iat failed: got %v, err %v", tm1, err)
	}

	// validFrom is when the document starts being true, not when it was
	// signed, so it must not stand in for iat: the soft-revocation check
	// would then answer a different question without saying so.
	p2 := map[string]interface{}{"validFrom": now.Format(time.RFC3339)}
	tm2, err := issuedAt(claimsOf(t, p2))
	if err != nil || tm2 != nil {
		t.Fatalf("validFrom must not stand in for iat: got %v, err %v", tm2, err)
	}

	// A malformed iat is an error, not a silently absent signing time.
	p2b := map[string]interface{}{"iat": "yesterday"}
	if _, err := issuedAt(claimsOf(t, p2b)); err == nil {
		t.Fatal("expected an error for a non-numeric iat")
	}

	// Test when absent
	p3 := map[string]interface{}{"id": "urn:uuid:1"}
	tm3, err := issuedAt(claimsOf(t, p3))
	if err != nil || tm3 != nil {
		t.Fatalf("absent failed: got %v, err %v", tm3, err)
	}
}

// TC-03 (JWT and COSE paths): a verification method whose Expires is at or before the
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
			err = strictPurposeCheck(doc, &vm, AssertionMethod, &iat)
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

// RFC 7519 §2 lets iat carry a fraction of a second, and CID 1.0 §2.2 refuses
// a proof made at or after the key's revoked time. In the second the key was
// revoked, an iat after that instant is refused and one before it accepted.
func TestStrictPurposeCheckFractionalIat(t *testing.T) {
	did := "did:example:purpose"
	revoked := time.Date(2023, 11, 14, 22, 13, 20, 500_000_000, time.UTC) // 1700000000.5
	vm := verificationmethod.VerificationMethodEntry{
		ID:               did + "#key-1",
		Type:             "EcdsaSecp256k1VerificationKey2019",
		Controller:       did,
		Revoked:          &revoked,
		RevocationReason: verificationmethod.ReasonSuperseded,
	}
	doc := &verificationmethod.DIDDocument{
		ID:                 did,
		VerificationMethod: []verificationmethod.VerificationMethodEntry{vm},
		AssertionMethod:    []string{"#key-1"},
	}
	for _, tc := range []struct {
		name    string
		iat     float64
		refused bool
	}{
		{"iat after revoked in the same second is refused", 1700000000.9, true},
		{"iat before revoked in the same second is accepted", 1700000000.3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signedAt, err := issuedAt(claimsOf(t, map[string]interface{}{"iat": tc.iat}))
			if err != nil {
				t.Fatal(err)
			}
			err = strictPurposeCheck(doc, &vm, AssertionMethod, signedAt)
			if !tc.refused {
				if err != nil {
					t.Fatalf("accepted proof was refused: %v", err)
				}
				return
			}
			if !errors.Is(err, verificationmethod.ErrKeyRevoked) {
				t.Fatalf("err = %v, want ErrKeyRevoked", err)
			}
		})
	}
}

// countingResolver counts lookups, so a test can show a refusal came before
// any DID was resolved.
type countingResolver struct {
	inner verificationmethod.ResolverProvider
	calls int
}

func (r *countingResolver) ResolveDocument(ctx context.Context, did string) (*verificationmethod.DIDDocument, error) {
	r.calls++
	return r.inner.ResolveDocument(ctx, did)
}

// Verify checks the key under a proof purpose, so a Signed that names none
// (or a value outside the two the SDK defines) is refused before the signer's
// document is resolved or the signature checked.
func TestVerify_PurposeNotStated_RefusedBeforeResolving(t *testing.T) {
	did := "did:example:issuer"
	doc := &verificationmethod.DIDDocument{
		ID: did,
		VerificationMethod: []verificationmethod.VerificationMethodEntry{{
			ID: did + "#key-1", Type: "JsonWebKey2020", Controller: did,
		}},
		AssertionMethod: []string{"#key-1"},
		Authentication:  []string{"#key-1"},
	}
	claims := map[string]interface{}{"issuer": did, "holder": did}
	for _, p := range []Purpose{Unstated, Purpose(7)} {
		resolver := &countingResolver{inner: verificationmethod.NewStaticResolver(doc)}
		checked := false
		err := Verify(context.Background(), resolver, Signed{Format: "COSE", Claims: claims, Purpose: p, Kid: did + "#key-1"},
			func(*ecdsa.PublicKey, string) error { checked = true; return nil })
		if err == nil || !strings.Contains(err.Error(), "no proof purpose") {
			t.Fatalf("Purpose(%d): err = %v, want a refusal naming the missing proof purpose", p, err)
		}
		if resolver.calls != 0 || checked {
			t.Fatalf("Purpose(%d): resolved %d documents, signature checked %v; want neither", p, resolver.calls, checked)
		}
	}
}

// Accept folds the signature on the key's curve, so a key without a curve or
// point is refused before it is read.
func TestAccept_KeyWithoutCurveOrPoint(t *testing.T) {
	sig := make([]byte, 64)
	sig[31], sig[63] = 1, 1
	verify := func([]byte) error { return nil }
	if _, err := Accept("JWS", &ecdsa.PublicKey{}, sig, verify); !errors.Is(err, eckey.ErrNotPoint) {
		t.Fatalf("Accept err = %v, want eckey.ErrNotPoint", err)
	}
}
