package signerkey

import (
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/eckey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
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
			name:    "Iss beside iss",
			purpose: vcPurpose,
			payload: map[string]interface{}{
				"iss": "did:example:attacker", "Iss": "did:example:victim", "issuer": "did:example:attacker"},
			wantErr: `carries "Iss", which differs from iss only by case`,
		},
		{
			name:    "Iss with no iss",
			purpose: vpPurpose,
			payload: map[string]interface{}{"Iss": "did:example:victim", "holder": "did:example:attacker"},
			wantErr: `carries "Iss", which differs from iss only by case`,
		},
		{
			name:    "VC beside vc",
			purpose: vcPurpose,
			payload: map[string]interface{}{
				"iss": "did:example:attacker",
				"vc":  map[string]interface{}{}, "VC": map[string]interface{}{"issuer": "did:example:victim"}},
			wantErr: `carries "VC", which differs from vc only by case`,
		},
		{
			name:    "VP beside vp",
			purpose: vpPurpose,
			payload: map[string]interface{}{
				"iss": "did:example:attacker",
				"vp":  map[string]interface{}{}, "VP": map[string]interface{}{"holder": "did:example:victim"}},
			wantErr: `carries "VP", which differs from vp only by case`,
		},
		{
			name:    "VP beside vc, with no vp",
			purpose: vcPurpose,
			payload: map[string]interface{}{
				"iss": "did:example:attacker",
				"vc":  map[string]interface{}{}, "VP": map[string]interface{}{"holder": "did:example:victim"}},
			wantErr: `carries "VP", which differs from vp only by case`,
		},
		{
			name:    "VC in a vc+jwt payload",
			purpose: vcPurpose,
			payload: map[string]interface{}{"issuer": "did:example:attacker", "VC": map[string]interface{}{}},
			wantErr: `carries "VC", which differs from vc only by case`,
		},
		{
			name:    "Issuer beside vc",
			purpose: vcPurpose,
			payload: map[string]interface{}{
				"iss": "did:example:attacker", "Issuer": "did:example:victim",
				"vc": map[string]interface{}{"issuer": "did:example:attacker"}},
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

// Verify refuses a token whose iat is not a NumericDate (RFC 7519 §2,
// §4.1.6), and does not judge the key by iat (W3C CID 1.0 §5.5.1): a revoked key
// is refused at or after its revoked time even when iat is earlier, and one
// revoked for a reason the verifier accepts verifies whatever iat says.
func TestVerify_IatIsCheckedButDoesNotJudgeTheKey(t *testing.T) {
	const did = "did:example:iat"
	signer, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	revoked := time.Now().Add(-time.Hour)
	before := float64(revoked.Add(-time.Hour).Unix())
	after := float64(revoked.Add(time.Minute).Unix())
	check := func(*ecdsa.PublicKey, string) error { return nil }
	for _, tc := range []struct {
		name    string
		reason  string
		iat     interface{}
		wantErr func(error) bool
	}{
		{"a string iat is malformed", verificationmethod.ReasonSuperseded, "yesterday", func(err error) bool { return err != nil && strings.Contains(err.Error(), "iat") }},
		{"an accepted reason, iat after revoked: accepted", "cessationOfOperation", after, func(err error) bool { return err == nil }},
		{"an accepted reason, no iat: accepted", "cessationOfOperation", nil, func(err error) bool { return err == nil }},
		{"superseded, iat before revoked: refused", verificationmethod.ReasonSuperseded, before, func(err error) bool { return errors.Is(err, verificationmethod.ErrKeyRevoked) }},
		{"no reason, iat before revoked: refused", "", before, func(err error) bool { return errors.Is(err, verificationmethod.ErrKeyRevoked) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vm := verificationmethod.NewSecp256k1VM(did, "key-1", hex.EncodeToString(ethcrypto.CompressPubkey(&signer.PublicKey)))
			vm.Revoked, vm.RevocationReason = &revoked, tc.reason
			doc := verificationmethod.NewDIDDocument(did, vm)
			claims := map[string]interface{}{"iss": did, "vc": map[string]interface{}{"issuer": did}}
			if tc.iat != nil {
				claims["iat"] = tc.iat
			}
			signed := Signed{Format: "JwtProof2020", Claims: claims, Registered: claims, Purpose: AssertionMethod, Kid: did + "#key-1", AcceptKey: func(k didresolver.KeyInfo) bool { return k.RevocationReason == "cessationOfOperation" }}
			err := Verify(context.Background(), verificationmethod.NewStaticResolver(doc), signed, check)
			if !tc.wantErr(err) {
				t.Fatalf("err = %v", err)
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

// Only a presentation may leave its signer to the kid (VCDM 2.0 §4.13), and only
// to one the signature covers: issuer is required of a credential (§4.7), and
// a kid outside Header can be rewritten by whoever holds the message.
func TestVerify_SignerFromKid(t *testing.T) {
	const did = "did:example:kid-signer"
	key, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	doc := verificationmethod.NewDIDDocument(did, verificationmethod.NewSecp256k1VM(did, "key-1", hex.EncodeToString(ethcrypto.CompressPubkey(&key.PublicKey))))
	inHeader := map[string]interface{}{"kid": did + "#key-1"}
	for _, tc := range []struct {
		name    string
		purpose Purpose
		header  map[string]interface{}
		claims  map[string]interface{}
		ok      bool
	}{
		{"presentation, signed kid", Authentication, inHeader, map[string]interface{}{"id": "urn:uuid:1"}, true},
		{"presentation, unsigned kid", Authentication, nil, map[string]interface{}{"id": "urn:uuid:1"}, false},
		{"credential, signed kid", AssertionMethod, inHeader, map[string]interface{}{"id": "urn:uuid:1"}, false},
		{"presentation, holder beside vp", Authentication, inHeader, map[string]interface{}{"holder": did, "vp": map[string]interface{}{}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolver := &countingResolver{inner: verificationmethod.NewStaticResolver(doc)}
			claims := tc.claims
			err := Verify(context.Background(), resolver, Signed{Format: "JWT", Claims: claims, Registered: claims, Header: tc.header, Purpose: tc.purpose, Kid: did + "#key-1"},
				func(pub *ecdsa.PublicKey, _ string) error {
					if !key.PublicKey.Equal(pub) {
						t.Errorf("checked with a key that is not the one of kid")
					}
					return nil
				})
			if tc.ok {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, ErrNoSigner) || !errors.Is(err, jose.ErrMalformed) || resolver.calls != 0 {
				t.Fatalf("err = %v after %d resolutions, want ErrNoSigner and jose.ErrMalformed after none", err, resolver.calls)
			}
		})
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
