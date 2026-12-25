package vp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// A presentation signed with a challenge/domain verifies only against the same
// expected values: the verifier-issued nonce cannot be swapped or dropped.
func TestVP_ChallengeDomain_SignAndVerify(t *testing.T) {
	const holder = "did:example:vp-challenge"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("p256: %v", err)
	}
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(holder,
		mustP256VM(t, holder, "key-1", &priv.PublicKey)))

	pres, err := vp.ParseJSONPresentation(vpDoc(holder))
	if err != nil {
		t.Fatalf("parse vp: %v", err)
	}
	err = pres.AddProofByProvider(prov, vp.WithResolver(resolver),
		vp.WithChallenge("nonce-123"), vp.WithDomain("verifier.example"))
	if err != nil {
		t.Fatalf("sign vp: %v", err)
	}

	if pres.ExtractField("proof.challenge") != "nonce-123" || pres.ExtractField("proof.domain") != "verifier.example" {
		t.Fatalf("proof lacks challenge/domain: %v", pres.ExtractField("proof"))
	}

	cases := []struct {
		name     string
		opts     []vp.PresentationOpt
		wantErr  string
		sentinel error
	}{
		{"matching challenge and domain", []vp.PresentationOpt{vp.WithExpectedChallenge("nonce-123"), vp.WithExpectedDomain("verifier.example")}, "", nil},
		{"no expectation", nil, "", nil},
		{"wrong challenge", []vp.PresentationOpt{vp.WithExpectedChallenge("nonce-999")}, "challenge", vp.ErrChallengeMismatch},
		{"wrong domain", []vp.PresentationOpt{vp.WithExpectedDomain("attacker.example")}, "domain", vp.ErrDomainMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := pres.Verify(append([]vp.PresentationOpt{vp.WithResolver(resolver)}, tc.opts...)...)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("verify: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr) || !errors.Is(err, tc.sentinel)) {
				t.Fatalf("verify err = %v, want containing %q and wrapping %v", err, tc.wantErr, tc.sentinel)
			}
		})
	}

	// Round-trip through JSON keeps the signed options and the signature valid.
	raw, err := pres.GetContents()
	if err != nil {
		t.Fatalf("contents: %v", err)
	}
	reparsed, err := vp.ParseJSONPresentation(raw)
	if err != nil {
		t.Fatalf("re-parse: %v", err)
	}
	if err := reparsed.Verify(vp.WithResolver(resolver), vp.WithExpectedChallenge("nonce-123")); err != nil {
		t.Fatalf("verify re-parsed: %v", err)
	}
}

// A presentation signed WITHOUT a challenge must fail when the verifier expects
// one — silently accepting it would defeat the replay protection.
func TestVP_ChallengeDomain_MissingChallengeRejected(t *testing.T) {
	const holder = "did:example:vp-nochallenge"
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	prov, _ := signer.NewP256Provider(priv)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(holder,
		mustP256VM(t, holder, "key-1", &priv.PublicKey)))

	pres, err := vp.ParseJSONPresentation(vpDoc(holder))
	if err != nil {
		t.Fatalf("parse vp: %v", err)
	}
	if err := pres.AddProofByProvider(prov, vp.WithResolver(resolver)); err != nil {
		t.Fatalf("sign vp: %v", err)
	}
	if err := pres.Verify(vp.WithResolver(resolver), vp.WithExpectedChallenge("nonce-123")); err == nil {
		t.Fatal("expected verification to fail without a challenge in the proof")
	}
}

// WithExpectedChallenge/WithExpectedDomain imply WithVerifyProof: passing them
// to Parse must verify the proof and enforce the expected values, never skip.
func TestVP_ChallengeDomain_ExpectedImpliesVerify(t *testing.T) {
	const holder = "did:example:vp-implies"
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	prov, _ := signer.NewP256Provider(priv)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(holder,
		mustP256VM(t, holder, "key-1", &priv.PublicKey)))

	pres, err := vp.ParseJSONPresentation(vpDoc(holder))
	if err != nil {
		t.Fatalf("parse vp: %v", err)
	}
	if err := pres.AddProofByProvider(prov, vp.WithResolver(resolver),
		vp.WithChallenge("nonce-123"), vp.WithDomain("example.com")); err != nil {
		t.Fatalf("sign vp: %v", err)
	}
	raw, err := pres.GetContents()
	if err != nil {
		t.Fatalf("contents: %v", err)
	}

	cases := []struct {
		name    string
		opts    []vp.PresentationOpt
		wantErr string
	}{
		{"matching challenge", []vp.PresentationOpt{vp.WithResolver(resolver), vp.WithExpectedChallenge("nonce-123")}, ""},
		{"matching domain", []vp.PresentationOpt{vp.WithResolver(resolver), vp.WithExpectedDomain("example.com")}, ""},
		{"wrong challenge", []vp.PresentationOpt{vp.WithResolver(resolver), vp.WithExpectedChallenge("other")}, "challenge"},
		{"wrong domain", []vp.PresentationOpt{vp.WithResolver(resolver), vp.WithExpectedDomain("evil.example")}, "domain"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := vp.ParseJSONPresentation(raw, tc.opts...)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("parse err = %v, want nil", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("parse err = %v, want containing %q", err, tc.wantErr)
			}
		})
	}

	// An unsigned document cannot satisfy an expected challenge: proof
	// verification now runs and fails instead of silently passing.
	if _, err := vp.ParseJSONPresentation(vpDoc(holder), vp.WithResolver(resolver), vp.WithExpectedChallenge("nonce-123")); err == nil {
		t.Fatal("expected parse of unsigned VP with expected challenge to fail")
	}
}

func jwtVPContents() vp.PresentationContents {
	return vp.PresentationContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
		ID:      "urn:uuid:jwt-challenge-test",
		Types:   []string{"VerifiablePresentation"},
		Holder:  testDID,
	}
}

func jwtPayloadClaims(t *testing.T, token string) map[string]interface{} {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		t.Fatalf("malformed jwt: %s", token)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	return m
}

// WithChallenge/WithDomain map to the standard nonce/aud JWT claims and are
// enforced by WithExpectedChallenge/WithExpectedDomain on verify.
func TestJWTVP_ChallengeDomain_SignAndVerify(t *testing.T) {
	resolver := testResolver(t)

	pres, err := vp.NewJWTPresentation(vp11(jwtVPContents()), vp.WithVerificationMethodKey("#key-1"),
		vp.WithResolver(resolver),
		vp.WithChallenge("nonce-123"),
		vp.WithDomain("verifier.example"))
	if err != nil {
		t.Fatalf("new jwt vp: %v", err)
	}
	if err := pres.AddProofByProvider(mustDefaultSigner(t, testSecpPrivHex)); err != nil {
		t.Fatalf("sign jwt vp: %v", err)
	}
	serialized, err := pres.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	token := serialized.(string)

	claims := jwtPayloadClaims(t, token)
	if claims["nonce"] != "nonce-123" {
		t.Fatalf("nonce claim = %v, want nonce-123", claims["nonce"])
	}
	if claims["aud"] != "verifier.example" {
		t.Fatalf("aud claim = %v, want verifier.example", claims["aud"])
	}

	cases := []struct {
		name    string
		opts    []vp.PresentationOpt
		wantErr string
		wantIs  error
	}{
		{"matching both", []vp.PresentationOpt{vp.WithExpectedChallenge("nonce-123"), vp.WithExpectedDomain("verifier.example")}, "", nil},
		// The presentation names a verifier in aud, so a verifier that names no
		// identity refuses it (RFC 7519 §4.1.3), whatever the challenge says.
		{"no expectations", nil, "", vp.ErrAudienceUnbound},
		{"challenge only", []vp.PresentationOpt{vp.WithExpectedChallenge("nonce-123")}, "", vp.ErrAudienceUnbound},
		{"wrong challenge", []vp.PresentationOpt{vp.WithExpectedChallenge("nonce-999"), vp.WithExpectedDomain("verifier.example")}, "nonce", nil},
		{"wrong domain", []vp.PresentationOpt{vp.WithExpectedDomain("evil.example")}, "aud", vp.ErrDomainMismatch},
	}
	for _, tc := range cases {
		check := func(t *testing.T, err error) {
			t.Helper()
			if tc.wantIs != nil && !errors.Is(err, tc.wantIs) {
				t.Fatalf("err = %v, want %v", err, tc.wantIs)
			}
			if tc.wantIs == nil {
				checkErr(t, err, tc.wantErr)
			}
		}
		t.Run("in-memory/"+tc.name, func(t *testing.T) {
			check(t, pres.Verify(append([]vp.PresentationOpt{vp.WithResolver(resolver)}, tc.opts...)...))
		})
		t.Run("reparsed/"+tc.name, func(t *testing.T) {
			reparsed, err := vp.ParseJWTPresentation(token)
			if err != nil {
				t.Fatalf("re-parse: %v", err)
			}
			check(t, reparsed.Verify(append([]vp.PresentationOpt{vp.WithResolver(resolver)}, tc.opts...)...))
		})
	}
}

// A JWT VP signed WITHOUT nonce/aud must fail when the verifier expects them;
// silently accepting it would defeat the replay protection.
func TestJWTVP_ChallengeDomain_MissingRejected(t *testing.T) {
	resolver := testResolver(t)

	// Carries aud but no nonce: only the missing nonce can fail it.
	withAud, err := vp.NewJWTPresentation(vp11(jwtVPContents()), vp.WithVerificationMethodKey("#key-1"), vp.WithResolver(resolver), vp.WithDomain("verifier.example"))
	if err != nil {
		t.Fatalf("new jwt vp: %v", err)
	}
	if err := withAud.AddProofByProvider(mustDefaultSigner(t, testSecpPrivHex)); err != nil {
		t.Fatalf("sign jwt vp: %v", err)
	}
	if err := withAud.Verify(vp.WithResolver(resolver), vp.WithExpectedChallenge("nonce-123"), vp.WithExpectedDomain("verifier.example")); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Fatalf("err = %v, want verification to fail on the missing nonce in the JWT", err)
	}

	// Carries neither: a verifier that names itself refuses the missing aud.
	bare, err := vp.NewJWTPresentation(vp11(jwtVPContents()), vp.WithVerificationMethodKey("#key-1"), vp.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new jwt vp: %v", err)
	}
	if err := bare.AddProofByProvider(mustDefaultSigner(t, testSecpPrivHex)); err != nil {
		t.Fatalf("sign jwt vp: %v", err)
	}
	if err := bare.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain("verifier.example")); !errors.Is(err, vp.ErrDomainMismatch) {
		t.Fatalf("err = %v, want ErrDomainMismatch for the missing aud in the JWT", err)
	}
}

// Tampering with the signed claims (e.g. swapping aud) must fail signature
// verification before the claim comparison is ever reached.
func TestJWTVP_ChallengeDomain_TamperedAudRejected(t *testing.T) {
	resolver := testResolver(t)

	pres, err := vp.NewJWTPresentation(vp11(jwtVPContents()), vp.WithVerificationMethodKey("#key-1"), vp.WithResolver(resolver), vp.WithDomain("verifier.example"))
	if err != nil {
		t.Fatalf("new jwt vp: %v", err)
	}
	if err := pres.AddProofByProvider(mustDefaultSigner(t, testSecpPrivHex)); err != nil {
		t.Fatalf("sign jwt vp: %v", err)
	}
	serialized, _ := pres.Serialize()
	parts := strings.Split(serialized.(string), ".")

	claims := jwtPayloadClaims(t, serialized.(string))
	claims["aud"] = "evil.example"
	payloadJSON, _ := json.Marshal(claims)
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString(payloadJSON) + "." + parts[2]

	reparsed, err := vp.ParseJWTPresentation(tampered)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := reparsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain("evil.example")); err == nil {
		t.Fatal("tampered token must fail signature verification")
	}
}

func checkErr(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" && err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
		t.Fatalf("err = %v, want containing %q", err, want)
	}
}

// A JWT VP bound to a P-256 verification method must carry alg ES256 and
// verify with a P-256 signer; the header alg is derived from the VM, not fixed.
func TestJWTVP_P256VerificationMethod(t *testing.T) {
	resolver := testResolver(t)

	pres, err := vp.NewJWTPresentation(vp11(jwtVPContents()),
		vp.WithResolver(resolver), vp.WithVerificationMethodKey("#key-2"), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("new jwt vp: %v", err)
	}
	if err := pres.AddProofByProvider(mustP256Signer(t)); err != nil {
		t.Fatalf("sign jwt vp: %v", err)
	}
	serialized, err := pres.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	token := serialized.(string)

	headerRaw, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[0])
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	var header map[string]interface{}
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		t.Fatalf("unmarshal header: %v", err)
	}
	if header["alg"] != "ES256" {
		t.Fatalf("alg = %v, want ES256", header["alg"])
	}
	if header["kid"] != testDID+"#key-2" {
		t.Fatalf("kid = %v, want %s#key-2", header["kid"], testDID)
	}

	if err := pres.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("verify: %v", err)
	}
	reparsed, err := vp.ParseJWTPresentation(token)
	if err != nil {
		t.Fatalf("re-parse: %v", err)
	}
	if err := reparsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("verify re-parsed: %v", err)
	}
}

// Verify-time options passed to AddProofByProvider run against the signed
// token, and a failed check leaves the presentation unsigned.
// WithExpectedChallenge is a verify-time question, so a signing call ignores
// it (as every verify-only option); the challenge binding is made by
// WithChallenge, and Verify is where the expectation is checked.
func TestJWTVP_AddProofByProvider_IgnoresVerifyOptions(t *testing.T) {
	resolver := testResolver(t)

	pres, err := vp.NewJWTPresentation(vp11(jwtVPContents()),
		vp.WithResolver(resolver), vp.WithVerificationMethodKey("#key-1"), vp.WithChallenge("nonce-123"), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("new jwt vp: %v", err)
	}

	if err := pres.AddProofByProvider(mustDefaultSigner(t, testSecpPrivHex),
		vp.WithResolver(resolver), vp.WithExpectedChallenge("wrong")); err != nil {
		t.Fatalf("a verify-only option must not affect signing, got: %v", err)
	}
	if serialized, _ := pres.Serialize(); strings.Count(serialized.(string), ".") != 2 {
		t.Fatalf("presentation must be signed, got %q", serialized)
	}

	if err := pres.Verify(vp.WithResolver(resolver), vp.WithExpectedChallenge("nonce-123"), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("verify with the challenge that was signed: %v", err)
	}
	if err := pres.Verify(vp.WithResolver(resolver), vp.WithExpectedChallenge("wrong"), vp.WithExpectedDomain(testVerifierAudience)); err == nil {
		t.Fatal("verify with another challenge must fail")
	}
}

// WithChallenge/WithDomain given at signing time (as with JSON presentations)
// overwrite the nonce/aud claims before the token is signed.
func TestJWTVP_ChallengeDomain_SetAtSignTime(t *testing.T) {
	resolver := testResolver(t)

	pres, err := vp.NewJWTPresentation(vp11(jwtVPContents()),
		vp.WithResolver(resolver), vp.WithVerificationMethodKey("#key-1"),
		vp.WithChallenge("stale"), vp.WithDomain("stale.example"))
	if err != nil {
		t.Fatalf("new jwt vp: %v", err)
	}
	if err := pres.AddProofByProvider(mustDefaultSigner(t, testSecpPrivHex),
		vp.WithChallenge("nonce-123"), vp.WithDomain("verifier.example")); err != nil {
		t.Fatalf("sign jwt vp: %v", err)
	}
	serialized, _ := pres.Serialize()
	claims := jwtPayloadClaims(t, serialized.(string))
	if claims["nonce"] != "nonce-123" || claims["aud"] != "verifier.example" {
		t.Fatalf("claims not overwritten at sign time: nonce=%v aud=%v", claims["nonce"], claims["aud"])
	}
	if err := pres.Verify(vp.WithResolver(resolver),
		vp.WithExpectedChallenge("nonce-123"), vp.WithExpectedDomain("verifier.example")); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := pres.Verify(vp.WithResolver(resolver), vp.WithExpectedChallenge("stale")); err == nil {
		t.Fatal("stale challenge must not verify")
	}
}

// Data Integrity 1.0 §2.1 allows domain to be a set of strings, and §4.4
// refuses a proof whose domain does not hold the same strings the verifier
// expects: a proof that names another relying party too was not made for this
// one alone.
func TestVP_ChallengeDomain_SetMustEqualTheExpected(t *testing.T) {
	const holder = "did:example:vp-domain-set"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("p256: %v", err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(holder,
		mustP256VM(t, holder, "key-1", &priv.PublicKey)))

	const want = "rp-a.example"
	for _, tc := range []struct {
		name    string
		domain  dto.StringOrStrings
		refused bool
	}{
		{"the expected domain", dto.StringOrStrings{want}, false},
		{"the expected domain twice", dto.StringOrStrings{want, want}, false},
		{"the expected domain first of two", dto.StringOrStrings{want, "rp-b.example"}, true},
		{"the expected domain last of two", dto.StringOrStrings{"rp-b.example", want}, true},
		{"another domain", dto.StringOrStrings{"rp-b.example"}, true},
		{"no domain", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pres := signedForDomains(t, holder, priv, tc.domain)
			if err := pres.Verify(vp.WithResolver(resolver)); err != nil {
				t.Fatalf("without an expected domain: %v", err)
			}
			err := pres.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(want))
			if !tc.refused && err != nil {
				t.Fatalf("verify: %v", err)
			}
			if tc.refused && !errors.Is(err, vp.ErrDomainMismatch) {
				t.Fatalf("verify = %v, want ErrDomainMismatch", err)
			}
		})
	}
}

// signedForDomains returns a presentation whose Data Integrity proof signs
// domain. The proof is attached: WithDomain writes one domain only.
func signedForDomains(t *testing.T, holder string, priv *ecdsa.PrivateKey, domain dto.StringOrStrings) vp.Presentation {
	t.Helper()
	var m jsonmap.JSONMap
	if err := json.Unmarshal(vpDoc(holder), &m); err != nil {
		t.Fatalf("unmarshal vp: %v", err)
	}
	proof := &dto.Proof{
		Type:               jsonmap.DataIntegrityProof,
		Cryptosuite:        jsonmap.ECDSARDFC2019,
		Created:            "2026-01-01T00:00:00Z",
		VerificationMethod: holder + "#key-1",
		ProofPurpose:       "authentication",
		Challenge:          "nonce-123",
		Domain:             domain,
	}

	docHash, err := m.DocumentDigest()
	if err != nil {
		t.Fatalf("document digest: %v", err)
	}
	hashData, err := m.ProofHashData(docHash, proof)
	if err != nil {
		t.Fatalf("proof hash data: %v", err)
	}
	digest := sha256.Sum256(hashData)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	proof.ProofValue = vmpkg.EncodeMultibaseKey(sig)
	if err := m.AddCustomProof(proof); err != nil {
		t.Fatalf("attach proof: %v", err)
	}

	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	pres, err := vp.ParseJSONPresentation(raw)
	if err != nil {
		t.Fatalf("parse vp: %v", err)
	}
	return pres
}

// A challenge or domain read from the proof is quoted in the mismatch error,
// so a line break in it does not start a new line in the caller's log.
func TestVP_ChallengeDomain_QuotedInErrors(t *testing.T) {
	const holder = "did:example:vp-challenge"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("p256: %v", err)
	}
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(holder,
		mustP256VM(t, holder, "key-1", &priv.PublicKey)))
	pres, err := vp.ParseJSONPresentation(vpDoc(holder))
	if err != nil {
		t.Fatalf("parse vp: %v", err)
	}
	if err := pres.AddProofByProvider(prov, vp.WithResolver(resolver),
		vp.WithChallenge("n\nlevel=info"), vp.WithDomain("d\nlevel=info")); err != nil {
		t.Fatalf("sign vp: %v", err)
	}
	for name, opt := range map[string]vp.PresentationOpt{
		"challenge": vp.WithExpectedChallenge("other"),
		"domain":    vp.WithExpectedDomain("other"),
	} {
		err := pres.Verify(vp.WithResolver(resolver), opt)
		if err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "\n") {
			t.Errorf("%s: err = %q, want a one-line %s mismatch", name, err, name)
		}
	}
}
