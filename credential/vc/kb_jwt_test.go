package vc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
	josesdjwt "github.com/pilacorp/go-credential-sdk/jose/sdjwt"
)

// issueSDJWTWithCNF creates a signed vc+sd-jwt with the holder's key in cnf.jwk.
func issueSDJWTWithCNF(t *testing.T, issuerDID string, issuerPriv *ecdsa.PrivateKey, holderPub *ecdsa.PublicKey) *vc.JOSECredential {
	t.Helper()

	contents := vc.CredentialContents{
		Context:   []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		ID:        "urn:uuid:kb-jwt-test",
		Types:     []string{"VerifiableCredential"},
		Issuer:    issuerDID,
		ValidFrom: time.Now().Add(-time.Hour),
		Subject: []vc.Subject{{
			ID: "did:example:holder",
			CustomFields: map[string]interface{}{
				"name":      "Alice",
				"bloodType": "O-",
			},
		}},
	}

	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	cred, err := vc.NewJOSECredential(contents,
		vc.WithSDSelectivePaths([]string{"credentialSubject.bloodType"}),
		vc.WithConfirmationKey(holderPub),
		vc.WithVerificationMethodKey("key-1"),
		vc.WithResolver(resolver),
	)
	if err != nil {
		t.Fatalf("NewJOSECredential: %v", err)
	}

	prov := kbIssuerProvider(t, issuerPriv)
	if err := cred.AddProofByProvider(prov, vc.WithResolver(resolver)); err != nil {
		t.Fatalf("sign: %v", err)
	}
	return cred
}

func kbIssuerResolver(t *testing.T, did string, priv *ecdsa.PrivateKey) vmpkg.ResolverProvider {
	t.Helper()
	vm, err := vmpkg.NewP256VM(did, "key-1", &priv.PublicKey)
	if err != nil {
		t.Fatalf("NewP256VM: %v", err)
	}
	return vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))
}

func kbIssuerProvider(t *testing.T, priv *ecdsa.PrivateKey) signer.SignerProvider {
	t.Helper()
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("NewP256Provider: %v", err)
	}
	return prov
}

func kbDisclosures(t *testing.T, cred *vc.JOSECredential) []string {
	t.Helper()
	disclosures, err := cred.DecodedDisclosures()
	if err != nil {
		t.Fatalf("DecodedDisclosures: %v", err)
	}
	selected := make([]string, len(disclosures))
	for i, d := range disclosures {
		selected[i] = d.Disclosure
	}
	return selected
}

// TC-C01: Issue vc+sd-jwt with cnf, present with KB-JWT, verify with
// WithKBJWT("verifier-1", "abc") -- passes.
func TestKBJWT_RoundTrip(t *testing.T) {
	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen issuer key: %v", err)
	}
	holderPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen holder key: %v", err)
	}

	const issuerDID = "did:example:kb-issuer"
	cred := issueSDJWTWithCNF(t, issuerDID, issuerPriv, &holderPriv.PublicKey)
	selected := kbDisclosures(t, cred)

	holderSigner, err := jws.PrivateKeySigner(holderPriv)
	if err != nil {
		t.Fatalf("PrivateKeySigner: %v", err)
	}
	presented, err := cred.PresentWithKBJWT(context.Background(), selected, holderSigner, "verifier-1", "abc")
	if err != nil {
		t.Fatalf("PresentWithKBJWT: %v", err)
	}

	serialized, err := presented.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	token := serialized.(string)
	if !strings.Contains(token, "~") {
		t.Fatal("expected SD-JWT format")
	}

	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	// The verifier's policy goes with the parse (RFC 9901 §7.3 step 1).
	if _, err := vc.ParseJOSECredential(token, vc.WithResolver(resolver), vc.WithKBJWT("verifier-1", "abc")); err != nil {
		t.Fatalf("ParseJOSECredential with KB-JWT: %v", err)
	}
}

// TC-C02: Same as TC-C01 but verify with WithKBJWT("verifier-2", "abc") --
// rejected: aud mismatch.
func TestKBJWT_WrongAudience(t *testing.T) {
	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen issuer key: %v", err)
	}
	holderPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen holder key: %v", err)
	}

	const issuerDID = "did:example:kb-aud"
	cred := issueSDJWTWithCNF(t, issuerDID, issuerPriv, &holderPriv.PublicKey)
	selected := kbDisclosures(t, cred)

	holderSigner, _ := jws.PrivateKeySigner(holderPriv)
	presented, err := cred.PresentWithKBJWT(context.Background(), selected, holderSigner, "verifier-1", "abc")
	if err != nil {
		t.Fatalf("PresentWithKBJWT: %v", err)
	}

	serialized, _ := presented.Serialize()
	token := serialized.(string)

	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	_, err = vc.ParseJOSECredential(token,
		vc.WithResolver(resolver),
		vc.WithKBJWT("verifier-2", "abc"),
	)
	if err == nil {
		t.Fatal("expected aud mismatch error")
	}
	if !strings.Contains(err.Error(), "aud") {
		t.Fatalf("error should mention aud: %v", err)
	}
}

// TC-C03: vc+sd-jwt without KB-JWT, verify with WithKBJWT -- rejected.
func TestKBJWT_MissingKBJWT(t *testing.T) {
	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen issuer key: %v", err)
	}
	holderPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen holder key: %v", err)
	}

	const issuerDID = "did:example:kb-missing"
	cred := issueSDJWTWithCNF(t, issuerDID, issuerPriv, &holderPriv.PublicKey)
	selected := kbDisclosures(t, cred)

	// Present WITHOUT KB-JWT (plain Present).
	presented, err := cred.Present(selected)
	if err != nil {
		t.Fatalf("Present: %v", err)
	}
	serialized, _ := presented.Serialize()
	token := serialized.(string)

	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	_, err = vc.ParseJOSECredential(token,
		vc.WithResolver(resolver),
		vc.WithKBJWT("verifier-1", "nonce-1"),
	)
	if err == nil {
		t.Fatal("expected error for missing KB-JWT")
	}
	if !errors.Is(err, vc.ErrKeyBinding) || !strings.Contains(err.Error(), "carries none") {
		t.Fatalf("want ErrKeyBinding for a missing KB-JWT, got %v", err)
	}
}

// A credential bound to a holder key verifies only once the verifier has said
// whether the presenter must prove holding it (RFC 9901 §9.5), and what the
// presenter sent plays no part: a bare SD-JWT, one with the holder's KB-JWT and
// one with an unreadable KB-JWT are refused and accepted alike.
func TestKBJWT_BoundCredentialNeedsADecision(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const issuerDID = "did:example:kb-undecided"
	cred := issueSDJWTWithCNF(t, issuerDID, issuerPriv, &holderPriv.PublicKey)
	holderSigner, _ := jws.PrivateKeySigner(holderPriv)
	presented, err := cred.PresentWithKBJWT(context.Background(), kbDisclosures(t, cred), holderSigner, "verifier-1", "abc")
	if err != nil {
		t.Fatalf("PresentWithKBJWT: %v", err)
	}
	serialized, _ := presented.Serialize()
	token := serialized.(string)
	bare := token[:strings.LastIndexByte(token, '~')+1]
	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)

	for name, raw := range map[string]string{"bare": bare, "with KB-JWT": token, "with an unreadable KB-JWT": bare + "a.b.c"} {
		_, err := vc.ParseCredential([]byte(raw), vc.WithResolver(vmpkg.NewStaticResolver()), vc.WithVerifyProof())
		if !errors.Is(err, vc.ErrKeyBinding) || !strings.Contains(err.Error(), "WithKBJWT(") || !strings.Contains(err.Error(), "WithKBJWTNotRequired") {
			t.Errorf("%s, undecided: err = %v, want ErrKeyBinding naming both options, before any DID is resolved", name, err)
		}
		if _, err := vc.ParseCredential([]byte(raw), vc.WithResolver(resolver), vc.WithVerifyProof(), vc.WithKBJWTNotRequired()); err != nil {
			t.Errorf("%s, WithKBJWTNotRequired: %v", name, err)
		}
	}
	_, err = vc.ParseCredential([]byte(token), vc.WithResolver(resolver), vc.WithKBJWT("verifier-1", "abc"), vc.WithKBJWTNotRequired())
	if !errors.Is(err, vc.ErrOptionNotApplicable) {
		t.Errorf("both options: err = %v, want ErrOptionNotApplicable", err)
	}

	// Not signed yet, so no decision on key binding would help.
	_, err = vc.NewJOSECredential(vc.CredentialContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2"}, Types: []string{"VerifiableCredential"},
		Issuer: issuerDID, Subject: []vc.Subject{{ID: "did:example:subject"}},
	}, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver), vc.WithConfirmationKey(&holderPriv.PublicKey), vc.WithVerifyProof())
	if err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Errorf("built with WithVerifyProof: err = %v, want the missing signature named", err)
	}
}

// Any cnf in the signed payload binds the token. One the issuer concealed and
// the presenter left out cannot be seen: only WithKBJWT refuses that token.
func TestKBJWT_UnreadableCNF(t *testing.T) {
	s := newAudSigner(t, "did:example:kb-unreadable")
	holder, err := jws.PrivateKeySigner(s.key)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, member string
		value        interface{}
		undecided    error
	}{
		{"null", "cnf", nil, vc.ErrKeyBinding},
		{"a string", "cnf", "x", vc.ErrKeyBinding},
		{"concealed, undisclosed", "_sd", []interface{}{josesdjwt.SDHash("a disclosure of cnf")}, nil},
	} {
		token := s.jws(t, "vc+sd-jwt", map[string]interface{}{
			"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"}, "type": []interface{}{"VerifiableCredential"},
			"issuer": s.did, "credentialSubject": map[string]interface{}{"id": "did:example:subject"},
			"aud": audVerifier, "nbf": 1700000000, "exp": 4000000000, "_sd_alg": "sha-256", tc.member: tc.value,
		}) + "~"
		kb, err := josesdjwt.NewKBJWT(context.Background(), holder, &s.key.PublicKey, josesdjwt.KBClaims{Audience: "v", Nonce: "n", IssuedAt: time.Now(), SDHash: josesdjwt.SDHash(token)})
		if err != nil {
			t.Fatal(err)
		}
		for form, raw := range map[string]string{"bare": token, "with KB-JWT": token + kb} {
			verify := func(opt ...vc.CredentialOpt) error {
				_, err := vc.ParseCredential([]byte(raw), append(opt, vc.WithResolver(s.resolver), vc.WithVerifyProof(), vc.WithExpectedAudience(audVerifier))...)
				return err
			}
			if err := verify(); !errors.Is(err, tc.undecided) {
				t.Errorf("%s, %s, undecided: err = %v, want %v", tc.name, form, err, tc.undecided)
			}
			if err := verify(vc.WithKBJWT("v", "n")); !errors.Is(err, vc.ErrKeyBinding) {
				t.Errorf("%s, %s, WithKBJWT: err = %v, want ErrKeyBinding", tc.name, form, err)
			}
		}
	}
}

// The iat of a KB-JWT is allowed a minute of skew, as digitalcredential allows
// it, unless the caller sets another; zero allows none.
func TestKBJWT_ClockSkewDefault(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const issuerDID = "did:example:kb-skew"
	cred := issueSDJWTWithCNF(t, issuerDID, issuerPriv, &holderPriv.PublicKey)
	serialized, _ := cred.Serialize()
	sdJWT := serialized.(string)
	holderSigner, _ := jws.PrivateKeySigner(holderPriv)
	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)

	for _, tc := range []struct {
		ahead time.Duration
		opts  []vc.CredentialOpt
		ok    bool
	}{
		{30 * time.Second, nil, true},
		{90 * time.Second, nil, false},
		{30 * time.Second, []vc.CredentialOpt{vc.WithKBJWTClockSkew(0)}, false},
		{90 * time.Second, []vc.CredentialOpt{vc.WithKBJWTClockSkew(2 * time.Minute)}, true},
		// The skew widens the old end of the window too.
		{-5*time.Minute - 30*time.Second, nil, true},
		{-6*time.Minute - 30*time.Second, nil, false},
		{-5*time.Minute - 30*time.Second, []vc.CredentialOpt{vc.WithKBJWTClockSkew(0)}, false},
	} {
		kb, err := josesdjwt.NewKBJWT(context.Background(), holderSigner, &holderPriv.PublicKey, josesdjwt.KBClaims{
			Audience: "v", Nonce: "n", IssuedAt: time.Now().Add(tc.ahead), SDHash: josesdjwt.SDHash(sdJWT),
		})
		if err != nil {
			t.Fatalf("NewKBJWT: %v", err)
		}
		_, err = vc.ParseCredential([]byte(sdJWT+kb), append(tc.opts, vc.WithResolver(resolver), vc.WithKBJWT("v", "n"))...)
		if (err == nil) != tc.ok {
			t.Errorf("iat %v ahead, %d options: err = %v, want accepted = %v", tc.ahead, len(tc.opts), err, tc.ok)
		}
	}
}

// TestKBJWT_WrongNonce verifies that a KB-JWT with the wrong nonce is rejected.
func TestKBJWT_WrongNonce(t *testing.T) {
	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen issuer key: %v", err)
	}
	holderPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen holder key: %v", err)
	}

	const issuerDID = "did:example:kb-nonce"
	cred := issueSDJWTWithCNF(t, issuerDID, issuerPriv, &holderPriv.PublicKey)
	selected := kbDisclosures(t, cred)

	holderSigner, _ := jws.PrivateKeySigner(holderPriv)
	presented, err := cred.PresentWithKBJWT(context.Background(), selected, holderSigner, "verifier-1", "correct-nonce")
	if err != nil {
		t.Fatalf("PresentWithKBJWT: %v", err)
	}

	serialized, _ := presented.Serialize()
	token := serialized.(string)

	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	_, err = vc.ParseJOSECredential(token,
		vc.WithResolver(resolver),
		vc.WithKBJWT("verifier-1", "wrong-nonce"),
	)
	if err == nil {
		t.Fatal("expected nonce mismatch error")
	}
	if !strings.Contains(err.Error(), "nonce") {
		t.Fatalf("error should mention nonce: %v", err)
	}
}

// S2: a KB-JWT signed by a key other than cnf.jwk is refused on both sides:
// the holder cannot make one, and a verifier refuses one built by hand.
func TestKBJWT_WrongSigningKey(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	attackerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	const issuerDID = "did:example:kb-wrong-key"
	cred := issueSDJWTWithCNF(t, issuerDID, issuerPriv, &holderPriv.PublicKey)
	selected := kbDisclosures(t, cred)

	attackerSigner, _ := jws.PrivateKeySigner(attackerPriv)
	if _, err := cred.PresentWithKBJWT(context.Background(), selected, attackerSigner, "verifier-1", "nonce-1"); err == nil {
		t.Fatal("PresentWithKBJWT accepted a signer for a key other than cnf.jwk")
	}

	presented, err := cred.Present(selected)
	if err != nil {
		t.Fatalf("Present: %v", err)
	}
	serialized, _ := presented.Serialize()
	sdJWT := serialized.(string)
	kb, err := josesdjwt.NewKBJWT(context.Background(), attackerSigner, &attackerPriv.PublicKey, josesdjwt.KBClaims{
		Audience: "verifier-1", Nonce: "nonce-1", IssuedAt: time.Now(), SDHash: josesdjwt.SDHash(sdJWT),
	})
	if err != nil {
		t.Fatalf("NewKBJWT: %v", err)
	}

	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	_, err = vc.ParseJOSECredential(sdJWT+kb,
		vc.WithResolver(resolver),
		vc.WithKBJWT("verifier-1", "nonce-1"),
	)
	if !errors.Is(err, vc.ErrKeyBinding) || !strings.Contains(err.Error(), "signature does not verify") {
		t.Fatalf("expected a KB-JWT signature error, got %v", err)
	}
}

// S2: KB-JWT with wrong typ header (not kb+jwt) must be rejected.
func TestKBJWT_WrongTyp(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	const issuerDID = "did:example:kb-wrong-typ"
	cred := issueSDJWTWithCNF(t, issuerDID, issuerPriv, &holderPriv.PublicKey)
	selected := kbDisclosures(t, cred)

	// Present normally to get a valid token, then tamper with the KB-JWT typ.
	holderSigner, _ := jws.PrivateKeySigner(holderPriv)
	presented, err := cred.PresentWithKBJWT(
		context.Background(), selected, holderSigner,
		"verifier-1", "nonce-1",
	)
	if err != nil {
		t.Fatalf("PresentWithKBJWT: %v", err)
	}

	serialized, _ := presented.Serialize()
	token := serialized.(string)

	// The KB-JWT is the last segment after the final ~.
	lastTilde := strings.LastIndex(token, "~")
	if lastTilde < 0 {
		t.Fatal("expected ~ in token")
	}
	kbPart := token[lastTilde+1:]
	sdPart := token[:lastTilde+1]

	// Decode the KB-JWT header, change typ, re-encode (signature will be invalid).
	kbParts := strings.SplitN(kbPart, ".", 3)
	if len(kbParts) != 3 {
		t.Fatalf("KB-JWT is not a 3-part JWS: %q", kbPart)
	}
	headerBytes, _ := base64.RawURLEncoding.DecodeString(kbParts[0])
	var hdr map[string]interface{}
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		t.Fatalf("unmarshal KB header: %v", err)
	}
	hdr["typ"] = "JWT" // wrong typ
	newHeader, _ := json.Marshal(hdr)
	kbParts[0] = base64.RawURLEncoding.EncodeToString(newHeader)
	tamperedToken := sdPart + strings.Join(kbParts, ".")

	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	_, err = vc.ParseJOSECredential(tamperedToken,
		vc.WithResolver(resolver),
		vc.WithKBJWT("verifier-1", "nonce-1"),
	)
	if err == nil {
		t.Fatal("expected error for KB-JWT with wrong typ")
	}
}

// S2: sd_hash computed from one presentation must not verify another.
func TestKBJWT_SDHashReuse(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	const issuerDID = "did:example:kb-sdhash-reuse"
	cred := issueSDJWTWithCNF(t, issuerDID, issuerPriv, &holderPriv.PublicKey)
	allDisclosures := kbDisclosures(t, cred)

	holderSigner, _ := jws.PrivateKeySigner(holderPriv)

	// Two presentations: one with all disclosures, one with none.
	presentedAll, err := cred.PresentWithKBJWT(
		context.Background(), allDisclosures, holderSigner,
		"verifier-1", "nonce-all",
	)
	if err != nil {
		t.Fatalf("PresentWithKBJWT (all): %v", err)
	}
	presentedNone, err := cred.PresentWithKBJWT(
		context.Background(), nil, holderSigner,
		"verifier-1", "nonce-none",
	)
	if err != nil {
		t.Fatalf("PresentWithKBJWT (none): %v", err)
	}

	serAll, _ := presentedAll.Serialize()
	serNone, _ := presentedNone.Serialize()
	tokenAll := serAll.(string)
	tokenNone := serNone.(string)

	// Swap the KB-JWTs: take the KB from "all" and glue it onto "none".
	lastAll := strings.LastIndex(tokenAll, "~")
	lastNone := strings.LastIndex(tokenNone, "~")
	kbFromAll := tokenAll[lastAll+1:]
	sdPartNone := tokenNone[:lastNone+1]
	frankenToken := sdPartNone + kbFromAll

	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	_, err = vc.ParseJOSECredential(frankenToken,
		vc.WithResolver(resolver),
		vc.WithKBJWT("verifier-1", "nonce-all"),
	)
	if err == nil {
		t.Fatal("expected error: sd_hash from a different presentation should not verify")
	}
	if !strings.Contains(err.Error(), "sd_hash") {
		t.Fatalf("error should mention sd_hash: %v", err)
	}
}

// RFC 9901 §4.3.1: sd_hash uses the hash _sd_alg names, so a credential
// issued with sha-384 or sha-512 carries a KB-JWT that verifies.
func TestKBJWT_RoundTripOtherHashes(t *testing.T) {
	for _, alg := range []string{"sha-384", "sha-512"} {
		t.Run(alg, func(t *testing.T) {
			issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			const issuerDID = "did:example:kb-other-hash"
			resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
			contents := vc.CredentialContents{
				Context:   []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
				ID:        "urn:uuid:kb-other-hash",
				Types:     []string{"VerifiableCredential"},
				Issuer:    issuerDID,
				ValidFrom: time.Now().Add(-time.Hour),
				Subject: []vc.Subject{{
					ID:           "did:example:holder",
					CustomFields: map[string]interface{}{"name": "Alice"},
				}},
			}
			cred, err := vc.NewJOSECredential(contents,
				vc.WithSDSelectivePaths([]string{"credentialSubject.name"}),
				vc.WithSDHashAlgorithm(alg),
				vc.WithConfirmationKey(&holderPriv.PublicKey),
				vc.WithVerificationMethodKey("key-1"),
				vc.WithResolver(resolver),
			)
			if err != nil {
				t.Fatalf("NewJOSECredential: %v", err)
			}
			if err := cred.AddProofByProvider(kbIssuerProvider(t, issuerPriv), vc.WithResolver(resolver)); err != nil {
				t.Fatalf("sign: %v", err)
			}
			holderSigner, _ := jws.PrivateKeySigner(holderPriv)
			presented, err := cred.PresentWithKBJWT(context.Background(), kbDisclosures(t, cred), holderSigner, "verifier-1", "nonce-1")
			if err != nil {
				t.Fatalf("PresentWithKBJWT: %v", err)
			}
			serialized, _ := presented.Serialize()
			if _, err := vc.ParseJOSECredential(serialized.(string),
				vc.WithResolver(resolver), vc.WithKBJWT("verifier-1", "nonce-1")); err != nil {
				t.Fatalf("verify %s KB-JWT: %v", alg, err)
			}
		})
	}
}

// RFC 9901 §4.3.1: sd_hash is computed with the hash _sd_alg names. The
// expected digests are computed here with crypto/sha512 and crypto/sha256
// over the presented SD-JWT, not by the SDK, so a verifier that hashed with
// sha-256 whatever _sd_alg says would accept the second KB-JWT.
func TestKBJWT_SDHashUsesSDAlg(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const issuerDID = "did:example:kb-sd-alg"
	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	cred, err := vc.NewJOSECredential(kbContents(issuerDID),
		vc.WithSDSelectivePaths([]string{"credentialSubject.name"}),
		vc.WithSDHashAlgorithm("sha-384"),
		vc.WithConfirmationKey(&holderPriv.PublicKey),
		vc.WithVerificationMethodKey("key-1"),
		vc.WithResolver(resolver),
	)
	if err != nil {
		t.Fatalf("NewJOSECredential: %v", err)
	}
	if err := cred.AddProofByProvider(kbIssuerProvider(t, issuerPriv), vc.WithResolver(resolver)); err != nil {
		t.Fatalf("sign: %v", err)
	}
	presented, err := cred.Present(kbDisclosures(t, cred))
	if err != nil {
		t.Fatalf("Present: %v", err)
	}
	serialized, _ := presented.Serialize()
	sdJWT := serialized.(string)

	sum384 := sha512.Sum384([]byte(sdJWT))
	sum256 := sha256.Sum256([]byte(sdJWT))
	holderSigner, _ := jws.PrivateKeySigner(holderPriv)
	withHash := func(sdHash string) error {
		kb, err := josesdjwt.NewKBJWT(context.Background(), holderSigner, &holderPriv.PublicKey, josesdjwt.KBClaims{
			Audience: "verifier-1", Nonce: "nonce-1", IssuedAt: time.Now(), SDHash: sdHash,
		})
		if err != nil {
			t.Fatalf("NewKBJWT: %v", err)
		}
		_, err = vc.ParseJOSECredential(sdJWT+kb, vc.WithResolver(resolver), vc.WithKBJWT("verifier-1", "nonce-1"))
		return err
	}
	if err := withHash(base64.RawURLEncoding.EncodeToString(sum384[:])); err != nil {
		t.Fatalf("a KB-JWT with the sha-384 sd_hash was refused: %v", err)
	}
	if err := withHash(base64.RawURLEncoding.EncodeToString(sum256[:])); err == nil || !strings.Contains(err.Error(), "sd_hash") {
		t.Fatalf("a KB-JWT with a sha-256 sd_hash on a sha-384 credential: err = %v, want an sd_hash refusal", err)
	}
}

// TC-C07: WithKBJWT("", "nonce") must be refused — empty audience silently
// disables the requirement.
func TestKBJWT_EmptyAudienceRefused(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	const issuerDID = "did:example:kb-empty-aud"
	cred := issueSDJWTWithCNF(t, issuerDID, issuerPriv, &holderPriv.PublicKey)
	selected := kbDisclosures(t, cred)

	holderSigner, _ := jws.PrivateKeySigner(holderPriv)
	presented, err := cred.PresentWithKBJWT(context.Background(), selected, holderSigner, "verifier-1", "abc")
	if err != nil {
		t.Fatalf("PresentWithKBJWT: %v", err)
	}
	serialized, _ := presented.Serialize()
	token := serialized.(string)

	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	_, err = vc.ParseJOSECredential(token,
		vc.WithResolver(resolver),
		vc.WithKBJWT("", "abc"),
	)
	if err == nil {
		t.Fatal("expected error for empty audience")
	}
	if !strings.Contains(err.Error(), "audience") && !strings.Contains(err.Error(), "non-empty") {
		t.Fatalf("error should mention audience: %v", err)
	}
}

// TC-C08: WithKBJWT("aud", "") must be refused — empty nonce.
func TestKBJWT_EmptyNonceRefused(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	const issuerDID = "did:example:kb-empty-nonce"
	cred := issueSDJWTWithCNF(t, issuerDID, issuerPriv, &holderPriv.PublicKey)
	selected := kbDisclosures(t, cred)

	holderSigner, _ := jws.PrivateKeySigner(holderPriv)
	presented, err := cred.PresentWithKBJWT(context.Background(), selected, holderSigner, "verifier-1", "abc")
	if err != nil {
		t.Fatalf("PresentWithKBJWT: %v", err)
	}
	serialized, _ := presented.Serialize()
	token := serialized.(string)

	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	_, err = vc.ParseJOSECredential(token,
		vc.WithResolver(resolver),
		vc.WithKBJWT("verifier-1", ""),
	)
	if err == nil {
		t.Fatal("expected error for empty nonce")
	}
	if !strings.Contains(err.Error(), "nonce") && !strings.Contains(err.Error(), "non-empty") {
		t.Fatalf("error should mention nonce: %v", err)
	}
}

// TC-C09: WithKBJWT("", "nonce") on a credential without KB-JWT must NOT
// verify — the empty audience must not silently disable the requirement.
func TestKBJWT_EmptyAudienceDoesNotSkipRequirement(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	const issuerDID = "did:example:kb-empty-aud-skip"
	cred := issueSDJWTWithCNF(t, issuerDID, issuerPriv, &holderPriv.PublicKey)
	selected := kbDisclosures(t, cred)

	// Present WITHOUT KB-JWT.
	presented, err := cred.Present(selected)
	if err != nil {
		t.Fatalf("Present: %v", err)
	}
	serialized, _ := presented.Serialize()
	token := serialized.(string)

	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	_, err = vc.ParseJOSECredential(token,
		vc.WithResolver(resolver),
		vc.WithKBJWT("", "nonce-1"),
	)
	if err == nil {
		t.Fatal("expected error: WithKBJWT(\"\", \"nonce\") must not silently verify without KB-JWT")
	}
}

// The API keeps parse and verify apart: a token carrying a KB-JWT parses
// without WithKBJWT, Verify with WithKBJWT checks it, and Verify with
// WithKBJWTNotRequired leaves it unchecked (RFC 9901 §7.3 steps 1 and 3).
func TestKBJWT_ParseThenVerifyWithKBJWT(t *testing.T) {
	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen issuer key: %v", err)
	}
	holderPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen holder key: %v", err)
	}
	const issuerDID = "did:example:kb-parse-then-verify"
	cred := issueSDJWTWithCNF(t, issuerDID, issuerPriv, &holderPriv.PublicKey)
	holderSigner, _ := jws.PrivateKeySigner(holderPriv)
	presented, err := cred.PresentWithKBJWT(context.Background(), kbDisclosures(t, cred), holderSigner, "verifier-1", "abc")
	if err != nil {
		t.Fatalf("PresentWithKBJWT: %v", err)
	}
	serialized, _ := presented.Serialize()
	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)

	parsed, err := vc.ParseCredential([]byte(serialized.(string)), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("parse without WithKBJWT: %v", err)
	}
	if err := parsed.Verify(vc.WithResolver(resolver), vc.WithKBJWT("verifier-1", "abc")); err != nil {
		t.Fatalf("Verify(WithKBJWT): %v", err)
	}
	if err := parsed.Verify(vc.WithResolver(resolver), vc.WithKBJWTNotRequired()); err != nil {
		t.Fatalf("Verify(WithKBJWTNotRequired) = %v, want the KB-JWT left unchecked", err)
	}
}

// A credential with no cnf.jwk cannot be presented with a KB-JWT: the
// verifier would have no key to check it against.
func TestKBJWT_PresentRefusesCredentialWithoutCNF(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const issuerDID = "did:example:kb-no-cnf"
	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	cred, err := vc.NewJOSECredential(kbContents(issuerDID),
		vc.WithSDSelectivePaths([]string{"credentialSubject.bloodType"}),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("NewJOSECredential: %v", err)
	}
	if err := cred.AddProofByProvider(kbIssuerProvider(t, issuerPriv), vc.WithResolver(resolver)); err != nil {
		t.Fatalf("sign: %v", err)
	}
	holderSigner, _ := jws.PrivateKeySigner(holderPriv)
	_, err = cred.PresentWithKBJWT(context.Background(), kbDisclosures(t, cred), holderSigner, "verifier-1", "abc")
	if err == nil || !strings.Contains(err.Error(), "cnf") {
		t.Fatalf("expected a missing-cnf error, got %v", err)
	}
}

// WithConfirmationKey with nothing disclosable still issues an SD-JWT, the
// only form a KB-JWT can ride on (RFC 9901 §4), and Key Binding works on it.
func TestKBJWT_ConfirmationKeyWithoutDisclosures(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const issuerDID = "did:example:kb-cnf-only"
	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	cred, err := vc.NewJOSECredential(kbContents(issuerDID),
		vc.WithConfirmationKey(&holderPriv.PublicKey),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("NewJOSECredential: %v", err)
	}
	if err := cred.AddProofByProvider(kbIssuerProvider(t, issuerPriv), vc.WithResolver(resolver)); err != nil {
		t.Fatalf("sign: %v", err)
	}
	holderSigner, _ := jws.PrivateKeySigner(holderPriv)
	presented, err := cred.PresentWithKBJWT(context.Background(), nil, holderSigner, "verifier-1", "abc")
	if err != nil {
		t.Fatalf("PresentWithKBJWT: %v", err)
	}
	serialized, _ := presented.Serialize()
	token := serialized.(string)
	if strings.Count(token, "~") != 1 {
		t.Fatalf("want <JWT>~<KB-JWT>, got %d tildes", strings.Count(token, "~"))
	}
	if _, err := vc.ParseJOSECredential(token, vc.WithResolver(resolver), vc.WithKBJWT("verifier-1", "abc")); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

// Formats with no KB-JWT refuse the vc+sd-jwt-only options instead of
// ignoring them: WithKBJWT on parse, WithConfirmationKey on issuance.
func TestKBJWT_OtherFormatsRefuseSDJWTOptions(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const issuerDID = "did:example:kb-other"
	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)

	jc, err := vc.NewJWTCredential(vc11(kbContents(issuerDID)), vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("NewJWTCredential: %v", err)
	}
	if err := jc.AddProofByProvider(kbIssuerProvider(t, issuerPriv), vc.WithResolver(resolver)); err != nil {
		t.Fatalf("sign: %v", err)
	}
	s, _ := jc.Serialize()
	_, err = vc.ParseCredential([]byte(s.(string)), vc.WithResolver(resolver), vc.WithKBJWT("verifier-1", "abc"))
	if !errors.Is(err, vc.ErrOptionNotApplicable) || !strings.Contains(err.Error(), "WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used") {
		t.Fatalf("VC-JWT 1.1 with WithKBJWT: want refusal, got %v", err)
	}

	// Refused before the DID is resolved: the empty resolver would fail first.
	if _, err := vc.NewJWTCredential(vc11(kbContents(issuerDID)), vc.WithConfirmationKey(&holderPriv.PublicKey),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(vmpkg.NewStaticResolver())); err == nil ||
		!errors.Is(err, vc.ErrOptionNotApplicable) || !strings.Contains(err.Error(), "WithConfirmationKey cannot be used") {
		t.Fatalf("NewJWTCredential with WithConfirmationKey: want refusal before resolution, got %v", err)
	}
	if _, err := vc.NewJSONCredential(kbContents(issuerDID), vc.WithConfirmationKey(&holderPriv.PublicKey)); err == nil {
		t.Fatal("NewJSONCredential accepted WithConfirmationKey")
	}

	// A JSON-LD credential has no selective disclosure; the path would be
	// signed in clear.
	if _, err := vc.NewJSONCredential(kbContents(issuerDID),
		vc.WithSDSelectivePaths([]string{"credentialSubject.bloodType"})); !errors.Is(err, vc.ErrSDJWTRequiresJOSE) {
		t.Fatalf("NewJSONCredential with WithSDSelectivePaths: want ErrSDJWTRequiresJOSE, got %v", err)
	}

	// cnf is fixed when the token is built; signing cannot add it.
	jo, err := vc.NewJOSECredential(kbContents(issuerDID), vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("NewJOSECredential: %v", err)
	}
	if err := jo.AddProofByProvider(kbIssuerProvider(t, issuerPriv), vc.WithResolver(resolver),
		vc.WithConfirmationKey(&holderPriv.PublicKey)); err == nil {
		t.Fatal("AddProofByProvider accepted WithConfirmationKey")
	}
}

// A KB policy that cannot be applied is refused before the issuer's signature
// is checked: the resolver here knows no DID, so reaching it would fail with a
// resolution error instead.
func TestKBJWT_NegativePolicyRefusedFirst(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cred := issueSDJWTWithCNF(t, "did:example:kb-neg", issuerPriv, &holderPriv.PublicKey)
	holderSigner, _ := jws.PrivateKeySigner(holderPriv)
	presented, err := cred.PresentWithKBJWT(context.Background(), kbDisclosures(t, cred), holderSigner, "verifier-1", "abc")
	if err != nil {
		t.Fatalf("PresentWithKBJWT: %v", err)
	}
	serialized, _ := presented.Serialize()
	empty := vmpkg.NewStaticResolver()
	for name, opt := range map[string]vc.CredentialOpt{
		"WithKBJWTClockSkew": vc.WithKBJWTClockSkew(-time.Second),
		"WithKBJWTMaxAge":    vc.WithKBJWTMaxAge(-time.Second),
	} {
		_, err := vc.ParseJOSECredential(serialized.(string), vc.WithResolver(empty), vc.WithKBJWT("verifier-1", "abc"), opt)
		if err == nil || !strings.Contains(err.Error(), name+" cannot be negative") {
			t.Errorf("%s(-1s): want refusal before verification, got %v", name, err)
		}
	}
}

func kbContents(issuerDID string) vc.CredentialContents {
	return vc.CredentialContents{
		Context:   []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		ID:        "urn:uuid:kb-jwt-test",
		Types:     []string{"VerifiableCredential"},
		Issuer:    issuerDID,
		ValidFrom: time.Now().Add(-time.Hour),
		Subject: []vc.Subject{{
			ID:           "did:example:holder",
			CustomFields: map[string]interface{}{"name": "Alice", "bloodType": "O-"},
		}},
	}
}

// WithConfirmationKey(nil) is refused rather than issuing a bearer credential
// the issuer meant to bind to a holder.
func TestKBJWT_NilConfirmationKeyRefused(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const issuerDID = "did:example:kb-nil-cnf"
	_, err := vc.NewJOSECredential(kbContents(issuerDID),
		vc.WithSDSelectivePaths([]string{"credentialSubject.bloodType"}),
		vc.WithConfirmationKey(nil),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(kbIssuerResolver(t, issuerDID, issuerPriv)))
	if err == nil || !strings.Contains(err.Error(), "WithConfirmationKey needs") {
		t.Fatalf("want nil-key refusal, got %v", err)
	}
}

// A holder never presents an SD-JWT+KB again: one it receives is rejected
// (RFC 9901 §7.2), whether it is still the presented value or was parsed back
// from the wire. Present used to drop the KB-JWT and hand the rest on.
func TestKBJWT_PresentRefusesSDJWTPlusKB(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const issuerDID = "did:example:kb-present-again"
	cred := issueSDJWTWithCNF(t, issuerDID, issuerPriv, &holderPriv.PublicKey)
	selected := kbDisclosures(t, cred)
	holderSigner, _ := jws.PrivateKeySigner(holderPriv)
	presented, err := cred.PresentWithKBJWT(context.Background(), selected, holderSigner, "verifier-1", "abc")
	if err != nil {
		t.Fatalf("PresentWithKBJWT: %v", err)
	}
	serialized, _ := presented.Serialize()
	received, err := vc.ParseJOSECredential(serialized.(string))
	if err != nil {
		t.Fatalf("parse the SD-JWT+KB: %v", err)
	}

	const want = "already carries a key binding JWT"
	for name, c := range map[string]*vc.JOSECredential{"presented": presented, "parsed back": received} {
		if _, err := c.Present(selected); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: Present err = %v, want %q", name, err, want)
		}
		if _, err := c.PresentWithKBJWT(context.Background(), selected, holderSigner, "verifier-2", "def"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: PresentWithKBJWT err = %v, want %q", name, err, want)
		}
	}
}

// WithKBJWT on a token without a KB-JWT is refused before the issuer's DID is
// resolved: the resolver here knows no DID, so a refusal that came after
// resolution would be a resolution error, not ErrKeyBinding.
func TestKBJWT_MissingRefusedBeforeResolving(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cred := issueSDJWTWithCNF(t, "did:example:kb-fail-fast", issuerPriv, &holderPriv.PublicKey)
	token, _ := cred.Serialize()

	_, err := vc.ParseJOSECredential(token.(string), vc.WithResolver(vmpkg.NewStaticResolver()), vc.WithKBJWT("verifier-1", "abc"))
	if !errors.Is(err, vc.ErrKeyBinding) || !strings.Contains(err.Error(), "carries none") {
		t.Fatalf("err = %v, want ErrKeyBinding for the missing KB-JWT", err)
	}
}
