package jsonmap

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/pilacorp/go-credential-sdk/credential/common/crypto"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/didjwtvc"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/jose"
)

const jwtIssuer = "did:example:jwtissuer"

// jwtKey is a fresh secp256k1 key.
func jwtKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// secp256k1VM publishes priv's public key as did#fragment.
func secp256k1VM(did, fragment string, priv *ecdsa.PrivateKey) verificationmethod.VerificationMethodEntry {
	return verificationmethod.NewSecp256k1VM(did, fragment, hex.EncodeToString(ethcrypto.CompressPubkey(&priv.PublicKey)))
}

// signJwtProofJWT signs claims under header with ES256K, a 64-byte R||S.
func signJwtProofJWT(t *testing.T, priv *ecdsa.PrivateKey, header, claims map[string]interface{}) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	digest := sha256.Sum256([]byte(input))
	sig, err := ethcrypto.Sign(digest[:], priv)
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig[:64])
}

func es256kHeader() map[string]interface{} {
	return map[string]interface{}{"alg": "ES256K", "typ": "JWT"}
}

// jwtVCBody is a VC 1.1 body issued by issuer, in the VCDM 1.1 §6.3.1
// mapping form.
func jwtVCBody(issuer string) map[string]interface{} {
	return map[string]interface{}{
		"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            issuer,
		"issuanceDate":      "2024-01-01T00:00:00Z",
		"credentialSubject": map[string]interface{}{"id": "did:example:subject", "name": "Alice"},
	}
}

// jwtVPBody is a VP 1.1 body held by holder.
func jwtVPBody(holder string) map[string]interface{} {
	return map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"},
		"type":     []interface{}{"VerifiablePresentation"},
		"holder":   holder,
	}
}

// withJwtProof returns body as a JSONMap carrying jwt as its JwtProof2020
// proof, with proof.verificationMethod when vm is not "".
func withJwtProof(body map[string]interface{}, jwt, vm string) *JSONMap {
	m := JSONMap{}
	for k, v := range body {
		m[k] = v
	}
	proof := map[string]interface{}{"type": JwtProof2020, "jwt": jwt}
	if vm != "" {
		proof["verificationMethod"] = vm
	}
	m["proof"] = proof
	return &m
}

// counted wraps a resolver and counts ResolveDocument calls.
func counted(docs ...*verificationmethod.DIDDocument) *countingResolver {
	return &countingResolver{inner: verificationmethod.NewStaticResolver(docs...)}
}

// did-jwt-vc writes the proof as {type, jwt} and the header with no kid, so
// the key is found among the keys iss lists for the purpose (did-jwt
// verifyJWT). This is the credential did-jwt-vc's verifyCredential returns.
func TestJwtProof2020_DidJwtVcCredentialWithNoKid(t *testing.T) {
	other, priv := jwtKey(t), jwtKey(t)
	doc := verificationmethod.NewDIDDocument(jwtIssuer, secp256k1VM(jwtIssuer, "key-1", other), secp256k1VM(jwtIssuer, "key-2", priv))
	payload := map[string]interface{}{
		"vc": map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
			"type":              []interface{}{"VerifiableCredential"},
			"credentialSubject": map[string]interface{}{"name": "Alice"},
		},
		"sub": "did:example:subject",
		"nbf": float64(1704067200),
		"iss": jwtIssuer,
	}
	jwt := signJwtProofJWT(t, priv, es256kHeader(), payload)
	decoded, err := didjwtvc.DecodeCredential(payload)
	if err != nil {
		t.Fatal(err)
	}
	m := withJwtProof(decoded.Form, jwt, "")
	r := counted(doc)
	if ok, err := m.VerifyProof(r, "", WithExpectedProofPurpose("assertionMethod")); !ok || err != nil {
		t.Fatalf("ok = %v, err = %v", ok, err)
	}
	if n := atomic.LoadInt64(&r.count); n != 1 {
		t.Fatalf("resolves = %d, want 1", n)
	}
}

// VCDM 1.1 §6.3.1: a vc claim makes the JWT a credential and a vp claim a
// presentation, and the verifier's entry point says which one it checks. A
// JWT whose claim disagrees is refused before any DID is resolved, so a key
// listed only under authentication cannot issue a credential (T1), and an
// issuer's credential JWT cannot stand as a presentation (T2).
func TestJwtProof2020_ClaimMustMatchTheEntryPurpose(t *testing.T) {
	priv := jwtKey(t)
	vm := secp256k1VM(jwtIssuer, "key-1", priv)
	doc := verificationmethod.NewDIDDocument(jwtIssuer, vm)
	vp := jwtVPBody(jwtIssuer)
	vc := jwtVCBody(jwtIssuer)
	vpJWT := signJwtProofJWT(t, priv, es256kHeader(), map[string]interface{}{"vp": vp, "iss": jwtIssuer, "iat": float64(1704067200)})
	vcJWT := signJwtProofJWT(t, priv, es256kHeader(), map[string]interface{}{"vc": vc, "iss": jwtIssuer, "iat": float64(1704067200)})
	for name, c := range map[string]struct {
		body    map[string]interface{}
		jwt     string
		purpose string
	}{
		"vp JWT checked as a credential":   {vp, vpJWT, "assertionMethod"},
		"vc JWT checked as a presentation": {vc, vcJWT, "authentication"},
		"vp JWT under a credential body":   {vc, vpJWT, "assertionMethod"},
	} {
		t.Run(name, func(t *testing.T) {
			r := counted(doc)
			m := withJwtProof(c.body, c.jwt, "")
			if ok, err := m.VerifyProof(r, "", WithExpectedProofPurpose(c.purpose)); ok || err == nil {
				t.Fatalf("ok = %v, err = %v", ok, err)
			}
			if n := atomic.LoadInt64(&r.count); n != 0 {
				t.Fatalf("resolves = %d, want 0", n)
			}
		})
	}
	// Each claim under its own purpose verifies.
	for _, c := range []struct {
		body    map[string]interface{}
		jwt     string
		purpose string
	}{{vc, vcJWT, "assertionMethod"}, {vp, vpJWT, "authentication"}, {vc, vcJWT, ""}, {vp, vpJWT, ""}} {
		if ok, err := withJwtProof(c.body, c.jwt, "").VerifyProof(counted(doc), "", WithExpectedProofPurpose(c.purpose)); !ok || err != nil {
			t.Fatalf("purpose %q: ok = %v, err = %v", c.purpose, ok, err)
		}
	}
}

// RFC 8725 §3.12: a JWT is one kind of token, so one carrying both a vc and a
// vp claim is refused.
func TestJwtProof2020_BothVcAndVpRefused(t *testing.T) {
	priv := jwtKey(t)
	doc := verificationmethod.NewDIDDocument(jwtIssuer, secp256k1VM(jwtIssuer, "key-1", priv))
	vc := jwtVCBody(jwtIssuer)
	jwt := signJwtProofJWT(t, priv, es256kHeader(), map[string]interface{}{
		"vc": vc, "vp": jwtVPBody(jwtIssuer), "iss": jwtIssuer, "iat": float64(1704067200),
	})
	r := counted(doc)
	if ok, err := withJwtProof(vc, jwt, "").VerifyProof(r, ""); ok || err == nil {
		t.Fatalf("ok = %v, err = %v", ok, err)
	}
	if n := atomic.LoadInt64(&r.count); n != 0 {
		t.Fatalf("resolves = %d, want 0", n)
	}
}

// A JwtProof2020 proof is checked as a credential or a presentation; any
// other expected purpose is refused, not ignored.
func TestJwtProof2020_OtherExpectedPurposeRefused(t *testing.T) {
	priv := jwtKey(t)
	doc := verificationmethod.NewDIDDocument(jwtIssuer, secp256k1VM(jwtIssuer, "key-1", priv))
	vc := jwtVCBody(jwtIssuer)
	jwt := signJwtProofJWT(t, priv, es256kHeader(), map[string]interface{}{"vc": vc, "iss": jwtIssuer, "iat": float64(1704067200)})
	ok, err := withJwtProof(vc, jwt, "").VerifyProof(counted(doc), "", WithExpectedProofPurpose("capabilityInvocation"))
	if ok || err == nil || !strings.Contains(err.Error(), "capabilityInvocation") {
		t.Fatalf("ok = %v, err = %v", ok, err)
	}
}

// With no kid every key iss lists for the purpose is tried, up to 16; a
// document listing more is refused before any signature check, and the
// error tells the issuer to name the key.
func TestJwtProof2020_NoKidTriesAtMost16Keys(t *testing.T) {
	priv := jwtKey(t)
	docWith := func(n int) *verificationmethod.DIDDocument {
		vms := make([]verificationmethod.VerificationMethodEntry, 0, n)
		for i := 1; i < n; i++ {
			vms = append(vms, secp256k1VM(jwtIssuer, fmt.Sprintf("other-%d", i), jwtKey(t)))
		}
		vms = append(vms, secp256k1VM(jwtIssuer, "signer", priv))
		return verificationmethod.NewDIDDocument(jwtIssuer, vms...)
	}
	vc := jwtVCBody(jwtIssuer)
	m := withJwtProof(vc, signJwtProofJWT(t, priv, es256kHeader(), map[string]interface{}{"vc": vc, "iss": jwtIssuer, "iat": float64(1704067200)}), "")
	if ok, err := m.VerifyProof(counted(docWith(16)), ""); !ok || err != nil {
		t.Fatalf("16 keys, signer last: ok = %v, err = %v", ok, err)
	}
	ok, err := m.VerifyProof(counted(docWith(17)), "")
	if ok || !errors.Is(err, ErrTooManyKeyTries) || !strings.Contains(err.Error(), "kid") {
		t.Fatalf("17 keys: ok = %v, err = %v, want one telling to name the key in kid", ok, err)
	}
}

// The 16 tries are for the whole proof set, not per proof, and the key that
// verified one proof is tried first for the next. Copies of one proof signed by
// the 8th of 8 keys cost 8 + 1 + 1 tries and verify. Proofs signed by different
// keys each pay for their own search: the 8th key, then the 7th (the 8th
// first, then the 1st to the 7th), take 8 + 8 = 16 tries and verify; a third,
// by the 6th key, finds none left. Naming the key costs one try per proof.
func TestJwtProof2020_NoKidTriesAre16PerVerification(t *testing.T) {
	privs := make([]*ecdsa.PrivateKey, 8)
	vms := make([]verificationmethod.VerificationMethodEntry, 0, 8)
	for i := range privs {
		privs[i] = jwtKey(t)
		vms = append(vms, secp256k1VM(jwtIssuer, fmt.Sprintf("key-%d", i+1), privs[i]))
	}
	doc := verificationmethod.NewDIDDocument(jwtIssuer, vms...)
	vc := jwtVCBody(jwtIssuer)
	proofSet := func(header map[string]interface{}, signers ...int) *JSONMap {
		m := withJwtProof(vc, "", "")
		proofs := make([]interface{}, len(signers))
		for i, k := range signers {
			h := header
			if _, named := header["kid"]; named {
				h = es256kHeader()
				h["kid"] = fmt.Sprintf("#key-%d", k)
			}
			jwt := signJwtProofJWT(t, privs[k-1], h, map[string]interface{}{"vc": vc, "iss": jwtIssuer, "iat": float64(1704067200)})
			proofs[i] = map[string]interface{}{"type": JwtProof2020, "jwt": jwt}
		}
		(*m)["proof"] = proofs
		return m
	}
	if ok, err := proofSet(es256kHeader(), 8, 8, 8).VerifyProof(counted(doc), ""); !ok || err != nil {
		t.Fatalf("3 copies, 10 tries: ok = %v, err = %v", ok, err)
	}
	if ok, err := proofSet(es256kHeader(), 8, 7).VerifyProof(counted(doc), ""); !ok || err != nil {
		t.Fatalf("keys 8 and 7, 16 tries: ok = %v, err = %v", ok, err)
	}
	ok, err := proofSet(es256kHeader(), 8, 7, 6).VerifyProof(counted(doc), "")
	if ok || !errors.Is(err, ErrTooManyKeyTries) || !strings.Contains(err.Error(), "used up") {
		t.Fatalf("keys 8, 7 and 6: ok = %v, err = %v, want the tries used up", ok, err)
	}
	named := es256kHeader()
	named["kid"] = ""
	if ok, err := proofSet(named, 8, 7, 6).VerifyProof(counted(doc), ""); !ok || err != nil {
		t.Fatalf("3 proofs naming their keys: ok = %v, err = %v", ok, err)
	}
}

// With no kid and no key of iss that verifies, the proof is refused.
func TestJwtProof2020_NoKidNoKeyVerifies(t *testing.T) {
	doc := verificationmethod.NewDIDDocument(jwtIssuer, secp256k1VM(jwtIssuer, "key-1", jwtKey(t)))
	vc := jwtVCBody(jwtIssuer)
	jwt := signJwtProofJWT(t, jwtKey(t), es256kHeader(), map[string]interface{}{"vc": vc, "iss": jwtIssuer, "iat": float64(1704067200)})
	if ok, err := withJwtProof(vc, jwt, "").VerifyProof(counted(doc), ""); ok || err == nil {
		t.Fatalf("ok = %v, err = %v", ok, err)
	}
}

// A revoked key is judged at the time of verifying (CID 1.0 §5.5.1), never by
// iat: it is refused even when iat says the JWT was signed before, and a reason
// the verifier accepts holds whatever iat says, or without one.
func TestJwtProof2020_RevokedKeyJudgedAtNow(t *testing.T) {
	priv := jwtKey(t)
	revoked := time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC)
	before := float64(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC).Unix())
	after := float64(time.Date(2024, 7, 1, 0, 0, 0, 0, time.UTC).Unix())
	vc := jwtVCBody(jwtIssuer)
	for _, tc := range []struct {
		name    string
		reason  string
		claims  map[string]interface{}
		accept  didresolver.AcceptKeyFunc
		revoked bool
	}{
		{"superseded, iat before", verificationmethod.ReasonSuperseded, map[string]interface{}{"iat": before}, nil, true},
		{"superseded and accepted, iat before", verificationmethod.ReasonSuperseded, map[string]interface{}{"iat": before}, only(verificationmethod.ReasonSuperseded), false},
		{"superseded and accepted, iat after", verificationmethod.ReasonSuperseded, map[string]interface{}{"iat": after}, only(verificationmethod.ReasonSuperseded), false},
		{"superseded and accepted, nbf only", verificationmethod.ReasonSuperseded, map[string]interface{}{"nbf": before}, only(verificationmethod.ReasonSuperseded), false},
		{"superseded, another reason accepted", verificationmethod.ReasonSuperseded, map[string]interface{}{"iat": before}, only("cessationOfOperation"), true},
		{"no reason, iat before", "", map[string]interface{}{"iat": before}, only(verificationmethod.ReasonSuperseded), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vm := secp256k1VM(jwtIssuer, "key-1", priv)
			vm.Revoked = &revoked
			vm.RevocationReason = tc.reason
			doc := verificationmethod.NewDIDDocument(jwtIssuer, vm)
			claims := map[string]interface{}{"vc": vc, "iss": jwtIssuer}
			for k, v := range tc.claims {
				claims[k] = v
			}
			jwt := signJwtProofJWT(t, priv, es256kHeader(), claims)
			ok, err := withJwtProof(vc, jwt, "").VerifyProof(counted(doc), "", WithAcceptKey(tc.accept))
			if tc.revoked {
				if ok || !errors.Is(err, verificationmethod.ErrKeyRevoked) {
					t.Fatalf("ok = %v, err = %v, want ErrKeyRevoked", ok, err)
				}
				return
			}
			if !ok || err != nil {
				t.Fatalf("ok = %v, err = %v", ok, err)
			}
		})
	}
}

// proof.created is unsigned and no check reads it: a JWT with no iat or nbf
// verifies whatever created says, however long it is.
func TestJwtProof2020_CreatedIsNotRead(t *testing.T) {
	priv := jwtKey(t)
	doc := verificationmethod.NewDIDDocument(jwtIssuer, secp256k1VM(jwtIssuer, "key-1", priv))
	body := jwtVCBody(jwtIssuer)
	delete(body, "issuanceDate")
	jwt := signJwtProofJWT(t, priv, es256kHeader(), map[string]interface{}{"vc": body, "iss": jwtIssuer})
	for name, created := range map[string]string{
		"well formed": "2024-01-01T00:00:00Z",
		"long":        "2024-01-01T00:00:00." + strings.Repeat("9", 200000) + "Z",
	} {
		t.Run(name, func(t *testing.T) {
			m := withJwtProof(body, jwt, "")
			(*m)["proof"].(map[string]interface{})["created"] = created
			if ok, err := m.VerifyProof(counted(doc), ""); !ok || err != nil {
				t.Fatalf("ok = %v, err = %v", ok, err)
			}
		})
	}
}

// A refused header or a body the JWT does not sign is refused before any DID
// is resolved.
func TestJwtProof2020_RefusedBeforeResolve(t *testing.T) {
	priv := jwtKey(t)
	doc := verificationmethod.NewDIDDocument(jwtIssuer, secp256k1VM(jwtIssuer, "key-1", priv))
	vc := jwtVCBody(jwtIssuer)
	claims := map[string]interface{}{"vc": vc, "iss": jwtIssuer, "iat": float64(1704067200)}
	tampered := jwtVCBody(jwtIssuer)
	tampered["credentialSubject"] = map[string]interface{}{"id": "did:example:subject", "name": "Mallory"}
	for name, m := range map[string]*JSONMap{
		"alg ES256K-R": withJwtProof(vc, signJwtProofJWT(t, priv, map[string]interface{}{"alg": "ES256K-R"}, claims), ""),
		"body edited":  withJwtProof(tampered, signJwtProofJWT(t, priv, es256kHeader(), claims), ""),
	} {
		t.Run(name, func(t *testing.T) {
			r := counted(doc)
			if ok, err := m.VerifyProof(r, ""); ok || err == nil {
				t.Fatalf("ok = %v, err = %v", ok, err)
			}
			if n := atomic.LoadInt64(&r.count); n != 0 {
				t.Fatalf("resolves = %d, want 0", n)
			}
		})
	}
}

// The header kid is signed and proof.verificationMethod is not: when both are
// there they must name one key, a "#fragment" read against iss.
func TestJwtProof2020_KidAndVerificationMethodAgree(t *testing.T) {
	priv := jwtKey(t)
	doc := verificationmethod.NewDIDDocument(jwtIssuer, secp256k1VM(jwtIssuer, "key-1", priv), secp256k1VM(jwtIssuer, "key-2", jwtKey(t)))
	vc := jwtVCBody(jwtIssuer)
	claims := map[string]interface{}{"vc": vc, "iss": jwtIssuer, "iat": float64(1704067200)}
	relative := signJwtProofJWT(t, priv, map[string]interface{}{"alg": "ES256K", "kid": "#key-1"}, claims)
	if ok, err := withJwtProof(vc, relative, jwtIssuer+"#key-1").VerifyProof(counted(doc), ""); !ok || err != nil {
		t.Fatalf("relative kid, absolute method: ok = %v, err = %v", ok, err)
	}
	if ok, err := withJwtProof(vc, relative, jwtIssuer+"#key-2").VerifyProof(counted(doc), ""); ok || !errors.Is(err, crypto.ErrJwtProofBinding) {
		t.Fatalf("kid and method differ: ok = %v, err = %v, want ErrJwtProofBinding", ok, err)
	}
}

// A relative kid needs iss. The error names a DID URL as the way out and no other
// URL, which such a proof does not take, with proof.verificationMethod or without.
func TestJwtProof2020_RelativeKidWithoutIss(t *testing.T) {
	vc := jwtVCBody(jwtIssuer)
	jwt := signJwtProofJWT(t, jwtKey(t), map[string]interface{}{"alg": "ES256K", "kid": "#key-1"}, map[string]interface{}{"vc": vc, "iat": float64(1704067200)})
	for _, vm := range []string{"", jwtIssuer + "#key-1"} {
		ok, err := withJwtProof(vc, jwt, vm).VerifyProof(counted(), "")
		if ok || !errors.Is(err, jose.ErrMalformed) || !strings.Contains(err.Error(), "did:...#key") || strings.Contains(err.Error(), "another absolute URL") {
			t.Errorf("verificationMethod %q: ok = %v, err = %v", vm, ok, err)
		}
	}
}

// With no kid the keys tried are the ones iss lists for the purpose the JWT
// is checked under: a presentation's among authentication, a credential's
// among assertionMethod.
func TestJwtProof2020_NoKidTriesTheKeysOfThePurpose(t *testing.T) {
	authKey, assertKey := jwtKey(t), jwtKey(t)
	doc := &verificationmethod.DIDDocument{
		ID:                 jwtIssuer,
		VerificationMethod: []verificationmethod.VerificationMethodEntry{secp256k1VM(jwtIssuer, "auth", authKey), secp256k1VM(jwtIssuer, "assert", assertKey)},
		Authentication:     []string{jwtIssuer + "#auth"},
		AssertionMethod:    []string{"#assert"},
	}
	vp, vc := jwtVPBody(jwtIssuer), jwtVCBody(jwtIssuer)
	vpJWT := signJwtProofJWT(t, authKey, es256kHeader(), map[string]interface{}{"vp": vp, "iss": jwtIssuer, "iat": float64(1704067200)})
	vcJWT := signJwtProofJWT(t, assertKey, es256kHeader(), map[string]interface{}{"vc": vc, "iss": jwtIssuer, "iat": float64(1704067200)})
	if ok, err := withJwtProof(vp, vpJWT, "").VerifyProof(counted(doc), ""); !ok || err != nil {
		t.Fatalf("presentation: ok = %v, err = %v", ok, err)
	}
	if ok, err := withJwtProof(vc, vcJWT, "").VerifyProof(counted(doc), ""); !ok || err != nil {
		t.Fatalf("credential, relative id: ok = %v, err = %v", ok, err)
	}
	// The authentication key signing a credential is refused.
	wrong := signJwtProofJWT(t, authKey, es256kHeader(), map[string]interface{}{"vc": vc, "iss": jwtIssuer, "iat": float64(1704067200)})
	if ok, err := withJwtProof(vc, wrong, "").VerifyProof(counted(doc), ""); ok || err == nil {
		t.Fatalf("authentication key as issuer: ok = %v, err = %v", ok, err)
	}
}

// A JwtProof2020 proof with no jwt is refused for that, before any DID is
// resolved.
func TestJwtProof2020_MissingJWT(t *testing.T) {
	r := counted()
	m := withJwtProof(jwtVCBody(jwtIssuer), "", "")
	if ok, err := m.VerifyProof(r, ""); ok || err == nil || !strings.Contains(err.Error(), "missing jwt") {
		t.Fatalf("ok = %v, err = %v, want the missing jwt named", ok, err)
	}
	if n := atomic.LoadInt64(&r.count); n != 0 {
		t.Fatalf("resolves = %d, want 0", n)
	}
}

// VCDM 1.1 §6.3.1 decodes iss only "if iss is present": a JWT without iss
// takes its signer from the signed vc.issuer or vp.holder, and the key must
// belong to that DID.
func TestJwtProof2020_NoIssSignerFromTheSignedClaim(t *testing.T) {
	const other = "did:example:other"
	priv, otherPriv := jwtKey(t), jwtKey(t)
	docs := []*verificationmethod.DIDDocument{
		verificationmethod.NewDIDDocument(jwtIssuer, secp256k1VM(jwtIssuer, "key-1", priv)),
		verificationmethod.NewDIDDocument(other, secp256k1VM(other, "key-1", otherPriv)),
	}
	vcClaim := func(body map[string]interface{}) map[string]interface{} {
		c := map[string]interface{}{}
		for k, v := range body {
			if k != "issuanceDate" {
				c[k] = v
			}
		}
		return c
	}
	vc, vp := jwtVCBody(jwtIssuer), jwtVPBody(jwtIssuer)
	vcJWT := signJwtProofJWT(t, priv, es256kHeader(), map[string]interface{}{"vc": vcClaim(vc), "nbf": float64(1704067200)})
	vpJWT := signJwtProofJWT(t, priv, es256kHeader(), map[string]interface{}{"vp": vp})
	for name, c := range map[string]struct {
		body map[string]interface{}
		jwt  string
	}{"credential": {vc, vcJWT}, "presentation": {vp, vpJWT}} {
		if ok, err := withJwtProof(c.body, c.jwt, "").VerifyProof(counted(docs...), ""); !ok || err != nil {
			t.Fatalf("%s signed by the DID it names: ok = %v, err = %v", name, ok, err)
		}
	}
	// The claim names the other DID; the key of jwtIssuer is not one of its keys.
	forged := jwtVCBody(other)
	jwt := signJwtProofJWT(t, priv, es256kHeader(), map[string]interface{}{"vc": vcClaim(forged), "nbf": float64(1704067200)})
	if ok, err := withJwtProof(forged, jwt, "").VerifyProof(counted(docs...), ""); ok || err == nil {
		t.Fatalf("signed by a key of another DID: ok = %v, err = %v", ok, err)
	}
}

// The document's kind, not the JWT, decides whether the signer is compared
// with issuer or with holder: from WithDocumentKind, else from the type. A
// credential naming another issuer and the signer as holder, signed as a vp,
// is refused; so is a type that names neither kind or both.
func TestJwtProof2020_KindFromTheDocument(t *testing.T) {
	key := jwtKey(t)
	doc := &verificationmethod.DIDDocument{
		ID:                 jwtIssuer,
		VerificationMethod: []verificationmethod.VerificationMethodEntry{secp256k1VM(jwtIssuer, "key-1", key)},
		Authentication:     []string{jwtIssuer + "#key-1"},
		AssertionMethod:    []string{jwtIssuer + "#key-1"},
	}
	forged := func(typ interface{}) map[string]interface{} {
		b := jwtVCBody("did:example:victim")
		b["holder"] = jwtIssuer
		b["type"] = typ
		return b
	}
	sign := func(body map[string]interface{}) string {
		return signJwtProofJWT(t, key, es256kHeader(), map[string]interface{}{"vp": body, "iss": jwtIssuer, "iat": float64(1704067200)})
	}
	vp := jwtVPBody(jwtIssuer)
	if ok, err := withJwtProof(vp, sign(vp), "").VerifyProof(counted(doc), ""); !ok || err != nil {
		t.Fatalf("presentation by its type: ok = %v, err = %v", ok, err)
	}
	for _, c := range []struct {
		name    string
		typ     interface{}
		opts    []ProofVerifyOpt
		wantErr string
		// A JWT signing the other kind is a binding failure, the class
		// crypto.VerifyJwtProof gives for it too; a type of no one kind is
		// malformed, as there; a purpose the kind does not have is a mismatch.
		wantIs error
	}{
		{"type names a credential", []interface{}{"VerifiableCredential"}, nil, "has no vc claim", crypto.ErrJwtProofBinding},
		{"caller names a credential", []interface{}{"VerifiableCredential"}, []ProofVerifyOpt{WithDocumentKind(Credential)}, "has no vc claim", crypto.ErrJwtProofBinding},
		{"type names neither, caller names a credential", []interface{}{"Thing"}, []ProofVerifyOpt{WithDocumentKind(Credential)}, "has no vc claim", crypto.ErrJwtProofBinding},
		{"expected purpose does not pick the kind", []interface{}{"VerifiableCredential"}, []ProofVerifyOpt{WithExpectedProofPurpose("authentication")}, "on a credential", ErrProofPurposeMismatch},
		{"type names neither", []interface{}{"Thing"}, nil, "WithDocumentKind", jose.ErrMalformed},
		{"type names both", []interface{}{"VerifiablePresentation", "VerifiableCredential"}, nil, "ambiguous", jose.ErrMalformed},
	} {
		t.Run(c.name, func(t *testing.T) {
			body := forged(c.typ)
			ok, err := withJwtProof(body, sign(body), "").VerifyProof(counted(doc), "", c.opts...)
			if ok || err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("ok = %v, err = %v, want an error naming %q", ok, err, c.wantErr)
			}
			if !errors.Is(err, c.wantIs) {
				t.Fatalf("err = %v, want one wrapping %v", err, c.wantIs)
			}
		})
	}
}

// The kind the caller names does not let a document through whose signed type
// says it is the other kind (VCDM 1.1 §4.3), or both.
func TestJwtProof2020_TypeOfTheOtherKindRefused(t *testing.T) {
	key := jwtKey(t)
	doc := &verificationmethod.DIDDocument{
		ID:                 jwtIssuer,
		VerificationMethod: []verificationmethod.VerificationMethodEntry{secp256k1VM(jwtIssuer, "key-1", key)},
		Authentication:     []string{jwtIssuer + "#key-1"},
		AssertionMethod:    []string{jwtIssuer + "#key-1"},
	}
	for _, c := range []struct {
		name    string
		kind    DocumentKind
		typ     interface{}
		wantErr string
	}{
		{"credential", Credential, []interface{}{"VerifiableCredential"}, ""},
		{"credential typed as a presentation", Credential, []interface{}{"VerifiablePresentation"}, "type names a presentation"},
		{"credential typed as a presentation, one string", Credential, "VerifiablePresentation", "type names a presentation"},
		{"credential typed as both", Credential, []interface{}{"VerifiableCredential", "VerifiablePresentation"}, "ambiguous"},
		{"presentation", Presentation, []interface{}{"VerifiablePresentation"}, ""},
		{"presentation typed as a credential", Presentation, []interface{}{"VerifiableCredential"}, "type names a credential"},
		{"presentation typed as both", Presentation, []interface{}{"VerifiableCredential", "VerifiablePresentation"}, "ambiguous"},
	} {
		t.Run(c.name, func(t *testing.T) {
			body, claim := jwtVCBody(jwtIssuer), "vc"
			if c.kind == Presentation {
				body, claim = jwtVPBody(jwtIssuer), "vp"
			}
			body["type"] = c.typ
			jwt := signJwtProofJWT(t, key, es256kHeader(), map[string]interface{}{claim: body, "iss": jwtIssuer, "iat": float64(1704067200)})
			ok, err := withJwtProof(body, jwt, "").VerifyProof(counted(doc), "", WithDocumentKind(c.kind))
			if c.wantErr == "" {
				if !ok || err != nil {
					t.Fatalf("ok = %v, err = %v, want it verified", ok, err)
				}
				return
			}
			if ok || !errors.Is(err, jose.ErrMalformed) || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("ok = %v, err = %v, want jose.ErrMalformed naming %q", ok, err, c.wantErr)
			}
		})
	}
}

// A kind outside Credential and Presentation is the caller's mistake, refused
// rather than read as "no kind given".
func TestJwtProof2020_UnknownDocumentKindRefused(t *testing.T) {
	key := jwtKey(t)
	doc := verificationmethod.NewDIDDocument(jwtIssuer, secp256k1VM(jwtIssuer, "key-1", key))
	vc := jwtVCBody(jwtIssuer)
	m := withJwtProof(vc, signJwtProofJWT(t, key, es256kHeader(), map[string]interface{}{"vc": vc, "iss": jwtIssuer, "iat": float64(1704067200)}), "")
	if ok, err := m.VerifyProof(counted(doc), "", WithDocumentKind(Credential)); !ok || err != nil {
		t.Fatalf("Credential: ok = %v, err = %v", ok, err)
	}
	if ok, err := m.VerifyProof(counted(doc), "", WithDocumentKind(DocumentKind(3))); ok || !errors.Is(err, jose.ErrInvalidArgument) || !strings.Contains(err.Error(), "names no kind") {
		t.Fatalf("DocumentKind(3): ok = %v, err = %v, want it refused with jose.ErrInvalidArgument", ok, err)
	}
}
