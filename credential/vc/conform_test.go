package vc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jwk"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
	josesdjwt "github.com/pilacorp/go-credential-sdk/jose/sdjwt"
)

// VC Data Model 2.0 §4.9: "If a validUntil value also exists, the validFrom
// value MUST express a point in time that is temporally the same or earlier".
// Both terms are in the base context, so only the data-model check can refuse
// the document, and every 2.0 builder does.
func TestBuild_RefusesANonConformingCredential(t *testing.T) {
	did, _, resolver := joseSetup(t)
	signed := []vc.CredentialOpt{vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver)}
	builders := map[string]func(vc.CredentialContents) error{
		"Data Integrity": func(c vc.CredentialContents) error { _, err := vc.NewJSONCredential(c); return err },
		"vc+jwt":         func(c vc.CredentialContents) error { _, err := vc.NewJOSECredential(c, signed...); return err },
		"vc+cose":        func(c vc.CredentialContents) error { _, err := vc.NewCOSECredential(c, signed...); return err },
	}
	for name, build := range builders {
		t.Run(name, func(t *testing.T) {
			contents := joseContents(did)
			contents.ValidUntil = contents.ValidFrom.Add(time.Hour)
			if err := build(contents); err != nil {
				t.Fatalf("validFrom before validUntil refused: %v", err)
			}
			contents.ValidUntil = contents.ValidFrom.Add(-time.Hour)
			err := build(contents)
			if !errors.Is(err, vc.ErrNonConformingDocument) || !errors.Is(err, jose.ErrMalformed) {
				t.Fatalf("err = %v, want ErrNonConformingDocument, which wraps jose.ErrMalformed", err)
			}
			if !strings.Contains(err.Error(), "validFrom") {
				t.Fatalf("err = %v, want it to name validFrom", err)
			}
		})
	}
}

// signedCOSEPayload signs payload as a vc+cose, so a test can present a
// credential the builder refuses to issue.
func signedCOSEPayload(t *testing.T, did string, key *ecdsa.PrivateKey, payload map[string]interface{}) []byte {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: did + "#key-1", Typ: "application/vc+cose",
		Claims: &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix())}}, raw, signP256COSE(key))
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// A vc+cose another implementation issued is held to VC Data Model 2.0 once
// its signature holds (§7.1), in both halves: the rules read by member name,
// and VC-JOSE-COSE §5.4, "The verified document returned from verification
// MUST be a well-formed compact JSON-LD document". WithLegacyDocuments
// verifies it as releases before the check did.
func TestCOSECredential_VerifyHoldsThePayloadToTheDataModel(t *testing.T) {
	const did = "did:example:cose-conformance"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resolver := vc.WithResolver(vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey))))
	payload := func(with map[string]interface{}) map[string]interface{} {
		doc := map[string]interface{}{
			"@context":          []interface{}{contextV2},
			"type":              []interface{}{"VerifiableCredential"},
			"issuer":            did,
			"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		}
		for k, v := range with {
			doc[k] = v
		}
		return doc
	}
	verify := func(doc map[string]interface{}, opts ...vc.CredentialOpt) error {
		_, err := vc.ParseCOSECredential(signedCOSEPayload(t, did, key, doc), append(opts, vc.WithVerifyProof(), resolver)...)
		return err
	}

	if err := verify(payload(nil)); err != nil {
		t.Fatalf("a conforming credential was refused: %v", err)
	}

	t.Run("a MUST of the data model", func(t *testing.T) {
		doc := payload(map[string]interface{}{"validFrom": "2027-01-01T00:00:00Z", "validUntil": "2026-01-01T00:00:00Z"})
		err := verify(doc)
		if !errors.Is(err, vc.ErrNonConformingDocument) || !strings.Contains(err.Error(), "validFrom") {
			t.Fatalf("err = %v, want ErrNonConformingDocument naming validFrom", err)
		}
		if err := verify(doc, vc.WithLegacyDocuments()); err != nil {
			t.Fatalf("with WithLegacyDocuments: %v", err)
		}
	})

	t.Run("a term no context defines", func(t *testing.T) {
		doc := payload(map[string]interface{}{"favouriteColour": "blue"})
		err := verify(doc)
		if err == nil || !strings.Contains(err.Error(), "not well-formed JSON-LD") {
			t.Fatalf("err = %v, want the payload refused as not well-formed JSON-LD", err)
		}
		// VC Data Model 2.0 §5.2 has every term defined by a context, so the
		// refusal blames the document like any other MUST of the data model.
		if !errors.Is(err, vc.ErrNonConformingDocument) || !errors.Is(err, jose.ErrMalformed) {
			t.Fatalf("err = %v, want ErrNonConformingDocument", err)
		}
		if err := verify(doc, vc.WithLegacyDocuments()); err != nil {
			t.Fatalf("with WithLegacyDocuments: %v", err)
		}
	})

	// A context the SDK was given no loader for says nothing about the document: the
	// refusal is the processor's alone, and the caller can tell the two apart.
	t.Run("a context that cannot be loaded", func(t *testing.T) {
		doc := payload(map[string]interface{}{"@context": []interface{}{
			"https://www.w3.org/ns/credentials/v2", "https://contexts.invalid/v1"}})
		err := verify(doc)
		if !errors.Is(err, processor.ErrNoContextLoader) {
			t.Fatalf("err = %v, want processor.ErrNoContextLoader", err)
		}
		if errors.Is(err, vc.ErrNonConformingDocument) || errors.Is(err, jose.ErrMalformed) {
			t.Fatalf("err = %v, must not call the document non-conforming or malformed", err)
		}
	})

	t.Run("a signature that does not hold comes first", func(t *testing.T) {
		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		doc := payload(map[string]interface{}{"validFrom": "2027-01-01T00:00:00Z", "validUntil": "2026-01-01T00:00:00Z"})
		_, err = vc.ParseCOSECredential(signedCOSEPayload(t, did, other, doc), vc.WithVerifyProof(), resolver)
		if err == nil || errors.Is(err, vc.ErrNonConformingDocument) {
			t.Fatalf("err = %v, want the signature refused before the document is judged", err)
		}
	})
}

// VC-JOSE-COSE §3.1.3 lets a vc+jwt carry the registered JWT claims beside the
// credential. They are claims of the JWT, not terms of the credential, so no
// context owes them a definition: the document §5.4 holds to JSON-LD is the
// payload without them.
func TestJOSECredential_RegisteredJWTClaimsAreNotJSONLDTerms(t *testing.T) {
	did, priv, resolver := joseSetup(t)
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	payload := map[string]interface{}{
		"@context":          []interface{}{contextV2},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            did,
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		"iss":               did,
		"sub":               "did:example:subject",
		"jti":               "urn:uuid:5f0f4a52-6f0c-4f7e-9a33-0d6a2b1c7e11",
		"iat":               now,
		"nbf":               now - 60,
		"exp":               now + 3600,
		"cnf":               map[string]interface{}{"kid": did + "#key-1"},
	}
	verify := func() error {
		_, err := vc.ParseJOSECredential(signJOSEByHand(t, prov, "vc+jwt", did+"#key-1", payload), vc.WithVerifyProof(), vc.WithResolver(resolver))
		return err
	}
	if err := verify(); err != nil {
		t.Fatalf("a vc+jwt with registered JWT claims was refused: %v", err)
	}
	// VC-JOSE-COSE §5.4: "All claims that are not understood MUST be ignored."
	// RFC 7519 §4.2 names public claims by a URI.
	payload["client_id"], payload["https://idp.example.org/claims"] = "a client", map[string]interface{}{"tenant": "t1"}
	if err := verify(); err != nil {
		t.Fatalf("a vc+jwt with a claim no context defines was refused: %v", err)
	}
	payload["credentialSubject"] = map[string]interface{}{"id": "did:example:subject", "favouriteColour": "blue"}
	if err := verify(); !errors.Is(err, vc.ErrNonConformingDocument) {
		t.Fatalf("an undefined term in the subject: err = %v, want ErrNonConformingDocument", err)
	}
}

// VC Data Model 1.1 §6.3.1, "JWT Decoding": jti stands for the credential's
// id and sub for the id of its subject, so the credential Verify judges is the
// decoded one. A claim that is no URI breaks §4.2 although the vc claim does
// not carry the member.
func TestJWTCredential_VerifyJudgesTheDecodedCredential(t *testing.T) {
	token := func(claims map[string]interface{}) (string, vc.CredentialOpt) {
		payload := map[string]interface{}{
			"iss": expiryTestDID,
			"nbf": time.Now().Add(-time.Minute).Unix(),
			"vc": map[string]interface{}{
				"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
				"type":              []interface{}{"VerifiableCredential"},
				"credentialSubject": map[string]interface{}{"alumniOf": "Example University"},
			},
		}
		for k, v := range claims {
			payload[k] = v
		}
		jwt, resolver := signExpiryJWT(t, payload)
		return jwt, vc.WithResolver(resolver)
	}
	verify := func(claims map[string]interface{}, opts ...vc.CredentialOpt) error {
		jwt, resolver := token(claims)
		cred, err := vc.ParseJWTCredential(jwt)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		return cred.Verify(append(opts, resolver)...)
	}

	if err := verify(map[string]interface{}{"jti": "urn:uuid:5f0f4a52-6f0c-4f7e-9a33-0d6a2b1c7e11", "sub": "did:example:subject"}); err != nil {
		t.Fatalf("a conforming credential was refused: %v", err)
	}
	for claim, member := range map[string]string{"jti": "id", "sub": "credentialSubject"} {
		t.Run(claim, func(t *testing.T) {
			claims := map[string]interface{}{claim: "not a uri"}
			err := verify(claims)
			if !errors.Is(err, vc.ErrNonConformingDocument) || !strings.Contains(err.Error(), member) {
				t.Fatalf("err = %v, want ErrNonConformingDocument naming %s", err, member)
			}
			if !strings.Contains(err.Error(), "§6.3.1") {
				t.Fatalf("err = %v, want it to say the member was decoded from the JWT (§6.3.1)", err)
			}
			if err := verify(claims, vc.WithLegacyDocuments()); err != nil {
				t.Fatalf("with WithLegacyDocuments: %v", err)
			}
		})
	}

	// The SDK returns the vc claim as it is, so a member of it that says other
	// than its claim is not waved through on the claim's word.
	body := func(with map[string]interface{}) map[string]interface{} {
		doc := map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
			"type":              []interface{}{"VerifiableCredential"},
			"credentialSubject": map[string]interface{}{"alumniOf": "Example University"},
		}
		for k, v := range with {
			doc[k] = v
		}
		return map[string]interface{}{"vc": doc, "jti": "urn:uuid:5f0f4a52-6f0c-4f7e-9a33-0d6a2b1c7e11", "exp": time.Now().Add(time.Hour).Unix()}
	}
	for member, v := range map[string]interface{}{
		"id": "not a uri", "issuanceDate": "garbage", "expirationDate": "2000-01-01T00:00:00Z",
	} {
		t.Run(member+" differs from its claim", func(t *testing.T) {
			claims := body(map[string]interface{}{member: v})
			err := verify(claims)
			if !errors.Is(err, vc.ErrNonConformingDocument) || !strings.Contains(err.Error(), member) {
				t.Fatalf("err = %v, want ErrNonConformingDocument naming %s", err, member)
			}
			if err := verify(claims, vc.WithLegacyDocuments()); err != nil {
				t.Fatalf("with WithLegacyDocuments: %v", err)
			}
		})
	}
	// The signer is no matter of the data model: no option lets a token signed
	// by iss name another issuer.
	t.Run("issuer differs from iss", func(t *testing.T) {
		claims := body(map[string]interface{}{"issuer": "did:example:another-issuer"})
		for _, opts := range [][]vc.CredentialOpt{nil, {vc.WithLegacyDocuments()}} {
			if err := verify(claims, opts...); !errors.Is(err, jose.ErrMalformed) || errors.Is(err, vc.ErrNonConformingDocument) {
				t.Fatalf("err = %v, want the signer refused, not the document", err)
			}
		}
	})
	t.Run("exp past the year 9999", func(t *testing.T) {
		if err := verify(map[string]interface{}{"exp": int64(253402300800)}); err != nil {
			t.Fatalf("refused: %v", err)
		}
	})
	t.Run("a year the SDK does not read", func(t *testing.T) {
		claims := body(map[string]interface{}{"expirationDate": "10000-01-01T00:00:00Z"})
		claims["exp"] = int64(253402300800)
		err := verify(claims)
		if !errors.Is(err, vc.ErrUnsupportedYear) || errors.Is(err, vc.ErrNonConformingDocument) {
			t.Fatalf("err = %v, want ErrUnsupportedYear alone", err)
		}
	})
}

// The payload of a vc+cose is the credential and nothing else: its claims are
// in the CWT Claims header. A nonce or a jti in it is a member like any other,
// which a context has to define (VC Data Model 2.0 §5.2).
func TestCOSECredential_ThePayloadHoldsNoTokenClaims(t *testing.T) {
	const did = "did:example:cose-no-claims"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resolver := vc.WithResolver(vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey))))
	for _, member := range []string{"nonce", "jti"} {
		msg := signedCOSEPayload(t, did, key, map[string]interface{}{
			"@context": []interface{}{contextV2}, "type": []interface{}{"VerifiableCredential"}, "issuer": did,
			"credentialSubject": map[string]interface{}{"id": "did:example:subject"}, member: "urn:uuid:a",
		})
		if _, err := vc.ParseCOSECredential(msg, vc.WithVerifyProof(), resolver); !errors.Is(err, vc.ErrNonConformingDocument) {
			t.Errorf("%s: err = %v, want ErrNonConformingDocument", member, err)
		}
	}
}

// VC Data Model 2.0 §5.2 has undefined-terms/v2 last when the other contexts
// leave a term undefined. The expansion a Data Integrity proof runs lets the
// term pass wherever that context stands, so signing and Verify look again.
func TestJSONCredential_UndefinedTermsContextNotLast(t *testing.T) {
	did, priv, resolver := customProofDIDs(t)
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	const undefinedTerms = "https://www.w3.org/ns/credentials/undefined-terms/v2"
	doc := func(inline map[string]interface{}) []byte {
		raw, err := json.Marshal(map[string]interface{}{
			"@context": []interface{}{contextV2, undefinedTerms, inline}, "type": []interface{}{"VerifiableCredential"}, "issuer": did,
			"credentialSubject": map[string]interface{}{"id": "did:example:subject", "favouriteColour": "blue"},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	sign := func(raw []byte) (*vc.JSONCredential, error) {
		cred, err := vc.ParseJSONCredential(raw)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		return cred, cred.AddProofByProvider(prov, vc.WithResolver(resolver))
	}

	cred, err := sign(doc(map[string]interface{}{"favouriteColour": "https://example.org/#favouriteColour"}))
	if err != nil {
		t.Fatalf("sign with every term defined: %v", err)
	}
	known := vc.WithKnownContexts([]interface{}{contextV2, undefinedTerms, map[string]interface{}{"favouriteColour": "https://example.org/#favouriteColour"}})
	if err := cred.Verify(vc.WithResolver(resolver), known); err != nil {
		t.Fatalf("verify with every term defined: %v", err)
	}

	undefined := doc(map[string]interface{}{"other": "https://example.org/#other"})
	if _, err := sign(undefined); !errors.Is(err, vc.ErrNonConformingDocument) {
		t.Fatalf("sign: err = %v, want ErrNonConformingDocument", err)
	}
	// Signed below the vc package, as another implementation would.
	var m jsonmap.JSONMap
	if err := json.Unmarshal(undefined, &m); err != nil {
		t.Fatal(err)
	}
	if err := m.AddECDSAProof(prov, did+"#key-1", "assertionMethod"); err != nil {
		t.Fatalf("sign: %v", err)
	}
	raw, err := m.ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := vc.ParseJSONCredential(raw)
	if err != nil {
		t.Fatalf("parse signed: %v", err)
	}
	approved := vc.WithKnownContexts([]interface{}{contextV2, undefinedTerms, map[string]interface{}{"other": "https://example.org/#other"}})
	if err := signed.Verify(vc.WithResolver(resolver), approved); !errors.Is(err, vc.ErrNonConformingDocument) {
		t.Fatalf("verify: err = %v, want ErrNonConformingDocument", err)
	}
	if err := signed.Verify(vc.WithResolver(resolver), approved, vc.WithLegacyDocuments()); err != nil {
		t.Fatalf("with WithLegacyDocuments: %v", err)
	}
}

// A JwtProof2020 signs the JWT and expands nothing, so Verify and attaching
// the proof expand a 2.0 credential themselves: VC Data Model 2.0 §5.2 has
// every term defined whatever secures the document.
func TestJSONCredential_AJwtProof2020LeavesNoTermUndefined(t *testing.T) {
	const undefinedTerms = "https://www.w3.org/ns/credentials/undefined-terms/v2"
	for _, tc := range []struct {
		name     string
		contexts []interface{}
		conforms bool
	}{
		{"undefined", []interface{}{contextV2}, false},
		{"undefined-terms last", []interface{}{contextV2, undefinedTerms}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := map[string]interface{}{
				"@context": tc.contexts, "type": []interface{}{"VerifiableCredential"}, "issuer": expiryTestDID,
				"credentialSubject": map[string]interface{}{"id": "did:example:subject", "favouriteColour": "blue"},
			}
			token, resolver := signExpiryJWT(t, map[string]interface{}{"iss": expiryTestDID, "vc": doc})
			unsigned, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			cred, err := vc.ParseJSONCredential(unsigned)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			err = cred.AddCustomProof(&dto.Proof{Type: jsonmap.JwtProof2020, Extra: map[string]interface{}{"jwt": token}})
			if tc.conforms != (err == nil) || (err != nil && !errors.Is(err, vc.ErrNonConformingDocument)) {
				t.Errorf("attach: err = %v, want conforming %v", err, tc.conforms)
			}

			doc["proof"] = map[string]interface{}{"type": jsonmap.JwtProof2020, "jwt": token}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := vc.ParseJSONCredential(raw)
			if err != nil {
				t.Fatalf("parse signed: %v", err)
			}
			err = signed.Verify(vc.WithResolver(resolver))
			if tc.conforms != (err == nil) || (err != nil && !errors.Is(err, vc.ErrNonConformingDocument)) {
				t.Errorf("verify: err = %v, want conforming %v", err, tc.conforms)
			}
			if err := signed.Verify(vc.WithResolver(resolver), vc.WithLegacyDocuments()); err != nil {
				t.Errorf("with WithLegacyDocuments: %v", err)
			}
		})
	}
}

// Nor does a JwtProof2020 hold a 2.0 credential to its compacted form (VC Data
// Model 2.0 §1.3), so Verify does.
func TestJSONCredential_AJwtProof2020LeavesNoTermAsAnIRI(t *testing.T) {
	doc := map[string]interface{}{
		"@context": []interface{}{contextV2}, "type": []interface{}{"VerifiableCredential"}, "issuer": expiryTestDID,
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		"https://www.w3.org/2018/credentials#validUntil": map[string]interface{}{
			"@type": "http://www.w3.org/2001/XMLSchema#dateTime", "@value": "2020-01-01T00:00:00Z"},
	}
	token, resolver := signExpiryJWT(t, map[string]interface{}{"iss": expiryTestDID, "vc": doc})
	doc["proof"] = map[string]interface{}{"type": jsonmap.JwtProof2020, "jwt": token}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := vc.ParseJSONCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	err = cred.Verify(vc.WithResolver(resolver))
	if !errors.Is(err, vc.ErrNonConformingDocument) || !errors.Is(err, vc.ErrNotCompactedForm) || !strings.Contains(err.Error(), "validUntil") {
		t.Fatalf("err = %v, want ErrNonConformingDocument and ErrNotCompactedForm naming validUntil", err)
	}
	if err := cred.Verify(vc.WithResolver(resolver), vc.WithLegacyDocuments()); err != nil {
		t.Fatalf("with WithLegacyDocuments: %v", err)
	}
}

// The hex proofValue of SDK v1.10.0 and earlier signs a canonical form that
// drops an undefined term without an error, so nothing signed says the term is
// there. Verify refuses the document, also when a proof it was told not to
// check is one that would have refused the term.
func TestJSONCredential_ALegacyHexProofLeavesNoTermUndefined(t *testing.T) {
	const did = "did:example:legacy-hex-terms"
	priv, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did,
		vmpkg.NewSecp256k1VM(did, "key-1", hex.EncodeToString(ethcrypto.CompressPubkey(&priv.PublicKey)))))
	signed := func(t *testing.T, with map[string]interface{}, others ...interface{}) *vc.JSONCredential {
		t.Helper()
		doc := map[string]interface{}{
			"@context": []interface{}{contextV2}, "type": []interface{}{"VerifiableCredential"}, "issuer": did,
			"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		}
		for k, v := range with {
			doc[k] = v
		}
		// The bytes SDK v1.10.0 and earlier signed, which leave the term out.
		canonical, err := processor.CanonicalizeDocument(doc)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := processor.ComputeDigest(canonical)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := ethcrypto.Sign(digest, priv)
		if err != nil {
			t.Fatal(err)
		}
		doc["proof"] = append([]interface{}{map[string]interface{}{
			"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019", "proofPurpose": "assertionMethod",
			"created": "2026-09-14T08:51:57Z", "verificationMethod": did + "#key-1", "proofValue": hex.EncodeToString(sig[:64]),
		}}, others...)
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		cred, err := vc.ParseJSONCredential(raw)
		if err != nil {
			t.Fatal(err)
		}
		return cred
	}
	if err := signed(t, nil).Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("a conforming credential was refused: %v", err)
	}
	undefined := map[string]interface{}{"favouriteColour": "blue"}
	// The term is unsigned, so an old credential is refused too.
	unsigned := func(err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "failed to canonicalize") || !strings.Contains(err.Error(), "invalid property") {
			t.Fatalf("err = %v, want the proof step to refuse the undefined property", err)
		}
	}
	unsigned(signed(t, undefined).Verify(vc.WithResolver(resolver)))
	// WithLegacyDocuments verifies it as SDK v1.14.0 did, term unsigned.
	if err := signed(t, undefined).Verify(vc.WithResolver(resolver), vc.WithLegacyDocuments()); err != nil {
		t.Fatalf("WithLegacyDocuments: %v", err)
	}
	unchecked := map[string]interface{}{
		"type": "JsonWebSignature2020", "proofPurpose": "assertionMethod", "created": "2026-09-14T08:51:57Z",
		"verificationMethod": did + "#key-2", "jws": "a..b",
	}
	unsigned(signed(t, undefined, unchecked).Verify(vc.WithResolver(resolver), vc.WithProofVerificationMethod(did+"#key-1")))
	// WithLegacyDocuments lifts the hex proof only when every proof is hex: a
	// holder could add the unchecked one, so the term stays refused.
	unsigned(signed(t, undefined, unchecked).Verify(vc.WithResolver(resolver), vc.WithProofVerificationMethod(did+"#key-1"), vc.WithLegacyDocuments()))
}

// A document that cannot be signed is refused before the options of the call
// run: a schema among them is fetched over the network. Here the option that
// would speak first is the expiry check.
func TestJSONCredential_SigningJudgesTheDocumentBeforeItsOptions(t *testing.T) {
	did, priv, resolver := customProofDIDs(t)
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	raw := dataModelDoc(t, did, []string{contextV2}, map[string]interface{}{
		"validFrom": "2021-01-01T00:00:00Z", "validUntil": "2020-01-01T00:00:00Z"})
	opts := []vc.CredentialOpt{vc.WithResolver(resolver), vc.WithCheckExpiration()}
	cred, err := vc.ParseJSONCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := vc.ParseECDSASDCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"AddProofByProvider": cred.AddProofByProvider(prov, opts...),
		"AddCustomProof":     cred.AddCustomProof(externalProofFor(t, cred, priv, did+"#key-1"), vc.WithCheckExpiration()),
		"ecdsa-sd-2023":      sd.AddProofByProvider(prov, []string{"/issuer"}, opts...),
	} {
		if !errors.Is(err, vc.ErrNonConformingDocument) {
			t.Errorf("%s: err = %v, want ErrNonConformingDocument", name, err)
		}
	}
}

// The members every credential carries and the context its format is built on
// are MUSTs of the data model like any other (VC Data Model 2.0 §4.3, §4.7;
// VC-JOSE-COSE §3.1.1), so their refusal wraps the same sentinel.
func TestBuildAndParse_TheFirstChecksNameTheDocumentNonConforming(t *testing.T) {
	did, _, resolver := joseSetup(t)
	wantSentinel := func(t *testing.T, err error) {
		t.Helper()
		if !errors.Is(err, vc.ErrNonConformingDocument) || !errors.Is(err, jose.ErrMalformed) {
			t.Fatalf("err = %v, want ErrNonConformingDocument, which wraps jose.ErrMalformed", err)
		}
	}
	t.Run("build without an issuer", func(t *testing.T) {
		contents := joseContents(did)
		contents.Issuer = ""
		_, err := vc.NewJSONCredential(contents)
		wantSentinel(t, err)
	})
	t.Run("parse without an issuer", func(t *testing.T) {
		raw, err := json.Marshal(map[string]interface{}{
			"@context":          []interface{}{contextV2},
			"type":              []interface{}{"VerifiableCredential"},
			"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = vc.ParseJSONCredential(raw)
		wantSentinel(t, err)
	})
	t.Run("verify of a type that names no credential", func(t *testing.T) {
		raw := dataModelDoc(t, did, []string{contextV2}, map[string]interface{}{"type": []string{"AlumniCredential"}})
		_, err := vc.ParseJSONCredential(raw, vc.WithVerifyProof(), vc.WithResolver(resolver))
		wantSentinel(t, err)
	})
	t.Run("a vc+jwt under the 1.1 context", func(t *testing.T) {
		contents := joseContents(did)
		contents.Context = []interface{}{"https://www.w3.org/2018/credentials/v1"}
		_, err := vc.NewJOSECredential(contents, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
		wantSentinel(t, err)
	})
}

// VC Data Model 1.1 §4.6 has the credential state its issuanceDate: the nbf of
// a JwtProof2020 proof does not stand for it. Here the verifier checks the Data
// Integrity proof alone (WithProofVerificationMethod), and the JwtProof2020
// beside it was signed by nobody the verifier resolved.
func TestVerify_AJwtProof2020BesideTheProofDoesNotStateIssuanceDate(t *testing.T) {
	did, priv, resolver := customProofDIDs(t)
	doc := map[string]interface{}{
		"@context":          []interface{}{vcContextV1, dataIntegrityContext},
		"id":                "urn:uuid:5f7d1a52-8b1c-4c7e-9f0a-2d7f3d1c0b11",
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            did,
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	unsigned, err := vc.ParseJSONCredential(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	integrity, err := json.Marshal(externalProofFor(t, unsigned, priv, did+"#key-1"))
	if err != nil {
		t.Fatal(err)
	}
	forged, _ := signExpiryJWT(t, map[string]interface{}{
		"iss": did, "nbf": time.Now().Add(-time.Hour).Unix(), "vc": doc,
	})
	doc["proof"] = []interface{}{
		json.RawMessage(integrity),
		map[string]interface{}{"type": "JwtProof2020", "jwt": forged, "verificationMethod": did + "#key-9"},
	}
	raw, err = json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := vc.ParseJSONCredential(raw)
	if err != nil {
		t.Fatalf("parse signed: %v", err)
	}
	chosen := []vc.CredentialOpt{vc.WithResolver(resolver), vc.WithProofVerificationMethod(did + "#key-1")}

	err = cred.Verify(chosen...)
	if !errors.Is(err, vc.ErrNonConformingDocument) || !strings.Contains(err.Error(), "issuanceDate") {
		t.Fatalf("err = %v, want ErrNonConformingDocument naming issuanceDate", err)
	}
	if err := cred.Verify(append(chosen, vc.WithLegacyDocuments())...); err != nil {
		t.Fatalf("with WithLegacyDocuments: %v", err)
	}
}

// The data model is judged after everything that bounds the signature (VC Data
// Model 2.0 §7.1 leaves the order open). A verifier that asked for a key
// binding JWT is told the one it got is for another transaction, not that the
// credential, which it has no holder for yet, breaks a rule.
func TestJOSECredential_KeyBindingIsCheckedBeforeTheDataModel(t *testing.T) {
	did, priv, resolver := joseSetup(t)
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	holderJWK, err := jwk.FromPublicKey(&holder.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	holderSigner, err := jws.PrivateKeySigner(holder)
	if err != nil {
		t.Fatal(err)
	}
	sdJWT := signJOSEByHand(t, prov, "vc+sd-jwt", did+"#key-1", map[string]interface{}{
		"@context":          []interface{}{contextV2},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            did,
		"validFrom":         "2027-01-01T00:00:00Z",
		"validUntil":        "2026-01-01T00:00:00Z",
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		"cnf":               map[string]interface{}{"jwk": holderJWK},
		"_sd_alg":           "sha-256",
	}) + "~"
	kb, err := josesdjwt.NewKBJWT(context.Background(), holderSigner, &holder.PublicKey, josesdjwt.KBClaims{
		Audience: audVerifier, Nonce: "nonce-1", IssuedAt: time.Now(), SDHash: josesdjwt.SDHash(sdJWT),
	})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := vc.ParseJOSECredential(sdJWT + kb)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	err = cred.Verify(vc.WithResolver(resolver), vc.WithKBJWT(audVerifier, "another-nonce"))
	if !errors.Is(err, vc.ErrKeyBinding) || errors.Is(err, vc.ErrNonConformingDocument) {
		t.Fatalf("err = %v, want the key binding JWT refused before the document is judged", err)
	}
	err = cred.Verify(vc.WithResolver(resolver), vc.WithKBJWT(audVerifier, "nonce-1"))
	if !errors.Is(err, vc.ErrNonConformingDocument) {
		t.Fatalf("with the key binding JWT accepted: err = %v, want ErrNonConformingDocument", err)
	}
}

// VC-JOSE-COSE §5.4 has the verified document be "a well-formed compact
// JSON-LD document". A member written as its full IRI says the same to a
// JSON-LD reader and nothing to one that reads validUntil or credentialStatus
// by name, so without the rule an expired credential verifies.
func TestToken_TheDocumentIsInCompactedForm(t *testing.T) {
	const cred, status = "https://www.w3.org/2018/credentials#", "https://www.w3.org/ns/credentials/status#"
	did, priv, resolver := joseSetup(t)
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	coseKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	coseResolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &coseKey.PublicKey)))
	expired := map[string]interface{}{"@type": "http://www.w3.org/2001/XMLSchema#dateTime", "@value": "2020-01-01T00:00:00Z"}

	routes := map[string]func(doc map[string]interface{}, opts ...vc.CredentialOpt) error{
		"vc+jwt": func(doc map[string]interface{}, opts ...vc.CredentialOpt) error {
			_, err := vc.ParseJOSECredential(signJOSEByHand(t, prov, "vc+jwt", did+"#key-1", doc), append(opts, vc.WithVerifyProof(), vc.WithResolver(resolver))...)
			return err
		},
		"vc+sd-jwt": func(doc map[string]interface{}, opts ...vc.CredentialOpt) error {
			_, err := vc.ParseJOSECredential(signJOSEByHand(t, prov, "vc+sd-jwt", did+"#key-1", doc)+"~", append(opts, vc.WithVerifyProof(), vc.WithResolver(resolver))...)
			return err
		},
		"vc+cose": func(doc map[string]interface{}, opts ...vc.CredentialOpt) error {
			_, err := vc.ParseCOSECredential(signedCOSEPayload(t, did, coseKey, doc), append(opts, vc.WithVerifyProof(), vc.WithResolver(coseResolver))...)
			return err
		},
	}
	for name, verify := range routes {
		t.Run(name, func(t *testing.T) {
			doc := func(with map[string]interface{}) map[string]interface{} {
				d := map[string]interface{}{
					"@context": []interface{}{contextV2}, "type": []interface{}{"VerifiableCredential"}, "issuer": did,
					"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
				}
				for k, v := range with {
					d[k] = v
				}
				return d
			}
			for what, with := range map[string]map[string]interface{}{
				"a list of one subject":  {"credentialSubject": []interface{}{map[string]interface{}{"id": "did:example:subject"}}},
				"a type as a string":     {"type": "VerifiableCredential"},
				"a status and its dates": {"validUntil": "2099-01-01T00:00:00Z", "credentialStatus": map[string]interface{}{"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "1", "statusListCredential": "https://example.org/status/1"}},
				"the issuer's own terms, in a form compaction does not give": {
					"@context": []interface{}{contextV2, map[string]interface{}{
						"fullName": "https://schema.org/name", "born": map[string]interface{}{"@id": "https://schema.org/birthDate", "@type": "http://www.w3.org/2001/XMLSchema#date"},
					}},
					"credentialSubject": map[string]interface{}{"id": "did:example:subject", "fullName": "Jane",
						"born": map[string]interface{}{"@type": "http://www.w3.org/2001/XMLSchema#date", "@value": "2000-01-01"}},
				},
				// name is schema.org's, and the issuer may name its IRI in a language.
				"the name in a second language under the issuer's own term": {
					"@context": []interface{}{contextV2, map[string]interface{}{"name_vi": map[string]interface{}{"@id": "https://schema.org/name", "@language": "vi"}}},
					"name":     "A degree", "name_vi": "Bằng cử nhân",
				},
			} {
				if err := verify(doc(with)); err != nil {
					t.Errorf("%s was refused: %v", what, err)
				}
			}
			for member, with := range map[string]map[string]interface{}{
				"validUntil":                     {cred + "validUntil": expired},
				"credentialStatus":               {cred + "credentialStatus": map[string]interface{}{"type": "BitstringStatusListEntry", status + "statusListIndex": "1"}},
				"credentialStatus.statusPurpose": {"credentialStatus": map[string]interface{}{"type": "BitstringStatusListEntry", status + "statusPurpose": "revocation", "statusListIndex": "1", "statusListCredential": "https://example.org/status/1"}},
				"credentialSubject":              {cred + "credentialSubject": map[string]interface{}{"id": "did:example:another"}},
				// Under @nest a member is one level below where a reader looks.
				"credentialStatus.statusMessage": {"credentialStatus": map[string]interface{}{"type": "BitstringStatusListEntry", "statusPurpose": "message", "statusListIndex": "1", "statusListCredential": "https://example.org/status/1",
					"statusSize": float64(1), "@nest": map[string]interface{}{"statusMessage": []interface{}{map[string]interface{}{"status": "0x0", "message": "ok"}}}}},
				"credentialSchema.digestSRI": {"credentialSchema": map[string]interface{}{"id": "https://example.org/schema", "type": "JsonSchema", "@nest": map[string]interface{}{"digestSRI": "sha384-x"}}},
				"renderMethod.name":          {"renderMethod": map[string]interface{}{"type": "https://example.org/Render", "@nest": map[string]interface{}{"name": "portrait"}}},
				"relatedResource":            {"@nest": map[string]interface{}{"relatedResource": map[string]interface{}{"id": "https://example.org/r", "digestSRI": "sha384-x"}}},
			} {
				d := doc(with)
				err := verify(d)
				if !errors.Is(err, vc.ErrNonConformingDocument) || !errors.Is(err, vc.ErrNotCompactedForm) || !strings.Contains(err.Error(), member) {
					t.Errorf("%s under another name: err = %v, want ErrNonConformingDocument and ErrNotCompactedForm naming it", member, err)
				}
				if err := verify(d, vc.WithLegacyDocuments()); err != nil {
					t.Errorf("%s under another name, with WithLegacyDocuments: %v", member, err)
				}
			}
		})
	}
}

// The year error is the last word on a document, so one that also leaves a
// term undefined is refused for the term.
func TestToken_AnUnsupportedYearHidesNoOtherFault(t *testing.T) {
	const did = "did:example:year-last"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resolver := vc.WithResolver(vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey))))
	doc := map[string]interface{}{
		"@context": []interface{}{contextV2}, "type": []interface{}{"VerifiableCredential"}, "issuer": did,
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"}, "validUntil": "10000-01-01T00:00:00Z",
	}
	verify := func() error {
		_, err := vc.ParseCOSECredential(signedCOSEPayload(t, did, key, doc), vc.WithVerifyProof(), resolver)
		return err
	}
	if err := verify(); !errors.Is(err, vc.ErrUnsupportedYear) || errors.Is(err, vc.ErrNonConformingDocument) {
		t.Fatalf("err = %v, want ErrUnsupportedYear alone", err)
	}
	doc["favouriteColour"] = "blue"
	if err := verify(); !errors.Is(err, vc.ErrNonConformingDocument) || errors.Is(err, vc.ErrUnsupportedYear) {
		t.Fatalf("err = %v, want ErrNonConformingDocument alone", err)
	}
}

// The contents a caller passes hold Go values. What is judged is the JSON they
// are written as, on every format.
func TestBuild_JudgesTheJSONTheContentsAreWrittenAs(t *testing.T) {
	did, _, resolver := joseSetup(t)
	signed := []vc.CredentialOpt{vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver)}
	methods := map[string]interface{}{"renderMethod": []map[string]interface{}{{"type": "TemplateRenderMethod"}}}
	v2 := joseContents(did)
	v2.Subject[0].CustomFields = methods
	v1 := joseContents(did)
	v1.Context = []interface{}{"https://www.w3.org/2018/credentials/v1"}
	v1.Types = []string{"VerifiableCredential"}
	v1.Subject[0].CustomFields = map[string]interface{}{"degrees": []map[string]string{{"name": "Bachelor"}}}
	type didString string
	v1.Subject = append(v1.Subject, vc.Subject{CustomFields: map[string]interface{}{"id": didString("did:example:another")}})
	for name, build := range map[string]func() error{
		"Data Integrity": func() error { _, err := vc.NewJSONCredential(v2); return err },
		"vc+jwt":         func() error { _, err := vc.NewJOSECredential(v2, signed...); return err },
		"vc+cose":        func() error { _, err := vc.NewCOSECredential(v2, signed...); return err },
		"VC 1.1 JWT":     func() error { _, err := vc.NewJWTCredential(v1, signed...); return err },
	} {
		if err := build(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A build of a JSON credential processes no JSON-LD, so it reads no context:
// what only JSON-LD shows is refused when the credential is signed.
func TestNewJSONCredential_LeavesJSONLDToSigning(t *testing.T) {
	did, priv, resolver := customProofDIDs(t)
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	const undefinedTerms = "https://www.w3.org/ns/credentials/undefined-terms/v2"
	for name, tc := range map[string]struct {
		contexts []interface{}
		want     error
	}{
		"an undefined term":           {[]interface{}{contextV2}, vc.ErrNonConformingDocument},
		"undefined-terms/v2 not last": {[]interface{}{contextV2, undefinedTerms, map[string]interface{}{"other": "https://example.org/#other"}}, vc.ErrNonConformingDocument},
		"a context with no loader":    {[]interface{}{contextV2, undefinedTerms, "https://contexts.invalid/v1"}, processor.ErrNoContextLoader},
	} {
		t.Run(name, func(t *testing.T) {
			contents := joseContents(did)
			contents.Context, contents.Types = tc.contexts, []string{"VerifiableCredential"}
			contents.Subject[0].CustomFields = map[string]interface{}{"favouriteColour": "blue"}
			cred, err := vc.NewJSONCredential(contents)
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			if err := cred.AddProofByProvider(prov, vc.WithResolver(resolver)); !errors.Is(err, tc.want) {
				t.Fatalf("sign: err = %v, want %v", err, tc.want)
			}
		})
	}
}

// Whoever signs owes every term a definition and the compacted form, on every
// route: an external signer too, whose proof nobody has checked when it is
// attached.
func TestSigning_RefusesAnUndefinedTermAndAnIRI(t *testing.T) {
	did, priv, resolver := customProofDIDs(t)
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := vc.ParseJSONCredential(dataModelDoc(t, did, []string{contextV2}, nil))
	if err != nil {
		t.Fatal(err)
	}
	proof := externalProofFor(t, plain, priv, did+"#key-1")
	for name, tc := range map[string]struct {
		with map[string]interface{}
		want error
	}{
		"undefined at the root":    {map[string]interface{}{"favouriteColour": "blue"}, vc.ErrNonConformingDocument},
		"undefined in the subject": {map[string]interface{}{"credentialSubject": map[string]interface{}{"id": "did:example:subject", "favouriteColour": "blue"}}, vc.ErrNonConformingDocument},
		"an undefined type":        {map[string]interface{}{"type": []interface{}{"VerifiableCredential", "Undefined"}}, vc.ErrNonConformingDocument},
		"validUntil as an IRI": {map[string]interface{}{"https://www.w3.org/2018/credentials#validUntil": map[string]interface{}{
			"@type": "http://www.w3.org/2001/XMLSchema#dateTime", "@value": "2020-01-01T00:00:00Z"}}, vc.ErrNotCompactedForm},
	} {
		t.Run(name, func(t *testing.T) {
			raw := dataModelDoc(t, did, []string{contextV2}, tc.with)
			cred, err := vc.ParseJSONCredential(raw)
			if err != nil {
				t.Fatal(err)
			}
			sd, err := vc.ParseECDSASDCredential(raw)
			if err != nil {
				t.Fatal(err)
			}
			for route, err := range map[string]error{
				"AddProofByProvider": cred.AddProofByProvider(prov, vc.WithResolver(resolver)),
				"AddCustomProof":     cred.AddCustomProof(proof),
				"ecdsa-sd-2023":      sd.AddProofByProvider(prov, []string{"/issuer"}, vc.WithResolver(resolver)),
			} {
				if !errors.Is(err, tc.want) {
					t.Errorf("%s: err = %v, want %v", route, err, tc.want)
				}
			}
			if cred.ExtractField("proof") != nil {
				t.Error("refused, but a proof was attached")
			}
		})
	}
}

// A derivation leaves out what the holder does not reveal. One that leaves out
// a member the data model requires is refused there, not at the verifier.
func TestDerive_KeepsWhatTheDataModelRequires(t *testing.T) {
	const did = "did:example:derive-conformance"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resolver := vc.WithResolver(vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey))))
	provider, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	base := func(t *testing.T, doc map[string]interface{}) *vc.ECDSASDCredential {
		t.Helper()
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		cred, err := vc.ParseECDSASDCredential(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := cred.AddProofByProvider(provider, []string{"/issuer"}, resolver); err != nil {
			t.Fatal(err)
		}
		return cred
	}
	v11 := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"}, "type": []interface{}{"VerifiableCredential"}, "issuer": did,
		"issuanceDate": "2026-01-01T00:00:00Z", "credentialSubject": map[string]interface{}{"id": "did:example:subject"},
	}
	v20 := map[string]interface{}{
		"@context": []interface{}{contextV2}, "type": []interface{}{"VerifiableCredential"}, "issuer": did,
		"validFrom": "2026-01-01T00:00:00Z", "credentialSubject": map[string]interface{}{"id": "did:example:subject", "name": "a name"},
	}
	for name, tc := range map[string]struct {
		doc     map[string]interface{}
		short   []string
		missing string
		enough  []string
	}{
		"1.1": {v11, []string{"/credentialSubject"}, "issuanceDate", []string{"/credentialSubject", "/issuanceDate"}},
		"2.0": {v20, []string{"/validFrom"}, "credentialSubject", []string{"/credentialSubject/name"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := base(t, tc.doc).Derive(tc.short)
			if !errors.Is(err, vc.ErrNonConformingDocument) || !strings.Contains(err.Error(), tc.missing) {
				t.Fatalf("err = %v, want ErrNonConformingDocument naming %s", err, tc.missing)
			}
			derived, err := base(t, tc.doc).Derive(tc.enough)
			if err != nil {
				t.Fatal(err)
			}
			if err := derived.Verify(resolver); err != nil {
				t.Fatalf("Verify refused what Derive returned: %v", err)
			}
		})
	}

	// A year the SDK does not read says nothing against the base, so what the
	// derivation leaves out is still refused.
	v20["validUntil"] = "10000-01-01T00:00:00Z"
	far := jsonmap.JSONMap(v20)
	if err := far.AddECDSASDBaseProof(provider, did+"#key-1", "assertionMethod", []string{"/issuer"}); err != nil {
		t.Fatal(err)
	}
	farRaw, err := json.Marshal(v20)
	if err != nil {
		t.Fatal(err)
	}
	farCred, err := vc.ParseECDSASDCredential(farRaw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := farCred.Derive([]string{"/validUntil"}); !errors.Is(err, vc.ErrNonConformingDocument) || !strings.Contains(err.Error(), "credentialSubject") {
		t.Fatalf("year 10000: err = %v, want ErrNonConformingDocument naming credentialSubject", err)
	}

	// Earlier versions signed a 1.1 credential without its issuanceDate. Its
	// holder still derives from it, for verifiers that accept it.
	old := map[string]interface{}{}
	for k, v := range v11 {
		old[k] = v
	}
	delete(old, "issuanceDate")
	m := jsonmap.JSONMap(old)
	if err := m.AddECDSASDBaseProof(provider, did+"#key-1", "assertionMethod", []string{"/issuer"}); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := vc.ParseECDSASDCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	derived, err := cred.Derive([]string{"/credentialSubject"})
	if err != nil {
		t.Fatalf("an old credential no longer derives: %v", err)
	}
	if err := derived.Verify(resolver, vc.WithLegacyDocuments()); err != nil {
		t.Fatal(err)
	}
}
