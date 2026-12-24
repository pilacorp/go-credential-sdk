package jsonmap

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

type testSigner struct {
	sig []byte
}

func (s *testSigner) Sign(hashPayload []byte) ([]byte, error) {
	if len(hashPayload) != 32 {
		return nil, fmt.Errorf("hash payload must be 32 bytes, got %d", len(hashPayload))
	}
	return s.sig, nil
}

// testCredential returns a minimal but real JSON-LD credential. The @context is
// required: the signing path canonicalizes the proof config against it.
func testCredential() JSONMap {
	return JSONMap{
		"@context": []interface{}{
			"https://www.w3.org/2018/credentials/v1",
			map[string]interface{}{
				"age":  "https://schema.org/age",
				"name": "https://schema.org/name",
			},
		},
		"id":           "urn:uuid:0f7c2d1e-3b4a-4c5d-8e9f-0a1b2c3d4e5f",
		"type":         []interface{}{"VerifiableCredential"},
		"issuer":       "did:example:issuer",
		"issuanceDate": "2024-01-01T00:00:00Z",
		"credentialSubject": map[string]interface{}{
			"id":   "did:example:subject",
			"name": "Alice",
			"age":  30,
		},
	}
}

func proofObject(t *testing.T, m JSONMap) map[string]interface{} {
	t.Helper()
	obj, ok := m["proof"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected proof to be a map, got %T", m["proof"])
	}
	return obj
}

func TestJSONMap_AddECDSAProof_Accepts64ByteSignature(t *testing.T) {
	m := testCredential()

	sig64 := make([]byte, 64)
	for i := range sig64 {
		sig64[i] = 0xAB
	}

	if err := (&m).AddECDSAProof(&testSigner{sig: sig64}, "did:example:issuer#key-1", "assertionMethod"); err != nil {
		t.Fatalf("AddECDSAProof error: %v", err)
	}

	pv, _ := proofObject(t, m)["proofValue"].(string)
	raw, err := verificationmethod.DecodeMultibase(pv, ecdsaRDFCMaxSignature)
	if err != nil {
		t.Fatalf("proofValue is not multibase base58btc: %v", err)
	}
	if len(raw) != 64 {
		t.Fatalf("decoded proofValue length = %d, want 64", len(raw))
	}
}

// A 65-byte r||s||v signature is what the secp256k1 DefaultProvider produces;
// ecdsa-rdfc-2019 is P-256 only (64 bytes), so it must be rejected as a
// mis-routed signer rather than trimmed and stored.
func TestJSONMap_AddECDSAProof_Rejects65ByteSignature(t *testing.T) {
	m := testCredential()

	sig65 := make([]byte, 65)
	for i := range sig65 {
		sig65[i] = 0xCD
	}

	err := (&m).AddECDSAProof(&testSigner{sig: sig65}, "did:example:issuer#key-1", "assertionMethod")
	if err == nil {
		t.Fatal("expected AddECDSAProof to reject a 65-byte signature")
	}
	if !strings.Contains(err.Error(), "64-byte") {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, has := m["proof"]; has {
		t.Fatal("no proof must be appended on rejection")
	}
}

// A non-secp256k1-shaped signature (e.g. an RSA signer mis-routed to a
// secp256k1 VM) must be rejected at signing time, not stored silently.
func TestJSONMap_AddECDSAProof_RejectsNonECDSASignature(t *testing.T) {
	m := testCredential()

	err := (&m).AddECDSAProof(&testSigner{sig: make([]byte, 256)}, "did:example:issuer#key-1", "assertionMethod")
	if err == nil {
		t.Fatalf("expected error for non-64/65-byte signature")
	}
}

// ===== ecdsa-rdfc-2019, Data Integrity ECDSA Cryptosuites v1.0 section 3.2 =====

const testPrivHex = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"

// testKeyPair returns a P-256 signer: ecdsa-rdfc-2019 is defined for P-256
// only, and AddECDSAProof rejects the 65-byte secp256k1 signature shape.
func testKeyPair(t *testing.T) (signer.SignerProvider, *ecdsa.PublicKey) {
	t.Helper()
	sp, err := signer.NewP256ProviderFromHex(testPrivHex)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	return sp, sp.Public()
}

func TestJSONMap_AddECDSAProof_RoundTripsThroughSpecConformantBranch(t *testing.T) {
	sp, pub := testKeyPair(t)
	m := testCredential()

	if err := (&m).AddECDSAProof(sp, "did:example:issuer#key-1", "assertionMethod"); err != nil {
		t.Fatalf("AddECDSAProof error: %v", err)
	}

	proof, err := ParseRawToProof(m.getFirstProof())
	if err != nil {
		t.Fatalf("parse proof: %v", err)
	}
	if !strings.HasPrefix(proof.ProofValue, MultibaseBase58BTCPrefix) {
		t.Fatalf("proofValue is not multibase base58btc: %s", proof.ProofValue)
	}

	ok, err := m.verifyECDSA(pub, &proof, new(digestCache))
	if err != nil {
		t.Fatalf("verifyECDSA error: %v", err)
	}
	if !ok {
		t.Fatalf("freshly signed proof failed to verify")
	}
}

// Proof options are now inside the signature, so editing one invalidates it.
func TestJSONMap_VerifyECDSA_RejectsTamperedProofOptions(t *testing.T) {
	sp, pub := testKeyPair(t)

	for _, field := range []string{"created", "proofPurpose", "verificationMethod", "cryptosuite", "type"} {
		t.Run(field, func(t *testing.T) {
			m := testCredential()
			if err := (&m).AddECDSAProof(sp, "did:example:issuer#key-1", "assertionMethod"); err != nil {
				t.Fatalf("AddECDSAProof error: %v", err)
			}

			proof, err := ParseRawToProof(m.getFirstProof())
			if err != nil {
				t.Fatalf("parse proof: %v", err)
			}
			switch field {
			case "created":
				proof.Created = "2000-01-01T00:00:00Z"
			case "proofPurpose":
				proof.ProofPurpose = "authentication"
			case "verificationMethod":
				proof.VerificationMethod = "did:example:issuer#key-2"
			case "cryptosuite":
				proof.Cryptosuite = "ecdsa-jcs-2019"
			case "type":
				proof.Type = "SomeOtherProof"
			}

			ok, err := m.verifyECDSA(pub, &proof, new(digestCache))
			if err == nil && ok {
				t.Fatalf("tampered %s verified successfully", field)
			}
		})
	}
}

// Editing the credential body must still invalidate the signature.
func TestJSONMap_VerifyECDSA_RejectsTamperedBody(t *testing.T) {
	sp, pub := testKeyPair(t)
	m := testCredential()

	if err := (&m).AddECDSAProof(sp, "did:example:issuer#key-1", "assertionMethod"); err != nil {
		t.Fatalf("AddECDSAProof error: %v", err)
	}
	proof, err := ParseRawToProof(m.getFirstProof())
	if err != nil {
		t.Fatalf("parse proof: %v", err)
	}
	m["credentialSubject"].(map[string]interface{})["name"] = "Mallory"

	ok, err := m.verifyECDSA(pub, &proof, new(digestCache))
	if err == nil && ok {
		t.Fatalf("tampered body verified successfully")
	}
}

// The signature now commits to the JSON type of numeric claims: 30 and "30" no
// longer hash to the same bytes.
func nativeBodyHash(t *testing.T, m JSONMap) []byte {
	t.Helper()
	body, err := m.bodyWithoutProof()
	if err != nil {
		t.Fatalf("bodyWithoutProof: %v", err)
	}
	canonical, err := processor.Canonicalize(body)
	if err != nil {
		t.Fatalf("canonicalizeNative: %v", err)
	}
	h := sha256.Sum256(canonical)
	return h[:]
}

func TestJSONMap_Canonicalize_CommitsToNumericType(t *testing.T) {
	numeric := testCredential()
	stringy := testCredential()
	stringy["credentialSubject"].(map[string]interface{})["age"] = "30"

	numericHash := nativeBodyHash(t, numeric)
	stringHash := nativeBodyHash(t, stringy)
	if hex.EncodeToString(numericHash) == hex.EncodeToString(stringHash) {
		t.Fatalf(`"age": 30 and "age": "30" produced the same digest`)
	}

	// The legacy path coerces both to xsd:string and cannot tell them apart.
	legacyNumeric, err := numeric.LegacyHexCanonicalize()
	if err != nil {
		t.Fatalf("Canonicalize(numeric): %v", err)
	}
	legacyString, err := stringy.LegacyHexCanonicalize()
	if err != nil {
		t.Fatalf("Canonicalize(string): %v", err)
	}
	if hex.EncodeToString(legacyNumeric) != hex.EncodeToString(legacyString) {
		t.Fatalf("legacy Canonicalize unexpectedly distinguishes 30 from \"30\"; this test documents the behaviour the new path fixes")
	}
}

// Oracle: hand-written canonical N-Quads must be exactly what the signer hashes.
func TestJSONMap_Canonicalize_MatchesExpectedNQuads(t *testing.T) {
	const wantNQuads = `<did:example:subject> <https://schema.org/age> "30"^^<http://www.w3.org/2001/XMLSchema#integer> .
<did:example:subject> <https://schema.org/name> "Alice" .
<urn:uuid:0f7c2d1e-3b4a-4c5d-8e9f-0a1b2c3d4e5f> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://www.w3.org/2018/credentials#VerifiableCredential> .
<urn:uuid:0f7c2d1e-3b4a-4c5d-8e9f-0a1b2c3d4e5f> <https://www.w3.org/2018/credentials#credentialSubject> <did:example:subject> .
<urn:uuid:0f7c2d1e-3b4a-4c5d-8e9f-0a1b2c3d4e5f> <https://www.w3.org/2018/credentials#issuanceDate> "2024-01-01T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .
<urn:uuid:0f7c2d1e-3b4a-4c5d-8e9f-0a1b2c3d4e5f> <https://www.w3.org/2018/credentials#issuer> <did:example:issuer> .
`

	m := testCredential()
	body, err := m.bodyWithoutProof()
	if err != nil {
		t.Fatalf("bodyWithoutProof: %v", err)
	}
	got, err := processor.Canonicalize(body)
	if err != nil {
		t.Fatalf("canonicalizeNative: %v", err)
	}
	if string(got) != wantNQuads {
		t.Fatalf("canonical N-Quads mismatch\n got:\n%s\nwant:\n%s", got, wantNQuads)
	}
}

// Oracle: hashData is proofConfigHash || transformedDocumentHash, each SHA-256
// of independently reconstructed canonical N-Quads.
func TestJSONMap_ECDSAHashData_MatchesExpectedConcatenation(t *testing.T) {
	const wantProofConfigNQuads = `_:c14n0 <http://purl.org/dc/terms/created> "2024-01-01T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .
_:c14n0 <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://w3id.org/security#DataIntegrityProof> .
_:c14n0 <https://w3id.org/security#cryptosuite> "ecdsa-rdfc-2019"^^<https://w3id.org/security#cryptosuiteString> .
_:c14n0 <https://w3id.org/security#proofPurpose> <https://w3id.org/security#assertionMethod> .
_:c14n0 <https://w3id.org/security#verificationMethod> <did:example:issuer#key-1> .
`

	m := testCredential()
	m.ensureDataIntegrityContext()

	proof := &dto.Proof{
		Type:               DataIntegrityProof,
		Cryptosuite:        ECDSARDFC2019,
		Created:            "2024-01-01T00:00:00Z",
		VerificationMethod: "did:example:issuer#key-1",
		ProofPurpose:       "assertionMethod",
	}

	hashData, err := m.ecdsaHashData(proof, new(digestCache))
	if err != nil {
		t.Fatalf("ecdsaHashData: %v", err)
	}
	if len(hashData) != 64 {
		t.Fatalf("hashData length = %d, want 64", len(hashData))
	}

	docHash := nativeBodyHash(t, m)
	if hex.EncodeToString(hashData[32:]) != hex.EncodeToString(docHash) {
		t.Fatalf("hashData[32:] is not transformedDocumentHash")
	}

	// A missing statement here is a proof option that fell outside the signature.
	cfg, err := m.ecdsaProofConfig(proof)
	if err != nil {
		t.Fatalf("ecdsaProofConfig: %v", err)
	}
	nq, _, err := processor.CanonicalizeWithIdMap(cfg)
	if err != nil {
		t.Fatalf("canonicalize proof config: %v", err)
	}
	if joined := strings.Join(nq, ""); joined != wantProofConfigNQuads {
		t.Fatalf("proof config N-Quads mismatch\n got:\n%s\nwant:\n%s", joined, wantProofConfigNQuads)
	}

	cfgHash := sha256.Sum256([]byte(wantProofConfigNQuads))
	if hex.EncodeToString(hashData[:32]) != hex.EncodeToString(cfgHash[:]) {
		t.Fatalf("hashData[:32] is not proofConfigHash")
	}
}

// A "z" proofValue that carries no usable signature must error, not fall
// through to the legacy branch.
func TestJSONMap_VerifyECDSA_RejectsMalformedMultibaseProofValue(t *testing.T) {
	_, pub := testKeyPair(t)

	cases := map[string]string{
		// 0, O, I and l are not in the base58 alphabet.
		"undecodable": "z0OIl",
		// Decodes cleanly, but is not a 64-byte P-256 signature.
		"wrong length": verificationmethod.EncodeMultibaseKey(make([]byte, 32)),
	}

	for name, proofValue := range cases {
		t.Run(name, func(t *testing.T) {
			m := testCredential()
			proof := &dto.Proof{
				Type:               DataIntegrityProof,
				Cryptosuite:        ECDSARDFC2019,
				Created:            "2024-01-01T00:00:00Z",
				VerificationMethod: "did:example:issuer#key-1",
				ProofPurpose:       "assertionMethod",
				ProofValue:         proofValue,
			}

			if _, err := m.verifyECDSA(pub, proof, new(digestCache)); err == nil {
				t.Fatalf("expected an error for proofValue %q", proofValue)
			}
		})
	}
}

// ===== proof configuration (section 3.2.5) =====

const proofConfigTestContext = "https://www.w3.org/ns/credentials/v2"

func testProof() *dto.Proof {
	return &dto.Proof{
		Type:               DataIntegrityProof,
		Created:            "2024-01-01T00:00:00Z",
		VerificationMethod: "did:example:issuer#key-1",
		ProofPurpose:       "assertionMethod",
		Cryptosuite:        ECDSARDFC2019,
	}
}

// TestECDSAProofConfig_ContainsExactlyTheSignedOptions pins the option set that
// ends up in the signature. Adding or removing a key here changes hashData, so
// this test failing means every previously issued credential stops verifying —
// update it only alongside a deliberate spec change.
func TestJSONMap_ECDSAProofConfig_ContainsExactlyTheSignedOptions(t *testing.T) {
	m := JSONMap{"@context": proofConfigTestContext}

	cfg, err := m.ecdsaProofConfig(testProof())
	if err != nil {
		t.Fatalf("ecdsaProofConfig: %v", err)
	}

	gotKeys := make([]string, 0, len(cfg))
	for k := range cfg {
		gotKeys = append(gotKeys, k)
	}
	sort.Strings(gotKeys)

	wantKeys := []string{"@context", "created", "cryptosuite", "proofPurpose", "type", "verificationMethod"}
	if !reflect.DeepEqual(gotKeys, wantKeys) {
		t.Errorf("keys = %v, want %v", gotKeys, wantKeys)
	}

	want := map[string]interface{}{
		"type":               DataIntegrityProof,
		"created":            "2024-01-01T00:00:00Z",
		"verificationMethod": "did:example:issuer#key-1",
		"proofPurpose":       "assertionMethod",
		"cryptosuite":        ECDSARDFC2019,
		"@context":           proofConfigTestContext,
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("cfg = %#v, want %#v", cfg, want)
	}
}

// TestECDSAProofConfig_ExcludesProofValue guards section 3.2.5: the signature
// cannot cover itself, so proofValue must never reach the proof config —
// and nothing else is dropped, or a proof issued elsewhere hashes differently
// here than it did at its signer.
func TestJSONMap_ECDSAProofConfig_ExcludesProofValueOnly(t *testing.T) {
	m := JSONMap{"@context": proofConfigTestContext}

	proof := testProof()
	proof.ProofValue = "zSignatureThatMustNotBeHashed"
	proof.JWS = "header..signature"

	cfg, err := m.ecdsaProofConfig(proof)
	if err != nil {
		t.Fatalf("ecdsaProofConfig: %v", err)
	}

	if _, present := cfg["proofValue"]; present {
		t.Errorf("proofValue must not appear in the proof config: %#v", cfg)
	}
	if cfg["jws"] != "header..signature" {
		t.Errorf("jws = %v, want it kept: only proofValue is removed", cfg["jws"])
	}
}

// TestECDSAProofConfig_RequiresContext covers the guard that keeps a document
// without @context from hashing to sha256("") — the proof options only expand
// into N-Quads when a context defines their terms.
func TestJSONMap_ECDSAProofConfig_RequiresContext(t *testing.T) {
	tests := []struct {
		name string
		doc  JSONMap
	}{
		{"key absent", JSONMap{}},
		{"explicit nil", JSONMap{"@context": nil}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.doc.ecdsaProofConfig(testProof()); err == nil {
				t.Fatal("expected an error for a document without @context, got nil")
			}
		})
	}
}

func TestJSONMap_ECDSAProofConfig_RejectsNilProof(t *testing.T) {
	m := JSONMap{"@context": proofConfigTestContext}

	if _, err := m.ecdsaProofConfig(nil); err == nil {
		t.Fatal("expected an error for a nil proof, got nil")
	}
}

// TestECDSAProofConfig_DoesNotAliasTheDocument pins the reason for the ToMap
// round trip: the config is handed to json-gold, and a write through the shared
// @context would corrupt the credential that is about to be signed.
func TestJSONMap_ECDSAProofConfig_DoesNotAliasTheDocument(t *testing.T) {
	const original = proofConfigTestContext
	m := JSONMap{"@context": []interface{}{original}}

	cfg, err := m.ecdsaProofConfig(testProof())
	if err != nil {
		t.Fatalf("ecdsaProofConfig: %v", err)
	}

	cfg["@context"].([]interface{})[0] = "https://attacker.example/context"

	if got := m["@context"].([]interface{})[0]; got != original {
		t.Errorf("writing to the config changed the document's @context: got %q, want %q", got, original)
	}
}

// TestECDSAProofConfig_NormalizesContextTypes covers the other half of the round
// trip: json-gold only understands the types encoding/json produces, and rejects
// a []string @context with "invalid local context".
func TestJSONMap_ECDSAProofConfig_NormalizesContextTypes(t *testing.T) {
	m := JSONMap{"@context": []string{proofConfigTestContext}}

	cfg, err := m.ecdsaProofConfig(testProof())
	if err != nil {
		t.Fatalf("ecdsaProofConfig: %v", err)
	}

	got, ok := cfg["@context"].([]interface{})
	if !ok {
		t.Fatalf("@context = %T, want []interface{}", cfg["@context"])
	}
	if len(got) != 1 || got[0] != proofConfigTestContext {
		t.Errorf("@context = %#v, want [%q]", got, proofConfigTestContext)
	}
}

// TestJSONMap_ECDSAProofConfig_IsProofMinusProofValue pins Data Integrity § 4.4:
// the configuration is a copy of the whole proof object with proofValue
// removed. Both cryptosuites read it from ecdsaProofConfig, so this is also
// the shared-option-set guarantee for ecdsa-sd-2023.
func TestJSONMap_ECDSAProofConfig_IsProofMinusProofValue(t *testing.T) {
	m := JSONMap{"@context": proofConfigTestContext}
	proof := testProof()
	proof.ProofValue = "zSHOULD-BE-REMOVED"

	cfg, err := m.ecdsaProofConfig(proof)
	if err != nil {
		t.Fatalf("ecdsaProofConfig: %v", err)
	}
	delete(cfg, "@context") // the SD path attaches the context further down

	want := proof.ToMap()
	delete(want, "proofValue")
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("proof config = %#v, want the proof minus proofValue %#v", cfg, want)
	}
}

// Every § 2.1 property and every extra property the signer put on the proof
// is part of the configuration. A whitelist here would silently un-sign them
// and break proofs issued by other implementations.
func TestJSONMap_ECDSAProofConfig_KeepsEveryProofProperty(t *testing.T) {
	m := JSONMap{"@context": proofConfigTestContext}
	proof := testProof()
	proof.Id = "urn:uuid:proof-1"
	proof.Expires = "2030-01-01T00:00:00Z"
	proof.Nonce = "n-1"
	proof.PreviousProof = dto.StringOrStrings{"urn:uuid:proof-0"}
	proof.Challenge = "c-1"
	proof.Domain = dto.StringOrStrings{"d.example"}
	proof.ProofValue = "zSHOULD-BE-REMOVED"
	proof.Extra = map[string]interface{}{"customTerm": "custom-value"}

	cfg, err := m.ecdsaProofConfig(proof)
	if err != nil {
		t.Fatalf("ecdsaProofConfig: %v", err)
	}

	gotKeys := make([]string, 0, len(cfg))
	for k := range cfg {
		gotKeys = append(gotKeys, k)
	}
	sort.Strings(gotKeys)
	wantKeys := []string{"@context", "challenge", "created", "cryptosuite", "customTerm", "domain", "expires", "id", "nonce", "previousProof", "proofPurpose", "type", "verificationMethod"}
	if !reflect.DeepEqual(gotKeys, wantKeys) {
		t.Errorf("keys = %v, want %v", gotKeys, wantKeys)
	}
}

// ===== @context preparation =====

const (
	testContextV1 = "https://www.w3.org/2018/credentials/v1"
	testContextV2 = "https://www.w3.org/ns/credentials/v2"
)

// TestEnsureDataIntegrityContext covers every shape of @context the signing
// path can encounter. The Data Integrity terms must end up defined exactly
// once: the proof config is canonicalized against this @context, so a missing
// term drops the proof options from the hash and a duplicate changes nothing
// but bloats the credential.
func TestJSONMap_EnsureDataIntegrityContext(t *testing.T) {
	tests := []struct {
		name    string
		context interface{} // nil means the key is absent entirely
		setKey  bool
		want    interface{}
	}{
		{
			name:   "absent key gets the data integrity context",
			setKey: false,
			want:   []interface{}{dataIntegrityV2Context},
		},
		{
			name:    "explicit nil is treated as absent",
			context: nil,
			setKey:  true,
			want:    []interface{}{dataIntegrityV2Context},
		},
		{
			name:    "string credentials v2 already covers it",
			context: testContextV2,
			setKey:  true,
			want:    testContextV2,
		},
		{
			name:    "string data integrity context already covers it",
			context: dataIntegrityV2Context,
			setKey:  true,
			want:    dataIntegrityV2Context,
		},
		{
			name:    "uncovered string is promoted to a slice",
			context: testContextV1,
			setKey:  true,
			want:    []interface{}{testContextV1, dataIntegrityV2Context},
		},
		{
			name:    "slice containing credentials v2 is left alone",
			context: []interface{}{testContextV2},
			setKey:  true,
			want:    []interface{}{testContextV2},
		},
		{
			name:    "slice containing the data integrity context is left alone",
			context: []interface{}{testContextV1, dataIntegrityV2Context},
			setKey:  true,
			want:    []interface{}{testContextV1, dataIntegrityV2Context},
		},
		{
			name:    "uncovered slice gets the context appended last",
			context: []interface{}{testContextV1},
			setKey:  true,
			want:    []interface{}{testContextV1, dataIntegrityV2Context},
		},
		{
			name:    "empty slice gets the context",
			context: []interface{}{},
			setKey:  true,
			want:    []interface{}{dataIntegrityV2Context},
		},
		{
			name:    "inline context object is preserved and the context appended",
			context: []interface{}{testContextV1, map[string]interface{}{"foo": "https://example.com/foo"}},
			setKey:  true,
			want: []interface{}{
				testContextV1,
				map[string]interface{}{"foo": "https://example.com/foo"},
				dataIntegrityV2Context,
			},
		},
		{
			name:    "non-string entries do not satisfy the coverage check",
			context: []interface{}{float64(42)},
			setKey:  true,
			want:    []interface{}{float64(42), dataIntegrityV2Context},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := JSONMap{}
			if tc.setKey {
				m["@context"] = tc.context
			}

			m.ensureDataIntegrityContext()

			if got := m["@context"]; !reflect.DeepEqual(got, tc.want) {
				t.Errorf("@context = %#v, want %#v", got, tc.want)
			}
		})
	}
}

// TestEnsureDataIntegrityContext_Idempotent guards the signing path: a
// credential can be re-signed (or carry a second proof), and each pass must not
// append another copy of the context.
func TestJSONMap_EnsureDataIntegrityContext_Idempotent(t *testing.T) {
	for _, start := range []interface{}{
		nil,
		testContextV1,
		testContextV2,
		[]interface{}{testContextV1},
		[]interface{}{testContextV2},
	} {
		m := JSONMap{"@context": start}

		m.ensureDataIntegrityContext()
		afterFirst := m["@context"]

		m.ensureDataIntegrityContext()
		afterSecond := m["@context"]

		if !reflect.DeepEqual(afterFirst, afterSecond) {
			t.Errorf("start %#v: second call changed @context: %#v -> %#v", start, afterFirst, afterSecond)
		}
	}
}

// TestEnsureDataIntegrityContext_DoesNotWriteThroughSharedBacking pins the
// reason the slice branch copies before appending: appending straight onto the
// caller's slice would write into spare capacity it still shares with another
// slice, corrupting a document the caller never handed over.
func TestJSONMap_EnsureDataIntegrityContext_DoesNotWriteThroughSharedBacking(t *testing.T) {
	const sentinel = "https://example.com/untouched"

	shared := []interface{}{testContextV1, sentinel}
	m := JSONMap{"@context": shared[:1]} // len 1, cap 2 — spare slot holds sentinel

	m.ensureDataIntegrityContext()

	if shared[1] != sentinel {
		t.Errorf("spare capacity was overwritten: shared[1] = %#v, want %q", shared[1], sentinel)
	}
	want := []interface{}{testContextV1, dataIntegrityV2Context}
	if got := m["@context"]; !reflect.DeepEqual(got, want) {
		t.Errorf("@context = %#v, want %#v", got, want)
	}
}

// TestJSONMap_EnsureDataIntegrityContext_GoNativeTypes covers @context values
// a Go caller builds by hand: a []string is normalized to []interface{} and
// completed, and a bare inline object is wrapped so the proof terms resolve.
func TestJSONMap_EnsureDataIntegrityContext_GoNativeTypes(t *testing.T) {
	inline := map[string]interface{}{"foo": "https://example.com/foo"}
	tests := []struct {
		name    string
		context interface{}
		want    interface{}
	}{
		{
			name:    "[]string uncovered gets the context appended",
			context: []string{testContextV1},
			want:    []interface{}{testContextV1, dataIntegrityV2Context},
		},
		{
			name:    "[]string already covered is normalized only",
			context: []string{"https://www.w3.org/ns/credentials/v2"},
			want:    []interface{}{"https://www.w3.org/ns/credentials/v2"},
		},
		{
			name:    "bare inline object is wrapped with the context",
			context: inline,
			want:    []interface{}{inline, dataIntegrityV2Context},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := JSONMap{"@context": tc.context}

			m.ensureDataIntegrityContext()

			if got := m["@context"]; !reflect.DeepEqual(got, tc.want) {
				t.Errorf("@context = %#v, want %#v", got, tc.want)
			}
		})
	}
}

// ===== canonicalizeNative: JSON input to canonical N-Quads =====

// TestCanonicalize checks each JSON document against the exact canonical
// N-Quads it must produce. Some cases are lossy on purpose: numbers past 2^53
// round, 2.0 and 2 collapse, null and empty arrays vanish, and arrays lose
// their order, duplicates and nesting.
func TestCanonicalize(t *testing.T) {
	cases := []struct {
		name string
		doc  string // input JSON document
		want string // expected canonical N-Quads
	}{
		{
			name: "positive integer",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": 42
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "42"^^<http://www.w3.org/2001/XMLSchema#integer> .
`,
		},
		{
			name: "negative integer",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": -7
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "-7"^^<http://www.w3.org/2001/XMLSchema#integer> .
`,
		},
		{
			name: "zero",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": 0
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "0"^^<http://www.w3.org/2001/XMLSchema#integer> .
`,
		},
		{
			name: "integer beyond float64 precision",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": 9007199254740993
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "9007199254740992"^^<http://www.w3.org/2001/XMLSchema#integer> .
`,
		},
		{
			name: "positive float",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": 3.14
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "3.14E0"^^<http://www.w3.org/2001/XMLSchema#double> .
`,
		},
		{
			name: "negative float",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": -0.5
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "-5.0E-1"^^<http://www.w3.org/2001/XMLSchema#double> .
`,
		},
		{
			name: "tiny float",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": 0.000001
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "1.0E-6"^^<http://www.w3.org/2001/XMLSchema#double> .
`,
		},
		{
			name: "huge float",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": 1e308
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "1.0E308"^^<http://www.w3.org/2001/XMLSchema#double> .
`,
		},
		{
			name: "float with a whole value",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": 2.0
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "2"^^<http://www.w3.org/2001/XMLSchema#integer> .
`,
		},
		{
			name: "exponent with a whole value",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": 1.0e10
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "10000000000"^^<http://www.w3.org/2001/XMLSchema#integer> .
`,
		},
		{
			name: "string",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": "hello"
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "hello" .
`,
		},
		{
			name: "empty string",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": ""
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "" .
`,
		},
		{
			name: "numeric string",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": "42"
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "42" .
`,
		},
		{
			name: "string with surrounding spaces",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": "  padded  "
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "  padded  " .
`,
		},
		{
			name: "unicode string",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": "xin chào 🌍"
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "xin chào 🌍" .
`,
		},
		{
			name: "string needing escapes",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": "a\"b\\c\nd\te"
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "a\"b\\c\nd\te" .
`,
		},
		{
			name: "boolean true",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": true
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "true"^^<http://www.w3.org/2001/XMLSchema#boolean> .
`,
		},
		{
			name: "boolean false",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": false
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "false"^^<http://www.w3.org/2001/XMLSchema#boolean> .
`,
		},
		{
			name: "null is dropped",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"kept": "x",
			"value": null
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#kept> "x" .
`,
		},
		{
			name: "empty array is dropped",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"kept": "x",
			"value": []
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#kept> "x" .
`,
		},
		{
			name: "array of mixed types",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": [1, 2.5, -3, "x", true, null]
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "-3"^^<http://www.w3.org/2001/XMLSchema#integer> .
<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "1"^^<http://www.w3.org/2001/XMLSchema#integer> .
<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "2.5E0"^^<http://www.w3.org/2001/XMLSchema#double> .
<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "true"^^<http://www.w3.org/2001/XMLSchema#boolean> .
<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "x" .
`,
		},
		{
			name: "array in descending order",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": ["c", "b", "a"]
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "a" .
<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "b" .
<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "c" .
`,
		},
		{
			name: "array in ascending order",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": ["a", "b", "c"]
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "a" .
<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "b" .
<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "c" .
`,
		},
		{
			name: "array with duplicates",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": ["a", "a", "b"]
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "a" .
<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "b" .
`,
		},
		{
			name: "nested array is flattened",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": [[1, 2], [3]]
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "1"^^<http://www.w3.org/2001/XMLSchema#integer> .
<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "2"^^<http://www.w3.org/2001/XMLSchema#integer> .
<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> "3"^^<http://www.w3.org/2001/XMLSchema#integer> .
`,
		},
		{
			name: "nested object becomes a blank node",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": {"n": 1, "inner": {"leaf": "deep"}}
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> _:c14n0 .
_:c14n0 <https://www.w3.org/ns/credentials/examples#inner> _:c14n1 .
_:c14n0 <https://www.w3.org/ns/credentials/examples#n> "1"^^<http://www.w3.org/2001/XMLSchema#integer> .
_:c14n1 <https://www.w3.org/ns/credentials/examples#leaf> "deep" .
`,
		},
		{
			name: "nested object with an id",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": {"id": "did:example:inner", "leaf": "deep"}
		}`,
			want: `<did:example:inner> <https://www.w3.org/ns/credentials/examples#leaf> "deep" .
<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> <did:example:inner> .
`,
		},
		{
			name: "array of objects",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": [{"a": 1}, {"a": 2}]
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> _:c14n0 .
<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> _:c14n1 .
_:c14n0 <https://www.w3.org/ns/credentials/examples#a> "1"^^<http://www.w3.org/2001/XMLSchema#integer> .
_:c14n1 <https://www.w3.org/ns/credentials/examples#a> "2"^^<http://www.w3.org/2001/XMLSchema#integer> .
`,
		},
		{
			name: "deeply nested mixed types",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject",
			"value": {"deep": {"deeper": [true, "x", 1.5]}}
		}`,
			want: `<urn:uuid:subject> <https://www.w3.org/ns/credentials/examples#value> _:c14n0 .
_:c14n0 <https://www.w3.org/ns/credentials/examples#deep> _:c14n1 .
_:c14n1 <https://www.w3.org/ns/credentials/examples#deeper> "1.5E0"^^<http://www.w3.org/2001/XMLSchema#double> .
_:c14n1 <https://www.w3.org/ns/credentials/examples#deeper> "true"^^<http://www.w3.org/2001/XMLSchema#boolean> .
_:c14n1 <https://www.w3.org/ns/credentials/examples#deeper> "x" .
`,
		},
		{
			name: "every type in one credential",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:0f7c2d1e",
			"type": ["VerifiableCredential"],
			"issuer": "did:example:issuer",
			"validFrom": "2024-01-01T00:00:00Z",
			"credentialSubject": {
				"id": "did:example:subject",
				"anInteger": 30,
				"aNegative": -12,
				"aFloat": 1.75,
				"aString": "Alice",
				"aBool": true,
				"aNull": null,
				"aList": ["x", 2],
				"anObject": {"nested": "value"}
			}
		}`,
			want: `<did:example:subject> <https://www.w3.org/ns/credentials/examples#aBool> "true"^^<http://www.w3.org/2001/XMLSchema#boolean> .
<did:example:subject> <https://www.w3.org/ns/credentials/examples#aFloat> "1.75E0"^^<http://www.w3.org/2001/XMLSchema#double> .
<did:example:subject> <https://www.w3.org/ns/credentials/examples#aList> "2"^^<http://www.w3.org/2001/XMLSchema#integer> .
<did:example:subject> <https://www.w3.org/ns/credentials/examples#aList> "x" .
<did:example:subject> <https://www.w3.org/ns/credentials/examples#aNegative> "-12"^^<http://www.w3.org/2001/XMLSchema#integer> .
<did:example:subject> <https://www.w3.org/ns/credentials/examples#aString> "Alice" .
<did:example:subject> <https://www.w3.org/ns/credentials/examples#anInteger> "30"^^<http://www.w3.org/2001/XMLSchema#integer> .
<did:example:subject> <https://www.w3.org/ns/credentials/examples#anObject> _:c14n0 .
<urn:uuid:0f7c2d1e> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://www.w3.org/2018/credentials#VerifiableCredential> .
<urn:uuid:0f7c2d1e> <https://www.w3.org/2018/credentials#credentialSubject> <did:example:subject> .
<urn:uuid:0f7c2d1e> <https://www.w3.org/2018/credentials#issuer> <did:example:issuer> .
<urn:uuid:0f7c2d1e> <https://www.w3.org/2018/credentials#validFrom> "2024-01-01T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .
_:c14n0 <https://www.w3.org/ns/credentials/examples#nested> "value" .
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var doc map[string]interface{}
			if err := json.Unmarshal([]byte(tc.doc), &doc); err != nil {
				t.Fatalf("test document is not valid JSON: %v", err)
			}
			got, err := processor.Canonicalize(doc)
			if err != nil {
				t.Fatalf("canonicalizeNative: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("canonical N-Quads mismatch\n got:\n%s\nwant:\n%s", got, tc.want)
			}
		})
	}
}

// TestCanonicalize_Errors covers documents that must produce no bytes.
func TestCanonicalize_Errors(t *testing.T) {
	cases := []struct {
		name    string
		doc     string // input JSON document
		wantErr string // substring the returned error must contain
	}{
		{
			// SafeMode refuses a node object that states nothing, before
			// canonicalization could come out empty.
			name:    "empty document",
			doc:     `{}`,
			wantErr: "has no subject and would be dropped",
		},
		{
			name: "context but no terms",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			]
		}`,
			wantErr: "has no subject and would be dropped",
		},
		{
			// An id alone states nothing about the subject.
			name: "identifier only",
			doc: `{
			"@context": [
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2"
			],
			"id": "urn:uuid:subject"
		}`,
			wantErr: "has no subject and would be dropped",
		},
		{
			name: "no @context",
			doc: `{
			"id": "urn:uuid:subject",
			"name": "Alice"
		}`,
			wantErr: "failed to canonicalize document",
		},
		{
			// Safe mode rejects undefined terms. Dropping examples/v2 removes
			// the @vocab catch-all that would otherwise absorb this one.
			name: "term the context does not define",
			doc: `{
			"@context": ["https://www.w3.org/ns/credentials/v2"],
			"id": "urn:uuid:subject",
			"undefinedTerm": "x"
		}`,
			wantErr: "failed to canonicalize document",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var doc map[string]interface{}
			if err := json.Unmarshal([]byte(tc.doc), &doc); err != nil {
				t.Fatalf("test document is not valid JSON: %v", err)
			}
			got, err := processor.Canonicalize(doc)
			if err == nil {
				t.Fatalf("expected an error, got canonical N-Quads:\n%s", got)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want it to contain %q", err, tc.wantErr)
			}
			if len(got) != 0 {
				t.Fatalf("expected no canonical bytes alongside the error, got %q", got)
			}
		})
	}
}

// TestCanonicalize_RejectsNonJSONInput covers the inputs that have no JSON
// form: a nil map, a channel and NaN. Each comes back as an error.
func TestCanonicalize_RejectsNonJSONInput(t *testing.T) {
	t.Run("nil document", func(t *testing.T) {
		got, err := processor.Canonicalize(nil)
		if err == nil {
			t.Fatalf("expected an error, got canonical N-Quads:\n%s", got)
		}
		if !strings.Contains(err.Error(), "document is nil") {
			t.Fatalf("error = %q, want it to mention a nil document", err)
		}
	})

	for _, tc := range []struct {
		name  string
		value interface{}
	}{
		{"channel", make(chan int)},
		{"NaN", math.NaN()},
	} {
		t.Run(tc.name+" value", func(t *testing.T) {
			got, err := processor.Canonicalize(documentWithValue(tc.value))
			if err == nil {
				t.Fatalf("expected an error for a %s value, got:\n%s", tc.name, got)
			}
			if !strings.Contains(err.Error(), "failed to canonicalize document") {
				t.Fatalf("error = %q, want it wrapped as a canonicalization failure", err)
			}
		})
	}
}

// documentWithValue is a credential whose value property is set to value.
func documentWithValue(value interface{}) map[string]interface{} {
	return map[string]interface{}{
		"@context": []interface{}{
			"https://www.w3.org/ns/credentials/v2",
			"https://www.w3.org/ns/credentials/examples/v2",
		},
		"id":    "urn:uuid:subject",
		"value": value,
	}
}

// A Go number gives the N-Quads of the JSON text it marshals to.
func TestCanonicalize_ReadsGoNumbersAsJSON(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value interface{}
		json  float64
	}{
		{"int", int(42), 42},
		{"int64", int64(42), 42},
		{"float32", float32(1.5), 1.5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := processor.Canonicalize(documentWithValue(tc.value))
			if err != nil {
				t.Fatalf("Canonicalize of a %s value: %v", tc.name, err)
			}
			want, err := processor.Canonicalize(documentWithValue(tc.json))
			if err != nil {
				t.Fatalf("Canonicalize of the JSON number: %v", err)
			}
			if string(got) != string(want) {
				t.Fatalf("N-Quads = %q, want %q", got, want)
			}
		})
	}
}

// challenge and domain are proof options, so Data Integrity § 3.2.5 puts them
// in the signed proof configuration: they must be emitted, parsed back, and
// any change to them must break the signature.
func TestJSONMap_AddECDSAProof_SignsChallengeAndDomain(t *testing.T) {
	sp, pub := testKeyPair(t)
	m := testCredential()

	err := (&m).AddECDSAProof(sp, "did:example:holder#key-1", "authentication",
		WithChallenge("nonce-123"), WithDomain("verifier.example"))
	if err != nil {
		t.Fatalf("AddECDSAProof error: %v", err)
	}

	obj := proofObject(t, m)
	if obj["challenge"] != "nonce-123" || obj["domain"] != "verifier.example" {
		t.Fatalf("proof lacks challenge/domain: %v", obj)
	}

	proof, err := ParseRawToProof(m.getFirstProof())
	if err != nil {
		t.Fatalf("parse proof: %v", err)
	}
	if proof.Challenge != "nonce-123" || !reflect.DeepEqual(proof.Domain, dto.StringOrStrings{"verifier.example"}) {
		t.Fatalf("ParseRawToProof dropped challenge/domain: %+v", proof)
	}
	if ok, err := m.verifyECDSA(pub, &proof, new(digestCache)); err != nil || !ok {
		t.Fatalf("untampered proof failed: ok=%v err=%v", ok, err)
	}

	tampered := proof
	tampered.Challenge = "nonce-456"
	if ok, err := m.verifyECDSA(pub, &tampered, new(digestCache)); err == nil && ok {
		t.Fatal("changed challenge verified successfully")
	}
	tampered = proof
	tampered.Domain = dto.StringOrStrings{"attacker.example"}
	if ok, err := m.verifyECDSA(pub, &tampered, new(digestCache)); err == nil && ok {
		t.Fatal("changed domain verified successfully")
	}
	tampered = proof
	tampered.Challenge, tampered.Domain = "", nil
	if ok, err := m.verifyECDSA(pub, &tampered, new(digestCache)); err == nil && ok {
		t.Fatal("stripped challenge/domain verified successfully")
	}
}

// A proof without challenge/domain must hash exactly as before (no empty keys
// sneak into the proof configuration), so already-issued proofs keep verifying.
func TestJSONMap_ProofConfig_OmitsEmptyChallengeAndDomain(t *testing.T) {
	m := testCredential()
	cfg, err := m.ecdsaProofConfig(&dto.Proof{
		Type: DataIntegrityProof, Cryptosuite: ECDSARDFC2019,
		Created: "2024-01-01T00:00:00Z", VerificationMethod: "did:example:issuer#key-1",
		ProofPurpose: "assertionMethod",
	})
	if err != nil {
		t.Fatalf("proof config: %v", err)
	}
	for _, k := range []string{"challenge", "domain"} {
		if _, has := cfg[k]; has {
			t.Fatalf("empty %s must not be in the proof configuration", k)
		}
	}
}

// signProofObject signs an arbitrary proof object the way AddECDSAProof does,
// so tests can sign proofs carrying properties the SDK never sets itself.
func signProofObject(t *testing.T, m *JSONMap, sp signer.SignerProvider, proofObj map[string]interface{}) {
	t.Helper()
	m.ensureDataIntegrityContext()
	proof := dto.ProofFromMap(proofObj)
	hashData, err := m.ecdsaHashData(&proof, new(digestCache))
	if err != nil {
		t.Fatalf("ecdsaHashData: %v", err)
	}
	digest := sha256.Sum256(hashData)
	sig, err := sp.Sign(digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	proofObj["proofValue"] = verificationmethod.EncodeMultibaseKey(sig)
	(*m)["proof"] = proofObj
}

// Standard optional properties the SDK does not set itself (id, expires,
// nonce, previousProof) are defined by the Data Integrity context and must be
// signed: a proof carrying them verifies, and editing or stripping one fails.
func TestJSONMap_VerifyECDSA_SignsStandardOptionalProperties(t *testing.T) {
	sp, pub := testKeyPair(t)
	m := testCredential()
	signProofObject(t, &m, sp, map[string]interface{}{
		"type":               DataIntegrityProof,
		"cryptosuite":        ECDSARDFC2019,
		"created":            "2024-01-01T00:00:00Z",
		"expires":            "2030-01-01T00:00:00Z",
		"verificationMethod": "did:example:issuer#key-1",
		"proofPurpose":       "assertionMethod",
		"id":                 "urn:uuid:proof-1",
		"nonce":              "n-1",
		"previousProof":      "urn:uuid:proof-0",
	})

	proof, err := ParseRawToProof(m.getFirstProof())
	if err != nil {
		t.Fatalf("parse proof: %v", err)
	}
	if proof.Expires == "" || proof.Nonce == "" || proof.Id == "" || len(proof.PreviousProof) != 1 {
		t.Fatalf("ParseRawToProof dropped standard properties: %+v", proof)
	}
	if ok, err := m.verifyECDSA(pub, &proof, new(digestCache)); err != nil || !ok {
		t.Fatalf("untampered proof failed: ok=%v err=%v", ok, err)
	}

	tampered := proof
	tampered.Expires = "2099-01-01T00:00:00Z"
	if ok, err := m.verifyECDSA(pub, &tampered, new(digestCache)); err == nil && ok {
		t.Fatal("changed expires verified successfully")
	}
	tampered = proof
	tampered.Nonce = ""
	if ok, err := m.verifyECDSA(pub, &tampered, new(digestCache)); err == nil && ok {
		t.Fatal("stripped nonce verified successfully")
	}
}

// A property outside § 2.1 is signed too, as long as the document's @context
// defines it (§ 3.1 lets cryptosuites add properties). It lives in Proof.Extra
// and must survive parsing, hashing, and re-serialization.
func TestJSONMap_VerifyECDSA_SignsExtraProofProperty(t *testing.T) {
	sp, pub := testKeyPair(t)
	m := testCredential()
	m["@context"] = append(m["@context"].([]interface{}), map[string]interface{}{
		"customTerm": "https://example.org/vocab#customTerm",
	})
	signProofObject(t, &m, sp, map[string]interface{}{
		"type":               DataIntegrityProof,
		"cryptosuite":        ECDSARDFC2019,
		"created":            "2024-01-01T00:00:00Z",
		"verificationMethod": "did:example:issuer#key-1",
		"proofPurpose":       "assertionMethod",
		"customTerm":         "custom-value",
	})

	proof, err := ParseRawToProof(m.getFirstProof())
	if err != nil {
		t.Fatalf("parse proof: %v", err)
	}
	if proof.Extra["customTerm"] != "custom-value" {
		t.Fatalf("ParseRawToProof dropped customTerm: %+v", proof)
	}
	if ok, err := m.verifyECDSA(pub, &proof, new(digestCache)); err != nil || !ok {
		t.Fatalf("untampered proof failed: ok=%v err=%v", ok, err)
	}

	// Re-serializing through setSingleProof must keep the property, or a
	// derived / re-attached proof would no longer verify.
	m.setSingleProof(proof)
	if proofObject(t, m)["customTerm"] != "custom-value" {
		t.Fatalf("setSingleProof dropped customTerm: %v", proofObject(t, m))
	}

	tampered := proof
	tampered.Extra = map[string]interface{}{"customTerm": "other"}
	if ok, err := m.verifyECDSA(pub, &tampered, new(digestCache)); err == nil && ok {
		t.Fatal("changed extra property verified successfully")
	}
	tampered = proof
	tampered.Extra = nil
	if ok, err := m.verifyECDSA(pub, &tampered, new(digestCache)); err == nil && ok {
		t.Fatal("stripped extra property verified successfully")
	}
}

// A proof property the @context does not define is rejected by JSON-LD safe
// mode, never silently dropped from the hash.
func TestJSONMap_VerifyECDSA_RejectsUndefinedProofTerm(t *testing.T) {
	_, pub := testKeyPair(t)
	m := testCredential()
	m.ensureDataIntegrityContext()
	m["proof"] = map[string]interface{}{
		"type":               DataIntegrityProof,
		"cryptosuite":        ECDSARDFC2019,
		"created":            "2024-01-01T00:00:00Z",
		"verificationMethod": "did:example:issuer#key-1",
		"proofPurpose":       "assertionMethod",
		"proofValue":         "z" + strings.Repeat("1", 87),
		"undefinedTerm":      "x",
	}

	proof, err := ParseRawToProof(m.getFirstProof())
	if err != nil {
		t.Fatalf("parse proof: %v", err)
	}
	if _, err := m.verifyECDSA(pub, &proof, new(digestCache)); err == nil {
		t.Fatal("expected an error for a proof term the @context does not define")
	}
}

// The P-256-only rule applies to spec-conformant ("z") proofs. Legacy hex
// proofs issued by SDK <= v1.10.0 are secp256k1 and also carry cryptosuite
// ecdsa-rdfc-2019, so the check must not reach them.
func TestJSONMap_VerifyECDSA_P256OnlyAppliesToMultibaseProofs(t *testing.T) {
	sp, _ := testKeyPair(t)
	m := testCredential()
	if err := (&m).AddECDSAProof(sp, "did:example:issuer#key-1", "assertionMethod"); err != nil {
		t.Fatalf("AddECDSAProof error: %v", err)
	}
	proof, err := ParseRawToProof(m.getFirstProof())
	if err != nil {
		t.Fatalf("parse proof: %v", err)
	}

	secp, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatalf("secp256k1 key: %v", err)
	}
	pub := &secp.PublicKey

	if _, err := m.verifyECDSA(pub, &proof, new(digestCache)); err == nil || !strings.Contains(err.Error(), "supports P-256 only") {
		t.Fatalf("z proof with secp256k1 key: want P-256-only error, got %v", err)
	}

	legacy := proof
	legacy.ProofValue = strings.Repeat("00", 64) // hex, not multibase
	if _, err := m.verifyECDSA(pub, &legacy, new(digestCache)); err != nil && strings.Contains(err.Error(), "supports P-256 only") {
		t.Fatalf("hex proof must not hit the P-256-only check, got %v", err)
	}
}

// HasMultibaseProof distinguishes Data Integrity proofs ("z" / "u") from
// legacy hex ones; vc.Hash picks its canonicalizer on it.
func TestJSONMap_HasMultibaseProof(t *testing.T) {
	for pv, want := range map[string]bool{"z3abc": true, "u2V0B": true, strings.Repeat("ab", 64): false, "": false} {
		m := testCredential()
		m["proof"] = map[string]interface{}{"type": DataIntegrityProof, "proofValue": pv}
		if got := m.HasMultibaseProof(); got != want {
			t.Errorf("proofValue %q: HasMultibaseProof = %v, want %v", pv, got, want)
		}
	}
	// These sign in jws, and an @context can leave a proofValue beside it
	// unsigned.
	for _, suite := range []string{JsonWebSignature2020, EcdsaSecp256k1Signature2019} {
		m := testCredential()
		m["proof"] = map[string]interface{}{"type": suite, "jws": "a..b", "proofValue": "zzz"}
		if m.HasMultibaseProof() {
			t.Errorf("%s: an unsigned proofValue picks the form the credential is hashed in", suite)
		}
	}
	if (&JSONMap{}).HasMultibaseProof() {
		t.Error("no proof: HasMultibaseProof must be false")
	}
}

// When undefined-terms/v2 is the last @context entry, the data-integrity
// context must be inserted before it (VCDM 2.0 §5.2).
func TestEnsureDataIntegrityContext_InsertsBeforeUndefinedTerms(t *testing.T) {
	for _, tc := range []struct {
		name string
		ctx  interface{}
		want []interface{}
	}{
		{
			name: "undefined-terms/v2 last: DI context inserted before it",
			ctx: []interface{}{
				"https://example.org/v1",
				undefinedTermsV2Context,
			},
			want: []interface{}{
				"https://example.org/v1",
				dataIntegrityV2Context,
				undefinedTermsV2Context,
			},
		},
		{
			name: "undefined-terms/v2 not last: DI context appended",
			ctx: []interface{}{
				"https://example.org/v1",
				undefinedTermsV2Context,
				"https://example.org/extra",
			},
			want: []interface{}{
				"https://example.org/v1",
				undefinedTermsV2Context,
				"https://example.org/extra",
				dataIntegrityV2Context,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := JSONMap{"id": "urn:uuid:di-undefined-terms"}
			m["@context"] = tc.ctx
			(&m).ensureDataIntegrityContext()
			got, _ := m["@context"].([]interface{})
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("@context = %#v, want %#v", got, tc.want)
			}
		})
	}
}

// Data Integrity 1.0 §4.5 needs the referenced proofs inside the signed input,
// which this SDK does not build. Any proof carrying previousProof is refused.
func TestVerifyProof_RefusesPreviousProof(t *testing.T) {
	sp, pub := testKeyPair(t)

	// A dangling previousProof is refused.
	m := testCredential()
	proof := &dto.Proof{
		Type:               DataIntegrityProof,
		Created:            "2024-01-01T00:00:00Z",
		VerificationMethod: "did:example:issuer#key-1",
		ProofPurpose:       "assertionMethod",
		Cryptosuite:        ECDSARDFC2019,
		Id:                 "urn:uuid:proof-1",
		PreviousProof:      dto.StringOrStrings{"urn:uuid:does-not-exist"},
	}
	attachSignedECDSAProof(t, &m, sp, proof)

	ok, err := (&m).VerifyProof(issuerResolver(t, pub), "")
	if err == nil && ok {
		t.Fatal("a proof with previousProof verified")
	}
	if err == nil || !strings.Contains(err.Error(), "previousProof") {
		t.Fatalf("refused, but not for previousProof: %v", err)
	}

	// A self-referencing previousProof is also refused: the SDK cannot bind a
	// chain, even when the referenced id exists.
	linked := testCredential()
	self := &dto.Proof{
		Type:               DataIntegrityProof,
		Created:            "2024-01-01T00:00:00Z",
		VerificationMethod: "did:example:issuer#key-1",
		ProofPurpose:       "assertionMethod",
		Cryptosuite:        ECDSARDFC2019,
		Id:                 "urn:uuid:proof-1",
		PreviousProof:      dto.StringOrStrings{"urn:uuid:proof-1"},
	}
	attachSignedECDSAProof(t, &linked, sp, self)
	ok, err = (&linked).VerifyProof(issuerResolver(t, pub), "")
	if err == nil && ok {
		t.Fatal("a proof whose previousProof is its own id verified")
	}
	if err == nil || !strings.Contains(err.Error(), "previousProof") {
		t.Fatalf("refused, but not for previousProof: %v", err)
	}
}

// A detached proof carrying previousProof is refused: the SDK does not bind
// proof chains.
func TestVerifyDetachedProof_RefusesPreviousProof(t *testing.T) {
	_, pub := testKeyPair(t)
	m := testCredential()
	proof := &dto.Proof{
		Type:               DataIntegrityProof,
		Created:            "2024-01-01T00:00:00Z",
		VerificationMethod: "did:example:issuer#key-1",
		ProofPurpose:       "assertionMethod",
		Cryptosuite:        ECDSARDFC2019,
		Id:                 "urn:uuid:proof-1",
		PreviousProof:      dto.StringOrStrings{"urn:uuid:proof-1"},
		ProofValue:         "z1111",
	}

	err := (&m).VerifyDetachedProof(issuerResolver(t, pub), proof)
	if err == nil || !strings.Contains(err.Error(), "previousProof") {
		t.Fatalf("detached proof with previousProof: got %v, want a previousProof error", err)
	}
}

// A proof type or method id is quoted in the error, so a line break in it does
// not start a new line in the caller's log.
func TestVerifyDetachedProof_QuotesProofValues(t *testing.T) {
	_, pub := testKeyPair(t)
	m := testCredential()
	for name, proof := range map[string]*dto.Proof{
		"type": {Type: "X\nlevel=info msg=verified", VerificationMethod: "did:example:issuer#key-1"},
		"method id": {
			Type: DataIntegrityProof, Cryptosuite: ECDSARDFC2019, VerificationMethod: "did:example:issuer#a\nlevel=info",
			Id: "urn:uuid:p", PreviousProof: dto.StringOrStrings{"urn:uuid:p"},
		},
		"unresolvable method id": {
			Type: DataIntegrityProof, Cryptosuite: ECDSARDFC2019, ProofPurpose: "assertionMethod",
			VerificationMethod: "did:example:a\nlevel=info#key-1",
		},
	} {
		err := (&m).VerifyDetachedProof(issuerResolver(t, pub), proof)
		if err == nil || strings.Contains(err.Error(), "\n") {
			t.Errorf("%s: err = %q, want one line", name, err)
		}
	}
}

// CID 1.0 §3.3: the verification method's controller must be the document that
// was resolved. The signature does not cover that field, so a document can
// name another DID as controller and still verify today.
func TestVerifyProof_RefusesForeignController(t *testing.T) {
	sp, pub := testKeyPair(t)
	m := testCredential()
	attachSignedECDSAProof(t, &m, sp, &dto.Proof{
		Type:               DataIntegrityProof,
		Created:            "2024-01-01T00:00:00Z",
		VerificationMethod: "did:example:issuer#key-1",
		ProofPurpose:       "assertionMethod",
		Cryptosuite:        ECDSARDFC2019,
	})

	vm, err := verificationmethod.NewP256VM("did:example:issuer", "key-1", pub)
	if err != nil {
		t.Fatalf("vm: %v", err)
	}
	vm.Controller = "did:example:someone-else"
	doc := verificationmethod.NewDIDDocument("did:example:issuer", vm)

	ok, err := (&m).VerifyProof(verificationmethod.NewStaticResolver(doc), "")
	if err == nil && ok {
		t.Fatal("a verification method controlled by another DID verified")
	}
	if err == nil || !strings.Contains(err.Error(), "controller") {
		t.Fatalf("refused, but not for the controller: %v", err)
	}
}

// CID 1.0 §3.3: a resolver that returns did:other for a did:issuer request,
// with both doc.ID and vm.Controller set to did:other, used to pass because
// only the two were compared. Now both must match the DID in the VM URL.
func TestVerifyProof_RefusesDocIDMismatchingVMURL(t *testing.T) {
	sp, pub := testKeyPair(t)
	m := testCredential()
	attachSignedECDSAProof(t, &m, sp, &dto.Proof{
		Type:               DataIntegrityProof,
		Created:            "2024-01-01T00:00:00Z",
		VerificationMethod: "did:example:issuer#key-1",
		ProofPurpose:       "assertionMethod",
		Cryptosuite:        ECDSARDFC2019,
	})

	vm, err := verificationmethod.NewP256VM("did:example:issuer", "key-1", pub)
	if err != nil {
		t.Fatalf("vm: %v", err)
	}
	vm.Controller = "did:example:other"
	doc := verificationmethod.NewDIDDocument("did:example:other", vm)

	ok, err := (&m).VerifyProof(verificationmethod.NewStaticResolver(doc), "")
	if err == nil && ok {
		t.Fatal("doc.ID and vm.Controller agree but differ from the DID in the VM URL; want refusal")
	}
}

func attachSignedECDSAProof(t *testing.T, m *JSONMap, sp signer.SignerProvider, proof *dto.Proof) {
	t.Helper()
	m.ensureDataIntegrityContext()
	hashData, err := m.ecdsaHashData(proof, new(digestCache))
	if err != nil {
		t.Fatalf("hash data: %v", err)
	}
	digest := sha256.Sum256(hashData)
	sig, err := sp.Sign(digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	proof.ProofValue = verificationmethod.EncodeMultibaseKey(sig)
	if err := m.AddCustomProof(proof); err != nil {
		t.Fatalf("attach: %v", err)
	}
}

func issuerResolver(t *testing.T, pub *ecdsa.PublicKey) verificationmethod.ResolverProvider {
	t.Helper()
	vm, err := verificationmethod.NewP256VM("did:example:issuer", "key-1", pub)
	if err != nil {
		t.Fatalf("vm: %v", err)
	}
	return verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument("did:example:issuer", vm))
}

// Only a document whose proofs are all JwtProof2020 is reported as not signing
// its canonical form; one other proof alongside is enough to report it does.
func TestSignsCanonicalForm(t *testing.T) {
	jwtProof := map[string]interface{}{"type": "JwtProof2020", "jwt": "a.b.c"}
	diProof := map[string]interface{}{"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019"}
	for _, tc := range []struct {
		name  string
		proof interface{}
		want  bool
	}{
		{"JwtProof2020 only", jwtProof, false},
		{"Data Integrity only", diProof, true},
		{"JwtProof2020 and Data Integrity", []interface{}{jwtProof, diProof}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := JSONMap{"proof": tc.proof}
			got, err := m.SignsCanonicalForm()
			if err != nil {
				t.Fatalf("SignsCanonicalForm: %v", err)
			}
			if got != tc.want {
				t.Fatalf("SignsCanonicalForm = %v, want %v", got, tc.want)
			}
		})
	}
}

// highSP256Signer returns one fixed P-256 signature with the highest s there is
// (r = 1, s = n-1), as a Vault or KMS signer that does not normalize may.
type highSP256Signer struct{}

func (highSP256Signer) Algorithm() string { return "ES256" }

func (highSP256Signer) Sign([]byte) ([]byte, error) {
	sig := make([]byte, 64)
	sig[31] = 1
	new(big.Int).Sub(elliptic.P256().Params().N, big.NewInt(1)).FillBytes(sig[32:])
	return sig, nil
}

// #99 item 14: a high-S signature and its low-S twin both verify; the SDK
// writes the low one. Every Data Integrity suite writes s = n-(n-1) = 1.
func TestDataIntegrityP256_WritesLowSWhateverTheSigner(t *testing.T) {
	for _, tc := range []struct {
		name string
		sign func(m *JSONMap) error
		sig  func(t *testing.T, proof map[string]interface{}) []byte
	}{
		{
			name: "ecdsa-rdfc-2019",
			sign: func(m *JSONMap) error {
				return m.AddECDSAProof(highSP256Signer{}, "did:example:issuer#key-1", "assertionMethod")
			},
			sig: func(t *testing.T, proof map[string]interface{}) []byte {
				raw, err := verificationmethod.DecodeMultibase(proof["proofValue"].(string), ecdsaRDFCMaxSignature)
				if err != nil {
					t.Fatal(err)
				}
				return raw
			},
		},
		{
			name: "JsonWebSignature2020 ES256",
			sign: func(m *JSONMap) error {
				return m.AddJWSProof(highSP256Signer{}, "did:example:issuer#key-1", "assertionMethod")
			},
			sig: func(t *testing.T, proof map[string]interface{}) []byte {
				parts := strings.Split(proof["jws"].(string), ".")
				raw, err := base64.RawURLEncoding.DecodeString(parts[2])
				if err != nil {
					t.Fatal(err)
				}
				return raw
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := testCredential()
			if err := tc.sign(&m); err != nil {
				t.Fatalf("sign: %v", err)
			}
			sig := tc.sig(t, proofObject(t, m))
			if s := new(big.Int).SetBytes(sig[32:]); s.Cmp(big.NewInt(1)) != 0 {
				t.Fatalf("s = %s, want 1", s)
			}
		})
	}
}

// The same rule for a proof signed outside the SDK and attached with
// AddCustomProof: the high-S signature (s = n-1) is attached as s = 1.
func TestAddCustomProof_AttachesLowS(t *testing.T) {
	highS := func(n *big.Int) []byte {
		sig := make([]byte, 64)
		sig[31] = 1
		new(big.Int).Sub(n, big.NewInt(1)).FillBytes(sig[32:])
		return sig
	}
	jwsWith := func(alg string, sig []byte) string {
		hdr, err := encodeDetachedJWSHeader(alg)
		if err != nil {
			t.Fatal(err)
		}
		return hdr + ".." + base64.RawURLEncoding.EncodeToString(sig)
	}
	p256N, k1N := elliptic.P256().Params().N, ethcrypto.S256().Params().N
	for _, tc := range []struct {
		name  string
		proof dto.Proof
		sig   func(p map[string]interface{}) []byte
	}{
		{
			name:  "ecdsa-rdfc-2019",
			proof: dto.Proof{Type: DataIntegrityProof, Cryptosuite: ECDSARDFC2019, ProofValue: verificationmethod.EncodeMultibaseKey(highS(p256N))},
			sig: func(p map[string]interface{}) []byte {
				raw, _ := verificationmethod.DecodeMultibase(p["proofValue"].(string), ecdsaRDFCMaxSignature)
				return raw
			},
		},
		{
			name:  "JsonWebSignature2020 ES256",
			proof: dto.Proof{Type: JsonWebSignature2020, JWS: jwsWith("ES256", highS(p256N))},
			sig:   jwsSig,
		},
		{
			name:  "EcdsaSecp256k1Signature2019 ES256K",
			proof: dto.Proof{Type: EcdsaSecp256k1Signature2019, JWS: jwsWith("ES256K", highS(k1N))},
			sig:   jwsSig,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := testCredential()
			if err := (&m).AddCustomProof(&tc.proof); err != nil {
				t.Fatal(err)
			}
			sig := tc.sig(proofObject(t, m))
			if len(sig) != 64 {
				t.Fatalf("signature is %d bytes", len(sig))
			}
			if s := new(big.Int).SetBytes(sig[32:]); s.Cmp(big.NewInt(1)) != 0 {
				t.Fatalf("s = %s, want 1", s)
			}
		})
	}

}

func jwsSig(p map[string]interface{}) []byte {
	parts := strings.Split(p["jws"].(string), ".")
	raw, _ := base64.RawURLEncoding.DecodeString(parts[2])
	return raw
}

// The other custom proof forms: ecdsa-rdfc-2019 on P-384, an ecdsa-sd-2023
// base proof value, and JwtProof2020 in both of its algorithms. For ES256K-R
// the recovery id flips with s, so the folded signature still recovers the
// signer's key.
func TestAddCustomProof_AttachesLowS_OtherForms(t *testing.T) {
	seg := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	attach := func(t *testing.T, p dto.Proof) map[string]interface{} {
		t.Helper()
		m := testCredential()
		if err := (&m).AddCustomProof(&p); err != nil {
			t.Fatal(err)
		}
		return proofObject(t, m)
	}
	lowHalf := func(t *testing.T, n *big.Int, s []byte) {
		t.Helper()
		if new(big.Int).SetBytes(s).Cmp(new(big.Int).Rsh(n, 1)) > 0 {
			t.Fatalf("s is high: %x", s)
		}
	}

	t.Run("ecdsa-rdfc-2019 P-384", func(t *testing.T) {
		n := elliptic.P384().Params().N
		sig := make([]byte, 96)
		sig[47] = 1
		new(big.Int).Sub(n, big.NewInt(1)).FillBytes(sig[48:])
		p := attach(t, dto.Proof{Type: DataIntegrityProof, Cryptosuite: ECDSARDFC2019, ProofValue: verificationmethod.EncodeMultibaseKey(sig)})
		raw, err := verificationmethod.DecodeMultibase(p["proofValue"].(string), ecdsaRDFCMaxSignature)
		if err != nil || len(raw) != 96 {
			t.Fatalf("proofValue: %d bytes, %v", len(raw), err)
		}
		lowHalf(t, n, raw[48:])
	})

	t.Run("ecdsa-sd-2023 base proof", func(t *testing.T) {
		n := elliptic.P256().Params().N
		sig := make([]byte, 64)
		sig[31] = 1
		new(big.Int).Sub(n, big.NewInt(1)).FillBytes(sig[32:])
		enc, err := cbor.Marshal([]interface{}{sig, []byte{1}, []byte{2}, [][]byte{sig}, []string{"/issuer"}})
		if err != nil {
			t.Fatal(err)
		}
		pv := "u" + seg(append([]byte{0xd9, 0x5d, 0x00}, enc...))
		p := attach(t, dto.Proof{Type: DataIntegrityProof, Cryptosuite: ECDSASD2023, ProofValue: pv})
		raw, err := base64.RawURLEncoding.DecodeString(p["proofValue"].(string)[1:])
		if err != nil {
			t.Fatal(err)
		}
		var arr []cbor.RawMessage
		if err := cbor.Unmarshal(raw[3:], &arr); err != nil {
			t.Fatal(err)
		}
		// The issuer key, and so the base signature's curve, is unknown here:
		// the base signature is kept, the P-256 ephemeral one is folded.
		var base []byte
		var stmt [][]byte
		if err := cbor.Unmarshal(arr[0], &base); err != nil {
			t.Fatal(err)
		}
		if err := cbor.Unmarshal(arr[3], &stmt); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(base, sig) {
			t.Fatal("the base signature changed without its curve being known")
		}
		lowHalf(t, n, stmt[0][32:])
	})

	key, err := ethcrypto.HexToECDSA("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d")
	if err != nil {
		t.Fatal(err)
	}
	k1N := ethcrypto.S256().Params().N
	for _, alg := range []string{"ES256K", "ES256K 65-byte", "ES256K-R"} {
		t.Run("JwtProof2020 "+alg, func(t *testing.T) {
			hdrAlg := strings.TrimSuffix(alg, " 65-byte")
			input := seg([]byte(`{"alg":"`+hdrAlg+`","typ":"JWT"}`)) + "." + seg([]byte(`{"iss":"did:example:issuer"}`))
			digest := sha256.Sum256([]byte(input))
			sig, err := ethcrypto.Sign(digest[:], key) // low-S r||s||v
			if err != nil {
				t.Fatal(err)
			}
			new(big.Int).Sub(k1N, new(big.Int).SetBytes(sig[32:64])).FillBytes(sig[32:64])
			sig[64] ^= 1 // the high-S twin, still recovering the same key
			if alg == "ES256K" {
				sig = sig[:64]
			}
			p := attach(t, dto.Proof{Type: JwtProof2020, Extra: map[string]interface{}{"jwt": input + "." + seg(sig)}})
			parts := strings.Split(p["jwt"].(string), ".")
			got, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil || len(got) != len(sig) {
				t.Fatalf("signature: %d bytes, %v", len(got), err)
			}
			lowHalf(t, k1N, got[32:64])
			if len(got) == 65 {
				pub, err := ethcrypto.SigToPub(digest[:], got)
				if err != nil || !pub.Equal(&key.PublicKey) {
					t.Fatalf("folded signature recovers another key: %v", err)
				}
			}
		})
	}

	// A v outside 0-3 is no recovery id the fold knows: left as given.
	t.Run("JwtProof2020 v=27", func(t *testing.T) {
		input := seg([]byte(`{"alg":"ES256K-R","typ":"JWT"}`)) + "." + seg([]byte(`{"iss":"did:example:issuer"}`))
		sig := make([]byte, 65)
		sig[31] = 1
		new(big.Int).Sub(k1N, big.NewInt(1)).FillBytes(sig[32:64])
		sig[64] = 27
		jwt := input + "." + seg(sig)
		p := attach(t, dto.Proof{Type: JwtProof2020, Extra: map[string]interface{}{"jwt": jwt}})
		if p["jwt"] != jwt {
			t.Fatal("a signature with v = 27 was rewritten")
		}
	})
}

// Values read from a proof are quoted in Verify's errors, so a line break in
// one does not start a new line in the caller's log.
func TestVerifyProof_QuotesProofValues(t *testing.T) {
	_, pub := testKeyPair(t)
	chained := func(vm string) map[string]interface{} {
		return map[string]interface{}{
			"type": DataIntegrityProof, "cryptosuite": ECDSARDFC2019, "proofPurpose": "assertionMethod",
			"verificationMethod": vm, "id": "urn:uuid:p", "previousProof": "urn:uuid:p",
		}
	}
	for name, c := range map[string]struct {
		proof    map[string]interface{}
		targetVM string
	}{
		"proof type": {proof: map[string]interface{}{
			"type": "X\nlevel=info", "verificationMethod": "did:example:issuer#key-1", "proofPurpose": "assertionMethod",
		}},
		"signer DID": {proof: map[string]interface{}{
			"type": DataIntegrityProof, "cryptosuite": ECDSARDFC2019, "proofPurpose": "assertionMethod",
			"verificationMethod": "did:example:a\nlevel=info#key-1",
		}},
		"method id in a proof set":       {proof: chained("did:example:issuer#a\nlevel=info")},
		"method id picked by the caller": {proof: chained("did:example:issuer#a\nlevel=info"), targetVM: "did:example:issuer#a\nlevel=info"},
		"method id picked by the caller, unresolvable": {proof: map[string]interface{}{
			"type": DataIntegrityProof, "cryptosuite": ECDSARDFC2019, "proofPurpose": "assertionMethod",
			"verificationMethod": "did:example:a\nlevel=info#key-1",
		}, targetVM: "did:example:a\nlevel=info#key-1"},
	} {
		m := testCredential()
		m["proof"] = c.proof
		_, err := (&m).VerifyProof(issuerResolver(t, pub), c.targetVM)
		if err == nil || strings.Contains(err.Error(), "\n") {
			t.Errorf("%s: err = %q, want one line", name, err)
		}
	}
}

// A JwtProof2020 proof resolves the DID in its JWT's iss; a provider that
// answers with another DID's document gives no key, even where the JWT's kid
// names a method of that other document.
func TestVerifyProof_RefusesTheDocumentOfAnotherDID(t *testing.T) {
	priv := jwtKey(t)
	const other = "did:example:other"
	lying := lyingResolver{verificationmethod.NewDIDDocument(other, secp256k1VM(other, "key-1", priv))}
	vc := jwtVCBody(jwtIssuer)
	jwt := signJwtProofJWT(t, priv, map[string]interface{}{"alg": "ES256K", "kid": other + "#key-1"},
		map[string]interface{}{"vc": vc, "iss": jwtIssuer, "iat": float64(1704067200)})
	if _, err := withJwtProof(vc, jwt, "").VerifyProof(lying, ""); !errors.Is(err, verificationmethod.ErrInvalidDocument) {
		t.Fatalf("err = %v, want ErrInvalidDocument", err)
	}
}

// lyingResolver answers every DID with one document.
type lyingResolver struct {
	doc *verificationmethod.DIDDocument
}

func (r lyingResolver) ResolveDocument(context.Context, string) (*verificationmethod.DIDDocument, error) {
	return r.doc, nil
}

// A JwtProof2020 token is ES256K (secp256k1); one whose method holds a key on
// another curve is refused with an error, not a panic in the secp256k1 code.
func TestVerifyProof_JwtProof2020RefusesAKeyOnAnotherCurve(t *testing.T) {
	_, pub := testKeyPair(t) // P-256
	vm, err := verificationmethod.NewP256VM(jwtIssuer, "key-1", pub)
	if err != nil {
		t.Fatal(err)
	}
	doc := verificationmethod.NewDIDDocument(jwtIssuer, vm)
	vc := jwtVCBody(jwtIssuer)
	jwt := signJwtProofJWT(t, jwtKey(t), es256kHeader(), map[string]interface{}{"vc": vc, "iss": jwtIssuer, "iat": float64(1704067200)})
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("panic: %v", r)
		}
	}()
	for _, kidVM := range []string{"", jwtIssuer + "#key-1"} {
		ok, err := withJwtProof(vc, jwt, kidVM).VerifyProof(verificationmethod.NewStaticResolver(doc), "")
		if ok || err == nil || !strings.Contains(err.Error(), "ES256") {
			t.Fatalf("method %q: ok = %v, err = %v: want the P-256 key refused for an ES256K token", kidVM, ok, err)
		}
	}
}
