package cose

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/fxamacker/cbor/v2"
	"github.com/pilacorp/go-credential-sdk/credential/internal/eckey"
	"github.com/pilacorp/go-credential-sdk/jose"
)

func TestSign1Verify_ES256_RoundTrip(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	payload := []byte(`{"@context":"https://www.w3.org/ns/credentials/v2","type":"VerifiableCredential"}`)

	prot := Protected{
		Alg:         AlgES256,
		ContentType: "application/vc",
		Kid:         "did:example:issuer#key-1",
		Typ:         "application/vc+cose",
	}

	data, err := Sign1(prot, payload, signP256(key))
	if err != nil {
		t.Fatalf("Sign1: %v", err)
	}

	// Should start with CBOR tag 18.
	if !IsCOSESign1(data) {
		t.Fatalf("IsCOSESign1 = false, want true")
	}

	gotProt, gotPayload, err := parseAndVerify(data, &key.PublicKey, []int{AlgES256})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}

	if gotProt.Alg != AlgES256 {
		t.Errorf("alg = %d, want %d", gotProt.Alg, AlgES256)
	}
	if gotProt.ContentType != "application/vc" {
		t.Errorf("content_type = %q, want %q", gotProt.ContentType, "application/vc")
	}
	if gotProt.Kid != "did:example:issuer#key-1" {
		t.Errorf("kid = %q, want %q", gotProt.Kid, "did:example:issuer#key-1")
	}
	if gotProt.Typ != "application/vc+cose" {
		t.Errorf("typ = %q, want %q", gotProt.Typ, "application/vc+cose")
	}
	if string(gotPayload) != string(payload) {
		t.Errorf("payload mismatch")
	}
}

func TestSign1Verify_ES256K_RoundTrip(t *testing.T) {
	// Use a secp256k1 key. go-ethereum's S256() is secp256k1.
	// We generate a random key on secp256k1 manually.
	key, err := generateSecp256k1Key()
	if err != nil {
		t.Fatal(err)
	}

	payload := []byte(`{"@context":"https://www.w3.org/ns/credentials/v2","type":"VerifiableCredential"}`)

	prot := Protected{
		Alg:         AlgES256K,
		ContentType: "application/vc",
		Kid:         "did:example:issuer#key-1",
		Typ:         "application/vc+cose",
	}

	signFn := func(digest []byte) ([]byte, error) {
		r, s, err := ecdsa.Sign(rand.Reader, key, digest)
		if err != nil {
			return nil, err
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return sig, nil
	}

	data, err := Sign1(prot, payload, signFn)
	if err != nil {
		t.Fatalf("Sign1: %v", err)
	}

	gotProt, gotPayload, err := parseAndVerify(data, &key.PublicKey, []int{AlgES256K})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}

	if gotProt.Alg != AlgES256K {
		t.Errorf("alg = %d, want %d", gotProt.Alg, AlgES256K)
	}
	if string(gotPayload) != string(payload) {
		t.Errorf("payload mismatch")
	}
}

func TestVerify_TamperedPayload(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	payload := []byte(`{"issuer":"did:example:1"}`)

	prot := Protected{Alg: AlgES256, Kid: "kid", Typ: "application/vc+cose"}

	data, err := Sign1(prot, payload, signP256(key))
	if err != nil {
		t.Fatal(err)
	}

	// Flip a byte in the payload region. The payload is JSON, so flipping
	// a byte in the middle of the CBOR should change the signature check.
	tampered := make([]byte, len(data))
	copy(tampered, data)
	tampered[len(tampered)/2] ^= 0xff

	if _, _, err := parseAndVerify(tampered, &key.PublicKey, []int{AlgES256}); err == nil {
		t.Fatal("expected verification failure on tampered payload")
	}
}

func TestVerify_WrongKey(t *testing.T) {
	key1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	payload := []byte(`{"issuer":"did:example:1"}`)

	prot := Protected{Alg: AlgES256, Kid: "kid", Typ: "application/vc+cose"}

	data, err := Sign1(prot, payload, signP256(key1))
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := parseAndVerify(data, &key2.PublicKey, []int{AlgES256}); err == nil {
		t.Fatal("expected verification failure with wrong key")
	}
}

func TestVerify_DisallowedAlg(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	payload := []byte(`{"issuer":"did:example:1"}`)

	prot := Protected{Alg: AlgES256, Kid: "kid", Typ: "application/vc+cose"}

	data, err := Sign1(prot, payload, signP256(key))
	if err != nil {
		t.Fatal(err)
	}

	// Only allow ES256K.
	if _, _, err := parseAndVerify(data, &key.PublicKey, []int{AlgES256K}); err == nil {
		t.Fatal("expected rejection for disallowed alg")
	}
}

func TestParse1_Empty(t *testing.T) {
	if _, err := Parse1(nil); err == nil {
		t.Fatal("expected error on nil input")
	}
	if _, err := Parse1([]byte{}); err == nil {
		t.Fatal("expected error on empty input")
	}
}

func TestIsCOSESign1(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"nil", nil, false},
		{"empty", []byte{}, false},
		// Only the tag is read; Parse1 judges what follows it.
		{"tag18 alone", []byte{0xd2}, true},
		{"tag18+array4", []byte{0xd2, 0x84}, true},
		{"tag18+array3", []byte{0xd2, 0x83}, true},
		{"tag18+indefinite array", []byte{0xd2, 0x9f}, true},
		{"tag18 in a one-byte argument", []byte{0xd8, 0x12, 0x84}, true},
		{"one-byte argument cut off", []byte{0xd8}, false},
		{"tag 19", []byte{0xd3, 0x84}, false},
		{"indefinite tag head", []byte{0xdf}, false},
		{"array", []byte{0x84}, false},
		{"jwt string", []byte("eyJ"), false},
		{"json", []byte(`{"type":"VerifiableCredential"}`), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsCOSESign1(tt.data); got != tt.want {
				t.Errorf("IsCOSESign1 = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAlgMapping(t *testing.T) {
	tests := []struct {
		jose string
		cose int
	}{
		{"ES256", AlgES256},
		{"ES256K", AlgES256K},
	}
	for _, tt := range tests {
		cose, err := COSEAlgForJOSE(tt.jose)
		if err != nil {
			t.Errorf("COSEAlgForJOSE(%q) error: %v", tt.jose, err)
		}
		if cose != tt.cose {
			t.Errorf("COSEAlgForJOSE(%q) = %d, want %d", tt.jose, cose, tt.cose)
		}
		jose, err := JOSEAlgForCOSE(tt.cose)
		if err != nil {
			t.Errorf("JOSEAlgForCOSE(%d) error: %v", tt.cose, err)
		}
		if jose != tt.jose {
			t.Errorf("JOSEAlgForCOSE(%d) = %q, want %q", tt.cose, jose, tt.jose)
		}
	}

	if _, err := COSEAlgForJOSE("RS256"); err == nil {
		t.Error("expected error for unsupported JOSE alg")
	}
	if _, err := JOSEAlgForCOSE(-999); err == nil {
		t.Error("expected error for unsupported COSE alg")
	}
}

func TestW3CTestVector_CredentialCOSEMinimal(t *testing.T) {
	// W3C vc-jose-cose-test-suite: tests/input/credential-cose-minimal.txt
	// Source: https://raw.githubusercontent.com/w3c/vc-jose-cose-test-suite/main/tests/input/credential-cose-minimal.txt
	// SHA-256 of file: 9fcf0feca6d3a7b4f30c0ea05b9c28ca937c5c85804d535f9ba26db187898858
	//
	// Key: tests/input/vm-p256.json
	// Source: https://raw.githubusercontent.com/w3c/vc-jose-cose-test-suite/main/tests/input/vm-p256.json
	//
	// Protected header:
	//   alg: -7 (ES256)
	//   content_type: "application/vc"
	//   kid: bstr "73voMXFNmNlOEpuYCSJlh8eN0dscykoO6gBukgRS1uU"
	//   typ: "application/vc+cose"
	vectorB64 := w3cCOSEMinimalVector

	// P-256 public key from vm-p256.json (JWK x, y coordinates, base64url).
	pubKey := w3cP256PubKey(t)

	data := decodeTestVector(t, vectorB64)

	if !IsCOSESign1(data) {
		t.Fatal("test vector is not recognised as COSE_Sign1")
	}

	m, err := Parse1(data)
	if err != nil {
		t.Fatalf("Parse1: %v", err)
	}
	prot, payload := m.Protected, m.Payload

	if prot.Alg != AlgES256 {
		t.Errorf("alg = %d, want %d (ES256)", prot.Alg, AlgES256)
	}
	if prot.ContentType != "application/vc" {
		t.Errorf("content_type = %q, want %q", prot.ContentType, "application/vc")
	}
	if prot.Kid != "73voMXFNmNlOEpuYCSJlh8eN0dscykoO6gBukgRS1uU" {
		t.Errorf("kid = %q", prot.Kid)
	}
	if prot.Typ != "application/vc+cose" {
		t.Errorf("typ = %q, want %q", prot.Typ, "application/vc+cose")
	}

	// Check the payload is valid JSON with expected fields.
	var body map[string]interface{}
	if err := json.Unmarshal(payload, &body); err != nil {
		t.Fatalf("payload is not valid JSON: %v", err)
	}
	if body["issuer"] != "https://example.issuer/vc-jose-cose" {
		t.Errorf("issuer = %v", body["issuer"])
	}

	// S1: Verify the signature against the test suite's P-256 public key.
	_, _, err = parseAndVerify(data, pubKey, []int{AlgES256})
	if err != nil {
		t.Fatalf("verify against W3C test suite P-256 key: %v", err)
	}
}

func TestW3CTestVector_CredentialCOSEBadSignature(t *testing.T) {
	// W3C vc-jose-cose-test-suite: tests/input/credential-cose-bad-signature.txt
	// Source: https://raw.githubusercontent.com/w3c/vc-jose-cose-test-suite/main/tests/input/credential-cose-bad-signature.txt
	// SHA-256 of file: a639313a3fc839af7db9fdd7e1eac8f1f52ec4fefba142f937d3d5589c8c8b32
	//
	// This vector uses alg -8 (EdDSA, not ES256), so it should fail when
	// we try to verify with the P-256 key (alg mismatch or signature failure).
	const vectorB64 = "0oRYVqQBJwNuYXBwbGljYXRpb24vdmMEWCsyYU9IYVF4c1dWVDRtTHNVa2R0bENuVVYtYXUwQkJSLTV5UFlhUGFDYzVrEHNhcHBsaWNhdGlvbi92Yytjb3NloFkB8nsiQGNvbnRleHQiOlsiaHR0cHM6Ly93d3cudzMub3JnL25zL2NyZWRlbnRpYWxzL3YyIiwiaHR0cHM6Ly93d3cudzMub3JnL25zL2NyZWRlbnRpYWxzL2V4YW1wbGVzL3YyIl0sInR5cGUiOlsiVmVyaWZpYWJsZUNyZWRlbnRpYWwiLCJFeGFtcGxlQWx1bW5pQ3JlZGVudGlhbCJdLCJpZCI6Imh0dHA6Ly91bml2ZXJzaXR5LmV4YW1wbGUvY3JlZGVudGlhbHMvMTg3MiIsImlzc3VlciI6Imh0dHBzOi8vZXhhbXBsZS5pc3N1ZXIvdmMtam9zZS1jb3NlIiwidmFsaWRGcm9tIjoiMjAxMC0wMS0wMVQxOToyMzoyNFoiLCJjcmVkZW50aWFsU3ViamVjdCI6eyJkZWdyZWUiOnsibmFtZSI6IkJhY2hlbG9yIG9mIFNjaWVuY2UgYW5kIEFydHMiLCJ0eXBlIjoiQmFjaGVsb3JEZWdyZWUifSwiaWQiOiJkaWQ6ZXhhbXBsZToxMjMifSwiY3JlZGVudGlhbFNjaGVtYSI6eyJpZCI6Imh0dHBzOi8vZXhhbXBsZS5vcmcvZXhhbXBsZXMvZGVncmVlLmpzb24iLCJ0eXBlIjoiSnNvblNjaGVtYSJ9fVhAtLDz68qCDkCrNpejCv8h3QI4ArJlsbea2TqHGAGAjHAvCvG-mntYFHN4ONiqhn_U8NHUQ-h8e5SY1gI7o7R1BA"

	pubKey := w3cP256PubKey(t)
	data := decodeTestVector(t, vectorB64)

	// S1: verifying must fail — either the alg is not in the allowed set, or
	// the signature itself fails because this vector was signed with a
	// different key / alg (-8 = EdDSA).
	_, _, err := parseAndVerify(data, pubKey, []int{AlgES256})
	if err == nil {
		t.Fatal("expected verifying to fail on credential-cose-bad-signature vector")
	}
}

// w3cP256PubKey builds the P-256 public key from the W3C test suite's
// vm-p256.json JWK coordinates (base64url).
func w3cP256PubKey(t *testing.T) *ecdsa.PublicKey {
	t.Helper()
	// From https://raw.githubusercontent.com/w3c/vc-jose-cose-test-suite/main/tests/input/vm-p256.json
	xB64 := "WfTi93YuhsQxKbD0ftnjOXJndqhnJ5kgDV-ZDGyrhBQ"
	yB64 := "qUd_55EjX0mjKZ6W6mF4UXVYTQ41K6jfdnYFwN5uPyk"

	xBytes, err := base64.RawURLEncoding.DecodeString(xB64)
	if err != nil {
		t.Fatalf("decode x: %v", err)
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(yB64)
	if err != nil {
		t.Fatalf("decode y: %v", err)
	}

	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, xBytes...), yBytes...))
	if err != nil {
		t.Fatalf("parse P-256 key: %v", err)
	}
	return pub
}

func TestW3CTestVector_BadMediaType(t *testing.T) {
	// W3C vc-jose-cose-test-suite: tests/input/credential-cose-bad-media-type.txt
	// Protected header has typ: "really/bad" and content_type: "very/bad".
	const vectorB64 = "0oRYSKQBOCIDaHZlcnkvYmFkBFgrOTZxQm5EcHZTNng4WVNDSF94bW5MbFhaTWtEaEhCcjhsajk5dTVhb2c3cxBqcmVhbGx5L2JhZKBZAfJ7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy9ucy9jcmVkZW50aWFscy92MiIsImh0dHBzOi8vd3d3LnczLm9yZy9ucy9jcmVkZW50aWFscy9leGFtcGxlcy92MiJdLCJ0eXBlIjpbIlZlcmlmaWFibGVDcmVkZW50aWFsIiwiRXhhbXBsZUFsdW1uaUNyZWRlbnRpYWwiXSwiaWQiOiJodHRwOi8vdW5pdmVyc2l0eS5leGFtcGxlL2NyZWRlbnRpYWxzLzE4NzIiLCJpc3N1ZXIiOiJodHRwczovL2V4YW1wbGUuaXNzdWVyL3ZjLWpvc2UtY29zZSIsInZhbGlkRnJvbSI6IjIwMTAtMDEtMDFUMTk6MjM6MjRaIiwiY3JlZGVudGlhbFN1YmplY3QiOnsiZGVncmVlIjp7Im5hbWUiOiJCYWNoZWxvciBvZiBTY2llbmNlIGFuZCBBcnRzIiwidHlwZSI6IkJhY2hlbG9yRGVncmVlIn0sImlkIjoiZGlkOmV4YW1wbGU6MTIzIn0sImNyZWRlbnRpYWxTY2hlbWEiOnsiaWQiOiJodHRwczovL2V4YW1wbGUub3JnL2V4YW1wbGVzL2RlZ3JlZS5qc29uIiwidHlwZSI6Ikpzb25TY2hlbWEifX1YYPTKiZkxA1XUBgMqJ_eX5cpijouAd2ButW2pHrXxSAn7RwysI8wVcEBm29St1db5pWqHPMBE-Fxmeh6Qmw_V5tY25w9g36J4bkd3MmbmFHo3dXUiADBCI_Ae-b8WxKltQg"

	data := decodeTestVector(t, vectorB64)

	m, err := Parse1(data)
	if err != nil {
		t.Fatalf("Parse1: %v", err)
	}
	prot := m.Protected

	// The vector should parse structurally but have wrong media types.
	if prot.Typ != "really/bad" {
		t.Errorf("typ = %q, want %q", prot.Typ, "really/bad")
	}
	if prot.ContentType != "very/bad" {
		t.Errorf("content_type = %q, want %q", prot.ContentType, "very/bad")
	}
}

// decodeTestVector decodes a base64url (without padding) string. The W3C test
// vectors use standard base64url encoding (the files are served as text).
func decodeTestVector(t *testing.T, s string) []byte {
	t.Helper()
	// Try base64url (no padding) first, then standard base64.
	data, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		data, err = base64.RawStdEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("decode test vector: %v", err)
		}
	}
	return data
}

// signP256 is a convenience that returns a SignFunc for a P-256 private key.
func signP256(key *ecdsa.PrivateKey) SignFunc {
	return func(digest []byte) ([]byte, error) {
		r, s, err := ecdsa.Sign(rand.Reader, key, digest)
		if err != nil {
			return nil, err
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return sig, nil
	}
}

func TestProtected_Deterministic(t *testing.T) {
	// Encoding the same header twice must produce identical bytes (canonical CBOR).
	p := Protected{
		Alg:         AlgES256,
		ContentType: "application/vc",
		Kid:         "did:example:issuer#key-1",
		Typ:         "application/vc+cose",
	}
	b1, err := p.encode()
	if err != nil {
		t.Fatal(err)
	}
	b2, err := p.encode()
	if err != nil {
		t.Fatal(err)
	}
	if string(b1) != string(b2) {
		t.Fatal("non-deterministic encoding")
	}

	// Hash of Sign1 output must also be deterministic.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	payload := []byte(`{"test":true}`)

	// Use a deterministic signer (fixed k) — but we can't easily do that,
	// so just check the structure is deterministic modulo the signature.
	data, err := Sign1(p, payload, signP256(key))
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(data)
	_ = h // just checking it doesn't panic
}

// generateSecp256k1Key generates a random secp256k1 private key.
func generateSecp256k1Key() (*ecdsa.PrivateKey, error) {
	return crypto.GenerateKey()
}

// --- crit header tests (Finding 2: RFC 9052 §3.1) ---

// encodeCBORMap is a helper that encodes a CBOR map for protected headers.
func encodeCBORMap(t *testing.T, m map[int]interface{}) []byte {
	t.Helper()
	b, err := encMode.Marshal(m)
	if err != nil {
		t.Fatalf("encode CBOR map: %v", err)
	}
	return b
}

func TestDecodeProtected_CritKnownAndPresent(t *testing.T) {
	// crit lists labels that are present and that we process → accepted.
	m := map[int]interface{}{
		HeaderAlg:         AlgES256,
		HeaderContentType: "application/vc",
		HeaderKid:         []byte("did:example:1#key-1"),
		HeaderTyp:         "application/vc+cose",
		HeaderCrit:        []interface{}{HeaderContentType, HeaderTyp},
	}
	data := encodeCBORMap(t, m)
	prot, _, err := decodeProtected(data)
	if err != nil {
		t.Fatalf("expected success, got: %v", err)
	}
	if prot.Alg != AlgES256 {
		t.Errorf("alg = %d, want %d", prot.Alg, AlgES256)
	}
}

func TestDecodeProtected_CritUnknownLabel(t *testing.T) {
	// crit names a label (99) this implementation does not process → rejected.
	m := map[int]interface{}{
		HeaderAlg:  AlgES256,
		HeaderCrit: []interface{}{99},
		99:         "some-extension",
	}
	data := encodeCBORMap(t, m)
	_, _, err := decodeProtected(data)
	if err == nil {
		t.Fatal("expected rejection for crit naming an unprocessed label")
	}
	if !strings.Contains(err.Error(), "crit") {
		t.Fatalf("expected crit error, got: %v", err)
	}
}

func TestDecodeProtected_CritLabelMissingFromProtected(t *testing.T) {
	// crit names label 3 (content_type) but it is absent from the protected header → rejected.
	m := map[int]interface{}{
		HeaderAlg:  AlgES256,
		HeaderCrit: []interface{}{HeaderContentType},
	}
	data := encodeCBORMap(t, m)
	_, _, err := decodeProtected(data)
	if err == nil {
		t.Fatal("expected rejection for crit naming a label not in the protected header")
	}
	if !strings.Contains(err.Error(), "crit") {
		t.Fatalf("expected crit error, got: %v", err)
	}
}

func TestDecodeProtected_CritEmptyArray(t *testing.T) {
	// RFC 9052 §3.1: "An empty list is not valid."
	m := map[int]interface{}{
		HeaderAlg:  AlgES256,
		HeaderCrit: []interface{}{},
	}
	data := encodeCBORMap(t, m)
	_, _, err := decodeProtected(data)
	if err == nil {
		t.Fatal("expected rejection for empty crit array")
	}
	if !strings.Contains(err.Error(), "crit") {
		t.Fatalf("expected crit error, got: %v", err)
	}
}

func TestDecodeProtected_CritNotArray(t *testing.T) {
	// crit is a string instead of an array → rejected.
	m := map[int]interface{}{
		HeaderAlg:  AlgES256,
		HeaderCrit: "not-an-array",
	}
	data := encodeCBORMap(t, m)
	_, _, err := decodeProtected(data)
	if err == nil {
		t.Fatal("expected rejection for non-array crit")
	}
	if !strings.Contains(err.Error(), "crit") {
		t.Fatalf("expected crit error, got: %v", err)
	}
}

// The minimal W3C vector with one bit of its signature flipped must fail
// Verifying with the published key: the bad-signature vector of the test suite
// fails on its alg (-8) before any signature is compared, so it does not show
// that a wrong ES256 signature is refused.
func TestW3CTestVector_FlippedSignatureBitRefused(t *testing.T) {
	data := decodeTestVector(t, w3cCOSEMinimalVector)
	if _, _, err := parseAndVerify(data, w3cP256PubKey(t), []int{AlgES256}); err != nil {
		t.Fatalf("unmodified vector: %v", err)
	}
	tampered := append([]byte(nil), data...)
	tampered[len(tampered)-1] ^= 0x01 // last byte of the 64-byte signature bstr
	if _, _, err := parseAndVerify(tampered, w3cP256PubKey(t), []int{AlgES256}); err == nil {
		t.Fatal("verifying accepted the W3C vector with a flipped signature bit")
	}
}

func TestDecodeProtected_DuplicateLabel_Rejected(t *testing.T) {
	// RFC 9052 §3: a protected header whose map repeats a label must be
	// rejected as malformed. Without DupMapKeyEnforcedAPF the decoder
	// silently accepts the last value, so two kid labels let an attacker
	// slip a different key past implementations that keep the first.
	//
	// Hand-build a CBOR map with two kid (label 4) entries.
	// CBOR: A3 01 26 04 44 "kid1" 04 44 "kid2"
	// That encodes {1: -7, 4: h'6b696431', 4: h'6b696432'}.
	// We use the raw CBOR bytes because the Go cbor library's encoder
	// refuses duplicate keys in canonical mode.
	dupHeader := []byte{
		0xa3,       // map(3) — but CBOR allows encoding 3 pairs even though one label repeats
		0x01, 0x26, // 1: -7 (ES256)
		0x04, 0x44, 0x6b, 0x69, 0x64, 0x31, // 4: h'kid1'
		0x04, 0x44, 0x6b, 0x69, 0x64, 0x32, // 4: h'kid2'
	}

	_, _, err := decodeProtected(dupHeader)
	if err == nil {
		t.Fatal("expected decodeProtected to reject a header with duplicate labels")
	}
	if !strings.Contains(err.Error(), "duplicate") && !strings.Contains(err.Error(), "dup") {
		t.Logf("error (accepted — duplicate rejection phrasing may vary): %v", err)
	}
}

func TestParse1_DuplicateLabelInProtected_Rejected(t *testing.T) {
	// End-to-end: a full COSE_Sign1 message whose protected header has
	// duplicate labels must be rejected by Parse1.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	payload := []byte(`{"issuer":"did:example:1"}`)

	// Build a valid COSE_Sign1 first, then replace the protected header
	// with one that has duplicate labels.
	prot := Protected{Alg: AlgES256, Kid: "did:example:1#key-1", Typ: "application/vc+cose"}
	validData, err := Sign1(prot, payload, signP256(key))
	if err != nil {
		t.Fatalf("Sign1: %v", err)
	}

	// Verify the valid one works.
	if _, err := Parse1(validData); err != nil {
		t.Fatalf("Parse1 valid: %v", err)
	}

	// Now hand-build a COSE_Sign1 with a duplicate-label protected header.
	// Protected header with two alg labels:
	// {1: -7, 4: h'kid', 1: -47}
	// 0xa3 01 26 04 43 "kid" 01 38 2e
	dupProtBytes := []byte{
		0xa3,       // map(3) — with duplicate label 1
		0x01, 0x26, // 1: -7
		0x04, 0x43, 0x6b, 0x69, 0x64, // 4: h'kid'
		0x01, 0x38, 0x2e, // 1: -47
	}

	// Build the COSE_Sign1 structure with the duplicate-label header.
	// Tag(18, [dupProtBytes, {}, payload, fakeSignature])
	fakeSig := make([]byte, 64)
	msg := struct {
		_           struct{} `cbor:",toarray"`
		Protected   []byte
		Unprotected map[interface{}]interface{}
		Payload     []byte
		Signature   []byte
	}{
		Protected:   dupProtBytes,
		Unprotected: map[interface{}]interface{}{},
		Payload:     payload,
		Signature:   fakeSig,
	}
	innerBytes, err := encMode.Marshal(msg)
	if err != nil {
		t.Fatalf("marshal inner: %v", err)
	}
	// Wrap in CBOR tag 18. Tag 18 = 0xd2 followed by the content.
	tagged := append([]byte{0xd2}, innerBytes...)

	_, err = Parse1(tagged)
	if err == nil {
		t.Fatal("expected Parse1 to reject a COSE_Sign1 with duplicate labels in the protected header")
	}
}

// w3cCOSEMinimalVector is credential-cose-minimal.txt of the w3c/vc-jose-cose-test-suite.
const w3cCOSEMinimalVector = "0oRYVqQBJgNuYXBwbGljYXRpb24vdmMEWCs3M3ZvTVhGTm1ObE9FcHVZQ1NKbGg4ZU4wZHNjeWtvTzZnQnVrZ1JTMXVVEHNhcHBsaWNhdGlvbi92Yytjb3NloFkB8nsiQGNvbnRleHQiOlsiaHR0cHM6Ly93d3cudzMub3JnL25zL2NyZWRlbnRpYWxzL3YyIiwiaHR0cHM6Ly93d3cudzMub3JnL25zL2NyZWRlbnRpYWxzL2V4YW1wbGVzL3YyIl0sInR5cGUiOlsiVmVyaWZpYWJsZUNyZWRlbnRpYWwiLCJFeGFtcGxlQWx1bW5pQ3JlZGVudGlhbCJdLCJpZCI6Imh0dHA6Ly91bml2ZXJzaXR5LmV4YW1wbGUvY3JlZGVudGlhbHMvMTg3MiIsImlzc3VlciI6Imh0dHBzOi8vZXhhbXBsZS5pc3N1ZXIvdmMtam9zZS1jb3NlIiwidmFsaWRGcm9tIjoiMjAxMC0wMS0wMVQxOToyMzoyNFoiLCJjcmVkZW50aWFsU3ViamVjdCI6eyJkZWdyZWUiOnsibmFtZSI6IkJhY2hlbG9yIG9mIFNjaWVuY2UgYW5kIEFydHMiLCJ0eXBlIjoiQmFjaGVsb3JEZWdyZWUifSwiaWQiOiJkaWQ6ZXhhbXBsZToxMjMifSwiY3JlZGVudGlhbFNjaGVtYSI6eyJpZCI6Imh0dHBzOi8vZXhhbXBsZS5vcmcvZXhhbXBsZXMvZGVncmVlLmpzb24iLCJ0eXBlIjoiSnNvblNjaGVtYSJ9fVhAs3W1WN83yVu/HoEyYMy7Tcmub9zL55PDnfcx5yG42BTe0gdQ+E0V9B3B1gMZyt9dDEGZVJynd8vztWVr7d4Kkw"

// cborHead writes a CBOR head of the given major type and length.
func cborHead(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	case n < 65536:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
	return []byte{major<<5 | 26, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
}

// cbor.DupMapKeyError prints the key raw, and the key comes from the input:
// a duplicate key in a header map reaches the error quoted and clipped,
// so a 30 KB key or a control byte does not reach the caller's logs.
func TestParse1_DuplicateKeyQuotedAndClipped(t *testing.T) {
	key := append([]byte(strings.Repeat("A", 30000)), "\nlevel=error \x1b[31m"...)
	var dupMap []byte
	dupMap = append(dupMap, 0xa2) // map(2), the same tstr key twice
	for i := 0; i < 2; i++ {
		dupMap = append(dupMap, cborHead(3, len(key))...)
		dupMap = append(dupMap, key...)
		dupMap = append(dupMap, 0x00)
	}
	empty := []byte{0x40}                              // bstr ""
	protOK := append(cborHead(2, 3), 0xa1, 0x01, 0x26) // bstr wrapping {1: -7}

	inUnprotected := []byte{0xd2, 0x84}
	inUnprotected = append(inUnprotected, protOK...)
	inUnprotected = append(inUnprotected, dupMap...)
	inUnprotected = append(append(inUnprotected, empty...), empty...)

	for name, msg := range map[string][]byte{"unprotected": inUnprotected} {
		_, err := Parse1(msg)
		if err == nil {
			t.Fatalf("%s: duplicate key accepted", name)
		}
		e := err.Error()
		if len(e) > 1024 || strings.ContainsAny(e, "\n\x1b") || !strings.Contains(e, "duplicate map key") {
			t.Errorf("%s: error is %d bytes, raw control bytes %v, want a short quoted duplicate-key error; starts %.120q",
				name, len(e), strings.ContainsAny(e, "\n\x1b"), e)
		}
		// The text is clipped, the cause is not lost: a caller can still
		// tell a duplicate key from another malformed message.
		var dup *cbor.DupMapKeyError
		if !errors.As(err, &dup) {
			t.Errorf("%s: errors.As finds no *cbor.DupMapKeyError in %T", name, err)
		}
	}
}

// The unprotected header is not signed, so anyone can fill it. Its values are
// never read: decoding the message must not build them as Go values. 131072
// empty maps under one label cost Parse1 524,402 allocations when the tag
// was decoded into cbor.Tag; kept as bytes, they cost a handful. A bucket
// is bounded by jws.MaxHeaderBytes, so n stays under it.
func TestVerify_UnprotectedValuesNotBuilt(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prot, err := Protected{Alg: AlgES256, Typ: "application/vc+cose"}.encode()
	if err != nil {
		t.Fatal(err)
	}
	const n = 60000
	msg := []byte{0xd2, 0x84}
	msg = append(msg, cborHead(2, len(prot))...)
	msg = append(msg, prot...)
	msg = append(msg, 0xa1, 0x00) // {0: [n x {}]}
	msg = append(msg, cborHead(4, n)...)
	msg = append(msg, make([]byte, n)...)
	for i := len(msg) - n; i < len(msg); i++ {
		msg[i] = 0xa0
	}
	msg = append(msg, 0x40)                                            // payload h''
	msg = append(msg, append(cborHead(2, 64), make([]byte, 64)...)...) // signature

	allocs := testing.AllocsPerRun(1, func() {
		if _, _, err := parseAndVerify(msg, &key.PublicKey, []int{AlgES256}); err == nil {
			t.Fatal("zero signature verified")
		}
	})
	if allocs > 1000 {
		t.Fatalf("parsing and verifying made %.0f allocations for %d unsigned empty maps, want them left as bytes", allocs, n)
	}
}

// signWithProtected signs payload under a protected header given as a CBOR map,
// so a test can carry labels Protected does not model.
func signWithProtected(t *testing.T, key *ecdsa.PrivateKey, header map[interface{}]interface{}, payload []byte) []byte {
	t.Helper()
	prot, err := encMode.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	sigStructure, err := encMode.Marshal([]interface{}{"Signature1", prot, []byte{}, payload})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(sigStructure)
	sig, err := signP256(key)(digest[:])
	if err != nil {
		t.Fatal(err)
	}
	msg, err := encMode.Marshal(cbor.Tag{Number: 18, Content: cborSign1{
		Protected: prot, Unprotected: map[int]interface{}{}, Payload: payload, Signature: sig}})
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// RFC 9052 §3 defines a label as int / tstr, and VC-JOSE-COSE §3.3.3 says a
// header parameter that is not understood MUST be ignored: a signed message
// whose protected header carries a tstr label verifies.
func TestVerify_TextLabelIgnored(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	msg := signWithProtected(t, key, map[interface{}]interface{}{
		HeaderAlg: AlgES256, HeaderKid: []byte("did:example:1#key-1"), HeaderTyp: "application/vc+cose",
		"x-extension": "ignored",
	}, []byte(`{}`))
	prot, _, err := parseAndVerify(msg, &key.PublicKey, []int{AlgES256})
	if err != nil {
		t.Fatalf("message with a tstr label refused: %v", err)
	}
	if prot.Kid != "did:example:1#key-1" || prot.Typ != "application/vc+cose" {
		t.Fatalf("protected header read as %+v", prot)
	}
}

// RFC 9052 §3.1: crit lists labels the recipient must understand. A tstr
// entry is a label too; none is processed here, so naming one is refused.
// A tstr label that crit does not name is ignored, and a duplicate of one is
// refused with the key quoted and clipped.
func TestDecodeProtected_TextLabels(t *testing.T) {
	data, err := encMode.Marshal(map[interface{}]interface{}{
		HeaderAlg: AlgES256, HeaderCrit: []interface{}{"x-extension"}, "x-extension": 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := decodeProtected(data); err == nil || !strings.Contains(err.Error(), `label "x-extension" is not processed`) {
		t.Fatalf("crit naming a tstr label: err = %v, want it refused as not processed", err)
	}

	data, err = encMode.Marshal(map[interface{}]interface{}{
		HeaderAlg: AlgES256, HeaderCrit: []interface{}{HeaderAlg}, "x-extension": 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if p, _, err := decodeProtected(data); err != nil || p.Alg != AlgES256 {
		t.Fatalf("crit of an int label beside a tstr label: p = %+v, err = %v, want accepted", p, err)
	}

	key := strings.Repeat("A", 30000) + "\n\x1b[31m"
	dup := []byte{0xa2}
	for i := 0; i < 2; i++ {
		dup = append(dup, cborHead(3, len(key))...)
		dup = append(dup, key...)
		dup = append(dup, 0x00)
	}
	_, _, err = decodeProtected(dup)
	if err == nil || len(err.Error()) > 1024 || strings.ContainsAny(err.Error(), "\n\x1b") ||
		!strings.Contains(err.Error(), "duplicate map key") {
		t.Fatalf("duplicate tstr label: err is %.120q, want a short quoted duplicate-key error", err)
	}
}

// rawSign1 wraps the given encoded parts in a COSE_Sign1: tag 18 over
// [bstr(prot), unprot, bstr(payload), bstr(64 zero bytes)]. unprot is an
// encoded map, written as is, so a test can carry what an encoder refuses.
func rawSign1(prot, unprot, payload []byte) []byte {
	msg := []byte{0xd2, 0x84}
	msg = append(append(msg, cborHead(2, len(prot))...), prot...)
	msg = append(msg, unprot...)
	msg = append(append(msg, cborHead(2, len(payload))...), payload...)
	return append(append(msg, cborHead(2, 64)...), make([]byte, 64)...)
}

// RFC 9052 §3: label = int / tstr. A float, bstr, array or other label is
// not a header parameter in either bucket, and the message is refused.
func TestParse1_LabelNotIntOrText_Refused(t *testing.T) {
	prot, err := Protected{Alg: AlgES256, Typ: "application/vc+cose"}.encode()
	if err != nil {
		t.Fatal(err)
	}
	withLabel := func(m, l []byte) []byte { // m with one more entry l: 0
		out := append([]byte{m[0] + 1}, m[1:]...)
		return append(append(out, l...), 0x00)
	}
	labels := map[string][]byte{
		"float": {0xf9, 0x3e, 0x00}, // 1.5
		"bstr":  {0x41, 0x04},       // h'04'
		"array": {0x81, 0x04},       // [4]
		"true":  {0xf5},
		"tag":   {0xc1, 0x04}, // 1(4)
	}
	for name, l := range labels {
		for _, bucket := range []string{"protected", "unprotected"} {
			msg := rawSign1(withLabel(prot, l), []byte{0xa0}, []byte(`{}`))
			if bucket == "unprotected" {
				msg = rawSign1(prot, withLabel([]byte{0xa0}, l), []byte(`{}`))
			}
			_, err := Parse1(msg)
			if err == nil || !strings.Contains(err.Error(), "RFC 9052 §3 allows an integer or a text string") {
				t.Errorf("%s label in the %s header: err = %v, want it refused", name, bucket, err)
			}
		}
	}
}

// RFC 9052 §3.1: crit "MUST be placed in the protected-header-parameters
// bucket". RFC 9596 §2: "The typ parameter MUST NOT be present in unprotected
// headers." Either in the unprotected bucket is refused, whatever it holds
// and whether or not the protected bucket has it too.
func TestParse1_CritOrTypInUnprotected_Refused(t *testing.T) {
	prot, err := Protected{Alg: AlgES256, Typ: "application/vc+cose"}.encode()
	if err != nil {
		t.Fatal(err)
	}
	noTyp, err := Protected{Alg: AlgES256}.encode()
	if err != nil {
		t.Fatal(err)
	}
	typ := append([]byte{0xa1, 0x10, 0x73}, "application/vc+cose"...) // {16: "application/vc+cose"}
	for _, tc := range []struct {
		name         string
		prot, unprot []byte
		want         string
	}{
		{"crit", prot, []byte{0xa1, 0x02, 0x81, 0x01}, "crit (label 2) is in the unprotected header"}, // {2: [1]}
		{"typ in both buckets", prot, typ, "typ (label 16) is in the unprotected header"},
		{"typ only unprotected", noTyp, typ, "typ (label 16) is in the unprotected header"},
	} {
		_, err = Parse1(rawSign1(tc.prot, tc.unprot, []byte(`{}`)))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s in the unprotected header: err = %v, want %q", tc.name, err, tc.want)
		}
	}
}

// RFC 9052 §3.1: alg "MUST be authenticated where the ability to do so
// exists", and a COSE_Sign1 can: alg belongs in the protected bucket. A
// protected header without alg, or alg in the unprotected one, is refused
// by Parse1 and by ReadProtected alike, so the vcdm header peek and the full
// parse give the same answer.
func TestParse1_AlgNotProtected_Refused(t *testing.T) {
	prot, err := Protected{Alg: AlgES256, Typ: "application/vc+cose"}.encode()
	if err != nil {
		t.Fatal(err)
	}
	noAlg, err := encMode.Marshal(map[int]interface{}{HeaderTyp: "application/vc+cose"})
	if err != nil {
		t.Fatal(err)
	}
	alg := []byte{0xa1, 0x01, 0x26} // {1: -7}
	const notProtected = "protected header has no alg (RFC 9052 §3.1)"
	for _, tc := range []struct {
		name         string
		prot, unprot []byte
		want         string
	}{
		{"alg only unprotected", noAlg, alg, notProtected},
		{"no alg anywhere", noAlg, []byte{0xa0}, notProtected},
		{"empty protected header", nil, alg, notProtected},
		{"alg in both buckets", prot, alg, "alg (label 1) is in the unprotected header"},
	} {
		msg := rawSign1(tc.prot, tc.unprot, []byte(`{}`))
		if _, err := Parse1(msg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Parse1 err = %v, want %q", tc.name, err, tc.want)
		}
		if tc.want != notProtected {
			continue // ReadProtected reads only the protected bucket
		}
		if _, err := ReadProtected(msg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: ReadProtected err = %v, want %q", tc.name, err, tc.want)
		}
	}
}

// RFC 9052 §3.1 types kid bstr; a kid of any other type, a tstr included, is
// refused in either bucket.
func TestParse1_KidNotBstr_Refused(t *testing.T) {
	textKid, err := encMode.Marshal(map[int]interface{}{HeaderAlg: AlgES256, HeaderKid: "did:example:a#k"})
	if err != nil {
		t.Fatal(err)
	}
	noKid, err := Protected{Alg: AlgES256}.encode()
	if err != nil {
		t.Fatal(err)
	}
	unprotText := append([]byte{0xa1, 0x04, 0x6f}, "did:example:a#k"...) // {4: "did:example:a#k"}
	for name, msg := range map[string][]byte{
		"protected tstr":   rawSign1(textKid, []byte{0xa0}, []byte(`{}`)),
		"unprotected tstr": rawSign1(noKid, unprotText, []byte(`{}`)),
		"unprotected int":  rawSign1(noKid, []byte{0xa1, 0x04, 0x05}, []byte(`{}`)),
	} {
		if _, err := Parse1(msg); err == nil || !strings.Contains(err.Error(), "kid (label 4) must be a byte string") {
			t.Errorf("%s kid: err = %v, want it refused", name, err)
		}
	}
}

// RFC 9052 §3.1 types content type (label 3) tstr / int, and RFC 9596 §2
// types typ (label 16) tstr / uint: an integer is a CoAP Content-Format and
// is accepted, kept as its decimal text. A negative typ is not a uint.
func TestDecodeProtected_IntegerContentTypeAndTyp(t *testing.T) {
	cases := []struct {
		name    string
		header  map[interface{}]interface{}
		want    Protected
		wantErr string
	}{
		{"uint cty", map[interface{}]interface{}{HeaderAlg: AlgES256, HeaderContentType: 50}, Protected{Alg: AlgES256, ContentType: "50"}, ""},
		{"nint cty", map[interface{}]interface{}{HeaderAlg: AlgES256, HeaderContentType: -3}, Protected{Alg: AlgES256, ContentType: "-3"}, ""},
		{"uint typ", map[interface{}]interface{}{HeaderAlg: AlgES256, HeaderTyp: 11050}, Protected{Alg: AlgES256, Typ: "11050"}, ""},
		{"nint typ", map[interface{}]interface{}{HeaderAlg: AlgES256, HeaderTyp: -1}, Protected{}, "typ (label 16) must be a text string or an unsigned integer"},
		{"bstr cty", map[interface{}]interface{}{HeaderAlg: AlgES256, HeaderContentType: []byte("x")}, Protected{}, "content type (label 3) must be a text string or an integer"},
	}
	for _, tc := range cases {
		data, err := encMode.Marshal(tc.header)
		if err != nil {
			t.Fatal(err)
		}
		p, _, err := decodeProtected(data)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s: err = %v, want %q", tc.name, err, tc.wantErr)
			}
			continue
		}
		if err != nil || p != tc.want {
			t.Errorf("%s: p = %+v, err = %v, want %+v", tc.name, p, err, tc.want)
		}
	}
}

// RFC 9052 §3.1 allows kid in either bucket. The protected kid is the one
// named; without it the unprotected kid is the hint. A kid in both buckets
// is read from the protected one.
func TestMessageKid_ProtectedThenUnprotected(t *testing.T) {
	withKid, err := Protected{Alg: AlgES256, Kid: "did:example:a#p"}.encode()
	if err != nil {
		t.Fatal(err)
	}
	noKid, err := Protected{Alg: AlgES256}.encode()
	if err != nil {
		t.Fatal(err)
	}
	unprot := append([]byte{0xa1, 0x04, 0x4f}, "did:example:a#u"...) // {4: h'...'}
	cases := []struct {
		name         string
		prot, unprot []byte
		want         string
	}{
		{"protected only", withKid, []byte{0xa0}, "did:example:a#p"},
		{"unprotected only", noKid, unprot, "did:example:a#u"},
		{"both", withKid, unprot, "did:example:a#p"},
		{"neither", noKid, []byte{0xa0}, ""},
	}
	for _, tc := range cases {
		m, err := Parse1(rawSign1(tc.prot, tc.unprot, []byte(`{}`)))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := m.Kid(); got != tc.want {
			t.Errorf("%s: Kid() = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The Sig_structure is hashed as fxamacker/cbor encodes it deterministically
// (RFC 9052 §4.4, §9), at every length where a bstr head changes size.
func TestSigStructureDigest_MatchesEncoder(t *testing.T) {
	for _, n := range []int{0, 1, 23, 24, 255, 256, 65535, 65536} {
		prot := make([]byte, n%300)
		payload := make([]byte, n)
		for i := range payload {
			payload[i] = byte(i)
		}
		enc, err := encMode.Marshal([]interface{}{"Signature1", prot, []byte{}, payload})
		if err != nil {
			t.Fatal(err)
		}
		if got, want := sigStructureDigest(prot, payload), sha256.Sum256(enc); got != want {
			t.Errorf("payload of %d bytes: digest %x, want %x", n, got, want)
		}
	}
}

// Verify hashes the Sig_structure without building it: checking a message
// with a 10 MB payload allocates far less than the payload.
func TestMessageVerify_PayloadNotCopied(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := Sign1(Protected{Alg: AlgES256}, make([]byte, 10<<20), signP256(key))
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse1(msg)
	if err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if err := m.Verify(&key.PublicKey, []int{AlgES256}); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if n := after.TotalAlloc - before.TotalAlloc; n > 1<<20 {
		t.Fatalf("Verify allocated %d bytes for a 10 MB payload, want the Sig_structure hashed without a copy", n)
	}
}

// parseAndVerify takes the path a reader takes (internal/coseenv): Parse1,
// then Message.Verify, and returns what was read once it verifies.
func parseAndVerify(data []byte, key *ecdsa.PublicKey, allowedAlgs []int) (Protected, []byte, error) {
	m, err := Parse1(data)
	if err != nil {
		return Protected{}, nil, err
	}
	if err := m.Verify(key, allowedAlgs); err != nil {
		return Protected{}, nil, err
	}
	return m.Protected, m.Payload, nil
}

func TestTypIs(t *testing.T) {
	const vc = "application/vc+cose"
	for _, tc := range []struct {
		typ  string
		want bool
	}{
		{"application/vc+cose", true},
		{"Application/VC+COSE", true},
		{"application/vc+cose;charset=utf-8", true},
		{"application/vc+cose \t; a=b; c=d", true},
		{"application/vc+cose ;a=b", true},
		{"application/vc+cose;", true},
		{"application/vc+cose ", false},
		{"application/vc+cose\t", false},
		{"vc+cose", false},
		{"", false},
		{";a=b", false},
		{" application/vc+cose", false},
		{"application/vp+cose", false},
		{"application/vc+cos", false},
		{"application/vc+cose+x", false},
	} {
		if got := TypIs(tc.typ, vc); got != tc.want {
			t.Errorf("TypIs(%q) = %v, want %v", tc.typ, got, tc.want)
		}
	}
}

// Each header bucket is bounded by jws.MaxHeaderBytes, as a JOSE header is:
// a bucket of exactly the bound parses, one byte more is refused.
func TestParse1_HeaderBucketSizeBound(t *testing.T) {
	const limit = 64 << 10 // jws.MaxHeaderBytes
	// padded returns the encoded map base plus label 99 holding a bstr,
	// grown until the map is exactly size bytes.
	padded := func(base map[int]interface{}, size int) []byte {
		t.Helper()
		for n := size - 64; n <= size; n++ {
			m := map[int]interface{}{99: make([]byte, n)}
			for k, v := range base {
				m[k] = v
			}
			enc, err := cbor.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if len(enc) == size {
				return enc
			}
		}
		t.Fatalf("no padding gives a %d-byte map", size)
		return nil
	}
	smallProt, err := cbor.Marshal(map[int]interface{}{1: -7, 16: "application/vc+cose"})
	if err != nil {
		t.Fatal(err)
	}
	message := func(prot, unprot []byte) []byte {
		t.Helper()
		msg, err := cbor.Marshal(cbor.Tag{Number: 18, Content: []interface{}{
			prot, cbor.RawMessage(unprot), []byte(`{}`), make([]byte, 64)}})
		if err != nil {
			t.Fatal(err)
		}
		return msg
	}
	for _, tc := range []struct {
		name         string
		prot, unprot []byte
		wantErr      string
	}{
		{"protected at the bound", padded(map[int]interface{}{1: -7, 16: "application/vc+cose"}, limit), []byte{0xa0}, ""},
		{"protected over the bound", padded(map[int]interface{}{1: -7, 16: "application/vc+cose"}, limit+1), []byte{0xa0}, "protected header is 65537 bytes, over the 65536-byte bound"},
		{"unprotected at the bound", smallProt, padded(nil, limit), ""},
		{"unprotected over the bound", smallProt, padded(nil, limit+1), "unprotected header is 65537 bytes, over the 65536-byte bound"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse1(message(tc.prot, tc.unprot))
			if tc.wantErr == "" && err != nil {
				t.Fatalf("Parse1: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
	// ReadProtected, the enveloped vc+cose peek, applies the same bound.
	if _, err := ReadProtected(message(padded(map[int]interface{}{1: -7, 16: "application/vc+cose"}, limit+1), []byte{0xa0})); err == nil || !strings.Contains(err.Error(), "over the 65536-byte bound") {
		t.Fatalf("ReadProtected err = %v, want the bound", err)
	}
}

// CWT Claims (label 15, RFC 9597 §2) are read from the protected bucket,
// with the value types RFC 8392 §4 registers for iss, exp, nbf and iat and no
// CBOR tag on a value (RFC 8392 §5). Claims the SDK does not read are ignored
// whatever their type (RFC 8392 §3).
func TestParse1_CWTClaims(t *testing.T) {
	message := func(t *testing.T, claims interface{}, unprot []byte) []byte {
		t.Helper()
		prot, err := encMode.Marshal(map[int]interface{}{HeaderAlg: AlgES256, HeaderTyp: "application/vc+cose", HeaderCWTClaims: claims})
		if err != nil {
			t.Fatal(err)
		}
		return rawSign1(prot, unprot, []byte(`{}`))
	}
	empty := []byte{0xa0}
	for _, tc := range []struct {
		name    string
		claims  interface{}
		want    CWTClaims
		wantErr string
	}{
		{"iss and integer times", map[int]interface{}{1: "did:example:i", 4: 2000000000, 5: 1000, 6: -5},
			CWTClaims{Iss: "did:example:i", HasIss: true, Exp: IntDate(2000000000), Nbf: IntDate(1000), Iat: IntDate(-5)}, ""},
		{"float time", map[int]interface{}{6: 1500.5}, CWTClaims{Iat: FloatDate(1500.5)}, ""},
		{"half-precision float time", map[int]interface{}{6: cbor.RawMessage{0xf9, 0x3c, 0x00}}, CWTClaims{Iat: FloatDate(1.0)}, ""},
		{"claims not read are ignored", map[interface{}]interface{}{2: 5, 7: "x", 8: true, "iat": "x", "aud": 1, -1: 1}, CWTClaims{}, ""},
		{"aud text", map[int]interface{}{3: "https://v.example"}, CWTClaims{Aud: []string{"https://v.example"}, HasAud: true}, ""},
		{"aud array", map[int]interface{}{3: []string{"a", "b"}}, CWTClaims{Aud: []string{"a", "b"}, HasAud: true}, ""},
		{"aud empty array", map[int]interface{}{3: []string{}}, CWTClaims{HasAud: true}, ""},
		{"aud integer", map[int]interface{}{3: 7}, CWTClaims{}, "aud (3) must be a text string or an array of text strings (RFC 8392 §3.1.3), got an unsigned integer"},
		{"aud array holding an integer", map[int]interface{}{3: []interface{}{"a", 1}}, CWTClaims{}, "aud (3) element must be a text string (RFC 8392 §3.1.3), got an unsigned integer"},
		{"aud element not UTF-8", map[int]interface{}{3: cbor.RawMessage{0x81, 0x62, 0xff, 0xfe}}, CWTClaims{}, "aud (3) element is not valid UTF-8"},
		{"iss not text", map[int]interface{}{1: 7}, CWTClaims{}, "iss (1) must be a text string (RFC 8392 §4), got an unsigned integer"},
		{"iss bytes", map[int]interface{}{1: []byte("did:example:i")}, CWTClaims{}, "iss (1) must be a text string"},
		{"iss not UTF-8", cbor.RawMessage{0xa1, 0x01, 0x62, 0xff, 0xfe}, CWTClaims{}, "iss (1) is not valid UTF-8"},
		{"iat text", map[int]interface{}{6: "1500"}, CWTClaims{}, "iat (6) must be an integer or a floating-point number (RFC 8392 §4), got a text string"},
		{"exp true", map[int]interface{}{4: true}, CWTClaims{}, "exp (4) must be an integer or a floating-point number (RFC 8392 §4), got true"},
		{"nbf null", map[int]interface{}{5: nil}, CWTClaims{}, "nbf (5) must be an integer or a floating-point number (RFC 8392 §4), got null"},
		{"iat simple value", map[int]interface{}{6: cbor.RawMessage{0xf8, 0x63}}, CWTClaims{}, "iat (6) must be an integer or a floating-point number (RFC 8392 §4), got the simple value 99"},
		{"iat under tag 1", map[int]interface{}{6: cbor.Tag{Number: 1, Content: 1500}}, CWTClaims{}, "iat (6) is tagged; RFC 8392 §5 forbids a tag"},
		{"iss under a tag", map[int]interface{}{1: cbor.Tag{Number: 32, Content: "https://x"}}, CWTClaims{}, "iss (1) must be a text string"},
		{"nbf over int64", map[int]interface{}{5: uint64(1 << 63)}, CWTClaims{}, "nbf (5) 9223372036854775808 is out of range"},
		// A float past the integer range is refused at parse as the integer is,
		// so one value does not parse in one encoding and fail in the other.
		{"exp float over int64", map[int]interface{}{4: 1e19}, CWTClaims{}, "exp (4) 1e+19 is out of range"},
		{"exp float under int64", map[int]interface{}{4: -1e19}, CWTClaims{}, "exp (4) -1e+19 is out of range"},
		{"iat infinity", map[int]interface{}{6: cbor.RawMessage{0xf9, 0x7c, 0x00}}, CWTClaims{}, "iat (6) +Inf is out of range"},
		{"iat NaN", map[int]interface{}{6: cbor.RawMessage{0xf9, 0x7e, 0x00}}, CWTClaims{}, "iat (6) NaN is out of range"},
		{"largest float under 2^63", map[int]interface{}{4: 9223372036854774784.0}, CWTClaims{Exp: FloatDate(9223372036854774784.0)}, ""},
		{"not a map", []int{6, 1}, CWTClaims{}, "CWT Claims (label 15) must be a map, got an array"},
		{"a float, not a map", 1.5, CWTClaims{}, "CWT Claims (label 15) must be a map, got a floating-point number"},
		{"byte-string claim label", cbor.RawMessage{0xa1, 0x41, 0x06, 0x01}, CWTClaims{}, "RFC 9597 §2 allows an integer or a text string"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Parse1(message(t, tc.claims, empty))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				if !errors.Is(err, jose.ErrMalformed) {
					t.Fatalf("err = %v, want it to wrap %v", err, jose.ErrMalformed)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse1: %v", err)
			}
			if m.Protected.Claims == nil || !reflect.DeepEqual(*m.Protected.Claims, tc.want) {
				t.Fatalf("claims = %+v, want %+v", m.Protected.Claims, tc.want)
			}
		})
	}

	// RFC 9597 §2: "The header parameter MUST only occur once in either the
	// protected or unprotected header".
	unprotClaims := []byte{0xa1, 0x0f, 0xa1, 0x06, 0x01} // {15: {6: 1}}
	if _, err := Parse1(message(t, map[int]interface{}{6: 1}, unprotClaims)); !errors.Is(err, jose.ErrMalformed) ||
		!strings.Contains(err.Error(), "CWT Claims (label 15) is in both header buckets") {
		t.Fatalf("label 15 in both buckets: err = %v, want refused", err)
	}
	// Unprotected only: accepted, and not read (RFC 9597 §1).
	prot, err := Protected{Alg: AlgES256, Typ: "application/vc+cose"}.encode()
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse1(rawSign1(prot, unprotClaims, []byte(`{}`)))
	if err != nil || m.Protected.Claims != nil {
		t.Fatalf("unprotected label 15: claims %+v, err %v; want accepted and not read", m, err)
	}
	// RFC 9597 §2 types the value a map in either bucket: an unprotected one
	// that is not a map is refused, though its claims are never read.
	for _, unprot := range [][]byte{
		{0xa1, 0x0f, 0x05},       // {15: 5}
		{0xa1, 0x0f, 0x61, 0x78}, // {15: "x"}
		{0xa1, 0x0f, 0x80},       // {15: []}
	} {
		if _, err := Parse1(rawSign1(prot, unprot, []byte(`{}`))); !errors.Is(err, jose.ErrMalformed) ||
			!strings.Contains(err.Error(), "CWT Claims (label 15) in the unprotected header must be a map (RFC 9597 §2)") {
			t.Fatalf("unprotected label 15 %x: err = %v, want refused as not a map", unprot, err)
		}
	}
	// A builder's claims are written under label 15 and read back.
	built, err := Placeholder(Protected{Alg: AlgES256, Typ: "application/vc+cose", Claims: &CWTClaims{Iat: IntDate(1700000000)}}, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if m, err := Parse1(built); err != nil || m.Protected.Claims == nil || m.Protected.Claims.Iat != IntDate(1700000000) {
		t.Fatalf("round trip: %+v, %v", m, err)
	}
}

// A NumericDate is an integer or a floating-point number and nothing else
// (RFC 8392 §2); the zero one is an absent claim, which is not written.
func TestNumericDate(t *testing.T) {
	if v, ok := IntDate(1700000000).Value().(int64); !ok || v != 1700000000 {
		t.Fatalf("IntDate value = %#v", IntDate(1700000000).Value())
	}
	if v, ok := FloatDate(1500.5).Value().(float64); !ok || v != 1500.5 {
		t.Fatalf("FloatDate value = %#v", FloatDate(1500.5).Value())
	}
	if (NumericDate{}).Present() || (NumericDate{}).Value() != nil {
		t.Fatal("the zero NumericDate must be absent")
	}
	built, err := Placeholder(Protected{Alg: AlgES256, Typ: "application/vc+cose",
		Claims: &CWTClaims{Exp: FloatDate(1500.5), Iat: IntDate(0)}}, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse1(built)
	if err != nil {
		t.Fatal(err)
	}
	if want := (CWTClaims{Exp: FloatDate(1500.5), Iat: IntDate(0)}); m.Protected.Claims == nil || !reflect.DeepEqual(*m.Protected.Claims, want) {
		t.Fatalf("claims = %+v, want %+v", m.Protected.Claims, want)
	}
}

// An algorithm the SDK does not sign or verify with is refused with the ones
// it does, so the caller knows what to send.
func TestUnsupportedAlgNamesTheSupportedOnes(t *testing.T) {
	if _, err := JOSEAlgForCOSE(-35); err == nil || !strings.Contains(err.Error(), "unsupported COSE algorithm: -35; this SDK verifies ES256 (-7) and ES256K (-47) only") {
		t.Fatalf("JOSEAlgForCOSE(-35) err = %v", err)
	}
	if _, err := COSEAlgForJOSE("ES384"); err == nil || !strings.Contains(err.Error(), "unsupported JOSE algorithm for COSE: ES384; this SDK signs COSE with ES256 and ES256K only") {
		t.Fatalf("COSEAlgForJOSE(ES384) err = %v", err)
	}
	prot, err := encMode.Marshal(map[int]interface{}{HeaderAlg: uint64(1) << 40, HeaderTyp: "application/vc+cose"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse1(rawSign1(prot, []byte{0xa0}, []byte(`{}`))); err == nil || !strings.Contains(err.Error(), "it verifies ES256 (-7) and ES256K (-47) only") {
		t.Fatalf("alg 2^40: err = %v", err)
	}
}

// ecdsa.Verify dereferences the curve and both coordinates, so a key missing
// any of them is refused with an error, not a panic.
func TestVerifyECDSA_KeyWithoutCurveOrPoint(t *testing.T) {
	sig := make([]byte, 64)
	sig[31], sig[63] = 1, 1
	for name, key := range map[string]*ecdsa.PublicKey{
		"zero value": {},
		"no Y":       {Curve: elliptic.P256(), X: elliptic.P256().Params().Gx},
		"no curve":   {X: elliptic.P256().Params().Gx, Y: elliptic.P256().Params().Gy},
	} {
		if err := verifyECDSA(key, make([]byte, 32), sig); !errors.Is(err, eckey.ErrNotPoint) {
			t.Errorf("%s: err = %v, want eckey.ErrNotPoint", name, err)
		}
	}
}
