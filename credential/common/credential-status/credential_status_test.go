package credentialstatus

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/common/util"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/safehttp"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/jose"
	josejwt "github.com/pilacorp/go-credential-sdk/jose/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

// testHTTPClient returns a plain HTTP client without the SSRF-safe dialer,
// so tests can reach httptest servers on 127.0.0.1.
func testHTTPClient() *http.Client {
	return &http.Client{Timeout: 10 * time.Second}
}

const testIssuerDID = "did:example:issuer"
const testVMFragment = "key-1"
const testVMID = testIssuerDID + "#" + testVMFragment

// buildW3CEncodedList creates a W3C-conformant encodedList (u prefix, gzip,
// MSB-first, 16 KB padded). revoked lists the bit positions to set.
func buildW3CEncodedList(t *testing.T, revoked []int) string {
	t.Helper()
	const minBytes = 16384 // 16 KB

	bs := make([]byte, minBytes)
	for _, pos := range revoked {
		byteIdx := pos / 8
		bitIdx := 7 - (pos % 8) // MSB-first
		if byteIdx >= len(bs) {
			t.Fatalf("position %d exceeds 16 KB bitstring", pos)
		}
		bs[byteIdx] |= 1 << uint(bitIdx)
	}

	encoded, err := util.CompressToBase64URL(bs)
	require.NoError(t, err)
	return "u" + encoded // multibase prefix
}

// buildLegacyEncodedList creates a legacy (authen-service) encodedList: gzip,
// base64url-no-pad, LSB-first, no prefix, no minimum size.
func buildLegacyEncodedList(t *testing.T, size int, revoked []int) string {
	t.Helper()
	bs := make([]byte, size)
	for _, pos := range revoked {
		byteIdx := pos / 8
		bitIdx := pos % 8 // LSB-first
		if byteIdx >= len(bs) {
			t.Fatalf("position %d exceeds bitstring of size %d", pos, size)
		}
		bs[byteIdx] |= 1 << uint(bitIdx)
	}

	encoded, err := util.CompressToBase64URL(bs)
	require.NoError(t, err)
	return encoded
}

// testKeyPair generates a fresh P-256 key and builds a resolver, signer, and
// DID document.
func testKeyPair(t *testing.T) (*ecdsa.PrivateKey, verificationmethod.ResolverProvider) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	vm, err := verificationmethod.NewP256VM(testIssuerDID, testVMFragment, &priv.PublicKey)
	require.NoError(t, err)
	doc := verificationmethod.NewDIDDocument(testIssuerDID, vm)
	resolver := verificationmethod.NewStaticResolver(doc)
	return priv, resolver
}

// signStatusListCredential builds and signs a status list credential as a
// JSONMap, the same way authen-service does (ecdsa-rdfc-2019 proof).
func signStatusListCredential(t *testing.T, priv *ecdsa.PrivateKey, issuer, purpose, encodedList string) map[string]interface{} {
	t.Helper()
	return signStatusListCredentialFor(t, priv, issuer, purpose, encodedList, "assertionMethod")
}

// signStatusListCredentialFor is signStatusListCredential with the proof made
// for proofPurpose.
func signStatusListCredentialFor(t *testing.T, priv *ecdsa.PrivateKey, issuer, purpose, encodedList, proofPurpose string) map[string]interface{} {
	t.Helper()
	now := time.Now().UTC()
	vc := jsonmap.JSONMap{
		"@context": []interface{}{
			"https://www.w3.org/ns/credentials/v2",
		},
		"type":       []interface{}{"VerifiableCredential", "BitstringStatusListCredential"},
		"id":         issuer + "/status/0",
		"issuer":     issuer,
		"validFrom":  now.Add(-1 * time.Hour).Format(time.RFC3339),
		"validUntil": now.Add(24 * time.Hour).Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{
			"id":            issuer + "/status/0#list",
			"type":          "BitstringStatusList",
			"statusPurpose": purpose,
			"encodedList":   encodedList,
		},
	}

	sp, err := signer.NewP256Provider(priv)
	require.NoError(t, err)
	err = vc.AddECDSAProof(sp, testVMID, proofPurpose)
	require.NoError(t, err)

	return map[string]interface{}(vc)
}

// serveStatusList starts an httptest server that returns the given VC wrapped
// in {"data": <vc>}.
func serveStatusList(t *testing.T, vc map[string]interface{}) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]interface{}{"data": vc}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(server.Close)
	return server
}

// ---------------------------------------------------------------------------
// CheckBitStatus tests
// ---------------------------------------------------------------------------

func TestCheckBitStatus_W3C_Index0Revoked(t *testing.T) {
	encoded := buildW3CEncodedList(t, []int{0})
	subject := StatusListCredentialSubject{
		EncodedList:   encoded,
		StatusPurpose: "revocation",
	}

	isSet, err := CheckBitStatus(0, subject, "revocation")
	require.NoError(t, err)
	assert.True(t, isSet, "position 0 should be set (revoked)")

	isSet, err = CheckBitStatus(7, subject, "revocation")
	require.NoError(t, err)
	assert.False(t, isSet, "position 7 should not be set")
}

func TestCheckBitStatus_W3C_MultiplePositions(t *testing.T) {
	encoded := buildW3CEncodedList(t, []int{0, 7, 100})
	subject := StatusListCredentialSubject{
		EncodedList:   encoded,
		StatusPurpose: "revocation",
	}

	for _, pos := range []int{0, 7, 100} {
		isSet, err := CheckBitStatus(pos, subject, "revocation")
		require.NoError(t, err)
		assert.True(t, isSet, "position %d should be set", pos)
	}
	for _, pos := range []int{1, 6, 8, 99, 101} {
		isSet, err := CheckBitStatus(pos, subject, "revocation")
		require.NoError(t, err)
		assert.False(t, isSet, "position %d should not be set", pos)
	}
}

func TestCheckBitStatus_W3C_Under16KB_Refused(t *testing.T) {
	// Build a small bitstring (128 bytes), gzip it, prepend 'u'.
	small := make([]byte, 128)
	small[0] = 0x80 // MSB of byte 0 set
	encoded, err := util.CompressToBase64URL(small)
	require.NoError(t, err)
	encoded = "u" + encoded

	subject := StatusListCredentialSubject{
		EncodedList:   encoded,
		StatusPurpose: "revocation",
	}

	_, err = CheckBitStatus(0, subject, "revocation")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "16 KB")
}

func TestCheckBitStatus_Legacy_Unchanged(t *testing.T) {
	// Legacy authen-style: 128 bytes (1024 bits), LSB-first, position 0 set.
	encoded := buildLegacyEncodedList(t, 128, []int{0})
	subject := StatusListCredentialSubject{
		EncodedList:   encoded,
		StatusPurpose: "revocation",
	}

	isSet, err := CheckBitStatus(0, subject, "revocation")
	require.NoError(t, err)
	assert.True(t, isSet, "legacy position 0 should be set")

	isSet, err = CheckBitStatus(1, subject, "revocation")
	require.NoError(t, err)
	assert.False(t, isSet, "legacy position 1 should not be set")
}

func TestCheckBitStatus_Legacy_StartsWithH_NeverW3C(t *testing.T) {
	// A legacy list's base64url always starts with 'H' (gzip magic bytes
	// 0x1f 0x8b encode to "H4sI..."). Verify it is never mistaken for W3C.
	encoded := buildLegacyEncodedList(t, 128, []int{0})
	assert.True(t, len(encoded) > 0 && encoded[0] == 'H',
		"legacy encodedList should start with 'H', got %q", string(encoded[0]))

	subject := StatusListCredentialSubject{
		EncodedList:   encoded,
		StatusPurpose: "revocation",
	}

	// Should succeed as legacy (not fail with 16KB check).
	isSet, err := CheckBitStatus(0, subject, "revocation")
	require.NoError(t, err)
	assert.True(t, isSet)
}

// The encodedList W3C prints in Bitstring Status List v1.0 (REC 15 May 2025,
// Examples 3 and 5) is 131,072 bits, none set, so the credential of Example 4,
// at index 94567, is not revoked.
func TestVerifyAndCheckStatus_W3CPrintedList(t *testing.T) {
	const printed = "uH4sIAAAAAAAAA-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA"
	priv, resolver := testKeyPair(t)
	server := serveStatusList(t, signStatusListCredential(t, priv, testIssuerDID, "revocation", printed))
	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver))

	list, err := client.VerifyStatusList(server.URL, "revocation", testIssuerDID)
	require.NoError(t, err)
	for position := range 131072 {
		if set, err := list.IsSet(position); err != nil || set {
			t.Fatalf("position %d: set %v, error %v, want a clear bit", position, set, err)
		}
	}
	_, err = list.IsSet(131072)
	require.ErrorIs(t, err, ErrRange)
	require.NoError(t, client.VerifyAndCheckStatus(server.URL, 94567, "revocation", testIssuerDID))
}

func TestCheckBitStatus_PurposeMismatch(t *testing.T) {
	encoded := buildLegacyEncodedList(t, 128, []int{0})
	subject := StatusListCredentialSubject{
		EncodedList:   encoded,
		StatusPurpose: "revocation",
	}

	_, err := CheckBitStatus(0, subject, "suspension")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "statusPurpose mismatch")
}

func TestCheckBitStatus_W3C_MSBFirst_BitOrdering(t *testing.T) {
	// Set only position 7 in a W3C list. In MSB-first, position 7 is bit 0
	// (LSB) of byte 0. Byte 0 should be 0x01.
	encoded := buildW3CEncodedList(t, []int{7})
	subject := StatusListCredentialSubject{
		EncodedList:   encoded,
		StatusPurpose: "revocation",
	}

	isSet, err := CheckBitStatus(7, subject, "revocation")
	require.NoError(t, err)
	assert.True(t, isSet, "W3C position 7 should be set")

	isSet, err = CheckBitStatus(0, subject, "revocation")
	require.NoError(t, err)
	assert.False(t, isSet, "W3C position 0 should not be set")
}

// ---------------------------------------------------------------------------
// IsRevoked backward-compatibility tests
// ---------------------------------------------------------------------------

func TestIsRevoked(t *testing.T) {
	// Legacy LSB-first: 0x01 -> bit 0 set.
	raw := []byte{0x01}
	encoded, err := util.CompressToBase64URL(raw)
	require.NoError(t, err)

	subject := StatusListCredentialSubject{
		EncodedList:   encoded,
		StatusPurpose: "revocation",
	}

	revoked, err := IsRevoked(0, subject)
	require.NoError(t, err)
	assert.True(t, revoked, "position 0 should be revoked")

	notRevoked, err := IsRevoked(1, subject)
	require.NoError(t, err)
	assert.False(t, notRevoked, "position 1 should not be revoked")
}

func TestIsRevoked_NonRevocationPurpose(t *testing.T) {
	raw := []byte{0x01}
	encoded, err := util.CompressToBase64URL(raw)
	require.NoError(t, err)

	subject := StatusListCredentialSubject{
		EncodedList:   encoded,
		StatusPurpose: "suspension",
	}

	// IsRevoked now returns a statusPurpose mismatch error for non-revocation
	// purposes (behavior change of deprecated API).
	_, err = IsRevoked(0, subject)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "statusPurpose mismatch")
}

// ---------------------------------------------------------------------------
// VerifyAndCheckStatus tests (integration with httptest + proof)
// ---------------------------------------------------------------------------

func TestVerifyAndCheckStatus_Signed_W3C(t *testing.T) {
	priv, resolver := testKeyPair(t)
	encoded := buildW3CEncodedList(t, []int{0})

	vc := signStatusListCredential(t, priv, testIssuerDID, "revocation", encoded)
	server := serveStatusList(t, vc)

	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver))

	// Position 0 is set -> status is set for purpose "revocation".
	err := client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "credential status is set for purpose")
	assert.Contains(t, err.Error(), "revocation")

	// Position 7 is not set -> not revoked.
	err = client.VerifyAndCheckStatus(server.URL, 7, "revocation", testIssuerDID)
	assert.NoError(t, err)
}

// TestVerifyAndCheckStatus_ProofForOtherPurpose_Refused checks that a status
// list whose proof was made for another purpose, such as authentication, is
// not accepted as the issuer's assertion of the list.
func TestVerifyAndCheckStatus_ProofForOtherPurpose_Refused(t *testing.T) {
	priv, resolver := testKeyPair(t)
	encoded := buildW3CEncodedList(t, nil)
	vc := signStatusListCredentialFor(t, priv, testIssuerDID, "revocation", encoded, "authentication")
	server := serveStatusList(t, vc)

	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver))
	err := client.VerifyAndCheckStatus(server.URL, 7, "revocation", testIssuerDID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "proof")
}

// A proof of the list that names no key is refused before any DID is resolved,
// and before the form of the list is judged.
func TestVerifyAndCheckStatus_ProofNamesNoKey_Refused(t *testing.T) {
	priv, resolver := testKeyPair(t)
	for _, vmURL := range []string{testIssuerDID, "not-a-did#key-1"} {
		vc := signStatusListCredential(t, priv, testIssuerDID, "revocation", buildLegacyEncodedList(t, 128, nil))
		vc["proof"].(map[string]interface{})["verificationMethod"] = vmURL
		server := serveStatusList(t, vc)

		counter := &countingResolver{inner: resolver}
		err := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(counter)).VerifyAndCheckStatus(server.URL, 7, "revocation", testIssuerDID)
		assert.ErrorIs(t, err, ErrStatusVerification, vmURL)
		assert.ErrorIs(t, err, verificationmethod.ErrMethodNotFound, vmURL)
		assert.Zero(t, counter.n.Load(), vmURL)
	}
}

func TestVerifyAndCheckStatus_Signed_Legacy(t *testing.T) {
	priv, resolver := testKeyPair(t)
	encoded := buildLegacyEncodedList(t, 128, []int{0})

	vc := signStatusListCredential(t, priv, testIssuerDID, "revocation", encoded)
	server := serveStatusList(t, vc)

	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver), WithLegacyStatusList())

	// Position 0 is set -> status is set for purpose "revocation".
	err := client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "credential status is set for purpose")

	// Position 1 is not set -> not revoked.
	err = client.VerifyAndCheckStatus(server.URL, 1, "revocation", testIssuerDID)
	assert.NoError(t, err)
}

func TestVerifyAndCheckStatus_UnsignedCredential_Refused(t *testing.T) {
	_, resolver := testKeyPair(t)
	encoded := buildLegacyEncodedList(t, 128, []int{})

	// Build an unsigned status list credential (no proof).
	vc := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":     []interface{}{"VerifiableCredential", "BitstringStatusListCredential"},
		"id":       testIssuerDID + "/status/0",
		"issuer":   testIssuerDID,
		"credentialSubject": map[string]interface{}{
			"type":          "BitstringStatusList",
			"statusPurpose": "revocation",
			"encodedList":   encoded,
		},
	}
	server := serveStatusList(t, vc)

	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver), WithLegacyStatusList())
	err := client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "proof")
}

// The issuer stays the signer, so only the signature can tell that the list
// was changed: a bit cleared after signing. WithLegacyStatusList changes how
// the bits are read, not whether the signature counts.
func TestVerifyAndCheckStatus_TamperedCredential_Refused(t *testing.T) {
	for name, tc := range map[string]struct {
		revoked, clear string // encodedList with bit 0 set, and with none
		opts           []Option
	}{
		"bitstring": {revoked: buildW3CEncodedList(t, []int{0}), clear: buildW3CEncodedList(t, nil)},
		"legacy": {buildLegacyEncodedList(t, 128, []int{0}), buildLegacyEncodedList(t, 128, nil),
			[]Option{WithLegacyStatusList()}},
	} {
		t.Run(name, func(t *testing.T) {
			priv, resolver := testKeyPair(t)
			vc := signStatusListCredential(t, priv, testIssuerDID, "revocation", tc.revoked)
			client := NewClient(append(tc.opts, WithHTTPClient(testHTTPClient()), WithResolver(resolver))...)
			require.ErrorIs(t, client.VerifyAndCheckStatus(serveStatusList(t, vc).URL, 0, "revocation", testIssuerDID), ErrStatusSet)

			vc["credentialSubject"].(map[string]interface{})["encodedList"] = tc.clear
			err := client.VerifyAndCheckStatus(serveStatusList(t, vc).URL, 0, "revocation", testIssuerDID)
			require.ErrorIs(t, err, ErrStatusVerification)
			assert.Contains(t, err.Error(), "status list credential proof is invalid")
		})
	}
}

func TestVerifyAndCheckStatus_IssuerMismatch_Refused(t *testing.T) {
	priv, resolver := testKeyPair(t)
	encoded := buildLegacyEncodedList(t, 128, []int{})

	// Status list credential issued by testIssuerDID.
	vc := signStatusListCredential(t, priv, testIssuerDID, "revocation", encoded)
	server := serveStatusList(t, vc)

	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver), WithLegacyStatusList())
	// But the VC being checked has a different issuer.
	err := client.VerifyAndCheckStatus(server.URL, 0, "revocation", "did:example:other-issuer")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "issuer")
}

func TestVerifyAndCheckStatus_PurposeMismatch_Refused(t *testing.T) {
	priv, resolver := testKeyPair(t)
	encoded := buildLegacyEncodedList(t, 128, []int{})

	// Status list credential with purpose "revocation".
	vc := signStatusListCredential(t, priv, testIssuerDID, "revocation", encoded)
	server := serveStatusList(t, vc)

	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver), WithLegacyStatusList())
	// But the VC entry claims purpose "suspension".
	err := client.VerifyAndCheckStatus(server.URL, 0, "suspension", testIssuerDID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "statusPurpose mismatch")
}

func TestVerifyAndCheckStatus_ExpiredCredential_Refused(t *testing.T) {
	priv, resolver := testKeyPair(t)
	encoded := buildLegacyEncodedList(t, 128, []int{})

	// Build a manually expired status list credential.
	now := time.Now().UTC()
	vc := jsonmap.JSONMap{
		"@context":   []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":       []interface{}{"VerifiableCredential", "BitstringStatusListCredential"},
		"id":         testIssuerDID + "/status/0",
		"issuer":     testIssuerDID,
		"validFrom":  now.Add(-48 * time.Hour).Format(time.RFC3339),
		"validUntil": now.Add(-1 * time.Hour).Format(time.RFC3339), // expired
		"credentialSubject": map[string]interface{}{
			"type":          "BitstringStatusList",
			"statusPurpose": "revocation",
			"encodedList":   encoded,
		},
	}
	sp, err := signer.NewP256Provider(priv)
	require.NoError(t, err)
	err = vc.AddECDSAProof(sp, testVMID, "assertionMethod")
	require.NoError(t, err)

	server := serveStatusList(t, map[string]interface{}(vc))

	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver), WithLegacyStatusList())
	err = client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "expired")
}

// A list whose Data Integrity proof is past its expires (VC Data Integrity 1.0
// §2.1) is refused while its validUntil is still ahead.
func TestVerifyAndCheckStatus_ExpiredProof_Refused(t *testing.T) {
	priv, resolver := testKeyPair(t)
	sp, err := signer.NewP256Provider(priv)
	require.NoError(t, err)
	check := func(expires time.Time) error {
		list := jsonmap.JSONMap(signStatusListCredential(t, priv, testIssuerDID, "revocation", buildLegacyEncodedList(t, 128, nil)))
		delete(list, "proof")
		proof := &dto.Proof{
			Type: "DataIntegrityProof", Cryptosuite: "ecdsa-rdfc-2019", ProofPurpose: "assertionMethod",
			VerificationMethod: testVMID, Expires: expires.UTC().Format(time.RFC3339),
		}
		docHash, err := list.DocumentDigest()
		require.NoError(t, err)
		hashData, err := list.ProofHashData(docHash, proof)
		require.NoError(t, err)
		digest := sha256.Sum256(hashData)
		sig, err := sp.Sign(digest[:])
		require.NoError(t, err)
		proof.ProofValue = verificationmethod.EncodeMultibaseKey(sig[:64])
		require.NoError(t, list.AddCustomProof(proof))
		server := serveStatusList(t, list)
		client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver), WithLegacyStatusList())
		return client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
	}
	require.NoError(t, check(time.Now().Add(time.Hour)))
	require.NoError(t, check(time.Now().Add(-statusListClockSkew/2)), "expired within the clock skew")
	err = check(time.Now().Add(-time.Hour))
	assert.ErrorIs(t, err, josejwt.ErrExpired)
	assert.ErrorIs(t, err, ErrStatusVerification)
}

// jwtProofStatusList returns a VCDM 1.1 status list secured by a
// JwtProof2020 proof, with extra claims added to the JWT, and a resolver for
// its key.
func jwtProofStatusList(t *testing.T, expirationDate time.Time, extra map[string]interface{}) (map[string]interface{}, verificationmethod.ResolverProvider) {
	t.Helper()
	priv, err := ethcrypto.HexToECDSA("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d")
	require.NoError(t, err)
	vm := verificationmethod.NewSecp256k1VM(testIssuerDID, "jwt-1", hex.EncodeToString(ethcrypto.CompressPubkey(&priv.PublicKey)))
	resolver := verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(testIssuerDID, vm))

	list := map[string]interface{}{
		"@context":       []interface{}{"https://www.w3.org/2018/credentials/v1"},
		"type":           []interface{}{"VerifiableCredential", "BitstringStatusListCredential"},
		"issuer":         testIssuerDID,
		"issuanceDate":   time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339),
		"expirationDate": expirationDate.UTC().Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{
			"type": "BitstringStatusList", "statusPurpose": "revocation",
			"encodedList": buildLegacyEncodedList(t, 128, []int{}),
		},
	}
	claims := map[string]interface{}{"iss": testIssuerDID, "vc": list}
	for k, v := range extra {
		claims[k] = v
	}
	header, _ := json.Marshal(map[string]interface{}{"typ": "JWT", "alg": "ES256K", "kid": testIssuerDID + "#jwt-1"})
	payload, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))
	sig, err := ethcrypto.Sign(digest[:], priv)
	require.NoError(t, err)
	body := map[string]interface{}{}
	for k, v := range list {
		body[k] = v
	}
	body["proof"] = map[string]interface{}{"type": "JwtProof2020", "jwt": input + "." + base64.RawURLEncoding.EncodeToString(sig[:64]),
		"verificationMethod": testIssuerDID + "#jwt-1"}
	return body, resolver
}

// A status list whose VCDM 1.1 expirationDate has passed is refused like one
// past validUntil. It is a JwtProof2020 list: a Data Integrity proof cannot
// carry 1.1 dates under the 2.0 context these lists use.
func TestVerifyAndCheckStatus_ExpiredByExpirationDate_Refused(t *testing.T) {
	body, resolver := jwtProofStatusList(t, time.Now().Add(-time.Hour), nil)
	server := serveStatusList(t, body)
	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver), WithLegacyStatusList())
	err := client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expired")
}

// A list JWT naming an audience is read only by a reader that names itself
// with WithExpectedAudience and is listed (RFC 7519 §4.1.3). A list without
// aud is read by any reader.
func TestVerifyAndCheckStatus_JwtProofAudience(t *testing.T) {
	const verifier = "https://verifier.example"
	for _, tc := range []struct {
		name     string
		extra    map[string]interface{}
		audience string
		want     error
	}{
		{"no aud", nil, "", nil},
		{"no aud, reader names itself", nil, verifier, nil},
		{"aud, reader names nobody", map[string]interface{}{"aud": verifier}, "", josejwt.ErrAudience},
		{"aud names the reader", map[string]interface{}{"aud": verifier}, verifier, nil},
		{"aud lists the reader", map[string]interface{}{"aud": []interface{}{"https://other.example", verifier}}, verifier, nil},
		{"aud names another reader", map[string]interface{}{"aud": "https://other.example"}, verifier, josejwt.ErrAudience},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, resolver := jwtProofStatusList(t, time.Now().Add(time.Hour), tc.extra)
			server := serveStatusList(t, body)
			client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver), WithLegacyStatusList(), WithExpectedAudience(tc.audience))
			err := client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
			if tc.want == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tc.want)
			require.ErrorIs(t, err, ErrStatusVerification)
			require.Contains(t, err.Error(), "WithExpectedAudience")
		})
	}
}

// A JwtProof2020 proof names its signer in its signed JWT, and did-jwt-vc
// writes it with no verificationMethod: such a list from the credential's
// issuer is read. A JWT that names another DID as its signer, or whose iss is
// not its own vc.issuer, is refused before any DID is resolved.
func TestVerifyAndCheckStatus_JwtProofSignerFromJWT(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra map[string]interface{}
		want  string // in the error; "" when the list is read
	}{
		{"issuer signs", nil, ""},
		{"JWT names another DID", map[string]interface{}{"iss": "did:example:other", "vc": map[string]interface{}{"issuer": "did:example:other"}},
			`signed by "did:example:other", but issuer is "did:example:issuer"`},
		{"iss is not vc.issuer", map[string]interface{}{"iss": "did:example:other"},
			`iss "did:example:other" does not match issuer "did:example:issuer"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, resolver := jwtProofStatusList(t, time.Now().Add(time.Hour), tc.extra)
			delete(body["proof"].(map[string]interface{}), "verificationMethod")
			server := serveStatusList(t, body)
			counter := &countingResolver{inner: resolver}
			client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(counter), WithLegacyStatusList())
			err := client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
			if tc.want == "" {
				require.NoError(t, err)
				assert.NotZero(t, counter.n.Load(), "DID resolutions of a list that is read")
				return
			}
			require.ErrorIs(t, err, ErrStatusVerification)
			assert.Contains(t, err.Error(), tc.want)
			assert.Zero(t, counter.n.Load(), "DID resolutions before the refusal")
		})
	}
}

// ---------------------------------------------------------------------------
// Legacy FetchAndCheckRevocation test (unchanged)
// ---------------------------------------------------------------------------

func TestFetchAndCheckRevocation(t *testing.T) {
	// Allow the deprecated path to reach the httptest server on 127.0.0.1.
	SetDefaultHTTPClient(testHTTPClient())
	t.Cleanup(func() { SetDefaultHTTPClient(nil) })

	// Prepare encoded list where position 0 is revoked (bit 1).
	raw := []byte{0x01}
	encoded, err := util.CompressToBase64URL(raw)
	require.NoError(t, err)

	// Build a fake status list credential response.
	respBody := StatusListCredentialResponse{
		Data: StatusListCredential{
			CredentialSubject: StatusListCredentialSubject{
				EncodedList:   encoded,
				StatusPurpose: "revocation",
				ID:            "did:example:status/0#list",
				Type:          "BitstringStatusList",
			},
			ID:         "did:example:status/0",
			Issuer:     "did:example:issuer",
			Proof:      map[string]interface{}{},
			Type:       []string{"VerifiableCredential", "BitstringStatusListCredential"},
			ValidFrom:  "2025-01-01T00:00:00Z",
			ValidUntil: "2025-01-02T00:00:00Z",
		},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(respBody)
	}))
	defer server.Close()

	url := server.URL

	revoked, err := FetchAndCheckRevocation(url, 0)
	require.NoError(t, err)
	assert.True(t, revoked, "credential at position 0 should be revoked")
}

// ---------------------------------------------------------------------------
// Client option tests
// ---------------------------------------------------------------------------

func TestNewClient_UsesDefaultHTTPClient(t *testing.T) {
	client := NewClient()
	assert.Equal(t, defaultHTTPClient.Load(), client.client)
}

// The default client refuses a status list on a non-public address, so a
// credential cannot make the verifier fetch an internal URL. The server
// answers 200 to show the refusal is at the dial, not from the response.
func TestDefaultHTTPClient_RefusesLoopback(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	_, err := NewClient().FetchStatusListCredential(srv.URL)
	require.Error(t, err)
	assert.ErrorIs(t, err, safehttp.ErrNonPublicAddress)
	assert.Zero(t, hits, "the request must not reach the server")
}

// The default client bounds the whole fetch, and SetDefaultHTTPClient(nil)
// restores that bound: a status list server that stops sending must not hang
// the verifier.
func TestDefaultHTTPClient_BoundsWholeRequest(t *testing.T) {
	assert.Equal(t, 10*time.Second, defaultHTTPClient.Load().Timeout)
	SetDefaultHTTPClient(&http.Client{})
	SetDefaultHTTPClient(nil)
	assert.Equal(t, 10*time.Second, defaultHTTPClient.Load().Timeout)
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Whoever serves the list writes the status line and the reason a body breaks
// off, a trailer that does not parse for one, and callers log both.
func TestFetchStatusList_ErrorsStayShortAndOnOneLine(t *testing.T) {
	long := strings.Repeat("x", 1<<20)
	broken := errors.New("malformed trailer " + long)
	for name, resp := range map[string]*http.Response{
		"status line": {StatusCode: http.StatusBadGateway, Status: "502 bad\nlevel=error " + long, Body: http.NoBody},
		"body":        {StatusCode: http.StatusOK, Body: io.NopCloser(iotest.ErrReader(broken))},
	} {
		client := NewClient(WithHTTPClient(&http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
			return resp, nil
		})}))
		_, err := client.FetchStatusListCredential("https://status.example.test/1")
		require.ErrorIs(t, err, ErrStatusRetrieval, name)
		assert.Less(t, len(err.Error()), 1<<10, name)
		assert.NotContains(t, err.Error(), "\n", name)
		if name == "body" {
			assert.ErrorIs(t, err, broken)
		}
	}

	refused := errors.New("proxy said\nlevel=error " + long)
	client := NewClient(WithHTTPClient(&http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
		return nil, refused
	})}))
	_, err := client.FetchStatusListCredential("https://status.example.test/1")
	require.ErrorIs(t, err, refused)
	assert.Less(t, len(err.Error()), 1<<10)
	assert.NotContains(t, err.Error(), "\n")

	// encoding/json quotes a number it cannot hold in full, and from Go 1.27 the
	// names of the members above it.
	for _, value := range []string{strings.Repeat("9", 1<<20), `{"a\nb\u001b[31m":1e999}`} {
		client := NewClient(WithHTTPClient(&http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
			body := `{"@context":["x"],"data":{"proof":` + value + `}}`
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}), WithResolver(verificationmethod.NewStaticResolver(&verificationmethod.DIDDocument{ID: "did:example:issuer"})))
		_, fetchErr := client.FetchStatusListCredential("https://status.example.test/1")
		_, verifyErr := client.VerifyStatusList("https://status.example.test/1", "revocation", "did:example:issuer")
		for name, err := range map[string]error{"FetchStatusListCredential": fetchErr, "VerifyStatusList": verifyErr} {
			require.ErrorIs(t, err, ErrStatusRetrieval, name)
			require.ErrorContains(t, err, "failed to unmarshal", name)
			assert.Less(t, len(err.Error()), 1<<10, name)
			assert.NotContains(t, err.Error(), "\n", name)
			assert.NotContains(t, err.Error(), "\x1b", name)
		}
	}
}

// FetchStatusListCredential takes the forms of @context JSON-LD 1.1 §9.2 allows,
// and refuses any other.
func TestFetchStatusListCredential_Context(t *testing.T) {
	const v2 = "https://www.w3.org/ns/credentials/v2"
	for _, tc := range []struct {
		name, context string // the member with its comma
		want          []string
		refused       bool
	}{
		{"no member", ``, nil, false},
		{"null", `"@context":null,`, nil, false},
		{"a string", `"@context":"https://www.w3.org/ns/credentials/v2",`, []string{v2}, false},
		{"an object", `"@context":{"a":"urn:a"},`, nil, false},
		{"an empty list", `"@context":[],`, []string{}, false},
		{"a list of strings", `"@context":["https://www.w3.org/ns/credentials/v2","urn:next"],`, []string{v2, "urn:next"}, false},
		{"a list holding an object", `"@context":["https://www.w3.org/ns/credentials/v2",{"a":"urn:a"}],`, []string{v2}, false},
		{"a list holding null", `"@context":["https://www.w3.org/ns/credentials/v2",null],`, []string{v2}, false},
		{"a number", `"@context":7,`, nil, true},
		{"a boolean", `"@context":true,`, nil, true},
		{"a list holding a number", `"@context":["https://www.w3.org/ns/credentials/v2",7],`, nil, true},
		{"a list in a list", `"@context":[["https://www.w3.org/ns/credentials/v2"]],`, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"data":{` + tc.context + `"id":"https://status.example.test/1","issuer":"did:example:issuer",` +
				`"credentialSubject":{"encodedList":"uH4sI","statusPurpose":"revocation"}}}`
			client := NewClient(WithHTTPClient(&http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}))
			got, err := client.FetchStatusListCredential("https://status.example.test/1")
			if tc.refused {
				require.ErrorIs(t, err, ErrStatusRetrieval)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got.Data.Context)
			assert.Equal(t, "https://status.example.test/1", got.Data.ID)
			assert.Equal(t, "did:example:issuer", got.Data.Issuer)
			assert.Equal(t, "uH4sI", got.Data.CredentialSubject.EncodedList)
			assert.Equal(t, "revocation", got.Data.CredentialSubject.StatusPurpose)
		})
	}
}

func TestWithHTTPClient_OverridesClient(t *testing.T) {
	custom := &http.Client{Timeout: 5 * time.Second}

	client := NewClient(WithHTTPClient(custom))
	assert.Equal(t, custom, client.client)
}

func TestWithHTTPClient_NilDoesNotOverride(t *testing.T) {
	client := NewClient(WithHTTPClient(nil))
	assert.Equal(t, defaultHTTPClient.Load(), client.client)
}

// ---------------------------------------------------------------------------
// W3C vs Legacy detection edge case
// ---------------------------------------------------------------------------

func TestCheckBitStatus_W3C_Exactly16KB(t *testing.T) {
	// 16384 bytes is exactly the minimum. Should be accepted.
	encoded := buildW3CEncodedList(t, []int{0})
	subject := StatusListCredentialSubject{
		EncodedList:   encoded,
		StatusPurpose: "revocation",
	}

	isSet, err := CheckBitStatus(0, subject, "revocation")
	require.NoError(t, err)
	assert.True(t, isSet)
}

func TestCheckBitStatus_OutOfBounds(t *testing.T) {
	encoded := buildLegacyEncodedList(t, 1, []int{}) // 1 byte = 8 bits
	subject := StatusListCredentialSubject{
		EncodedList:   encoded,
		StatusPurpose: "revocation",
	}

	_, err := CheckBitStatus(8, subject, "revocation")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "out of range")
}

func TestCheckBitStatus_NegativePosition(t *testing.T) {
	encoded := buildLegacyEncodedList(t, 1, []int{})
	subject := StatusListCredentialSubject{
		EncodedList:   encoded,
		StatusPurpose: "revocation",
	}

	_, err := CheckBitStatus(-1, subject, "revocation")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "out of range")
}

func TestCheckBitStatus_EmptyEncodedList(t *testing.T) {
	subject := StatusListCredentialSubject{
		EncodedList:   "",
		StatusPurpose: "revocation",
	}

	_, err := CheckBitStatus(0, subject, "revocation")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "empty")
}

// ---------------------------------------------------------------------------
// Mock resolver for negative cases
// ---------------------------------------------------------------------------

type failResolver struct{}

func (failResolver) ResolveDocument(_ context.Context, _ string) (*verificationmethod.DIDDocument, error) {
	return nil, fmt.Errorf("resolver: DID not found")
}

func TestVerifyAndCheckStatus_UnresolvableIssuer_Refused(t *testing.T) {
	priv, _ := testKeyPair(t)
	encoded := buildW3CEncodedList(t, []int{})

	vc := signStatusListCredential(t, priv, testIssuerDID, "revocation", encoded)
	server := serveStatusList(t, vc)

	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(failResolver{}))
	err := client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "proof")
}

// ---------------------------------------------------------------------------
// Object-form issuer (item 1)
// ---------------------------------------------------------------------------

func TestVerifyAndCheckStatus_ObjectFormIssuer(t *testing.T) {
	priv, resolver := testKeyPair(t)
	encoded := buildLegacyEncodedList(t, 128, []int{})

	// Build a status list credential with object-form issuer.
	now := time.Now().UTC()
	vc := jsonmap.JSONMap{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":     []interface{}{"VerifiableCredential", "BitstringStatusListCredential"},
		"id":       testIssuerDID + "/status/0",
		"issuer": map[string]interface{}{
			"id":   testIssuerDID,
			"name": "Test Issuer Organization",
		},
		"validFrom":  now.Add(-1 * time.Hour).Format(time.RFC3339),
		"validUntil": now.Add(24 * time.Hour).Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{
			"type":          "BitstringStatusList",
			"statusPurpose": "revocation",
			"encodedList":   encoded,
		},
	}

	sp, err := signer.NewP256Provider(priv)
	require.NoError(t, err)
	err = vc.AddECDSAProof(sp, testVMID, "assertionMethod")
	require.NoError(t, err)

	server := serveStatusList(t, map[string]interface{}(vc))

	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver), WithLegacyStatusList())
	err = client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
	assert.NoError(t, err)
}

// ---------------------------------------------------------------------------
// Nil resolver error (item 2)
// ---------------------------------------------------------------------------

func TestVerifyAndCheckStatus_NilResolver_Error(t *testing.T) {
	// Create a client without a resolver.
	client := NewClient()
	err := client.VerifyAndCheckStatus("http://example.com/status", 0, "revocation", testIssuerDID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "resolver is required")
}

// ---------------------------------------------------------------------------
// Purpose-aware error message (item 4)
// ---------------------------------------------------------------------------

func TestVerifyAndCheckStatus_PurposeAwareMessage_Suspension(t *testing.T) {
	priv, resolver := testKeyPair(t)
	encoded := buildW3CEncodedList(t, []int{0})

	vc := signStatusListCredential(t, priv, testIssuerDID, "suspension", encoded)
	server := serveStatusList(t, vc)

	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver), WithLegacyStatusList())
	err := client.VerifyAndCheckStatus(server.URL, 0, "suspension", testIssuerDID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "credential status is set for purpose")
	assert.Contains(t, err.Error(), "suspension")
	// Must NOT say "revoked" for a suspension purpose.
	assert.NotContains(t, err.Error(), "revoked")
}

// ---------------------------------------------------------------------------
// Size limits (item 5)
// ---------------------------------------------------------------------------

func TestDecompressFromBase64URLWithLimit(t *testing.T) {
	// A normal small payload should decompress fine.
	small := make([]byte, 100)
	small[0] = 0x42
	encoded, err := util.CompressToBase64URL(small)
	require.NoError(t, err)

	out, err := decompressFromBase64URLWithLimit(encoded, 1024)
	require.NoError(t, err)
	assert.Equal(t, small, out)

	// A payload that decompresses beyond the limit should fail.
	big := make([]byte, 2048)
	encoded, err = util.CompressToBase64URL(big)
	require.NoError(t, err)

	_, err = decompressFromBase64URLWithLimit(encoded, 1024)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds")
}

func TestVerifyAndCheckStatus_ResponseBodyLimit(t *testing.T) {
	// Serve a response larger than maxResponseBodySize. The explicit size
	// check should reject it before JSON parsing.
	_, resolver := testKeyPair(t)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Write a valid JSON prefix followed by padding that exceeds 16 MiB.
		_, _ = w.Write([]byte(`{"data":`))
		padding := make([]byte, 1024)
		for i := range padding {
			padding[i] = ' '
		}
		// Write ~17 MiB of spaces.
		for i := 0; i < 17*1024; i++ {
			_, _ = w.Write(padding)
		}
		_, _ = w.Write([]byte(`{}}`))
	}))
	t.Cleanup(server.Close)

	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver), WithLegacyStatusList())
	err := client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "status list response exceeds")
}

// ---------------------------------------------------------------------------
// Regression: Finding 3 — proof DID must match issuer
// ---------------------------------------------------------------------------

// TestVerifyAndCheckStatus_ProofSignerDIDMismatch_Refused verifies that a
// status list credential whose issuer equals the credential issuer, but whose
// proof was signed by a different DID (that also has assertionMethod), is
// refused. Before the fix, VerifyProof only checked the proof's cryptographic
// validity against the DID in its verificationMethod, not against the issuer.
func TestVerifyAndCheckStatus_ProofSignerDIDMismatch_Refused(t *testing.T) {
	// Two different key pairs and DIDs.
	const attackerDID = "did:example:attacker"
	const attackerVMFragment = "atk-key-1"
	const attackerVMID = attackerDID + "#" + attackerVMFragment

	attackerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	// Build the resolver: it knows both the issuer and the attacker.
	_, issuerResolver := testKeyPair(t) // issuer key

	attackerVM, err := verificationmethod.NewP256VM(attackerDID, attackerVMFragment, &attackerPriv.PublicKey)
	require.NoError(t, err)
	attackerDoc := verificationmethod.NewDIDDocument(attackerDID, attackerVM)

	// Combined resolver that resolves both DIDs.
	combinedResolver := &multiResolver{resolvers: map[string]verificationmethod.ResolverProvider{
		testIssuerDID: issuerResolver,
		attackerDID:   verificationmethod.NewStaticResolver(attackerDoc),
	}}

	// Build a status list credential: issuer = testIssuerDID (matches the
	// credential issuer), but SIGNED by the attacker's key.
	encoded := buildLegacyEncodedList(t, 128, []int{})
	now := time.Now().UTC()
	vc := jsonmap.JSONMap{
		"@context":   []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":       []interface{}{"VerifiableCredential", "BitstringStatusListCredential"},
		"id":         testIssuerDID + "/status/0",
		"issuer":     testIssuerDID, // matches credential issuer
		"validFrom":  now.Add(-1 * time.Hour).Format(time.RFC3339),
		"validUntil": now.Add(24 * time.Hour).Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{
			"type":          "BitstringStatusList",
			"statusPurpose": "revocation",
			"encodedList":   encoded,
		},
	}

	// Sign with the attacker's key, using the attacker's VM.
	sp, err := signer.NewP256Provider(attackerPriv)
	require.NoError(t, err)
	err = vc.AddECDSAProof(sp, attackerVMID, "assertionMethod")
	require.NoError(t, err)

	server := serveStatusList(t, map[string]interface{}(vc))

	counter := &countingResolver{inner: combinedResolver}
	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(counter))
	err = client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
	assert.Error(t, err)
	assert.Zero(t, counter.n.Load(), "DID resolutions before the refusal")
	// The proof verifies cryptographically, but the signer DID doesn't match
	// the status list credential's issuer.
	assert.Contains(t, err.Error(), "signed by")
	assert.Contains(t, err.Error(), attackerDID)
}

// multiResolver dispatches resolve calls to per-DID resolvers.
type multiResolver struct {
	resolvers map[string]verificationmethod.ResolverProvider
}

func (m *multiResolver) ResolveDocument(ctx context.Context, did string) (*verificationmethod.DIDDocument, error) {
	r, ok := m.resolvers[did]
	if !ok {
		return nil, fmt.Errorf("resolver: DID %q not found", did)
	}
	return r.ResolveDocument(ctx, did)
}

// ---------------------------------------------------------------------------
// Regression: Finding 4 — FetchStatusListCredential body limit
// ---------------------------------------------------------------------------

func TestFetchStatusListCredential_ResponseBodyLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":`))
		padding := make([]byte, 1024)
		for i := range padding {
			padding[i] = ' '
		}
		for i := 0; i < 17*1024; i++ {
			_, _ = w.Write(padding)
		}
		_, _ = w.Write([]byte(`{}}`))
	}))
	t.Cleanup(server.Close)

	client := NewClient(WithHTTPClient(testHTTPClient()))
	_, err := client.FetchStatusListCredential(server.URL)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds")
}

// ---------------------------------------------------------------------------
// Regression: Finding 5 — IsRevoked returns error for non-revocation purpose
// ---------------------------------------------------------------------------

func TestIsRevoked_NonRevocationPurpose_ReturnsError(t *testing.T) {
	raw := []byte{0x01}
	encoded, err := util.CompressToBase64URL(raw)
	assert.NoError(t, err)

	subject := StatusListCredentialSubject{
		EncodedList:   encoded,
		StatusPurpose: "suspension",
	}

	// Before the fix, IsRevoked returned (false, nil) for non-revocation
	// purposes. Now it returns a statusPurpose mismatch error.
	_, err = IsRevoked(0, subject)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "statusPurpose mismatch")
}

// ---------------------------------------------------------------------------
// Regression: Finding 6 — TC-26 oversized body error
// ---------------------------------------------------------------------------

func TestVerifyAndCheckStatus_OversizedBody_ExceedsErrorBeforeUnmarshal(t *testing.T) {
	_, resolver := testKeyPair(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Write a body > 16 MiB; the "exceeds" error must fire before unmarshal.
		padding := make([]byte, 1024)
		for i := range padding {
			padding[i] = 'x'
		}
		for i := 0; i < 17*1024; i++ {
			_, _ = w.Write(padding)
		}
	}))
	t.Cleanup(server.Close)

	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver), WithLegacyStatusList())
	err := client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds")
	// The error should NOT mention "unmarshal" — the body is rejected before parsing.
	assert.NotContains(t, err.Error(), "unmarshal")
}

// ---------------------------------------------------------------------------
// Security: read status fields from the verified map, not a struct decode
// (review comment 4661773191)
// ---------------------------------------------------------------------------

func TestReadStatusList_ExactKeyMatch(t *testing.T) {
	// readStatusList must use exact-case keys from the map, not a struct
	// decode that matches case-insensitively. A case-variant sibling key
	// should be ignored.
	encoded := buildW3CEncodedList(t, []int{0})
	zeroEncoded := buildW3CEncodedList(t, []int{}) // all zeros

	m := jsonmap.JSONMap{
		"type":   []interface{}{"VerifiableCredential", "BitstringStatusListCredential"},
		"issuer": testIssuerDID,
		"credentialSubject": map[string]interface{}{
			"type":          "BitstringStatusList",
			"statusPurpose": "revocation",
			"encodedList":   encoded,     // exact case: has bit 0 set
			"EncodedList":   zeroEncoded, // case variant: all zeros — must not be read
		},
	}

	sl, err := readStatusList(m, "revocation")
	require.NoError(t, err)
	// The readStatusList function reads "encodedList" (exact case), not "EncodedList".
	assert.Equal(t, encoded, sl.subject.EncodedList)
	assert.Equal(t, testIssuerDID, sl.issuerDID)
}

// ---------------------------------------------------------------------------
// Accept credential served as is (review comment 4661773345)
// ---------------------------------------------------------------------------

func TestVerifyAndCheckStatus_BareCredential_NoDataWrapper(t *testing.T) {
	priv, resolver := testKeyPair(t)
	encoded := buildW3CEncodedList(t, []int{0})

	vc := signStatusListCredential(t, priv, testIssuerDID, "revocation", encoded)

	// Serve the credential directly (no {"data": ...} wrapper).
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(vc)
	}))
	t.Cleanup(server.Close)

	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver))
	// Position 0 is set.
	err := client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "credential status is set for purpose")

	// Position 7 is not set.
	err = client.VerifyAndCheckStatus(server.URL, 7, "revocation", testIssuerDID)
	assert.NoError(t, err)
}

// ---------------------------------------------------------------------------
// Type checks (review comment 4661773677)
// ---------------------------------------------------------------------------

func TestVerifyAndCheckStatus_MissingBitstringStatusListCredentialType(t *testing.T) {
	priv, resolver := testKeyPair(t)
	encoded := buildW3CEncodedList(t, []int{})

	now := time.Now().UTC()
	vc := jsonmap.JSONMap{
		"@context":   []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":       []interface{}{"VerifiableCredential"}, // missing BitstringStatusListCredential
		"id":         testIssuerDID + "/status/0",
		"issuer":     testIssuerDID,
		"validFrom":  now.Add(-1 * time.Hour).Format(time.RFC3339),
		"validUntil": now.Add(24 * time.Hour).Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{
			"type":          "BitstringStatusList",
			"statusPurpose": "revocation",
			"encodedList":   encoded,
		},
	}
	sp, err := signer.NewP256Provider(priv)
	require.NoError(t, err)
	err = vc.AddECDSAProof(sp, testVMID, "assertionMethod")
	require.NoError(t, err)

	server := serveStatusList(t, map[string]interface{}(vc))

	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver))
	err = client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "BitstringStatusListCredential")
}

// The list comes from the status host, so what is wrong with it is no verdict
// on the credential whose status is asked for: vcdm.ErrNonConformingDocument,
// which vc exports, speaks of that credential.
func TestVerifyAndCheckStatus_AListOfAnotherTypeIsNotTheCredentialsFault(t *testing.T) {
	_, resolver := testKeyPair(t)
	for _, typ := range []interface{}{
		"BitstringStatusListCredential", []interface{}{}, nil,
		[]interface{}{"VerifiableCredential", "VerifiablePresentation", "BitstringStatusListCredential"},
	} {
		server := serveStatusList(t, map[string]interface{}{
			"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"}, "type": typ, "issuer": testIssuerDID,
			"credentialSubject": map[string]interface{}{"type": "BitstringStatusList", "statusPurpose": "revocation", "encodedList": "u"},
		})
		err := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver)).
			VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
		assert.ErrorIs(t, err, ErrMalformedValue, "type %v", typ)
		assert.NotErrorIs(t, err, vcdm.ErrNonConformingDocument, "type %v", typ)
		assert.ErrorIs(t, err, jose.ErrMalformed, "type %v", typ)
		assert.ErrorContains(t, err, "status list credential type", "type %v", typ)
	}
}

func TestReadStatusList_WrongSubjectType(t *testing.T) {
	// readStatusList must refuse a credentialSubject.type that is not
	// "BitstringStatusList" (§2.2).
	encoded := buildW3CEncodedList(t, []int{})

	m := jsonmap.JSONMap{
		"type":   []interface{}{"VerifiableCredential", "BitstringStatusListCredential"},
		"issuer": testIssuerDID,
		"credentialSubject": map[string]interface{}{
			"type":          "SomeOtherType",
			"statusPurpose": "revocation",
			"encodedList":   encoded,
		},
	}

	_, err := readStatusList(m, "revocation")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "BitstringStatusList")
}

func TestReadStatusList_MissingCredentialType(t *testing.T) {
	// readStatusList must refuse a credential whose type does not include
	// "BitstringStatusListCredential" (§2.1).
	m := jsonmap.JSONMap{
		"type":   []interface{}{"VerifiableCredential"},
		"issuer": testIssuerDID,
		"credentialSubject": map[string]interface{}{
			"type":          "BitstringStatusList",
			"statusPurpose": "revocation",
			"encodedList":   "u...",
		},
	}

	_, err := readStatusList(m, "revocation")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "BitstringStatusListCredential")
	assert.ErrorIs(t, err, jose.ErrMalformed)
}

// vc.ErrUnsupportedYear is documented as speaking of the credential the caller
// verifies. A list with such a date comes from the status host, so its refusal
// does not carry that error.
func TestVerifyAndCheckStatus_AYearOfTheListIsNotTheCredentials(t *testing.T) {
	priv, resolver := testKeyPair(t)
	vc := jsonmap.JSONMap{
		"@context":   []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":       []interface{}{"VerifiableCredential", "BitstringStatusListCredential"},
		"id":         testIssuerDID + "/status/0",
		"issuer":     testIssuerDID,
		"validUntil": "10000-01-01T00:00:00Z",
		"credentialSubject": map[string]interface{}{
			"type": "BitstringStatusList", "statusPurpose": "revocation", "encodedList": buildW3CEncodedList(t, nil),
		},
	}
	sp, err := signer.NewP256Provider(priv)
	require.NoError(t, err)
	require.NoError(t, vc.AddECDSAProof(sp, testVMID, "assertionMethod"))
	server := serveStatusList(t, map[string]interface{}(vc))

	err = NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver)).
		VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
	require.ErrorIs(t, err, ErrStatusVerification)
	assert.Contains(t, err.Error(), "validUntil")
	assert.NotErrorIs(t, err, vcdm.ErrUnsupportedYear)
}

// The same holds for the dates of the list's proof.
func TestVerifyAndCheckStatus_AYearOfTheListsProofIsNotTheCredentials(t *testing.T) {
	priv, resolver := testKeyPair(t)
	for _, name := range []string{"created", "expires"} {
		t.Run(name, func(t *testing.T) {
			list := signStatusListCredential(t, priv, testIssuerDID, "revocation", buildW3CEncodedList(t, nil))
			list["proof"].(map[string]interface{})[name] = "10000-01-01T00:00:00Z"
			server := serveStatusList(t, list)

			err := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver)).
				VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
			require.ErrorIs(t, err, ErrStatusVerification)
			assert.Contains(t, err.Error(), name)
			assert.Contains(t, err.Error(), "want a year from 0000 to 9999")
			assert.NotErrorIs(t, err, vcdm.ErrUnsupportedYear)
		})
	}
}

// ---------------------------------------------------------------------------
// Purpose refused up front (review comment 4661773816)
// ---------------------------------------------------------------------------

func TestVerifyAndCheckStatus_UnsupportedPurpose_RefusedBeforeFetch(t *testing.T) {
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	_, resolver := testKeyPair(t)
	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver))
	err := client.VerifyAndCheckStatus(server.URL, 0, "refresh", testIssuerDID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "not supported")
	assert.Contains(t, err.Error(), "refresh")
	assert.Zero(t, hits, "unsupported purpose must be refused before fetching")
}

// ---------------------------------------------------------------------------
// statusPurpose as array (review comment 4661773969)
// ---------------------------------------------------------------------------

func TestVerifyAndCheckStatus_StatusPurposeArray(t *testing.T) {
	priv, resolver := testKeyPair(t)
	encoded := buildW3CEncodedList(t, []int{0})

	now := time.Now().UTC()
	vc := jsonmap.JSONMap{
		"@context":   []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":       []interface{}{"VerifiableCredential", "BitstringStatusListCredential"},
		"id":         testIssuerDID + "/status/0",
		"issuer":     testIssuerDID,
		"validFrom":  now.Add(-1 * time.Hour).Format(time.RFC3339),
		"validUntil": now.Add(24 * time.Hour).Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{
			"type":          "BitstringStatusList",
			"statusPurpose": []interface{}{"revocation", "suspension"},
			"encodedList":   encoded,
		},
	}
	sp, err := signer.NewP256Provider(priv)
	require.NoError(t, err)
	err = vc.AddECDSAProof(sp, testVMID, "assertionMethod")
	require.NoError(t, err)

	server := serveStatusList(t, map[string]interface{}(vc))

	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver))
	// "revocation" is in the array, so the check should proceed.
	err = client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "credential status is set for purpose")
}

// ---------------------------------------------------------------------------
// Legacy list refused by default (review comment 4661774086)
// ---------------------------------------------------------------------------

func TestVerifyAndCheckStatus_LegacyList_RefusedByDefault(t *testing.T) {
	priv, resolver := testKeyPair(t)
	encoded := buildLegacyEncodedList(t, 128, []int{})

	vc := signStatusListCredential(t, priv, testIssuerDID, "revocation", encoded)
	server := serveStatusList(t, vc)

	// No WithLegacyStatusList.
	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver))
	err := client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "not multibase base64url")
	assert.Contains(t, err.Error(), "WithLegacyStatusList")
}

func TestVerifyAndCheckStatus_LegacyList_AcceptedWithOption(t *testing.T) {
	priv, resolver := testKeyPair(t)
	encoded := buildLegacyEncodedList(t, 128, []int{})

	vc := signStatusListCredential(t, priv, testIssuerDID, "revocation", encoded)
	server := serveStatusList(t, vc)

	// With WithLegacyStatusList.
	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver), WithLegacyStatusList())
	err := client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
	assert.NoError(t, err)
}

// ---------------------------------------------------------------------------
// Atomic defaultHTTPClient (review comment 4661774412)
// ---------------------------------------------------------------------------

func TestSetDefaultHTTPClient_ConcurrentAccess(t *testing.T) {
	// This test verifies that concurrent access to the default client does
	// not race. Run with -race to check.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			SetDefaultHTTPClient(&http.Client{Timeout: time.Duration(i) * time.Millisecond})
		}
		SetDefaultHTTPClient(nil)
	}()
	for i := 0; i < 100; i++ {
		_ = NewClient()
	}
	<-done
}

// credentialSubject.type may be an array (#203 review).
func TestReadStatusList_ArraySubjectType(t *testing.T) {
	m := jsonmap.JSONMap{
		"type":   []interface{}{"VerifiableCredential", "BitstringStatusListCredential"},
		"issuer": testIssuerDID,
		"credentialSubject": map[string]interface{}{
			"type":          []interface{}{"BitstringStatusList"},
			"statusPurpose": "revocation",
			"encodedList":   buildW3CEncodedList(t, []int{}),
		},
	}
	_, err := readStatusList(m, "revocation")
	assert.NoError(t, err)
}

// authen-service stamps validFrom with its own clock when it serves the list.
// A verifier a few seconds behind must still read it; one far ahead is still
// refused (#203 review).
func TestVerifyAndCheckStatus_ValidFromClockSkew(t *testing.T) {
	priv, resolver := testKeyPair(t)
	encoded := buildLegacyEncodedList(t, 128, []int{})
	for name, tc := range map[string]struct {
		ahead   time.Duration
		wantErr bool
	}{
		"validFrom 30s ahead": {ahead: 30 * time.Second},
		"validFrom 2m ahead":  {ahead: 2 * time.Minute, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			vc := jsonmap.JSONMap{
				"@context":  []interface{}{"https://www.w3.org/ns/credentials/v2"},
				"type":      []interface{}{"VerifiableCredential", "BitstringStatusListCredential"},
				"id":        testIssuerDID + "/status/0",
				"issuer":    testIssuerDID,
				"validFrom": time.Now().UTC().Add(tc.ahead).Format(time.RFC3339),
				"credentialSubject": map[string]interface{}{
					"type":          "BitstringStatusList",
					"statusPurpose": "revocation",
					"encodedList":   encoded,
				},
			}
			sp, err := signer.NewP256Provider(priv)
			require.NoError(t, err)
			require.NoError(t, vc.AddECDSAProof(sp, testVMID, "assertionMethod"))
			server := serveStatusList(t, map[string]interface{}(vc))

			client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver), WithLegacyStatusList())
			err = client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
			if tc.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "not valid yet")
				return
			}
			assert.NoError(t, err)
		})
	}
}

// countingResolver counts DID resolutions, which the proof check makes.
type countingResolver struct {
	inner verificationmethod.ResolverProvider
	n     atomic.Int32
}

func (r *countingResolver) ResolveDocument(ctx context.Context, did string) (*verificationmethod.DIDDocument, error) {
	r.n.Add(1)
	return r.inner.ResolveDocument(ctx, did)
}

// TestVerifyAndCheckStatus_CheapChecksBeforeProof checks that a list refused
// for its issuer or its statusPurpose is refused before its proof is checked,
// so no DID is resolved for it.
func TestVerifyAndCheckStatus_CheapChecksBeforeProof(t *testing.T) {
	priv, resolver := testKeyPair(t)
	vc := signStatusListCredential(t, priv, testIssuerDID, "revocation", buildW3CEncodedList(t, nil))
	server := serveStatusList(t, vc)

	for _, tt := range []struct {
		name, purpose, issuer string
	}{
		{"issuer mismatch", "revocation", "did:example:someone-else"},
		{"purpose mismatch", "suspension", testIssuerDID},
	} {
		t.Run(tt.name, func(t *testing.T) {
			counter := &countingResolver{inner: resolver}
			client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(counter))
			assert.Error(t, client.VerifyAndCheckStatus(server.URL, 7, tt.purpose, tt.issuer))
			assert.Zero(t, counter.n.Load(), "DID resolutions before the refusal")
		})
	}
}

// TestCheckBitStatus_PurposeMismatch_TextBounded checks that a long
// statusPurpose is cut in the mismatch error rather than copied whole.
func TestCheckBitStatus_PurposeMismatch_TextBounded(t *testing.T) {
	long := strings.Repeat("p", 1<<20)
	_, err := CheckBitStatus(0, StatusListCredentialSubject{StatusPurpose: long, EncodedList: "u"}, "revocation")
	assert.Error(t, err)
	assert.Less(t, len(err.Error()), 1024)
}

// A status list is a credential (Bitstring Status List 1.0 §2.1), so its type
// names one, as on every other credential the SDK reads.
func TestVerifyAndCheckStatus_ListThatIsNoCredential_Refused(t *testing.T) {
	priv, resolver := testKeyPair(t)
	for _, types := range [][]interface{}{
		{"BitstringStatusListCredential"},
		{"VerifiablePresentation", "VerifiableCredential", "BitstringStatusListCredential"},
	} {
		list := signStatusListCredential(t, priv, testIssuerDID, "revocation", buildLegacyEncodedList(t, 128, nil))
		list["type"] = types
		server := serveStatusList(t, list)
		client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver), WithLegacyStatusList())
		err := client.VerifyAndCheckStatus(server.URL, 0, "revocation", testIssuerDID)
		require.ErrorIs(t, err, ErrMalformedValue)
		require.ErrorIs(t, err, jose.ErrMalformed)
	}
}
