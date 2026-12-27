package didcomm

import (
	"encoding/json"
	"testing"

	"github.com/pilacorp/go-credential-sdk/didcomm/crypto"
	"github.com/pilacorp/go-credential-sdk/didcomm/jwe"
)

const (
	// Private keys 1 and 2: the shared secret is the X coordinate of 2G.
	alicePriv = "0000000000000000000000000000000000000000000000000000000000000001"
	alicePub  = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	bobPriv   = "0000000000000000000000000000000000000000000000000000000000000002"
	bobPub    = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"

	// Written by Encrypt of v1.15.1 under that secret.
	releasedPlaintext = "Xin chào, bạn"
	releasedMessage   = `{
  "protected": "eyJhbGciOiJFQ0RILUVTIiwiY3J2Ijoic2VjcDI1NmsxIiwiZW5jIjoiQTI1NkdDTSIsInR5cCI6ImFwcGxpY2F0aW9uL2RpZGNvbW0tZW5jcnlwdGVkK2pzb24ifQ",
  "iv": "1RCOsfsbyPC29F1t",
  "ciphertext": "7AQToI71G6dehn1wYPLJ2w",
  "tag": "wEaDAgyXCBbbidjIReJAIw"
}`
)

// The released signatures: a caller of v1.15.1 must keep compiling.
var (
	_ func(key, plaintext []byte) (nonce, ciphertext, tag []byte) = crypto.EncryptAESGCM
	_ func(iv, ciphertext, tag []byte) string                     = jwe.BuildJWE
)

// A message v1.15.1 wrote is stored data: it must keep decrypting, with the key
// either party derives, and new messages must keep its form.
func TestReleasedMessageFormat(t *testing.T) {
	for name, pair := range map[string][2]string{
		"sender":    {bobPub, alicePriv},
		"recipient": {alicePub, bobPriv},
	} {
		key, err := GetFromKeys(pair[0], pair[1])
		if err != nil {
			t.Fatalf("%s: GetFromKeys: %v", name, err)
		}
		if got, err := DecryptJWE(releasedMessage, key); err != nil || got != releasedPlaintext {
			t.Errorf("%s: DecryptJWE = %q, %v; want %q", name, got, err, releasedPlaintext)
		}

		var released, written JWE
		if err := json.Unmarshal([]byte(releasedMessage), &released); err != nil {
			t.Fatal(err)
		}
		out := Encrypt(key, releasedPlaintext)
		if err := json.Unmarshal([]byte(out), &written); err != nil {
			t.Fatal(err)
		}
		if written.Protected != released.Protected || len(out) != len(releasedMessage) {
			t.Errorf("%s: Encrypt wrote %s", name, out)
		}
		if got, err := DecryptJWE(out, key); err != nil || got != releasedPlaintext {
			t.Errorf("%s: round trip = %q, %v", name, got, err)
		}
	}
}

// Releases before v1.5.10 left the tag at the end of the ciphertext. The README
// tells callers to empty `tag` to read those messages.
func TestMessageBeforeV1510(t *testing.T) {
	key, err := GetFromKeys(alicePub, bobPriv)
	if err != nil {
		t.Fatal(err)
	}
	msg := `{"iv":"1RCOsfsbyPC29F1t","ciphertext":"7AQToI71G6dehn1wYPLJ28BGgwIMlwgW24nYyEXiQCM","tag":""}`
	if got, err := DecryptJWE(msg, key); err != nil || got != releasedPlaintext {
		t.Errorf("DecryptJWE = %q, %v; want %q", got, err, releasedPlaintext)
	}
}
