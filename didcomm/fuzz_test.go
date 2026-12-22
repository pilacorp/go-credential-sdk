package didcomm

import (
	"encoding/json"
	"testing"
)

// FuzzEncryptDecrypt: no message and no key panics, and what Encrypt writes
// decrypts under the same key. msg is also tried as the values of a message of
// the right shape, which random text alone would hardly reach.
func FuzzEncryptDecrypt(f *testing.F) {
	key := make([]byte, 32)
	valid, err := Encrypt(key, "hi")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid, key)
	f.Add(`{"protected":"","iv":"","ciphertext":"","tag":""}`, []byte(nil))
	f.Add(`{"tag":"\u00`, []byte{})
	f.Add("", key[:31])
	f.Add("\xcbH\xcd\xc9\xc9W\xc8@'\x01", key) // DEFLATE
	f.Fuzz(func(t *testing.T, msg string, key []byte) {
		_, _ = DecryptJWE(msg, key)

		wrapped, err := json.Marshal(JWE{Protected: msg, IV: msg, Ciphertext: msg, Tag: msg})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = DecryptJWE(string(wrapped), key)

		out, err := Encrypt(key, msg)
		if len(key) != 32 || len(msg) > MaxPlaintextBytes {
			if err == nil {
				t.Fatalf("Encrypt took a %d-byte key and a %d-byte plaintext", len(key), len(msg))
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if got, err := DecryptJWE(out, key); err != nil || got != msg {
			t.Fatalf("round trip of %q: %q, %v", msg, got, err)
		}

		// Random text never passes the tag, so it is sealed as DEFLATE too.
		protected := b64([]byte(`{"alg":"dir","enc":"A256GCM","zip":"DEF"}`))
		zipped := marshal(t, sealWith(t, key, protected, msg, []byte(protected)))
		if got, err := DecryptJWE(zipped, key); len(got) > MaxPlaintextBytes || (err != nil && got != "") {
			t.Fatalf("%d bytes and error %v", len(got), err)
		}
	})
}

// FuzzKeys: no key text panics, and a key comes back exactly when there is no
// error.
func FuzzKeys(f *testing.F) {
	f.Add("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", alicePriv)
	f.Add("", "")
	f.Add("0x02", "00")
	f.Fuzz(func(t *testing.T, pub, priv string) {
		for _, derive := range []func(string, string) ([]byte, error){SenderKey, RecipientKey} {
			key, err := derive(pub, priv)
			if (err == nil) != (len(key) == 32) || (err != nil && key != nil) {
				t.Fatalf("key of %d bytes, error %v", len(key), err)
			}
		}
	})
}
