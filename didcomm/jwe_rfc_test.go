package didcomm

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func testKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	return key
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func parseMembers(t *testing.T, s string) map[string]interface{} {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("parse JWE: %v", err)
	}
	return m
}

func marshal(t *testing.T, m map[string]interface{}) string {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// sealWith seals plaintext under key with the given protected header and AAD,
// so a header the code must refuse is otherwise a well-formed message.
func sealWith(t *testing.T, key []byte, protected, plaintext string, aad []byte) map[string]interface{} {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	iv := make([]byte, gcm.NonceSize())
	sealed := gcm.Seal(nil, iv, []byte(plaintext), aad)
	split := len(sealed) - gcm.Overhead()
	return map[string]interface{}{
		"protected":  protected,
		"iv":         b64(iv),
		"ciphertext": b64(sealed[:split]),
		"tag":        b64(sealed[split:]),
	}
}

// encrypted is the message Encrypt writes for plaintext under testKey.
func encrypted(t *testing.T, plaintext string) string {
	t.Helper()
	out, err := Encrypt(testKey(), plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	return out
}

// withMember is msg with the raw JSON member added at its end.
func withMember(msg, member string) string {
	return strings.TrimSuffix(strings.TrimSpace(msg), "}") + "," + member + "}"
}

// refused decrypts msg under testKey and wants an error with sub and no
// plaintext.
func refused(t *testing.T, msg, sub string) {
	t.Helper()
	got, err := DecryptJWE(msg, testKey())
	wantErr(t, err, sub)
	if got != "" {
		t.Fatalf("got %q along with the error %v", got, err)
	}
}

func wantErr(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected an error containing %q, got nil", sub)
	}
	if !strings.Contains(err.Error(), sub) {
		t.Fatalf("error %q does not contain %q", err, sub)
	}
}

// The header names what the code does: the shared key is the content
// encryption key (RFC 7518 §4.5) and the content is A256GCM (§5.3).
func TestEncrypt_ProtectedHeaderIsDirA256GCM(t *testing.T) {
	out, err := Encrypt(testKey(), "hi")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	m := parseMembers(t, out)
	header, err := base64.RawURLEncoding.DecodeString(m["protected"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if string(header) != `{"alg":"dir","enc":"A256GCM"}` {
		t.Fatalf("protected header = %s", header)
	}
	// RFC 7516 §7.2.1: encrypted_key is absent when the encrypted key is empty.
	if _, ok := m["encrypted_key"]; ok {
		t.Fatal("encrypted_key present for alg dir")
	}
	iv, _ := base64.RawURLEncoding.DecodeString(m["iv"].(string))
	tag, _ := base64.RawURLEncoding.DecodeString(m["tag"].(string))
	if len(iv) != 12 || len(tag) != 16 {
		t.Fatalf("iv %d bytes, tag %d bytes; want 12 and 16", len(iv), len(tag))
	}
	if len(m) != 4 {
		t.Fatalf("members = %v; want protected, iv, ciphertext and tag only", m)
	}
}

// RFC 7518 §8.4: an IV must not repeat under one key.
func TestEncrypt_IVIsNewForEachCall(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		iv := parseMembers(t, encrypted(t, "hi"))["iv"].(string)
		if seen[iv] {
			t.Fatalf("IV %s was used twice", iv)
		}
		seen[iv] = true
	}
}

// RFC 7516 §5.1 step 14: the encoded protected header is the AAD, so a
// message whose header was changed no longer decrypts.
func TestDecryptJWE_ProtectedHeaderIsAuthenticated(t *testing.T) {
	out, err := Encrypt(testKey(), "hi")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	for _, h := range []string{
		`{"alg":"dir","enc":"A256GCM","kid":"x"}`,
		`{"enc":"A256GCM","alg":"dir"}`,
	} {
		m := parseMembers(t, out)
		m["protected"] = b64([]byte(h))
		refused(t, marshal(t, m), "decryption failed")
	}

	// A message sealed with the valid header but without it as AAD passes
	// every header check, so only the AAD in gcm.Open refuses it.
	protected := b64([]byte(`{"alg":"dir","enc":"A256GCM"}`))
	refused(t, marshal(t, sealWith(t, testKey(), protected, "hi", nil)), "decryption failed")
}

func TestDecryptJWE_RefusesAChangedTag(t *testing.T) {
	m := parseMembers(t, encrypted(t, "hi"))
	tag, err := base64.RawURLEncoding.DecodeString(m["tag"].(string))
	if err != nil {
		t.Fatal(err)
	}
	tag[15] ^= 1
	m["tag"] = b64(tag)
	refused(t, marshal(t, m), "decryption failed")
}

// RFC 7516 §5.2 steps 2 to 5: the header is decoded and checked before any
// decryption. Every message here is sealed with its own header as AAD, so
// only the header check can refuse it.
func TestDecryptJWE_RefusesHeader(t *testing.T) {
	cases := []struct {
		name   string
		header string
		nilAAD bool
		errSub string
	}{
		{name: "previous format", header: `{"alg":"ECDH-ES","crv":"secp256k1","enc":"A256GCM","typ":"application/didcomm-encrypted+json"}`, nilAAD: true, errSub: `"alg"`},
		{name: "alg ECDH-ES", header: `{"alg":"ECDH-ES","enc":"A256GCM"}`, errSub: `"alg"`},
		{name: "alg none", header: `{"alg":"none","enc":"A256GCM"}`, errSub: `"alg"`},
		{name: "enc A128GCM", header: `{"alg":"dir","enc":"A128GCM"}`, errSub: `"enc"`},
		{name: "alg missing", header: `{"enc":"A256GCM"}`, errSub: `"alg"`},
		{name: "enc missing", header: `{"alg":"dir"}`, errSub: `"enc"`},
		{name: "names are case-sensitive", header: `{"ALG":"dir","enc":"A256GCM"}`, errSub: `"alg"`},
		{name: "alg not a string", header: `{"alg":["dir"],"enc":"A256GCM"}`, errSub: `"alg"`},
		{name: "crit", header: `{"alg":"dir","enc":"A256GCM","crit":["exp"],"exp":1}`, errSub: `"crit"`},
		{name: "zip is case-sensitive", header: `{"alg":"dir","enc":"A256GCM","zip":"def"}`, errSub: `"zip" header parameter: want "DEF"`},
		{name: "zip GZIP", header: `{"alg":"dir","enc":"A256GCM","zip":"GZIP"}`, errSub: `"zip" header parameter: want "DEF"`},
		{name: "zip empty", header: `{"alg":"dir","enc":"A256GCM","zip":""}`, errSub: `"zip"`},
		{name: "zip null", header: `{"alg":"dir","enc":"A256GCM","zip":null}`, errSub: `"zip"`},
		{name: "zip a number", header: `{"alg":"dir","enc":"A256GCM","zip":1}`, errSub: `"zip"`},
		{name: "zip twice", header: `{"alg":"dir","enc":"A256GCM","zip":"DEF","zip":"DEF"}`, errSub: "duplicate"},
		{name: "zip in crit", header: `{"alg":"dir","enc":"A256GCM","zip":"DEF","crit":["zip"]}`, errSub: `"crit"`},
		{name: "array", header: `[]`, errSub: "not an object"},
		{name: "null", header: `null`, errSub: "not an object"},
		// A parser keeping the first of a repeated name reads these as
		// ECDH-ES and A128GCM; the SDK's JOSE headers refuse a repeat.
		{name: "alg twice", header: `{"alg":"ECDH-ES","alg":"dir","enc":"A256GCM"}`, errSub: "duplicate"},
		{name: "enc twice", header: `{"enc":"A128GCM","alg":"dir","enc":"A256GCM"}`, errSub: "duplicate"},
		{name: "invalid UTF-8", header: "{\"alg\":\"dir\",\"enc\":\"A256GCM\",\"x\":\"\xff\"}", errSub: "UTF-8"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			protected := b64([]byte(tc.header))
			aad := []byte(protected)
			if tc.nilAAD {
				aad = nil
			}
			_, err := DecryptJWE(marshal(t, sealWith(t, testKey(), protected, "hi", aad)), testKey())
			wantErr(t, err, tc.errSub)
			// The value is not authenticated yet, so the error does not repeat it.
			if strings.Contains(err.Error(), "GZIP") {
				t.Errorf("the error repeats the value: %v", err)
			}
		})
	}
}

// deflated decodes s, hex, to the bytes to seal.
func deflated(t *testing.T, s string) string {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// RFC 7516 §4.1.3: every implementation processes "zip", and "DEF" is raw
// DEFLATE (RFC 1951).
func TestDecryptJWE_InflatesZipDEF(t *testing.T) {
	const (
		text = "hello hello hello hello"

		// Raw DEFLATE made by Python's zlib (wbits -15, level 9), as largest
		// and oneMore below are.
		hello = "cb48cdc9c957c8402701"

		// How a run of "a" starts. Each zero byte after it adds 1,032 more,
		// and the last two bytes add the rest and end the stream.
		manyAs = "edc13101000000c2a0aceb5fc210be4001"
	)
	largest := manyAs + strings.Repeat("00", 1015) + "7c06" // MaxPlaintextBytes
	oneMore := manyAs + strings.Repeat("00", 1015) + "9c06" // and one more
	const withZip = `{"alg":"dir","enc":"A256GCM","zip":"DEF"}`

	for _, tc := range []struct {
		name, header, sealed string
		want                 string
		errSub               string
	}{
		{name: "text", header: withZip, sealed: hello, want: text},
		{name: "empty text", header: withZip, sealed: "0300", want: ""},
		{name: "largest", header: withZip, sealed: largest, want: strings.Repeat("a", MaxPlaintextBytes)},
		{name: "bytes after the final block", header: withZip, sealed: hello + "ffff", want: text},
		{name: "no zip", header: `{"alg":"dir","enc":"A256GCM"}`, sealed: hello, want: deflated(t, hello)},
		{name: "one byte over", header: withZip, sealed: oneMore, errSub: "1048576"},
		{name: "zlib stream", header: withZip, sealed: "789c" + hello + "680308b1", errSub: "inflate"},
		{name: "cut short", header: withZip, sealed: hello[:len(hello)-2], errSub: "inflate"},
		{name: "no final block", header: withZip, sealed: "ca48cdc9c957c8402701000000ffff", errSub: "inflate"},
		{name: "empty ciphertext", header: withZip, sealed: "", errSub: "inflate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			protected := b64([]byte(tc.header))
			msg := marshal(t, sealWith(t, testKey(), protected, deflated(t, tc.sealed), []byte(protected)))
			if tc.errSub != "" {
				refused(t, msg, tc.errSub)
				return
			}
			if got, err := DecryptJWE(msg, testKey()); err != nil || got != tc.want {
				t.Fatalf("got %d bytes %.40q, %v; want %d bytes", len(got), got, err, len(tc.want))
			}
		})
	}

	// largest with more zero bytes, 63 KB that inflate to 64 MiB: reading stops
	// at the limit.
	t.Run("far over the limit costs little memory", func(t *testing.T) {
		protected := b64([]byte(withZip))
		bomb := deflated(t, manyAs+strings.Repeat("00", 64*1016)+"7c06")
		msg := marshal(t, sealWith(t, testKey(), protected, bomb, []byte(protected)))

		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		refused(t, msg, "1048576")
		runtime.ReadMemStats(&after)
		if got := after.TotalAlloc - before.TotalAlloc; got > 16<<20 {
			t.Errorf("allocated %d bytes to refuse it", got)
		}
	})

	t.Run("a changed tag fails before anything is inflated", func(t *testing.T) {
		protected := b64([]byte(withZip))
		m := sealWith(t, testKey(), protected, "not DEFLATE", []byte(protected))
		m["tag"] = b64(make([]byte, tagSize))
		refused(t, marshal(t, m), "decryption failed")
	})

	// Only the protected header is integrity protected, so only it can ask.
	t.Run("a zip member beside protected is ignored", func(t *testing.T) {
		if got, err := DecryptJWE(withMember(encrypted(t, "hi"), `"zip":"DEF"`), testKey()); err != nil || got != "hi" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
}

// The altered member is also the AAD the message is sealed with, so only the
// checks on the member itself can refuse it.
func TestDecryptJWE_RefusesMalformedProtected(t *testing.T) {
	valid := b64([]byte(`{"alg":"dir","enc":"A256GCM"}`))
	for name, tc := range map[string]struct{ protected, errSub string }{
		"empty":      {"", `"protected" is empty`},
		"padded":     {valid + "=", "base64url decode protected"},
		"line break": {valid[:4] + "\n" + valid[4:], "base64url decode protected"},
		// The 29-byte header leaves two spare bits in the last character:
		// "0" ends in 00, "1" in 01.
		"spare bit": {strings.TrimSuffix(valid, "0") + "1", "base64url decode protected"},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.protected == valid {
				t.Fatal("the header was not altered")
			}
			refused(t, marshal(t, sealWith(t, testKey(), tc.protected, "hi", []byte(tc.protected))), tc.errSub)
		})
	}
}

// The other members of RFC 7516 §7.2 are refused by name, whatever they hold:
// reading a message without them would take another header, key or AAD than
// its author did (§5.2 steps 4, 10 and 15).
func TestDecryptJWE_RefusesUnsupportedMembers(t *testing.T) {
	out := encrypted(t, "hi")
	for _, name := range []string{"encrypted_key", "aad", "unprotected", "header", "recipients"} {
		for _, value := range []string{`"AAAA"`, `""`, `null`, `{}`, `[]`} {
			t.Run(name+" "+value, func(t *testing.T) {
				refused(t, withMember(out, `"`+name+`":`+value), `unsupported JWE member "`+name+`"`)
			})
		}
	}

	t.Run("a required member is absent too", func(t *testing.T) {
		m := parseMembers(t, out)
		delete(m, "protected")
		m["unprotected"] = map[string]interface{}{"alg": "dir", "enc": "A256GCM"}
		refused(t, marshal(t, m), `unsupported JWE member "unprotected"`)
	})
}

// JSON member names are case-sensitive; encoding/json is not.
func TestDecryptJWE_MemberNamesAreCaseSensitive(t *testing.T) {
	out, err := Encrypt(testKey(), "hi")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	for _, name := range []string{"protected", "iv", "ciphertext", "tag"} {
		t.Run(name, func(t *testing.T) {
			m := parseMembers(t, out)
			m[strings.ToUpper(name[:1])+name[1:]] = m[name]
			delete(m, name)
			refused(t, marshal(t, m), `missing JWE member "`+name+`"`)
		})
	}
}

// RFC 7518 §5.3: the A256GCM tag is 128 bits. Moving tag bytes into the
// ciphertext member must not be accepted.
func TestDecryptJWE_TagMustBe128Bits(t *testing.T) {
	out, err := Encrypt(testKey(), "hello")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	m := parseMembers(t, out)
	ct, _ := base64.RawURLEncoding.DecodeString(m["ciphertext"].(string))
	tag, _ := base64.RawURLEncoding.DecodeString(m["tag"].(string))
	// moved is the number of tag bytes moved into the ciphertext member.
	for name, moved := range map[string]int{"empty tag": 16, "15-byte tag": 1} {
		t.Run(name, func(t *testing.T) {
			sealed := append(append([]byte{}, ct...), tag...)
			at := len(ct) + moved
			m := parseMembers(t, out)
			m["ciphertext"] = b64(sealed[:at])
			m["tag"] = b64(sealed[at:])
			_, err := DecryptJWE(marshal(t, m), testKey())
			wantErr(t, err, "tag size")
		})
	}
}

// RFC 7518 §5.3: the A256GCM IV is 96 bits.
func TestDecryptJWE_IVMustBe96Bits(t *testing.T) {
	m := parseMembers(t, encrypted(t, "hi"))
	m["iv"] = b64(make([]byte, 11))
	refused(t, marshal(t, m), "iv (nonce) size")
}

// RFC 7515 §2: base64url without padding or line breaks. RFC 4648 §3.5: the
// SDK refuses non-zero spare bits, so a value has one spelling. A padded or
// broken iv or tag is already refused for its length.
func TestDecryptJWE_StrictBase64url(t *testing.T) {
	out := encrypted(t, "hi") // a 2-byte ciphertext, so it has spare bits
	for _, tc := range []struct {
		member, name, errSub string
		alter                func(string) string
	}{
		{"iv", "padding", "iv (nonce) size", padded},
		{"iv", "line break", "iv (nonce) size", broken},
		{"tag", "padding", "tag size", padded},
		{"tag", "line break", "tag size", broken},
		{"tag", "spare bit", "base64url decode tag", spareBit},
		{"ciphertext", "padding", "base64url decode ciphertext", padded},
		{"ciphertext", "line break", "base64url decode ciphertext", broken},
		{"ciphertext", "spare bit", "base64url decode ciphertext", spareBit},
	} {
		t.Run(tc.member+" "+tc.name, func(t *testing.T) {
			m := parseMembers(t, out)
			m[tc.member] = tc.alter(m[tc.member].(string))
			refused(t, marshal(t, m), tc.errSub)
		})
	}
}

func padded(s string) string { return s + "=" }

func broken(s string) string { return s[:2] + "\n" + s[2:] }

// spareBit sets the lowest bit of the last character, which is a spare one
// when the value is not a multiple of three bytes long. A lenient decoder
// still reads the same bytes.
func spareBit(s string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := len(s) - 1
	return s[:last] + string(alphabet[strings.IndexByte(alphabet, s[last])|1])
}

// A wrong key length is an error to the caller, never a process exit.
func TestKeyMustBe256Bits(t *testing.T) {
	for _, n := range []int{0, 16, 24, 31, 33} {
		key := make([]byte, n)
		_, err := Encrypt(key, "hi")
		wantErr(t, err, "key size")
		_, err = DecryptJWE(marshal(t, sealWith(t, testKey(), b64([]byte(`{"alg":"dir","enc":"A256GCM"}`)), "hi", nil)), key)
		wantErr(t, err, "key size")
	}
}

// A message written by go-jose v4.1.4 (jose.DIRECT, jose.A256GCM) under the
// key a0 a1 ... bf decrypts here.
func TestDecryptJWE_GoJoseVector(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(0xa0 + i)
	}
	const msg = `{"protected":"eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0","iv":"0QHYifz9uqStI3iF","ciphertext":"jnA_2N78ADGX5_2UvZMCx6-uPZ0Upo1NDaA0ni_CuJjoM2153yieCA","tag":"BR60YRyKyl8IedNWzzkRxw"}`
	got, err := DecryptJWE(msg, key)
	if err != nil {
		t.Fatalf("DecryptJWE: %v", err)
	}
	if got != `{"msg":"interop vector from go-jose v4"}` {
		t.Fatalf("plaintext = %q", got)
	}
}

// RFC 7518 Appendix C: Concat KDF for ECDH-ES with A128GCM, apu "Alice",
// apv "Bob".
func TestConcatKDF_RFC7518AppendixC(t *testing.T) {
	z := []byte{158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132,
		38, 156, 251, 49, 110, 163, 218, 128, 106, 72, 246, 218, 167, 121,
		140, 254, 144, 196}
	got := concatKDF(z, "A128GCM", []byte("Alice"), []byte("Bob"), 128)
	if b64(got) != "VqqN6vgjbSBcIijNcacQGg" {
		t.Fatalf("derived key = %s, want VqqN6vgjbSBcIijNcacQGg", b64(got))
	}
}

const (
	alicePriv = "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
	bobPriv   = "5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"
)

func pubHex(t *testing.T, privHex string) string {
	t.Helper()
	priv, err := hex.DecodeString(privHex)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(secp256k1PubFromPriv(priv))
}

// The sender and the recipient derive the same 32-byte key for one direction,
// and it is the KDF output over both parties in their roles, not the raw ECDH
// X coordinate.
func TestSenderAndRecipientAgree(t *testing.T) {
	aliceSends, err := SenderKey(pubHex(t, bobPriv), alicePriv)
	if err != nil {
		t.Fatal(err)
	}
	bobReceives, err := RecipientKey(pubHex(t, alicePriv), bobPriv)
	if err != nil {
		t.Fatal(err)
	}
	if len(aliceSends) != 32 || hex.EncodeToString(aliceSends) != hex.EncodeToString(bobReceives) {
		t.Fatalf("keys differ: %x vs %x", aliceSends, bobReceives)
	}

	z := rawSharedX(t, pubHex(t, bobPriv), alicePriv)
	if hex.EncodeToString(aliceSends) == hex.EncodeToString(z) {
		t.Fatal("key is the raw ECDH output")
	}
	alicePub, _ := hex.DecodeString(pubHex(t, alicePriv))
	bobPub, _ := hex.DecodeString(pubHex(t, bobPriv))
	if hex.EncodeToString(aliceSends) != hex.EncodeToString(concatKDF(z, "A256GCM", alicePub, bobPub, 256)) {
		t.Fatal("key is not Concat KDF(Z) with AlgorithmID A256GCM, PartyUInfo the sender, PartyVInfo the recipient")
	}

	out, err := Encrypt(aliceSends, "hi bob")
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptJWE(out, bobReceives)
	if err != nil || got != "hi bob" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// The two keys were computed by a separate program from the layout SenderKey
// documents, not by this package.
func TestKeysMatchFixedVectors(t *testing.T) {
	const (
		aliceToBob = "9d150d5b0a0a44dbd207bef19e6a66f57b01b7d08d45ed819d429004b095d7ef"
		bobToAlice = "815ff5c27edd86f41ba282f595057e6562bef762ee8a415e24d591d4df13506a"
	)
	alice, bob := pubForms(t, alicePriv), pubForms(t, bobPriv)
	for form := range alice {
		for _, tc := range []struct {
			name            string
			derive          func(string, string) ([]byte, error)
			peer, own, want string
		}{
			{"Alice sends", SenderKey, bob[form], alicePriv, aliceToBob},
			{"Bob receives", RecipientKey, alice[form], bobPriv, aliceToBob},
			{"Bob sends", SenderKey, alice[form], bobPriv, bobToAlice},
			{"Alice receives", RecipientKey, bob[form], alicePriv, bobToAlice},
		} {
			t.Run(form+" "+tc.name, func(t *testing.T) {
				key, err := tc.derive(tc.peer, tc.own)
				if err != nil || hex.EncodeToString(key) != tc.want {
					t.Fatalf("got %x, %v; want %s", key, err, tc.want)
				}
			})
		}
	}
}

// Each direction has its own key: with one for both, a message Alice sent Bob,
// sent back to Alice, would decrypt as if Bob had written it.
func TestAReflectedMessageDoesNotDecrypt(t *testing.T) {
	aliceSends, err := SenderKey(pubHex(t, bobPriv), alicePriv)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Encrypt(aliceSends, "from alice")
	if err != nil {
		t.Fatal(err)
	}

	aliceReceives, err := RecipientKey(pubHex(t, bobPriv), alicePriv)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecryptJWE(out, aliceReceives); err == nil {
		t.Fatalf("Alice read her own message back as Bob's: %q", got)
	}

	bobSends, err := SenderKey(pubHex(t, alicePriv), bobPriv)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(bobSends) == hex.EncodeToString(aliceSends) {
		t.Fatal("both directions share one key")
	}
}

// pubForms is the public key of privHex in hex, in each form a public key may
// be passed in: SEC 1 §2.3.3 defines the first two, X9.62 the hybrid one.
func pubForms(t *testing.T, privHex string) map[string]string {
	t.Helper()
	priv, err := hex.DecodeString(privHex)
	if err != nil {
		t.Fatal(err)
	}
	pub := secp256k1.PrivKeyFromBytes(priv).PubKey()
	uncompressed := pub.SerializeUncompressed()
	hybrid := append([]byte{0x06 | uncompressed[64]&1}, uncompressed[1:]...)
	return map[string]string{
		"compressed":   hex.EncodeToString(pub.SerializeCompressed()),
		"uncompressed": hex.EncodeToString(uncompressed),
		"hybrid":       hex.EncodeToString(hybrid),
	}
}

// With one key pair on both sides both directions share one key, so a message
// sent back to its author would decrypt.
func TestDerivingAKeyRefusesABadOrOwnPublicKey(t *testing.T) {
	bob := pubForms(t, bobPriv)["compressed"]
	offCurve := pubForms(t, bobPriv)["uncompressed"]
	last := "0"
	if strings.HasSuffix(offCurve, last) {
		last = "1"
	}
	offCurve = offCurve[:len(offCurve)-1] + last // another y: a small-order curve would leak the private key
	cases := map[string]struct{ pub, errSub string }{
		"empty":             {"", "public key"},
		"0x prefix":         {"0x" + bob, "public key"},
		"x over the prime":  {"02" + strings.Repeat("ff", 32), "public key"},
		"a point off curve": {offCurve, "not on secp256k1 curve"},
	}
	for form, pub := range pubForms(t, alicePriv) {
		cases["own, "+form] = struct{ pub, errSub string }{pub, "caller's own"}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			for _, derive := range []func(string, string) ([]byte, error){SenderKey, RecipientKey} {
				key, err := derive(tc.pub, alicePriv)
				wantErr(t, err, tc.errSub)
				if key != nil {
					t.Fatalf("got the key %x along with the error", key)
				}
			}
		})
	}
}

func TestDerivingAKeyRefusesABadPrivateKey(t *testing.T) {
	peer := pubHex(t, bobPriv)
	for name, priv := range map[string]string{
		"31 bytes": alicePriv[2:],
		"33 bytes": alicePriv + "00",
		"zero":     strings.Repeat("00", 32),
		"order N":  "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
		// Above n, reduced mod n it would be the key 1: the overflow check,
		// not the zero check, refuses it.
		"order N + 1": "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142",
	} {
		t.Run(name, func(t *testing.T) {
			for _, derive := range []func(string, string) ([]byte, error){SenderKey, RecipientKey} {
				key, err := derive(peer, priv)
				wantErr(t, err, "private key")
				if key != nil {
					t.Fatalf("got the key %x along with the error", key)
				}
			}
		})
	}
}

// A message is bounded before it is parsed, and a wrong tag is refused before
// the ciphertext is decoded: a 64 MiB message with a 1-byte tag cost 113 ms
// and 252 MB before it was refused. Every message Encrypt writes is
// still one DecryptJWE reads.
func TestMessageSizeIsBoundedOnBothSides(t *testing.T) {
	key := testKey()

	if _, err := Encrypt(key, strings.Repeat("a", MaxPlaintextBytes+1)); err == nil {
		t.Fatal("encrypted a plaintext over the limit")
	}

	for _, plaintext := range []string{"", "a"} {
		if got, err := DecryptJWE(encrypted(t, plaintext), key); err != nil || got != plaintext {
			t.Fatalf("round trip of %q: %q, %v", plaintext, got, err)
		}
	}

	largest, err := Encrypt(key, strings.Repeat("a", MaxPlaintextBytes))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecryptJWE(largest, key); err != nil || len(got) != MaxPlaintextBytes {
		t.Fatalf("the largest message Encrypt writes did not decrypt: %d bytes, %v", len(got), err)
	}

	_, err = DecryptJWE(strings.Repeat(" ", MaxJWEBytes+1), key)
	wantErr(t, err, "at most")

	// Under MaxJWEBytes a ciphertext can still be longer than any plaintext
	// Encrypt takes; it is refused before it is decrypted.
	protected := b64([]byte(`{"alg":"dir","enc":"A256GCM"}`))
	over := sealWith(t, key, protected, strings.Repeat("a", MaxPlaintextBytes+1), []byte(protected))
	refused(t, marshal(t, over), "ciphertext is over")

	// The ciphertext is not even base64url here: refused for the tag means it
	// was never decoded.
	m := parseMembers(t, largest)
	m["tag"] = b64([]byte{1})
	m["ciphertext"] = "!" + m["ciphertext"].(string)
	_, err = DecryptJWE(marshal(t, m), key)
	wantErr(t, err, "tag size")
}

func secp256k1PubFromPriv(priv []byte) []byte {
	return secp256k1.PrivKeyFromBytes(priv).PubKey().SerializeCompressed()
}

func rawSharedX(t *testing.T, peerPubHex, ownPrivHex string) []byte {
	t.Helper()
	pubBytes, _ := hex.DecodeString(peerPubHex)
	pub, err := secp256k1.ParsePubKey(pubBytes)
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := hex.DecodeString(ownPrivHex)
	return secp256k1.GenerateSharedSecret(secp256k1.PrivKeyFromBytes(priv), pub)
}

func TestDecryptJWE_WrongKey(t *testing.T) {
	other := testKey()
	other[0] ^= 1
	got, err := DecryptJWE(encrypted(t, "hi"), other)
	wantErr(t, err, "decryption failed")
	if got != "" {
		t.Fatalf("got %q along with the error", got)
	}
}

// The error is about the message and names no member: the caller did not send
// an unsupported one.
func TestDecryptJWE_NotAJSONObject(t *testing.T) {
	for _, s := range []string{`[]`, `"x"`, `null`, `1`, ``, `not JSON`} {
		_, err := DecryptJWE(s, testKey())
		wantErr(t, err, "malformed")
		if strings.Contains(err.Error(), "member") {
			t.Fatalf("%q: the error names a member: %v", s, err)
		}
	}
}

// The protected header was bounded only by MaxJWEBytes, and decoded and parsed
// before the IV and tag were looked at: 1.5 MB of padding with a 1-byte tag
// cost 23 ms and 35 MB first. Now the encoded lengths of
// the protected header, the IV and the tag are checked before anything is
// decoded.
func TestDecryptJWE_ChecksEncodedLengthsBeforeDecoding(t *testing.T) {
	key := testKey()
	out, err := Encrypt(key, "hi")
	if err != nil {
		t.Fatal(err)
	}

	padded := parseMembers(t, out)
	padded["protected"] = b64([]byte(`{"alg":"dir","enc":"A256GCM","x":"` + strings.Repeat("a", 1_000_000) + `"}`))
	padded["tag"] = b64([]byte{1})
	_, err = DecryptJWE(marshal(t, padded), key)
	wantErr(t, err, `"protected" is`)

	// Not base64url at all, but of the wrong length: refused for the length.
	for _, member := range []string{"iv", "tag"} {
		m := parseMembers(t, out)
		m[member] = strings.Repeat("!", 1<<20)
		_, err = DecryptJWE(marshal(t, m), key)
		wantErr(t, err, "size")
	}
}

// For a message that is valid JSON the memory used before the tag is checked is
// bounded: unmarshaling many members into a map would cost 14 times its size. A
// long string in a member that is looked up costs most, 4 to 5 times. JSON that
// breaks after a long member name and before the end of that member's value
// costs more, in encoding/json.
func TestDecryptJWE_AllocatesLittleForAValidMessage(t *testing.T) {
	out := encrypted(t, "hi")
	fill := func(member string) string {
		body := strings.TrimSuffix(strings.TrimSpace(out), "}")
		return body + strings.Repeat(","+member, (MaxJWEBytes-len(body)-1)/(len(member)+1)) + "}"
	}
	array := `[` + strings.Repeat("0,", MaxJWEBytes/2-1000) + `0]`
	escapes := `"` + strings.Repeat(`\n`, MaxJWEBytes/2-1000) + `"`
	refused := `unsupported JWE member "header"`
	for name, tc := range map[string]struct {
		msg, errSub string
		times       uint64
	}{
		"short members":               {fill(`"m":0`), "", 4},
		"escaped names":               {fill(`"a\u0041":0`), "", 4},
		"an array of numbers":         {withMember(out, `"x":`+array), "", 4},
		"a refused member of it":      {withMember(out, `"header":`+array), refused, 4},
		"a refused member of escapes": {withMember(out, `"header":`+escapes), refused, 6},
	} {
		t.Run(name, func(t *testing.T) {
			if n := len(tc.msg); n > MaxJWEBytes || n < MaxJWEBytes-4096 {
				t.Fatalf("the message is %d bytes, want close to %d", n, MaxJWEBytes)
			}
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			got, err := DecryptJWE(tc.msg, testKey())
			runtime.ReadMemStats(&after)

			if tc.errSub != "" {
				wantErr(t, err, tc.errSub)
			} else if err != nil || got != "hi" {
				t.Fatalf("got %q, %v", got, err)
			}
			if alloc := after.TotalAlloc - before.TotalAlloc; alloc > tc.times*uint64(len(tc.msg)) {
				t.Fatalf("allocated %d bytes for a %d-byte message", alloc, len(tc.msg))
			}
		})
	}
}

// RFC 7516 §7.2.1 makes every member read here a string. "ciphertext":null
// would otherwise be a second spelling of the empty ciphertext.
func TestDecryptJWE_ANullMemberIsNotAString(t *testing.T) {
	out := encrypted(t, "")
	for _, member := range []string{"protected", "iv", "ciphertext", "tag"} {
		for _, value := range []interface{}{nil, 1} {
			m := parseMembers(t, out)
			m[member] = value
			refused(t, marshal(t, m), `member "`+member+`" is `)
		}
	}
}

// A member named twice is refused, however the name is spelled: keeping the
// last would read the message another way than a parser keeping the first.
func TestDecryptJWE_RefusesAMemberNamedTwice(t *testing.T) {
	out := encrypted(t, "hi")
	m := parseMembers(t, out)
	for _, member := range []string{"protected", "iv", "ciphertext", "tag"} {
		escaped := fmt.Sprintf(`\u%04x`, member[0]) + member[1:]
		for _, spelling := range []string{member, escaped} {
			msg := withMember(out, `"`+spelling+`":"`+m[member].(string)+`"`)
			refused(t, msg, `duplicate key "`+member+`"`)
		}
	}
}

// The message is a JSON text exchanged between systems: UTF-8 only (RFC 8259
// §8.1), in unknown members too; and nothing may follow the object.
func TestDecryptJWE_RefusesInvalidUTF8AndTrailingData(t *testing.T) {
	key := testKey()
	out, err := Encrypt(key, "hi")
	if err != nil {
		t.Fatal(err)
	}
	body := strings.TrimSuffix(strings.TrimSpace(out), "}")

	_, err = DecryptJWE(body+",\"x\":\"\xff\xfe\"}", key)
	wantErr(t, err, "UTF-8")

	_, err = DecryptJWE(out+"{}", key)
	wantErr(t, err, "after top-level value")

	if _, err := DecryptJWE(out+"\n", key); err != nil {
		t.Fatalf("trailing whitespace refused: %v", err)
	}
}

// RFC 7516 §7.2.1: an unknown member is ignored, whatever number it holds. A
// number beyond float64 failed to convert and refused a valid message.
func TestDecryptJWE_IgnoresAnyNumberInAnUnknownMember(t *testing.T) {
	key := testKey()
	out, err := Encrypt(key, "hi")
	if err != nil {
		t.Fatal(err)
	}
	body := strings.TrimSuffix(strings.TrimSpace(out), "}")

	for _, n := range []string{"1e309", "-1e999", "123456789012345678901234567890"} {
		got, err := DecryptJWE(body+`,"x":`+n+`}`, key)
		if err != nil || got != "hi" {
			t.Fatalf("%s: %q, %v", n, got, err)
		}
	}
}

// An unknown member is ignored wherever it sits, with any of these in it:
// brackets and escaped quotes inside strings, nesting, every scalar, a name
// that is not ASCII. A member name written with escapes is the name it spells.
func TestDecryptJWE_WalksPastAnyUnknownMember(t *testing.T) {
	key := testKey()
	out, err := Encrypt(key, "hi")
	if err != nil {
		t.Fatal(err)
	}
	m := parseMembers(t, out)
	inner := strings.TrimPrefix(strings.TrimSpace(marshal(t, m)), "{")
	tricky := `"x":{"a":"]}\"{[\\","b":[1,-2.5e3,true,false,null,{"c":"}"}],"tag":"not this one"}, "y" : [ ] , "\u00e9t\u00e9" : 0 , `

	for name, msg := range map[string]string{
		"unknown first": "{" + tricky + inner,
		"unknown last":  strings.TrimSuffix(strings.TrimSpace(marshal(t, m)), "}") + "," + strings.TrimSuffix(tricky, ", ") + "}",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := DecryptJWE(msg, key)
			if err != nil || got != "hi" {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}

	escaped := strings.Replace(marshal(t, m), `"tag":`, `"\u0074ag":`, 1)
	if got, err := DecryptJWE(escaped, key); err != nil || got != "hi" {
		t.Fatalf("escaped name: %q, %v", got, err)
	}
}

// Every header here is sealed with itself as AAD, so a message is read unless
// the header is refused.
func TestDecryptJWE_ProtectedHeaderLimits(t *testing.T) {
	// headerOf is a valid header n bytes long.
	headerOf := func(n int) string {
		const start, end = `{"alg":"dir","enc":"A256GCM","x":"`, `"}`
		return start + strings.Repeat("a", n-len(start)-len(end)) + end
	}
	nested := func(levels int) string {
		return `{"alg":"dir","enc":"A256GCM","x":` + strings.Repeat("[", levels-1) + strings.Repeat("]", levels-1) + `}`
	}
	for _, tc := range []struct {
		name, header string
		encoded      int  // length of the encoded header, 0 when it does not matter
		escaped      bool // write every character of the member as \u00XX
		errSub       string
	}{
		{name: "4096 characters", header: headerOf(3072), encoded: 4096},
		{name: "4098 characters", header: headerOf(3073), encoded: 4098, errSub: `"protected" is 4098 bytes`},
		{name: "800 characters written with escapes", header: headerOf(600), encoded: 800, escaped: true},
		{name: "parameters it does not know", header: `{"alg":"dir","enc":"A256GCM","kid":"k","typ":"JWE","my.example/x":1}`},
		{name: "a name twice in a nested object", header: `{"alg":"dir","enc":"A256GCM","x":{"a":1,"a":2}}`, errSub: "duplicate"},
		{name: "64 levels", header: nested(64)},
		{name: "65 levels", header: nested(65), errSub: "protected header"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			protected := b64([]byte(tc.header))
			if tc.encoded != 0 && len(protected) != tc.encoded {
				t.Fatalf("the encoded header is %d characters, want %d", len(protected), tc.encoded)
			}
			msg := marshal(t, sealWith(t, testKey(), protected, "hi", []byte(protected)))
			if tc.escaped {
				var esc strings.Builder
				for _, c := range []byte(protected) {
					fmt.Fprintf(&esc, `\u%04x`, c)
				}
				msg = strings.Replace(msg, protected, esc.String(), 1)
			}
			if tc.errSub != "" {
				refused(t, msg, tc.errSub)
				return
			}
			if got, err := DecryptJWE(msg, testKey()); err != nil || got != "hi" {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}
