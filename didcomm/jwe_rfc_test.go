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
		_, err := DecryptJWE(marshal(t, m), testKey())
		wantErr(t, err, "decryption failed")
	}

	// A message sealed with the valid header but without it as AAD passes
	// every header check, so only the AAD in gcm.Open refuses it.
	protected := b64([]byte(`{"alg":"dir","enc":"A256GCM"}`))
	_, err = DecryptJWE(marshal(t, sealWith(t, testKey(), protected, "hi", nil)), testKey())
	wantErr(t, err, "decryption failed")
}

// RFC 7516 §5.2 steps 2-5: the header is decoded and checked before any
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
		{name: "zip", header: `{"alg":"dir","enc":"A256GCM","zip":"DEF"}`, errSub: `"zip"`},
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
		})
	}
}

func TestDecryptJWE_RefusesMalformedProtected(t *testing.T) {
	valid := b64([]byte(`{"alg":"dir","enc":"A256GCM"}`))
	for name, protected := range map[string]string{
		"empty":      "",
		"padded":     valid + "=",
		"line break": valid[:4] + "\n" + valid[4:],
	} {
		t.Run(name, func(t *testing.T) {
			_, err := DecryptJWE(marshal(t, sealWith(t, testKey(), protected, "hi", []byte(protected))), testKey())
			wantErr(t, err, "protected")
		})
	}
}

// Members this package does not implement are refused rather than ignored:
// each one would change the key or the AAD (RFC 7516 §5.2 steps 8 and 14).
func TestDecryptJWE_RefusesUnsupportedMembers(t *testing.T) {
	out, err := Encrypt(testKey(), "hi")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	for name, value := range map[string]interface{}{
		"encrypted_key": "AAAA",
		"aad":           "AAAA",
		"unprotected":   map[string]interface{}{},
		"header":        map[string]interface{}{"kid": "x"},
		"recipients":    []interface{}{},
	} {
		t.Run(name, func(t *testing.T) {
			m := parseMembers(t, out)
			m[name] = value
			_, err := DecryptJWE(marshal(t, m), testKey())
			wantErr(t, err, `"`+name+`"`)
		})
	}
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
			_, err := DecryptJWE(marshal(t, m), testKey())
			wantErr(t, err, `"`+name+`"`)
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

func TestDecryptJWE_StrictBase64url(t *testing.T) {
	out, err := Encrypt(testKey(), "hello")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	ct := parseMembers(t, out)["ciphertext"].(string)
	for name, v := range map[string]string{
		"line break": ct[:2] + "\n" + ct[2:],
		"padding":    ct + "=",
	} {
		t.Run(name, func(t *testing.T) {
			m := parseMembers(t, out)
			m["ciphertext"] = v
			_, err := DecryptJWE(marshal(t, m), testKey())
			wantErr(t, err, "ciphertext")
		})
	}
}

// A wrong key length is an error to the caller, never a process exit.
func TestKeyMustBe256Bits(t *testing.T) {
	for _, n := range []int{0, 16, 24, 33} {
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

// With one key for both directions, a message Alice sent Bob, sent back to
// Alice, decrypted as if Bob had sent it. Each direction
// now has its own key.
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

// Every SEC 1 form of one public key names the same party, so it derives the
// same key: PartyUInfo and PartyVInfo carry the compressed form whatever was
// passed in.
func TestEveryFormOfAPublicKeyDerivesOneKey(t *testing.T) {
	priv, _ := hex.DecodeString(bobPriv)
	pub := secp256k1.PrivKeyFromBytes(priv).PubKey()
	uncompressed := pub.SerializeUncompressed()
	hybrid := append([]byte{0x06 | uncompressed[64]&1}, uncompressed[1:]...)

	want, err := SenderKey(hex.EncodeToString(pub.SerializeCompressed()), alicePriv)
	if err != nil {
		t.Fatal(err)
	}
	for name, form := range map[string][]byte{"uncompressed": uncompressed, "hybrid": hybrid} {
		got, err := SenderKey(hex.EncodeToString(form), alicePriv)
		if err != nil || hex.EncodeToString(got) != hex.EncodeToString(want) {
			t.Fatalf("%s: %x, %v", name, got, err)
		}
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
			_, err := SenderKey(peer, priv)
			wantErr(t, err, "private key")
			_, err = RecipientKey(peer, priv)
			wantErr(t, err, "private key")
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
	over := parseMembers(t, largest)
	over["ciphertext"] = b64(make([]byte, MaxPlaintextBytes+1))
	_, err = DecryptJWE(marshal(t, over), key)
	wantErr(t, err, "at most")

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
	out, err := Encrypt(testKey(), "hi")
	if err != nil {
		t.Fatal(err)
	}
	other := testKey()
	other[0] ^= 1
	_, err = DecryptJWE(out, other)
	wantErr(t, err, "decryption failed")
}

func TestDecryptJWE_NotAJSONObject(t *testing.T) {
	for _, s := range []string{`[]`, `"x"`, `null`, `1`} {
		if _, err := DecryptJWE(s, testKey()); err == nil {
			t.Fatalf("%s: expected an error", s)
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

// RFC 7516 §7.2.1 has unknown members ignored. They are now read past rather
// than kept: unmarshaling the object into a map cost 15 times its size before
// any refusal.
func TestDecryptJWE_DoesNotKeepUnknownMembers(t *testing.T) {
	key := testKey()
	out, err := Encrypt(key, "hi")
	if err != nil {
		t.Fatal(err)
	}

	var b strings.Builder
	b.WriteString(strings.TrimSuffix(strings.TrimSpace(out), "}"))
	for i := 0; b.Len() < MaxJWEBytes-64; i++ {
		fmt.Fprintf(&b, `,"m%d":0`, i)
	}
	b.WriteString("}")
	msg := b.String()

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got, err := DecryptJWE(msg, key)
	runtime.ReadMemStats(&after)

	if err != nil || got != "hi" {
		t.Fatalf("got %q, %v", got, err)
	}
	// Unmarshaling the object into a map cost about 14 times its size, and a
	// token pass up to 8; json.Valid and a byte walk cost one copy.
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 2*uint64(len(msg)) {
		t.Fatalf("allocated %d bytes for a %d-byte message", alloc, len(msg))
	}
}

// "ciphertext":null read as "", a second spelling of the empty ciphertext;
// every member RFC 7516 §7.2.1 defines as a string must be one .
func TestDecryptJWE_ANullMemberIsNotAString(t *testing.T) {
	key := testKey()
	out, err := Encrypt(key, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptJWE(out, key); err != nil {
		t.Fatalf("the empty plaintext did not decrypt: %v", err)
	}

	for _, member := range []string{"protected", "iv", "ciphertext", "tag"} {
		m := parseMembers(t, out)
		m[member] = nil
		_, err := DecryptJWE(marshal(t, m), key)
		wantErr(t, err, "not a string")
	}
}

// A known member named twice is refused, as the SDK's JOSE parsing refuses a
// repeated name: keeping the last read the message another way than a parser
// keeping the first, and each copy was decoded.
func TestDecryptJWE_RefusesAMemberNamedTwice(t *testing.T) {
	key := testKey()
	out, err := Encrypt(key, "hi")
	if err != nil {
		t.Fatal(err)
	}
	m := parseMembers(t, out)
	tag := m["tag"].(string)
	msg := strings.Replace(marshal(t, m), `"tag":`, `"tag":"`+tag+`","tag":`, 1)

	_, err = DecryptJWE(msg, key)
	wantErr(t, err, "twice")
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
	wantErr(t, err, "not a single JSON value")

	if _, err := DecryptJWE(out+"\n", key); err != nil {
		t.Fatalf("trailing whitespace refused: %v", err)
	}
}

// An unsupported member is refused when its name is read, before its value:
// a 2 MB "header" was decoded whole first.
func TestDecryptJWE_RefusesAnUnsupportedMemberByItsName(t *testing.T) {
	key := testKey()
	out, err := Encrypt(key, "hi")
	if err != nil {
		t.Fatal(err)
	}
	body := strings.TrimSuffix(strings.TrimSpace(out), "}")

	msg := body + `,"header":[` + strings.Repeat("0,", 600_000) + `0]}`

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err = DecryptJWE(msg, key)
	runtime.ReadMemStats(&after)

	wantErr(t, err, `unsupported JWE member "header"`)
	// One copy of the message for json.Valid and the walk; the value itself
	// is passed over, not decoded.
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 2*uint64(len(msg)) {
		t.Fatalf("allocated %d bytes refusing a %d-byte message", alloc, len(msg))
	}
}

// RFC 7516 §7.2.1: an unknown member is ignored, whatever JSON it holds. A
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

// The worst shape for a token pass, an unknown member holding an array of
// numbers, costs the byte walk no more than any other.
func TestDecryptJWE_AnArrayOfNumbersInAnUnknownMemberCostsOneCopy(t *testing.T) {
	key := testKey()
	out, err := Encrypt(key, "hi")
	if err != nil {
		t.Fatal(err)
	}
	body := strings.TrimSuffix(strings.TrimSpace(out), "}")
	msg := body + `,"x":[` + strings.Repeat("0,", (MaxJWEBytes-len(body))/2-16) + `0]}`

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got, err := DecryptJWE(msg, key)
	runtime.ReadMemStats(&after)

	if err != nil || got != "hi" {
		t.Fatalf("got %q, %v", got, err)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 2*uint64(len(msg)) {
		t.Fatalf("allocated %d bytes for a %d-byte message", alloc, len(msg))
	}
}

// The byte walk passes over any JSON an unknown member holds, wherever it
// sits: brackets and escaped quotes inside strings, nesting, every scalar;
// and it reads a member name written with escapes as the name it spells.
func TestDecryptJWE_WalksPastAnyUnknownMember(t *testing.T) {
	key := testKey()
	out, err := Encrypt(key, "hi")
	if err != nil {
		t.Fatal(err)
	}
	m := parseMembers(t, out)
	inner := strings.TrimPrefix(strings.TrimSpace(marshal(t, m)), "{")
	tricky := `"x":{"a":"]}\"{[\\","b":[1,-2.5e3,true,false,null,{"c":"}"}],"tag":"not this one"}, "y" : [ ] , `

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
	twice := strings.Replace(marshal(t, m), `"tag":`, `"\u0074ag":"`+m["tag"].(string)+`","tag":`, 1)
	_, err = DecryptJWE(twice, key)
	wantErr(t, err, "twice")
}

// Member names written with escapes are read without allocating: unmarshaling
// each one cost 600,000 allocations and 4x the message for a message of them.
func TestDecryptJWE_EscapedUnknownNamesCostOneCopy(t *testing.T) {
	key := testKey()
	out, err := Encrypt(key, "hi")
	if err != nil {
		t.Fatal(err)
	}
	body := strings.TrimSuffix(strings.TrimSpace(out), "}")
	for _, member := range []string{`,"a\u0041":0`, `,"\"":0`, `,"\\":0`, `,"a\/":0`} {
		var b strings.Builder
		b.WriteString(body)
		for b.Len() < MaxJWEBytes-len(member)-1 {
			b.WriteString(member)
		}
		b.WriteString("}")
		msg := b.String()

		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		got, err := DecryptJWE(msg, key)
		runtime.ReadMemStats(&after)

		if err != nil || got != "hi" {
			t.Fatalf("%s: %q, %v", member, got, err)
		}
		if mallocs := after.Mallocs - before.Mallocs; mallocs > 1000 {
			t.Fatalf("%s: %d allocations", member, mallocs)
		}
	}
}

// The protected header is bounded as written, before it is unquoted: at 4096
// encoded bytes it is read, at 4097 refused, and one written with escapes is
// refused for its quoted length though it would unquote within the bound.
func TestDecryptJWE_BoundsTheProtectedHeaderAsWritten(t *testing.T) {
	key := testKey()
	out, err := Encrypt(key, "hi")
	if err != nil {
		t.Fatal(err)
	}
	m := parseMembers(t, out)

	m["protected"] = strings.Repeat("A", maxProtectedBytes)
	_, err = DecryptJWE(marshal(t, m), key)
	if err == nil || strings.Contains(err.Error(), `"protected" is over`) {
		t.Fatalf("a header of %d bytes was refused for its length: %v", maxProtectedBytes, err)
	}

	m["protected"] = strings.Repeat("A", maxProtectedBytes+1)
	_, err = DecryptJWE(marshal(t, m), key)
	wantErr(t, err, `"protected" is over`)

	escaped := strings.Replace(marshal(t, parseMembers(t, out)), `"protected":"`,
		`"protected":"`+strings.Repeat(`\u0041`, 700), 1)
	_, err = DecryptJWE(escaped, key)
	wantErr(t, err, `"protected" is over`)
}
