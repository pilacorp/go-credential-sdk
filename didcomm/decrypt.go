package didcomm

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"github.com/pilacorp/go-credential-sdk/didcomm/jwe"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// JWE is the flattened JWE JSON serialization (RFC 7516 §7.2.2) Encrypt
// writes and DecryptJWE reads.
type JWE = jwe.JWE

const (
	// keySize is the A256GCM key length (RFC 7518 §5.3).
	keySize = 32
	// tagSize is the A256GCM authentication tag length (RFC 7518 §5.3).
	tagSize = 16
	// ivSize is the A256GCM IV length (RFC 7518 §5.3).
	ivSize = 12
	// maxProtectedBytes bounds the encoded protected header, SDK policy: the
	// header Encrypt writes is 39 bytes, and one padded to 1.5 MB was decoded
	// and parsed before the tag was looked at.
	maxProtectedBytes = 4096

	// MaxPlaintextBytes is the largest plaintext Encrypt takes, and so the
	// largest DecryptJWE returns: A256GCM ciphertext is as long as its
	// plaintext, and a compressed plaintext is bounded again once inflated.
	MaxPlaintextBytes = 1 << 20
	// MaxJWEBytes is the largest message DecryptJWE reads. Every message
	// Encrypt writes fits: base64url of MaxPlaintextBytes is about 1.33 MiB,
	// and the other members add under 200 bytes. A larger one is refused
	// before it is parsed; unbounded, a 64 MiB message with a 1-byte tag cost
	// 113 ms and 252 MB before the tag was checked.
	MaxJWEBytes = 2 << 20
)

// unsupportedMembers are the other members RFC 7516 §7.2.1 and §7.2.2 define.
// Refusing them is a limit of this SDK, which leaves them out, except that
// encrypted_key must be absent with "dir" (§5.2 step 10, §7.2.1).
// "recipients" marks the general syntax (§7.2.1). Reading a message without
// them would be wrong: "unprotected" and "header" are part of the JOSE header
// (§5.2 step 4) and "aad" of the AAD (step 15).
var unsupportedMembers = []string{"encrypted_key", "aad", "unprotected", "header", "recipients"}

// DecryptJWE decrypts a message Encrypt wrote, or another library did under
// the same key: a flattened JWE JSON serialization (RFC 7516 §7.2.2) whose
// protected header has "alg" "dir" and "enc" "A256GCM". sharedKey must be the
// 32 bytes RecipientKey returns for the message's sender; the key for the
// other direction does not open it.
//
// A plaintext compressed with "zip" "DEF" is inflated (RFC 7516 §4.1.3, §5.2
// step 17) once the tag verified. Compressed or not, it is at most
// MaxPlaintextBytes. Bytes after the final DEFLATE block are ignored (RFC 1951
// §3.2.3). The limit on the result does not limit the time: whoever holds the
// key can make a message with a small result that is slow to read. Only the
// size of the ciphertext bounds the time.
//
// As RFC 7516 requires, these are refused: a "crit" header parameter, since
// this package understands no extension (§4.1.13), a "zip" other than "DEF"
// (§5.2 step 5), and the member "encrypted_key" (§5.2 step 10, §7.2.1). A
// header parameter given twice is refused too: names must be unique (§4, §5.2
// step 4), and of the two ways RFC 7515 §4 gives a parser, refusing or keeping
// the last, this SDK refuses.
//
// Limits of this SDK, not rules of RFC 7516: a message is at most MaxJWEBytes
// long and its encoded protected header 4096 characters; the general syntax,
// which has "recipients", and the members "aad", "unprotected" and "header"
// are refused. A protected header that repeats a name inside a parameter's
// value or nests deeper than 64 levels is refused too. Other unknown members
// and header parameters are ignored.
//
// A replay is not detected: the same message decrypts every time it is given.
//
// The sizes of the message and its members are checked before anything is
// base64url decoded, and no plaintext is returned unless the tag verifies.
func DecryptJWE(jweStr string, sharedKey []byte) (string, error) {
	if len(jweStr) > MaxJWEBytes {
		return "", fmt.Errorf("message is %d bytes; at most %d are read", len(jweStr), MaxJWEBytes)
	}

	msg, err := readMessage(jweStr)
	if err != nil {
		return "", err
	}

	if len(msg.Protected) > maxProtectedBytes {
		return "", fmt.Errorf(`"protected" is %d bytes; at most %d are read`, len(msg.Protected), maxProtectedBytes)
	}
	if len(msg.IV) != encodedLen(ivSize) {
		return "", fmt.Errorf("invalid iv (nonce) size: got %d encoded bytes, want %d", len(msg.IV), encodedLen(ivSize))
	}
	if len(msg.Tag) != encodedLen(tagSize) {
		return "", fmt.Errorf("invalid tag size: got %d encoded bytes, want %d", len(msg.Tag), encodedLen(tagSize))
	}
	if len(msg.Ciphertext) > encodedLen(MaxPlaintextBytes) {
		return "", fmt.Errorf("ciphertext is over %d bytes; at most %d are decrypted", MaxPlaintextBytes, MaxPlaintextBytes)
	}
	if len(sharedKey) != keySize {
		return "", fmt.Errorf("invalid key size: got %d bytes, want %d for %s", len(sharedKey), keySize, jwe.Encryption)
	}

	deflated, err := checkProtectedHeader(msg.Protected)
	if err != nil {
		return "", err
	}

	iv, err := decodeSegment("iv", msg.IV)
	if err != nil {
		return "", err
	}
	tag, err := decodeSegment("tag", msg.Tag)
	if err != nil {
		return "", err
	}
	ciphertext, err := decodeSegment("ciphertext", msg.Ciphertext)
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(sharedKey)
	if err != nil {
		return "", fmt.Errorf("aes new cipher error: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("aes new gcm error: %w", err)
	}

	// Open reuses sealed for the plaintext.
	sealed := append(ciphertext, tag...)
	plaintext, err := gcm.Open(sealed[:0], iv, sealed, []byte(msg.Protected))
	if err != nil {
		return "", fmt.Errorf("decryption failed: %w", err)
	}

	if deflated {
		if plaintext, err = inflate(plaintext); err != nil {
			return "", err
		}
	}

	return string(plaintext), nil
}

// inflate reads b as raw DEFLATE (RFC 1951) and refuses a result over
// MaxPlaintextBytes: 1 KB can inflate to 1 MB.
func inflate(b []byte) ([]byte, error) {
	r := flate.NewReader(bytes.NewReader(b))
	out, err := io.ReadAll(io.LimitReader(r, MaxPlaintextBytes+1))
	if err != nil {
		return nil, fmt.Errorf("inflate plaintext: %w", err)
	}
	if len(out) > MaxPlaintextBytes {
		return nil, fmt.Errorf("plaintext inflates to over %d bytes; at most %d are returned", MaxPlaintextBytes, MaxPlaintextBytes)
	}

	return out, nil
}

// encodedLen is the length of n bytes in unpadded base64url.
func encodedLen(n int) int {
	return base64.RawURLEncoding.EncodedLen(n)
}

// readMessage reads the four members of a message Encrypt writes and refuses
// one that has a member of unsupportedMembers. How JSON is read is jose's
// rule: UTF-8, one object, a name given twice refused, names case-sensitive
// and compared after unescaping. Any other member is ignored (RFC 7516
// §7.2.1), whatever JSON it holds up to the nesting encoding/json reads.
//
// The order decides which error is returned. An error on a required member may
// be about the whole message, so it goes out as jose words it. Once the four
// were looked up, the message is known to be a JSON object, so an error on an
// unsupported member can only be about that member, and it is present. An
// absent required member comes last: a message in another serialization is told
// what is not supported, not what is missing.
func readMessage(jweStr string) (JWE, error) {
	data := []byte(jweStr)

	var msg JWE
	var missing string
	for _, m := range []struct {
		name string
		dst  *string
	}{
		{"protected", &msg.Protected},
		{"iv", &msg.IV},
		{"ciphertext", &msg.Ciphertext},
		{"tag", &msg.Tag},
	} {
		v, ok, err := jose.DecodeJSONStringMember(data, m.name)
		if err != nil {
			return JWE{}, fmt.Errorf("read JWE: %w", err)
		}
		if !ok {
			missing = m.name
		}
		*m.dst = v
	}

	for _, name := range unsupportedMembers {
		if _, ok, err := jose.DecodeJSONStringMember(data, name); ok || err != nil {
			return JWE{}, fmt.Errorf("unsupported JWE member %q", name)
		}
	}
	if missing != "" {
		return JWE{}, fmt.Errorf("missing JWE member %q", missing)
	}

	return msg, nil
}

// checkProtectedHeader decodes the protected header and refuses any header
// but {"alg":"dir","enc":"A256GCM"} with optional parameters this package
// can ignore (RFC 7516 §5.2 steps 2-5), or "zip":"DEF", which it reports. It
// reads the header with jose.DecodeJSONObject, as every JOSE header in this SDK
// is read: UTF-8 only, and a parameter named twice is refused (RFC 7516 §5.2
// step 4).
// RFC 7515 §4 also lets a parser keep the last, and one keeping the first
// would read {"alg":"ECDH-ES","alg":"dir"} another way. Names are
// case-sensitive.
func checkProtectedHeader(protected string) (deflated bool, err error) {
	if protected == "" {
		return false, errors.New(`"protected" is empty`)
	}
	raw, err := jose.DecodeSegment(protected)
	if err != nil {
		return false, fmt.Errorf("base64url decode protected header: %w", err)
	}
	header, err := jose.DecodeJSONObject(raw)
	if err != nil {
		return false, fmt.Errorf("protected header: %w", err)
	}

	// RFC 7516 §4.1.13: every extension "crit" lists must be understood,
	// and this package understands none.
	if _, ok := header["crit"]; ok {
		return false, errors.New(`unsupported "crit" header parameter`)
	}
	// RFC 7516 §4.1.3: "DEF" is the one value it defines, case-sensitive.
	zip, deflated := header["zip"]
	if deflated && zip != "DEF" {
		return false, errors.New(`unsupported "zip" header parameter: want "DEF"`)
	}
	for _, p := range []struct{ name, want string }{
		{"alg", jwe.Algorithm},
		{"enc", jwe.Encryption},
	} {
		if got, ok := header[p.name].(string); !ok || got != p.want {
			return false, fmt.Errorf("unsupported %q header parameter: want %q", p.name, p.want)
		}
	}

	return deflated, nil
}

func decodeSegment(name, s string) ([]byte, error) {
	b, err := jose.DecodeSegment(s)
	if err != nil {
		return nil, fmt.Errorf("base64url decode %s: %w", name, err)
	}
	return b, nil
}
