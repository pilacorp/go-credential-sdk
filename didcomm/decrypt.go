package didcomm

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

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
	// plaintext.
	MaxPlaintextBytes = 1 << 20
	// MaxJWEBytes is the largest message DecryptJWE reads. Every message
	// Encrypt writes fits: base64url of MaxPlaintextBytes is about 1.34 MiB,
	// and the other members add under 200 bytes. A larger one is refused
	// before it is parsed; unbounded, a 64 MiB message with a 1-byte tag cost
	// 113 ms and 252 MB before the tag was checked.
	MaxJWEBytes = 2 << 20
)

// unsupportedMembers are JWE JSON members this package does not implement,
// so a message carrying one is refused rather than read without it.
// "unprotected" and "header" join the protected header into the one header
// RFC 7516 §5.2 step 4 reads alg and enc from; "aad" is part of the AAD
// (step 15); "recipients" is the general serialization. With "dir" the
// encrypted key is empty (steps 9-10), and RFC 7516 §7.2.1 then requires
// encrypted_key to be absent.
var unsupportedMembers = []string{"encrypted_key", "aad", "unprotected", "header", "recipients"}

// DecryptJWE decrypts a message Encrypt wrote, following RFC 7516 §5.2: a
// flattened JWE JSON serialization whose protected header has "alg" "dir"
// and "enc" "A256GCM", no "crit" and no "zip", at most MaxJWEBytes long.
// sharedKey must be the 32 bytes RecipientKey returns for the message's
// sender; the key for the other direction does not open it.
//
// Order of work: the message length; one pass over the members, keeping only
// the ones this package reads; the encoded lengths of the protected header,
// IV, tag and ciphertext; then the protected header is decoded and checked;
// and only then are the IV, tag and ciphertext decoded. Unknown members cost
// their one pass, up to about 35 ms for a message of MaxJWEBytes made of
// them; that bound is SDK policy, as MaxJWEBytes is.
func DecryptJWE(jweStr string, sharedKey []byte) (string, error) {
	if len(jweStr) > MaxJWEBytes {
		return "", fmt.Errorf("message is %d bytes; at most %d are read", len(jweStr), MaxJWEBytes)
	}
	// RFC 8259 §8.1: a JSON text exchanged between systems is UTF-8.
	if !utf8.ValidString(jweStr) {
		return "", errors.New("message is not valid UTF-8")
	}

	members, err := readMembers(jweStr)
	if err != nil {
		return "", err
	}

	// Bounded as written, before it is unquoted: base64url needs no escapes,
	// so the quoted form of a header within the bound is 2 bytes longer.
	if raw := members["protected"]; len(raw) > maxProtectedBytes+2 {
		return "", fmt.Errorf(`"protected" is %d bytes; at most %d are read`, len(raw)-2, maxProtectedBytes)
	}
	protected, err := stringMember(members, "protected")
	if err != nil {
		return "", err
	}
	encIV, err := stringMember(members, "iv")
	if err != nil {
		return "", err
	}
	if len(encIV) != encodedLen(ivSize) {
		return "", fmt.Errorf("invalid iv (nonce) size: got %d encoded bytes, want %d", len(encIV), encodedLen(ivSize))
	}
	encTag, err := stringMember(members, "tag")
	if err != nil {
		return "", err
	}
	if len(encTag) != encodedLen(tagSize) {
		return "", fmt.Errorf("invalid tag size: got %d encoded bytes, want %d", len(encTag), encodedLen(tagSize))
	}
	encCiphertext, err := stringMember(members, "ciphertext")
	if err != nil {
		return "", err
	}
	if len(encCiphertext) > encodedLen(MaxPlaintextBytes) {
		return "", fmt.Errorf("ciphertext is over %d bytes; at most %d are decrypted", MaxPlaintextBytes, MaxPlaintextBytes)
	}
	if len(sharedKey) != keySize {
		return "", fmt.Errorf("invalid key size: got %d bytes, want %d for %s", len(sharedKey), keySize, jwe.Encryption)
	}

	if err := checkProtectedHeader(protected); err != nil {
		return "", err
	}

	iv, err := decodeSegment("iv", encIV)
	if err != nil {
		return "", err
	}
	tag, err := decodeSegment("tag", encTag)
	if err != nil {
		return "", err
	}
	ciphertext, err := decodeSegment("ciphertext", encCiphertext)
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

	// Open writes the plaintext over sealed: no copy beyond the one that joins
	// the tag to the ciphertext.
	sealed := append(ciphertext, tag...)
	plaintext, err := gcm.Open(sealed[:0], iv, sealed, []byte(protected))
	if err != nil {
		return "", fmt.Errorf("decryption failed: %w", err)
	}

	return string(plaintext), nil
}

// encodedLen is the length of n bytes in unpadded base64url.
func encodedLen(n int) int {
	return base64.RawURLEncoding.EncodedLen(n)
}

// memberNames are the JWE JSON members DecryptJWE reads. A member of
// unsupportedMembers is refused as soon as its name is read, before its value
// is; any other member is ignored (RFC 7516 §7.2.1) without being kept.
var memberNames = map[string]struct{}{
	"protected": {}, "iv": {}, "ciphertext": {}, "tag": {},
}

// readMembers reads the top-level members of a JWE JSON object, keeping only
// the ones DecryptJWE reads; a known member named twice is refused, and so is
// an unsupported one. Unmarshaling the whole object into a map cost 15 times
// its size for one made of unknown members, all of it before any refusal.
// Member names are case-sensitive: encoding/json would fill a struct field
// from "Tag" too.
func readMembers(jweStr string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(strings.NewReader(jweStr))

	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("unmarshal error: a JWE is a JSON object")
	}

	members := make(map[string]json.RawMessage, len(memberNames))
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("unmarshal error: %w", err)
		}
		name, _ := tok.(string)

		if slices.Contains(unsupportedMembers, name) {
			return nil, fmt.Errorf("unsupported JWE member %q", name)
		}
		if _, known := memberNames[name]; known {
			// Refused, as jose refuses a repeated name: keeping the last
			// would read a message another way than a parser keeping the
			// first, and each copy cost a decode.
			if _, seen := members[name]; seen {
				return nil, fmt.Errorf("JWE member %q appears twice", name)
			}
			var v json.RawMessage
			if err := dec.Decode(&v); err != nil {
				return nil, fmt.Errorf("unmarshal error: %w", err)
			}
			members[name] = v

			continue
		}
		if err := skipValue(dec); err != nil {
			return nil, err
		}
	}

	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("unmarshal error: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unmarshal error: data after the JWE object")
	}

	return members, nil
}

// skipValue reads past one JSON value without keeping it.
func skipValue(dec *json.Decoder) error {
	depth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("unmarshal error: %w", err)
		}
		switch tok {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}

// checkProtectedHeader decodes the protected header and refuses any header
// but {"alg":"dir","enc":"A256GCM"} with optional parameters this package
// can ignore (RFC 7516 §5.2 steps 2-5). It reads the header with
// jose.DecodeJSONObject, as every JOSE header in this SDK is read: UTF-8
// only, and a parameter named twice is refused. RFC 7515 §4 lets a parser
// keep the last of a repeated name, and one keeping the first would read
// {"alg":"ECDH-ES","alg":"dir"} another way. Names are case-sensitive.
func checkProtectedHeader(protected string) error {
	if protected == "" {
		return errors.New(`missing "protected" header`)
	}
	raw, err := jose.DecodeSegment(protected)
	if err != nil {
		return fmt.Errorf("base64url decode protected header: %w", err)
	}
	header, err := jose.DecodeJSONObject(raw)
	if err != nil {
		return fmt.Errorf("protected header: %w", err)
	}

	// RFC 7515 §4.1.11: every extension "crit" lists must be understood,
	// and this package understands none.
	if _, ok := header["crit"]; ok {
		return errors.New(`unsupported "crit" header parameter`)
	}
	// RFC 7516 §4.1.3: compressed plaintext is not supported.
	if _, ok := header["zip"]; ok {
		return errors.New(`unsupported "zip" header parameter`)
	}
	for _, p := range []struct{ name, want string }{
		{"alg", jwe.Algorithm},
		{"enc", jwe.Encryption},
	} {
		if got, ok := header[p.name].(string); !ok || got != p.want {
			return fmt.Errorf("unsupported %q header parameter: want %q", p.name, p.want)
		}
	}

	return nil
}

// stringMember returns a member that RFC 7516 §7.2.1 defines as a string. A
// null is not one: "ciphertext":null read as "" made a second spelling of
// the empty ciphertext.
func stringMember(members map[string]json.RawMessage, name string) (string, error) {
	v, ok := members[name]
	if !ok {
		return "", fmt.Errorf("missing JWE member %q", name)
	}
	var s string
	if len(v) == 0 || v[0] != '"' || json.Unmarshal(v, &s) != nil {
		return "", fmt.Errorf("JWE member %q is not a string", name)
	}
	return s, nil
}

func decodeSegment(name, s string) ([]byte, error) {
	b, err := jose.DecodeSegment(s)
	if err != nil {
		return nil, fmt.Errorf("base64url decode %s: %w", name, err)
	}
	return b, nil
}
