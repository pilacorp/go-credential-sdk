package didcomm

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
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
// Order of work: the message length; UTF-8; json.Valid; one pass over the
// members, keeping only the ones this package reads, as strings, with the
// protected header bounded before it is unquoted; the encoded lengths of the
// IV, tag and ciphertext; the key length; then the protected header is
// decoded and checked; and only then are the IV, tag and ciphertext decoded.
// Unknown members cost json.Valid and the pass, a few milliseconds and no
// allocation per member at MaxJWEBytes, names written with escapes included.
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
// the ones DecryptJWE reads, as strings; a known member named twice is
// refused, and so is an unsupported one. Member names are case-sensitive:
// encoding/json would fill a struct field from "Tag" too.
//
// The object is checked once with json.Valid, which allocates nothing, and
// then walked byte by byte: an unknown member is passed over without being
// decoded, whatever JSON it holds (RFC 7516 §7.2.1). Unmarshaling the object
// into a map cost 14 times its size, and reading it token by token up to 8,
// a json.Number per number passed over.
func readMembers(jweStr string) (map[string]string, error) {
	b := []byte(jweStr)
	if !json.Valid(b) {
		return nil, errors.New("unmarshal error: not a single JSON value")
	}

	pos := skipSpace(b, 0)
	if b[pos] != '{' {
		return nil, errors.New("unmarshal error: a JWE is a JSON object")
	}
	pos = skipSpace(b, pos+1)

	members := make(map[string]string, len(memberNames))
	for b[pos] != '}' {
		keyEnd := stringEnd(b, pos)
		name := watchedName(b[pos:keyEnd])
		pos = skipSpace(b, skipSpace(b, keyEnd)+1) // past the ':'
		end := valueEnd(b, pos)
		raw := b[pos:end]
		pos = skipSpace(b, end)
		if b[pos] == ',' {
			pos = skipSpace(b, pos+1)
		}

		if name == "" {
			continue // a member this package neither reads nor refuses
		}
		if slices.Contains(unsupportedMembers, name) {
			return nil, fmt.Errorf("unsupported JWE member %q", name)
		}
		if _, seen := members[name]; seen {
			return nil, fmt.Errorf("JWE member %q appears twice", name)
		}
		if raw[0] != '"' {
			return nil, fmt.Errorf("JWE member %q is not a string", name)
		}
		// Bounded as written, before it is unquoted: base64url needs no
		// escapes, so a header within the bound is 2 bytes longer quoted.
		if name == "protected" && len(raw) > maxProtectedBytes+2 {
			return nil, fmt.Errorf(`"protected" is over %d bytes; at most %d are read`, maxProtectedBytes, maxProtectedBytes)
		}
		var v string
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, fmt.Errorf("JWE member %q is not a string", name)
		}
		members[name] = v
	}

	return members, nil
}

// maxWatchedName is the length of the longest watched name, encrypted_key.
const maxWatchedName = len("encrypted_key")

// watched maps the name of every member readMembers reads or refuses to
// itself. Looking a name up in it allocates nothing, so an object of many
// unknown members costs no string per member.
var watched = func() map[string]string {
	m := map[string]string{}
	for name := range memberNames {
		m[name] = name
	}
	for _, name := range unsupportedMembers {
		m[name] = name
	}
	return m
}()

// watchedName is the name a JSON string token spells if readMembers reads or
// refuses that member, and "" otherwise. Every watched name is ASCII and at
// most maxWatchedName bytes, so a name is unescaped into a fixed buffer and
// given up on as soon as it cannot be one of them: a name written with
// escapes costs no allocation either, where unmarshaling each one cost
// 600,000 allocations for a message of them.
func watchedName(raw []byte) string {
	var buf [maxWatchedName]byte
	n := 0
	inner := raw[1 : len(raw)-1]
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c == '\\' {
			i++
			switch inner[i] {
			case '"', '\\', '/':
				c = inner[i]
			case 'b':
				c = '\b'
			case 'f':
				c = '\f'
			case 'n':
				c = '\n'
			case 'r':
				c = '\r'
			case 't':
				c = '\t'
			case 'u':
				// json.Valid has checked the four hex digits.
				r, err := strconv.ParseUint(string(inner[i+1:i+5]), 16, 16)
				if err != nil || r >= 0x80 {
					return "" // not ASCII, so not a watched name
				}
				c = byte(r)
				i += 4
			}
		} else if c >= 0x80 {
			return ""
		}
		if n == len(buf) {
			return ""
		}
		buf[n] = c
		n++
	}
	return watched[string(buf[:n])]
}

func skipSpace(b []byte, pos int) int {
	for pos < len(b) && (b[pos] == ' ' || b[pos] == '\t' || b[pos] == '\n' || b[pos] == '\r') {
		pos++
	}
	return pos
}

// valueEnd returns the index just past the JSON value starting at pos. b has
// passed json.Valid, so every string is closed and every bracket matched.
func valueEnd(b []byte, pos int) int {
	switch b[pos] {
	case '"':
		return stringEnd(b, pos)
	case '{', '[':
		depth := 0
		for pos < len(b) {
			switch b[pos] {
			case '"':
				pos = stringEnd(b, pos)
				continue
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return pos + 1
				}
			}
			pos++
		}
		return pos
	default: // a number, true, false or null
		for pos < len(b) && bytes.IndexByte([]byte(",}] \t\n\r"), b[pos]) < 0 {
			pos++
		}
		return pos
	}
}

// stringEnd returns the index just past the JSON string starting at pos.
func stringEnd(b []byte, pos int) int {
	for pos++; pos < len(b); pos++ {
		switch b[pos] {
		case '\\':
			pos++
		case '"':
			return pos + 1
		}
	}
	return pos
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

// stringMember returns a member readMembers kept, all of them strings.
func stringMember(members map[string]string, name string) (string, error) {
	v, ok := members[name]
	if !ok {
		return "", fmt.Errorf("missing JWE member %q", name)
	}
	return v, nil
}

func decodeSegment(name, s string) ([]byte, error) {
	b, err := jose.DecodeSegment(s)
	if err != nil {
		return nil, fmt.Errorf("base64url decode %s: %w", name, err)
	}
	return b, nil
}
