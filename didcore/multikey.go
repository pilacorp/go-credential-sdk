package didcore

import (
	"bytes"
	"crypto/ecdh"
	"crypto/elliptic"
	"errors"
	"fmt"
	"strings"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/mr-tron/base58"
)

// secp256k1PubMulticodec is varint(0xe7), a secp256k1-pub key. CID 1.0 §2.2.2
// does not name it; a did:nda document carries it.
var secp256k1PubMulticodec = []byte{0xe7, 0x01}

// multikeyKeyLen is the length of the key behind each public key header: P-256,
// P-384, Ed25519, BLS12-381 and SM2 as in CID 1.0 §2.2.2, which lets other
// specifications define more, and secp256k1 (secp256k1PubMulticodec).
var multikeyKeyLen = map[[2]byte]int{
	{0x80, 0x24}: 33, // P-256 (p256PubMulticodec)
	{0x81, 0x24}: 49, // P-384 (p384PubMulticodec)
	{0xed, 0x01}: 32, // Ed25519
	{0xeb, 0x01}: 96, // BLS12-381
	{0x86, 0x24}: 33, // SM2
	{0xe7, 0x01}: 33, // secp256k1
}

// maxPublicMultikeyLen is the longest Multikey CheckPublicMultikey decodes:
// "z" and base58 of a header and the 96 bytes of a BLS12-381 key.
const maxPublicMultikeyLen = 135

// CheckPublicMultikey refuses a publicKeyMultibase value that is not one of the
// public keys of multikeyKeyLen: CID 1.0 §2.2.2 makes a value without a known
// public key header an error, which a private key is. A P-256, P-384 or
// secp256k1 key must also be a point of its curve. SM2 and BLS12-381, which Go
// has no curve for, must be marked as compressed (SEC 1 v2.0 §2.3.3; the first
// bit of a BLS12-381 point). The error does not show the value.
func CheckPublicMultikey(s string) error {
	if len(s) > maxPublicMultikeyLen || !strings.HasPrefix(s, "z") {
		return errors.New(`publicKeyMultibase is not a public key: it must be "z" and the base58btc text of one (CID 1.0 §2.2.2)`)
	}
	raw, err := base58.Decode(s[1:])
	if err != nil {
		return errors.New("publicKeyMultibase is not base58btc text (CID 1.0 §2.4)")
	}
	if len(raw) < 2 {
		return errors.New("publicKeyMultibase has no key")
	}
	want, ok := multikeyKeyLen[[2]byte(raw)]
	if !ok {
		return errors.New("publicKeyMultibase does not start with a known public key header (CID 1.0 §2.2.2)")
	}
	if got := len(raw) - 2; got != want {
		return fmt.Errorf("publicKeyMultibase has a key of %d bytes, and its header takes %d", got, want)
	}
	if !isCompressedKey([2]byte(raw), raw[2:]) {
		return errors.New("publicKeyMultibase is not a compressed point on the curve of its header")
	}

	return nil
}

// isCompressedKey reports whether key, of the length its header takes, can be
// the compressed point the header names. Any 32 bytes can be an Ed25519 key.
func isCompressedKey(header [2]byte, key []byte) bool {
	switch header {
	case [2]byte{0x80, 0x24}: // P-256
		_, _, ok := p256Point(key)
		return ok
	case [2]byte{0xe7, 0x01}: // secp256k1
		_, _, ok := secp256k1Point(key)
		return ok
	case [2]byte{0x81, 0x24}: // P-384
		x, _ := elliptic.UnmarshalCompressed(elliptic.P384(), key)
		return x != nil
	case [2]byte{0x86, 0x24}: // SM2
		return key[0] == 2 || key[0] == 3
	case [2]byte{0xeb, 0x01}: // BLS12-381
		return key[0]&0x80 != 0
	}

	return true
}

// maxMultikeyPointLen is the longest Multikey text of a point MultikeyPoint
// reads: "z" and base58 of a 2-byte prefix and 65 bytes. Base58 decoding is
// quadratic, so longer text is not decoded.
const maxMultikeyPointLen = 93

// MultikeyPoint reads a publicKeyMultibase value that names a P-256 or
// secp256k1 point, compressed or not, and returns the curve's name ("P-256" or
// "secp256k1", the JWK crv names) and the point compressed, so two spellings
// of one key compare equal. It returns false for any other value.
func MultikeyPoint(s string) (curve string, point []byte, ok bool) {
	s = strings.TrimSpace(s)
	if len(s) > maxMultikeyPointLen || !strings.HasPrefix(s, "z") {
		return "", nil, false
	}
	raw, err := base58.Decode(s[1:])
	if err != nil {
		return "", nil, false
	}

	if key, ok := bytes.CutPrefix(raw, p256PubMulticodec); ok {
		return p256Point(key)
	}
	// secp256k1Point also takes 64 bytes, a spelling of hex text only.
	if key, ok := bytes.CutPrefix(raw, secp256k1PubMulticodec); ok && len(key) != 64 {
		return secp256k1Point(key)
	}

	return "", nil, false
}

// secp256k1Point reads a secp256k1 point: 33 bytes compressed, 65 uncompressed,
// or the 64 bytes of an uncompressed point without its leading 0x04, which
// did-registrar reads as the same key. It returns the point compressed.
func secp256k1Point(raw []byte) (string, []byte, bool) {
	switch len(raw) {
	case 33, 65:
	case 64:
		raw = append([]byte{0x04}, raw...)
	default:
		return "", nil, false
	}
	pub, err := secp256k1.ParsePubKey(raw)
	if err != nil {
		return "", nil, false
	}

	return "secp256k1", pub.SerializeCompressed(), true
}

// p256Point reads a P-256 point, 33 bytes compressed or 65 uncompressed. It
// returns the point compressed.
func p256Point(raw []byte) (string, []byte, bool) {
	switch len(raw) {
	case 33:
		if x, _ := elliptic.UnmarshalCompressed(elliptic.P256(), raw); x == nil {
			return "", nil, false
		}

		return "P-256", raw, true
	case 65:
		if _, err := ecdh.P256().NewPublicKey(raw); err != nil {
			return "", nil, false
		}
		// SEC 1 v2.0 §2.3.3: the prefix carries the parity of y.
		compressed := append([]byte{0x02 | raw[64]&1}, raw[1:33]...)

		return "P-256", compressed, true
	default:
		return "", nil, false
	}
}
