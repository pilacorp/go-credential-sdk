package did

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"fmt"
	"strings"

	"github.com/mr-tron/base58"
)

// p256PubMulticodec is varint(0x1200) — the multicodec prefix for a p256-pub key.
var p256PubMulticodec = []byte{0x80, 0x24}

// secp256k1PubMulticodec is varint(0xe7), a secp256k1-pub key. This package
// publishes that curve as publicKeyHex, but reads a Multikey of it.
var secp256k1PubMulticodec = []byte{0xe7, 0x01}

// multikeyKeyLen is the length of the key behind each public key header: P-256,
// P-384, Ed25519, BLS12-381 and SM2 as in CID 1.0 §2.2.2, which lets other
// specifications define more, and secp256k1 (secp256k1PubMulticodec).
var multikeyKeyLen = map[[2]byte]int{
	{0x80, 0x24}: 33,
	{0x81, 0x24}: 49,
	{0xed, 0x01}: 32,
	{0xeb, 0x01}: 96,
	{0x86, 0x24}: 33,
	{0xe7, 0x01}: 33,
}

// maxPublicMultikeyLen is the longest Multikey checkPublicMultikey decodes: "z"
// and base58 of a header and the 96 bytes of a BLS12-381 key.
const maxPublicMultikeyLen = 135

// checkPublicMultikey refuses a publicKeyMultibase value that is not one of the
// public keys of multikeyKeyLen: CID 1.0 §2.2.2 makes a value without a known
// public key header an error, which a private key is. A P-256, P-384 or secp256k1
// key must also be a point of its curve. SM2 and BLS12-381, which Go has no
// curve for, must be marked as compressed (SEC 1 v2.0 §2.3.3; the first bit of a
// BLS12-381 point). The error does not show the value.
func checkPublicMultikey(s string) error {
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
		_, ok := p256Point(key)
		return ok
	case [2]byte{0xe7, 0x01}: // secp256k1
		_, ok := secp256k1Point(key)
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

// maxMultikeyPointLen is the longest Multikey text of a point multikeyPoint
// reads: "z" and base58 of a 2-byte prefix and 65 bytes. Base58 decoding is
// quadratic, so longer text is not decoded.
const maxMultikeyPointLen = 93

// multikeyPoint reads a publicKeyMultibase value. It returns false when the text
// is not a secp256k1 or P-256 point.
func multikeyPoint(s string) (keyID, bool) {
	s = strings.TrimSpace(s)
	if len(s) > maxMultikeyPointLen || !strings.HasPrefix(s, "z") {
		return keyID{}, false
	}
	raw, err := base58.Decode(s[1:])
	if err != nil {
		return keyID{}, false
	}

	if point, ok := bytes.CutPrefix(raw, p256PubMulticodec); ok {
		return p256Point(point)
	}
	// secp256k1Point also takes 64 bytes, a spelling of hex text only.
	if point, ok := bytes.CutPrefix(raw, secp256k1PubMulticodec); ok && len(point) != 64 {
		return secp256k1Point(point)
	}

	return keyID{}, false
}

// encodePubMultibase renders a public key as a Multikey string: multicodec prefix
// + compressed point, base58btc behind a 'z'.
//
// TODO: duplicates verificationmethod.EncodePubMultibase; fold into one package.
func encodePubMultibase(pub *ecdsa.PublicKey) (string, error) {
	if pub == nil {
		return "", fmt.Errorf("multikey: public key is nil")
	}
	// MarshalCompressed dereferences both coordinates.
	if pub.X == nil || pub.Y == nil { //nolint:staticcheck // no accessor that is not deprecated tells nil apart
		return "", fmt.Errorf("multikey: public key has no point")
	}

	prefix, err := pubMulticodecFor(pub.Curve)
	if err != nil {
		return "", err
	}
	// MarshalCompressed panics on a point that is not on the curve; ECDH
	// checks it.
	if _, err := pub.ECDH(); err != nil {
		return "", fmt.Errorf("multikey: public key is not a point on its curve: %w", err)
	}

	compressed := elliptic.MarshalCompressed(pub.Curve, pub.X, pub.Y)
	raw := append(append([]byte{}, prefix...), compressed...)

	return "z" + base58.Encode(raw), nil
}

// pubMulticodecFor maps a curve to its multicodec prefix; secp256k1 uses publicKeyHex.
func pubMulticodecFor(c elliptic.Curve) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("multikey: curve is nil")
	}
	if c == elliptic.P256() {
		return p256PubMulticodec, nil
	}

	return nil, fmt.Errorf("multikey: unsupported curve %s", c.Params().Name)
}
