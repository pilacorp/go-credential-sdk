package did

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/pilacorp/go-credential-sdk/didcore"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/ecpoint"
)

// The fields a method publishes its key in.
const (
	formHex       = "publicKeyHex"
	formMultibase = "publicKeyMultibase"
	formJWK       = "publicKeyJwk"
)

// keyID says which key a method holds, whatever form the key is written in. Two
// methods hold the same key when their keyIDs are equal. The zero keyID is no
// key and stands for no method.
type keyID struct {
	// space is the curve of a key that was read as a point, or the field of
	// text that gives none, so a point never equals a text.
	space string
	// value is the compressed point, or that text.
	value string
}

// formOf returns the field keyOf reads vm's key from, or "" when vm has none.
func formOf(vm VerificationMethod) string {
	switch {
	case vm.PublicKeyHex != "":
		return formHex
	case vm.PublicKeyMultibase != "":
		return formMultibase
	case len(vm.PublicKeyJwk) > 0:
		return formJWK
	default:
		return ""
	}
}

// keyOf returns the key vm holds. Hex and multibase text that gives no point
// stands for itself, so the same text in the same field is still one key. A JWK
// that gives no point is no key: it has no single text.
func keyOf(vm VerificationMethod) keyID {
	switch formOf(vm) {
	case formHex:
		if k, ok := hexPoint(vm.PublicKeyHex); ok {
			return k
		}

		return keyID{formHex, bareHex(vm.PublicKeyHex)}
	case formMultibase:
		if curve, point, ok := didcore.MultikeyPoint(vm.PublicKeyMultibase); ok {
			return keyID{curve, string(point)}
		}

		// base58btc is case-sensitive.
		return keyID{formMultibase, strings.TrimSpace(vm.PublicKeyMultibase)}
	case formJWK:
		// The other members do not change which key it is, so a JWK that
		// Validate refuses for its alg still counts as a form of its key.
		member := func(name string) string {
			s, _ := vm.PublicKeyJwk[name].(string)
			return s
		}
		k, err := jwkPoint(member("kty"), member("crv"), member("x"), member("y"))
		if err != nil {
			return keyID{}
		}

		return k
	default:
		return keyID{}
	}
}

// methodsHolding returns the indexes of the methods that hold k, in document
// order, and nil for the zero keyID.
func (doc *DIDDocument) methodsHolding(k keyID) []int {
	if k == (keyID{}) {
		return nil
	}

	var held []int
	for i := range doc.VerificationMethod {
		if keyOf(doc.VerificationMethod[i]) == k {
			held = append(held, i)
		}
	}

	return held
}

// formsOf returns the indexes of every method that holds the key of method i.
// It always contains i, also when method i names no key.
func (doc *DIDDocument) formsOf(i int) []int {
	if held := doc.methodsHolding(keyOf(doc.VerificationMethod[i])); held != nil {
		return held
	}

	return []int{i}
}

// bareHex is hex text in the one spelling keys are compared in: no white space
// around it, lower case, without its "0x".
func bareHex(s string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
}

// checkNotPrivateHex refuses a publicKeyHex value of the size of a private key:
// 57 to 64 hex digits after leading zeros. A secp256k1 public key has more. A
// shorter number is not read as one: a private key is that small once in 2^32.
// Only hex digits count, because the key stays readable between other
// characters. The error does not show the value.
func checkNotPrivateHex(s string) error {
	digits := strings.TrimLeft(strings.Map(func(r rune) rune {
		if r < 0x80 && isHexDigit(byte(r)) {
			return r
		}

		return -1
	}, s), "0")
	if len(digits) < 57 || len(digits) > 64 {
		return nil
	}

	return errors.New("publicKeyHex has the size of a private key, at most 32 bytes, not of a public key")
}

// hexPoint reads a publicKeyHex value. It returns false when the text is not a
// secp256k1 point.
func hexPoint(s string) (keyID, bool) {
	raw, err := hex.DecodeString(bareHex(s))
	if err != nil {
		return keyID{}, false
	}

	return secp256k1Point(raw)
}

// secp256k1Point reads a secp256k1 point: 33 bytes compressed, 65 uncompressed,
// or the 64 bytes of an uncompressed point without its leading 0x04, which
// did-registrar reads as the same key.
func secp256k1Point(raw []byte) (keyID, bool) {
	var (
		pub *ecdsa.PublicKey
		err error
	)
	switch len(raw) {
	case 33:
		pub, err = crypto.DecompressPubkey(raw)
	case 64:
		pub, err = crypto.UnmarshalPubkey(append([]byte{0x04}, raw...))
	case 65:
		pub, err = crypto.UnmarshalPubkey(raw)
	default:
		return keyID{}, false
	}
	// go-ethereum reads the point as given; ecpoint owns the rule that it is a
	// point on the curve with coordinates in [0, p) (SEC 1 v2.0 §2.3.4).
	// CompressPubkey panics on one that is not.
	if err != nil || !ecpoint.OnSecp256k1(pub) {
		return keyID{}, false
	}

	return keyID{jwkCurveSecp256k1, string(crypto.CompressPubkey(pub))}, true
}

// p256Point reads a P-256 point, 33 bytes compressed or 65 uncompressed.
func p256Point(raw []byte) (keyID, bool) {
	switch len(raw) {
	case 33:
		if x, _ := elliptic.UnmarshalCompressed(elliptic.P256(), raw); x == nil {
			return keyID{}, false
		}

		return keyID{jwkCurveP256, string(raw)}, true
	case 65:
		if _, err := ecdh.P256().NewPublicKey(raw); err != nil {
			return keyID{}, false
		}
		// SEC 1 v2.0 §2.3.3: the prefix carries the parity of y.
		compressed := append([]byte{0x02 | raw[64]&1}, raw[1:33]...)

		return keyID{jwkCurveP256, string(compressed)}, true
	default:
		return keyID{}, false
	}
}
