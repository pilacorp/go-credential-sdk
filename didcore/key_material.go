package didcore

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/hex"
	"fmt"
	"math/big"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/mr-tron/base58"

	"github.com/pilacorp/go-credential-sdk/didcore/internal/eckey"
	"github.com/pilacorp/go-credential-sdk/didcore/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/jose"
	josejwk "github.com/pilacorp/go-credential-sdk/jose/jwk"
)

// stripHexPrefix drops a leading "0x" or "0X"; hex.DecodeString accepts neither.
func stripHexPrefix(s string) string {
	if len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		return s[2:]
	}
	return s
}

// ecCurveForJWK maps a JWK crv to its curve and coordinate size in bytes.
func ecCurveForJWK(crv string) (elliptic.Curve, int, error) {
	switch crv {
	case "secp256k1":
		return secp256k1.S256(), 32, nil
	case "P-256":
		return elliptic.P256(), 32, nil
	case "P-384":
		return elliptic.P384(), 48, nil
	default:
		return nil, 0, fmt.Errorf("unsupported curve: %.64q (want secp256k1, P-256 or P-384)", crv)
	}
}

// ECPubFromJWK builds an *ecdsa.PublicKey from an EC JWK on secp256k1, P-256 or
// P-384, rejecting off-curve points. x and y must be the full size of a
// coordinate, leading zeros kept (RFC 7518 §6.2.1.2 and §6.2.1.3, RFC 8812
// §3.1), as module jose requires: otherwise two JWKs would name one key.
func ECPubFromJWK(jwk *JWK) (*ecdsa.PublicKey, error) {
	if jwk == nil {
		return nil, fmt.Errorf("jwk is nil")
	}
	if jwk.Kty != "EC" {
		return nil, fmt.Errorf("unsupported key type: %.64q", jwk.Kty)
	}
	if jwk.hasPrivate {
		return nil, errPrivateJWK
	}
	curve, size, err := ecCurveForJWK(jwk.Crv)
	if err != nil {
		return nil, err
	}
	// RFC 8812 §3.2 as module jose holds a secp256k1 JWK to it, so the key
	// verifies on the VC path only where it does on the DC path. hasPrivate
	// already covers the private members CheckMembers also checks.
	if jwk.Crv == "secp256k1" {
		members, err := jwk.members()
		if err != nil {
			return nil, err
		}
		if err := josejwk.CheckMembers(members); err != nil {
			return nil, err
		}
	}

	// Key members decode as module jose decodes them (RFC 7515 §2): no line
	// break, padding or non-zero pad bits, which encoding/base64 lets through,
	// so coordinates the DC path refuses are not read here either.
	xBytes, err := jose.DecodeSegment(jwk.X)
	if err != nil {
		return nil, fmt.Errorf("failed to decode X coordinate: %w", err)
	}
	yBytes, err := jose.DecodeSegment(jwk.Y)
	if err != nil {
		return nil, fmt.Errorf("failed to decode Y coordinate: %w", err)
	}
	if len(xBytes) != size || len(yBytes) != size {
		return nil, fmt.Errorf("jwk %s: coordinates must be %d bytes, got x=%d y=%d",
			jwk.Crv, size, len(xBytes), len(yBytes))
	}

	point := make([]byte, 1+2*size)
	point[0] = 4
	copy(point[1:1+size], xBytes)
	copy(point[1+size:], yBytes)
	pub, err := eckey.ParseUncompressed(curve, point)
	if err != nil {
		return nil, fmt.Errorf("jwk %s: invalid public key point: %w", jwk.Crv, err)
	}
	return pub, nil
}

// P256PubKeyFromJWK builds an *ecdsa.PublicKey from a crv=P-256 JWK, refusing
// any other curve. Used by the ecdsa-sd-2023 and JWS ES256 verifiers.
func P256PubKeyFromJWK(jwk *JWK) (*ecdsa.PublicKey, error) {
	if jwk == nil {
		return nil, fmt.Errorf("jwk is nil")
	}
	if jwk.Crv != "P-256" {
		return nil, fmt.Errorf("unsupported curve: %.64q (want P-256)", jwk.Crv)
	}
	return ECPubFromJWK(jwk)
}

// RSAPubKeyFromJWK builds an *rsa.PublicKey from a JWK with kty=RSA.
func RSAPubKeyFromJWK(jwk *JWK) (*rsa.PublicKey, error) {
	if jwk == nil {
		return nil, fmt.Errorf("jwk is nil")
	}
	if jwk.Kty != "RSA" {
		return nil, fmt.Errorf("unsupported key type: %.64q", jwk.Kty)
	}
	if jwk.hasPrivate {
		return nil, errPrivateJWK
	}
	if jwk.N == "" || jwk.E == "" {
		return nil, fmt.Errorf("RSA jwk missing n or e")
	}
	nBytes, err := jose.DecodeSegment(jwk.N)
	if err != nil {
		return nil, fmt.Errorf("decode n: %w", err)
	}
	eBytes, err := jose.DecodeSegment(jwk.E)
	if err != nil {
		return nil, fmt.Errorf("decode e: %w", err)
	}
	// n and e are Base64urlUInt (RFC 7518 §6.3.1.1, §6.3.1.2), written in the
	// fewest octets (§2): a leading zero octet would let two JWKs name one key.
	// The §6.3.1.1 note names the usual cause, a library that prefixes a zero
	// octet to the modulus; the issuer strips it.
	if len(nBytes) > 1 && nBytes[0] == 0 {
		return nil, fmt.Errorf("RSA jwk n starts with a zero octet; RFC 7518 §2 writes it in the fewest octets")
	}
	if len(eBytes) > 1 && eBytes[0] == 0 {
		return nil, fmt.Errorf("RSA jwk e starts with a zero octet; RFC 7518 §2 writes it in the fewest octets")
	}
	n := new(big.Int).SetBytes(nBytes)
	// JsonWebSignature2020 §3.1 lists RSA keys as "RSA 2048+". Verifying costs
	// the square of the modulus size, so a modulus a DID document can hold
	// would take minutes; maxRSABits bounds it.
	if bits := n.BitLen(); bits < minRSABits {
		return nil, fmt.Errorf("RSA jwk modulus is %d bits; at least %d are required", bits, minRSABits)
	} else if bits > maxRSABits {
		return nil, fmt.Errorf("RSA jwk modulus is %d bits; at most %d are accepted", bits, maxRSABits)
	}
	// crypto/rsa takes an exponent of at most 31 bits; a larger one would
	// otherwise be cut to its low bits and name another key.
	e := new(big.Int).SetBytes(eBytes)
	if e.BitLen() > 31 {
		return nil, fmt.Errorf("RSA jwk exponent is %d bits; at most 31 are accepted", e.BitLen())
	}
	return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}

// minRSABits and maxRSABits bound an RSA modulus. Neither RFC 7518 nor
// JsonWebSignature2020 §3.1 ("RSA 2048+") sets a maximum, so 8192 is stricter:
// it is the bound crypto/tls sets on a peer's RSA key for the same cost.
const (
	minRSABits = 2048
	maxRSABits = 8192
)

// ErrKeyNotPoint is wrapped by every error of this module that refuses a
// non-nil *ecdsa.PublicKey argument which is not a point on its curve: no
// curve or coordinate, a coordinate outside [0, p) (SEC 1 v2.0 §2.3.6), a
// point its curve does not hold, or a bare elliptic.CurveParams other than
// P-224, P-256, P-384 or P-521. The verifiers, the signers, the binding of a
// signer to its verification method and the verification method encoders
// return it. Key material read from a DID document (publicKeyHex,
// publicKeyJwk, publicKeyMultibase) is refused by its parser with the
// parser's own error, and module didv2 has its own check.
var ErrKeyNotPoint = eckey.ErrNotPoint

// errPrivateJWK refuses a verification method JWK that carries the private key.
var errPrivateJWK = fmt.Errorf("publicKeyJwk must not contain private key members such as d (CID 1.0 §2.2.3)")

// Multicodec varint prefixes for P-256 Multikeys:
//
//	p256-pub  0x1200 -> varint 0x80 0x24
//	p256-priv 0x1306 -> varint 0x86 0x26
var (
	p256PubMulticodec  = []byte{0x80, 0x24}
	p256PrivMulticodec = []byte{0x86, 0x26}
	p384PubMulticodec  = []byte{0x81, 0x24}
)

// ECPubFromVM extracts a public key from a VM's publicKeyHex, publicKeyJwk or
// publicKeyMultibase, on whichever curve it names. publicKeyHex names none, so
// it is read as secp256k1 — the only curve this repo publishes that way.
// publicKey in the same package reads the same material from JSON, for the
// resolution path; see its comment for why the two are separate.
func ECPubFromVM(vm *VerificationMethodEntry) (*ecdsa.PublicKey, error) {
	if vm == nil {
		return nil, fmt.Errorf("verification method is nil")
	}
	switch {
	case vm.PublicKeyHex != "":
		return Secp256k1PubFromHex(vm.PublicKeyHex)
	case vm.PublicKeyJwk != nil:
		return ECPubFromJWK(vm.PublicKeyJwk)
	case vm.PublicKeyMultibase != "":
		return ECPubFromMultibase(vm.PublicKeyMultibase)
	}
	return nil, fmt.Errorf("verification method %q has no public key material", errtext.Clip(vm.ID))
}

// Secp256k1PubFromHex parses a secp256k1 public key from hex, compressed
// (02/03 || X) or uncompressed (04 || X || Y). The 0x prefix is optional.
func Secp256k1PubFromHex(h string) (*ecdsa.PublicKey, error) {
	b, err := hex.DecodeString(stripHexPrefix(h))
	if err != nil {
		return nil, fmt.Errorf("decode secp256k1 public key hex: %w", err)
	}
	var pub *ecdsa.PublicKey
	switch {
	case len(b) == 33 && (b[0] == 0x02 || b[0] == 0x03):
		var p *secp256k1.PublicKey
		p, err = secp256k1.ParsePubKey(b)
		if err == nil {
			pub = p.ToECDSA()
		}
	case len(b) == 65 && b[0] == 0x04:
		pub, err = eckey.ParseUncompressed(secp256k1.S256(), b) // coordinates below p
	default:
		return nil, fmt.Errorf("secp256k1 public key: want 33 compressed or 65 uncompressed bytes, got %d", len(b))
	}
	if err != nil {
		return nil, fmt.Errorf("invalid secp256k1 public key: %w", err)
	}
	return pub, nil
}

// ECPubFromMultikeyBytes decodes raw Multikey bytes (2-byte multicodec prefix +
// compressed point), taking the curve from the prefix. Only the curves CID 1.0
// defines for ECDSA are accepted — secp256k1 is not one of them.
func ECPubFromMultikeyBytes(raw []byte) (*ecdsa.PublicKey, error) {
	if len(raw) < 2 {
		return nil, fmt.Errorf("multikey: value too short")
	}
	var curve elliptic.Curve
	switch {
	case bytes.HasPrefix(raw, p256PubMulticodec):
		curve = elliptic.P256()
	case bytes.HasPrefix(raw, p384PubMulticodec):
		curve = elliptic.P384()
	default:
		return nil, fmt.Errorf("multikey: unsupported multicodec prefix %#x", raw[:2])
	}
	x, y := elliptic.UnmarshalCompressed(curve, raw[2:])
	if x == nil {
		return nil, fmt.Errorf("multikey: invalid %s compressed point", curve.Params().Name)
	}
	size := (curve.Params().BitSize + 7) / 8
	point := make([]byte, 1+2*size)
	point[0] = 4
	x.FillBytes(point[1 : 1+size])
	y.FillBytes(point[1+size:])
	pub, err := eckey.ParseUncompressed(curve, point)
	if err != nil {
		return nil, fmt.Errorf("multikey: invalid %s compressed point: %w", curve.Params().Name, err)
	}
	return pub, nil
}

// ECPubFromMultibase decodes a Multikey string, curve taken from its prefix.
func ECPubFromMultibase(s string) (*ecdsa.PublicKey, error) {
	raw, err := DecodeMultibaseKey(s)
	if err != nil {
		return nil, err
	}
	return ECPubFromMultikeyBytes(raw)
}

// maxMultikeyBytes is the size of the longest Multikey this package reads: a
// P-384 public key, its two-byte header and a 49-byte compressed point.
const maxMultikeyBytes = 2 + 49

// DecodeMultibaseKey decodes a base58btc ('z') Multikey into its raw bytes,
// multicodec header included, refusing one longer than any Multikey this
// package reads.
func DecodeMultibaseKey(s string) ([]byte, error) {
	return DecodeMultibase(s, maxMultikeyBytes)
}

// DecodeMultibase decodes a base58btc ('z') multibase string of at most
// maxBytes bytes. base58 decoding takes time quadratic in the length, so a
// string longer than maxBytes bytes can be written in is refused before it is
// decoded.
// decodeBase58 in the same package also decodes base58, for the document path;
// see its comment for why the two are separate.
func DecodeMultibase(s string, maxBytes int) ([]byte, error) {
	if len(s) == 0 || s[0] != 'z' {
		return nil, fmt.Errorf("multibase: expected base58btc 'z' multibase")
	}
	tooLong := fmt.Errorf("multibase: longer than %d bytes", maxBytes)
	if len(s)-1 > base58Len(maxBytes) {
		return nil, tooLong
	}
	b, err := base58.Decode(s[1:])
	if err != nil {
		return nil, fmt.Errorf("multibase: base58 decode: %w", err)
	}
	if len(b) > maxBytes {
		return nil, tooLong
	}
	return b, nil
}

// base58Len bounds the base58 length of n bytes from above: a byte takes
// log 256 / log 58 ≈ 1.3657 characters, rounded up here to 1.366, and a
// leading zero byte one character.
func base58Len(n int) int {
	return (n*1366 + 999) / 1000
}

// EncodeMultibaseKey encodes raw bytes as a base58btc ('z') multibase string.
func EncodeMultibaseKey(raw []byte) string {
	return "z" + base58.Encode(raw)
}

// pubMulticodecFor maps a curve to its public-key multicodec prefix.
func pubMulticodecFor(c elliptic.Curve) ([]byte, error) {
	switch c {
	case elliptic.P256():
		return p256PubMulticodec, nil
	case elliptic.P384():
		return p384PubMulticodec, nil
	}
	return nil, fmt.Errorf("multikey: unsupported curve %s", c.Params().Name)
}

// PubToMultikeyBytes renders a public key as raw Multikey bytes (multicodec
// prefix + compressed point).
func PubToMultikeyBytes(pub *ecdsa.PublicKey) ([]byte, error) {
	if pub == nil {
		return nil, fmt.Errorf("public key is nil")
	}
	if !eckey.IsPoint(pub) {
		return nil, ErrKeyNotPoint // before pubMulticodecFor reads the curve
	}

	prefix, err := pubMulticodecFor(pub.Curve)
	if err != nil {
		return nil, err
	}
	point, err := eckey.UncompressedBytes(pub)
	if err != nil {
		return nil, fmt.Errorf("multikey: %w", err)
	}
	// SEC 1 §2.3.3 compressed form: 0x02 or 0x03 by the parity of Y, then X.
	size := (len(point) - 1) / 2
	compressed := make([]byte, 1+size)
	compressed[0] = 2 | point[len(point)-1]&1
	copy(compressed[1:], point[1:1+size])
	return append(append([]byte{}, prefix...), compressed...), nil
}

// EncodePubMultibase encodes a public key as a Multikey string ("zDn...").
func EncodePubMultibase(pub *ecdsa.PublicKey) (string, error) {
	raw, err := PubToMultikeyBytes(pub)
	if err != nil {
		return "", err
	}
	return EncodeMultibaseKey(raw), nil
}

// DecodeP256PrivMultibase decodes a P-256 secret-key Multikey ("z42t...").
func DecodeP256PrivMultibase(s string) (*ecdsa.PrivateKey, error) {
	raw, err := DecodeMultibaseKey(s)
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(raw, p256PrivMulticodec) {
		return nil, fmt.Errorf("multikey: not a p256-priv multikey")
	}
	priv, err := eckey.ParseP256PrivateKey(raw[len(p256PrivMulticodec):])
	if err != nil {
		return nil, fmt.Errorf("multikey: invalid p256 secret key: %w", err)
	}
	return priv, nil
}
