// Package eckey reads and writes EC keys as SEC 1 bytes, without the big.Int
// coordinates of crypto/ecdsa that Go 1.26 deprecated. crypto/ecdsa handles
// only the NIST curves, so secp256k1 goes through go-ethereum. Every key whose
// curve is chosen at run time passes here, so the choice between the two
// libraries and the validity rules live in one place.
package eckey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/crypto"
)

// isNIST reports whether crypto/ecdsa encodes and parses keys on curve.
func isNIST(curve elliptic.Curve) bool {
	switch curve {
	case elliptic.P224(), elliptic.P256(), elliptic.P384(), elliptic.P521():
		return true
	}
	return false
}

// ErrNotPoint is the cause of every error of this module that refuses a
// non-nil *ecdsa.PublicKey IsPoint rejects. verificationmethod.ErrKeyNotPoint
// exports it.
var ErrNotPoint = errors.New("public key is not a point on its curve")

// IsPoint reports whether pub is a point on its curve, as that curve computes.
// ecdsa.Verify, ecdsa.Sign and point encoding dereference the curve and both
// coordinates, so a key without them panics there. A coordinate outside
// [0, p) (SEC 1 v2.0 §2.3.6) names another value. The secp256k1 curves' own
// checks hold some such points, which ones depending on the library and the
// cgo build, and ecdsa.Verify does not check the point at all: on
// go-ethereum's and btcec's curves a key with X or Y negated verifies the real
// key's signatures. A Curve type with
// its own arithmetic (go-ethereum, btcec) is asked through its IsOnCurve. A
// bare *elliptic.CurveParams computes y² = x³ - 3x + b, which crypto/elliptic
// supports only with the parameters of P-224, P-256, P-384 or P-521; holding
// another curve's parameters, such as secp256k1's, its generator need not be
// on the curve it computes, and ecdsa.Verify panics on it. Such a curve is
// refused.
func IsPoint(pub *ecdsa.PublicKey) bool {
	if pub == nil || pub.Curve == nil || pub.X == nil || pub.Y == nil { //nolint:staticcheck // no accessor that is not deprecated tells nil apart
		return false
	}
	// CurveParams methods and ecdsa.Verify dereference these.
	params := pub.Curve.Params()
	if params == nil || params.P == nil || params.N == nil || params.B == nil || params.Gx == nil || params.Gy == nil {
		return false
	}
	if bare, ok := pub.Curve.(*elliptic.CurveParams); ok && !hasNISTParams(bare) {
		return false
	}
	for _, c := range [2]*big.Int{pub.X, pub.Y} { //nolint:staticcheck // see above
		if c.Sign() < 0 || c.Cmp(params.P) >= 0 {
			return false
		}
	}
	return pub.Curve.IsOnCurve(pub.X, pub.Y) //nolint:staticcheck // see above
}

// hasNISTParams reports whether params define one of the curves crypto/elliptic
// supports, whatever CurveParams value holds them.
func hasNISTParams(params *elliptic.CurveParams) bool {
	for _, c := range [...]elliptic.Curve{elliptic.P224(), elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		n := c.Params()
		if params.P.Cmp(n.P) == 0 && params.N.Cmp(n.N) == 0 && params.B.Cmp(n.B) == 0 &&
			params.Gx.Cmp(n.Gx) == 0 && params.Gy.Cmp(n.Gy) == 0 {
			return true
		}
	}
	return false
}

// UncompressedBytes returns pub as a SEC 1 uncompressed point
// (0x04 || X || Y). It refuses a key IsPoint rejects with ErrNotPoint, and a
// point on a curve that is neither a NIST one nor secp256k1.
func UncompressedBytes(pub *ecdsa.PublicKey) ([]byte, error) {
	if pub == nil {
		return nil, errors.New("public key is nil")
	}
	if !IsPoint(pub) {
		return nil, ErrNotPoint
	}
	if isNIST(pub.Curve) {
		return pub.Bytes()
	}
	// The point is on its own curve, which may be another than secp256k1.
	// go-ethereum truncates or panics on a coordinate outside [0, 2^256)
	// before it checks the point, and a coordinate in [p, 2^256) later
	// panics CompressPubkey (SEC 1 v2.0 §2.3.6 bounds it to [0, p-1]).
	if !fitsSecp256k1(pub.X) || !fitsSecp256k1(pub.Y) { //nolint:staticcheck // no accessor that is not deprecated reads the coordinates
		return nil, errors.New("public key is not a point on secp256k1")
	}
	// secp256k1 keys come from go-ethereum and btcec, whose Curve values differ.
	point := crypto.FromECDSAPub(pub)
	if _, err := crypto.UnmarshalPubkey(point); err != nil {
		return nil, err
	}
	return point, nil
}

func fitsSecp256k1(c *big.Int) bool {
	return c.Sign() >= 0 && c.Cmp(crypto.S256().Params().P) < 0
}

// ParseUncompressed reads a SEC 1 uncompressed point (0x04 || X || Y) on
// curve and refuses one that is not on it. The curve is a NIST one or
// go-ethereum's secp256k1; any other is refused.
func ParseUncompressed(curve elliptic.Curve, point []byte) (*ecdsa.PublicKey, error) {
	if isNIST(curve) {
		return ecdsa.ParseUncompressedPublicKey(curve, point)
	}
	if curve != crypto.S256() {
		return nil, errors.New("unsupported curve")
	}
	pub, err := crypto.UnmarshalPubkey(point)
	if err != nil {
		return nil, err
	}
	// UnmarshalPubkey checks the curve equation mod p only; see
	// UncompressedBytes. It took 65 bytes: 0x04 || X || Y.
	if !fitsSecp256k1(new(big.Int).SetBytes(point[1:33])) || !fitsSecp256k1(new(big.Int).SetBytes(point[33:])) {
		return nil, errors.New("secp256k1 public key coordinate out of range")
	}
	return pub, nil
}

// ParseP256PrivateKey reads a P-256 private key from its 32-byte scalar.
func ParseP256PrivateKey(d []byte) (*ecdsa.PrivateKey, error) {
	if len(d) != 32 {
		return nil, fmt.Errorf("a P-256 private key is 32 bytes, got %d", len(d))
	}
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		// The only refusal left for 32 bytes is a scalar out of range, and
		// crypto/ecdsa words it as a public key encoding error.
		return nil, errors.New("a P-256 private key must be from 1 to n-1")
	}
	return priv, nil
}
