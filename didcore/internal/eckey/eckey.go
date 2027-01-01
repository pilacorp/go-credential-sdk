// Package eckey reads and writes EC keys as SEC 1 bytes, without the big.Int
// coordinates of crypto/ecdsa that Go 1.26 deprecated. crypto/ecdsa handles
// only the NIST curves, so secp256k1 goes through decred/dcrd/dcrec/secp256k1,
// the library package jose uses. Every key whose curve is chosen at run time
// passes here, so the choice between the two libraries, the validity rules and
// the rule by which two keys are one key live in one place.
//
// A curve is recognised by its parameters, not by which library's Curve value
// it is: this SDK produces secp256k1 keys through decred, go-ethereum and
// btcec, and ecdsa.PublicKey.Equal compares Curve by interface identity. For
// the same reason SamePublicKey compares the encoded point.
package eckey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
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
		// elliptic.Marshal, not (*ecdsa.PublicKey).Bytes: this module is built
		// with the Go version of every module that reads it (go 1.24), and
		// Bytes arrived in 1.25. IsPoint above has already made the checks
		// Bytes makes — a point on the curve, not the point at infinity — and
		// both write SEC 1 uncompressed, byte for byte.
		return elliptic.Marshal(pub.Curve, pub.X, pub.Y), nil //nolint:staticcheck // see above
	}
	// The point is on its own curve, which may be another than secp256k1.
	// go-ethereum truncates or panics on a coordinate outside [0, 2^256)
	// before it checks the point, and a coordinate in [p, 2^256) later
	// panics CompressPubkey (SEC 1 v2.0 §2.3.6 bounds it to [0, p-1]).
	if !fitsSecp256k1(pub.X) || !fitsSecp256k1(pub.Y) { //nolint:staticcheck // no accessor that is not deprecated reads the coordinates
		return nil, errors.New("public key is not a point on secp256k1")
	}
	// Curve values differ between implementations, so the point is rebuilt
	// from its coordinates and checked on decred's curve.
	if !secp256k1.S256().IsOnCurve(pub.X, pub.Y) {
		return nil, ErrNotPoint
	}
	point := make([]byte, 65)
	point[0] = 4
	pub.X.FillBytes(point[1:33])
	pub.Y.FillBytes(point[33:])
	return point, nil
}

func fitsSecp256k1(c *big.Int) bool {
	return c.Sign() >= 0 && c.Cmp(secp256k1.S256().Params().P) < 0
}

// ParseUncompressed reads a SEC 1 uncompressed point (0x04 || X || Y) on curve
// and refuses one that is not on it.
//
// curve is a NIST curve crypto/ecdsa reads, or secp256k1 by all five of its
// parameters (P, N, B, Gx, Gy), whichever library's Curve value states them;
// any other is refused. A key on secp256k1 comes back on this package's own
// secp256k1 value, never on the value passed in: a bare *elliptic.CurveParams
// holding those parameters computes y² = x³ - 3x + b, not secp256k1's equation,
// and ecdsa.Verify on such a value is wrong or panics (see IsPoint). Rebinding
// is why such a curve is read rather than refused, and the key that comes back
// is the same point, on arithmetic that is right for it.
func ParseUncompressed(curve elliptic.Curve, point []byte) (*ecdsa.PublicKey, error) {
	if isNIST(curve) {
		// elliptic.Unmarshal, not ecdsa.ParseUncompressedPublicKey, for the
		// Go version reason in UncompressedBytes. Unmarshal reads the same
		// encoding and refuses the same points: a length or prefix that is not
		// 0x04 || X || Y of this curve, a coordinate out of range, a point off
		// the curve, and the point at infinity. Only the text of the refusal
		// differs, and no caller reads it.
		x, y := elliptic.Unmarshal(curve, point) //nolint:staticcheck // see above
		if x == nil {
			return nil, errors.New("invalid uncompressed public key")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
	}
	if _, ok := kindOfSecp256k1(curve); !ok {
		return nil, errors.New("unsupported curve")
	}
	if len(point) != 65 || point[0] != 4 {
		return nil, errors.New("secp256k1 public key is not an uncompressed SEC 1 point")
	}
	x := new(big.Int).SetBytes(point[1:33])
	y := new(big.Int).SetBytes(point[33:])
	if !secp256k1.S256().IsOnCurve(x, y) {
		return nil, ErrNotPoint
	}
	pub := &ecdsa.PublicKey{Curve: secp256k1.S256(), X: x, Y: y}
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
	// The scalar must be in [1, n-1] (SEC 1 v2.0 §3.2.1). ecdsa.ParseRawPrivateKey
	// says the same but arrived in Go 1.25; see UncompressedBytes.
	k := new(big.Int).SetBytes(d)
	if k.Sign() == 0 || k.Cmp(elliptic.P256().Params().N) >= 0 {
		return nil, errors.New("a P-256 private key must be from 1 to n-1")
	}
	priv := &ecdsa.PrivateKey{D: k}
	priv.Curve = elliptic.P256()                                                   //nolint:staticcheck // no accessor that is not deprecated sets it
	priv.X, priv.Y = elliptic.P256().ScalarBaseMult(k.FillBytes(make([]byte, 32))) //nolint:staticcheck // see above
	return priv, nil
}

// kindOfSecp256k1 reports whether curve is secp256k1, by its parameters rather
// than by identity, so a curve value from any implementation is recognised.
func kindOfSecp256k1(c elliptic.Curve) (elliptic.Curve, bool) {
	if c == nil {
		return nil, false
	}
	p, q := c.Params(), secp256k1.S256().Params()
	if p == nil || p.P == nil || p.N == nil || p.B == nil || p.Gx == nil || p.Gy == nil {
		return nil, false
	}
	// All five parameters, as hasNISTParams compares them: P and N alone leave
	// a curve of secp256k1's field and order but another equation, whose points
	// are not secp256k1's, accepted and rebound to secp256k1 arithmetic.
	if p.P.Cmp(q.P) == 0 && p.N.Cmp(q.N) == 0 && p.B.Cmp(q.B) == 0 &&
		p.Gx.Cmp(q.Gx) == 0 && p.Gy.Cmp(q.Gy) == 0 {
		return secp256k1.S256(), true
	}
	return nil, false
}

// SamePublicKey reports whether a and b are the same key: the same point on
// the same curve, compared as SEC 1 bytes.
//
// ecdsa.PublicKey.Equal compares Curve by interface identity, so it answers
// false for one key read through two libraries, and this SDK produces keys
// through go-ethereum, decred and btcec. Comparing the encoded point is the
// rule the rest of the SDK already follows (VerifyKeyPair of
// credential/common/crypto, and jose/internal/ec), so every caller that asks
// "is this the same key" asks here.
//
// A key UncompressedBytes refuses, including a nil one, is the same as no key:
// two such keys are not reported equal.
func SamePublicKey(a, b *ecdsa.PublicKey) bool {
	ab, err := UncompressedBytes(a)
	if err != nil {
		return false
	}
	bb, err := UncompressedBytes(b)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(ab, bb) == 1
}
