// Package ecpoint holds the rule module didv2 uses to tell whether a
// secp256k1 public key is a point. Module credential keeps the same rule in
// its internal eckey, which this module cannot import.
package ecpoint

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"math/big"

	"github.com/ethereum/go-ethereum/crypto"
)

// OnSecp256k1 reports whether pub is a point on secp256k1. The key's curve
// must have secp256k1's parameters, since go-ethereum and btcec give secp256k1
// different Curve values. The point is checked on secp256k1 by go-ethereum,
// whose arithmetic every caller in this module runs, not by the key's own
// curve. SEC 1 v2.0 §2.3.6 bounds each coordinate to [0, p-1]; go-ethereum's
// on-curve check reduces a negative coordinate mod p, so it would name
// another point. The bound is checked first.
func OnSecp256k1(pub *ecdsa.PublicKey) bool {
	if pub == nil || !isSecp256k1(pub.Curve) || pub.X == nil || pub.Y == nil { //nolint:staticcheck // no accessor that is not deprecated tells nil apart
		return false
	}
	p := crypto.S256().Params().P
	for _, c := range [2]*big.Int{pub.X, pub.Y} { //nolint:staticcheck // see above
		if c.Sign() < 0 || c.Cmp(p) >= 0 {
			return false
		}
	}
	return crypto.S256().IsOnCurve(pub.X, pub.Y) //nolint:staticcheck // see above
}

// isSecp256k1 reports whether curve has secp256k1's parameters.
func isSecp256k1(curve elliptic.Curve) bool {
	if curve == crypto.S256() {
		return true
	}
	if curve == nil {
		return false
	}
	a, b := curve.Params(), crypto.S256().Params()
	if a == nil || a.P == nil || a.N == nil || a.B == nil || a.Gx == nil || a.Gy == nil {
		return false
	}
	return a.P.Cmp(b.P) == 0 && a.N.Cmp(b.N) == 0 && a.B.Cmp(b.B) == 0 &&
		a.Gx.Cmp(b.Gx) == 0 && a.Gy.Cmp(b.Gy) == 0
}
