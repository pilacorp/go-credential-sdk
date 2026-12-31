// Package eckey forwards to didcore, which owns the SDK's EC key primitives, so
// ErrNotPoint is one value and errors.Is matches across both modules. The
// functions are wrappers, not variables: a variable would let any package in
// the binary replace a point check at run time.
package eckey

import (
	"crypto/ecdsa"
	"crypto/elliptic"

	"github.com/pilacorp/go-credential-sdk/didcore"
)

// ErrNotPoint is didcore.ErrKeyNotPoint.
var ErrNotPoint = didcore.ErrKeyNotPoint

// IsPoint reports whether pub is a point on its curve.
func IsPoint(pub *ecdsa.PublicKey) bool { return didcore.IsPoint(pub) }

// UncompressedBytes returns pub as a SEC 1 uncompressed point.
func UncompressedBytes(pub *ecdsa.PublicKey) ([]byte, error) {
	return didcore.UncompressedBytes(pub)
}

// ParseUncompressed reads a SEC 1 uncompressed point on curve.
func ParseUncompressed(curve elliptic.Curve, point []byte) (*ecdsa.PublicKey, error) {
	return didcore.ParseUncompressed(curve, point)
}

// ParseP256PrivateKey reads a P-256 private key from its 32-byte scalar.
func ParseP256PrivateKey(d []byte) (*ecdsa.PrivateKey, error) {
	return didcore.ParseP256PrivateKey(d)
}

// SamePublicKey reports whether a and b are the same key, by the point.
func SamePublicKey(a, b *ecdsa.PublicKey) bool { return didcore.SamePublicKey(a, b) }
