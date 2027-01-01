package didcore

// The EC key primitives of this module, exported so the SDK has one
// implementation of them and one ErrKeyNotPoint for errors.Is to match.

import (
	"crypto/ecdsa"
	"crypto/elliptic"

	"github.com/pilacorp/go-credential-sdk/didcore/internal/eckey"
)

// IsPoint reports whether pub is a point on its curve. See eckey.IsPoint.
func IsPoint(pub *ecdsa.PublicKey) bool { return eckey.IsPoint(pub) }

// UncompressedBytes returns pub as an uncompressed SEC 1 point.
func UncompressedBytes(pub *ecdsa.PublicKey) ([]byte, error) {
	return eckey.UncompressedBytes(pub)
}

// ParseUncompressed reads an uncompressed SEC 1 point on curve.
func ParseUncompressed(curve elliptic.Curve, point []byte) (*ecdsa.PublicKey, error) {
	return eckey.ParseUncompressed(curve, point)
}

// SamePublicKey reports whether a and b are the same key, compared as SEC 1
// bytes rather than by Curve identity. See eckey.SamePublicKey.
func SamePublicKey(a, b *ecdsa.PublicKey) bool { return eckey.SamePublicKey(a, b) }

// ParseP256PrivateKey reads a P-256 private key from its scalar.
func ParseP256PrivateKey(d []byte) (*ecdsa.PrivateKey, error) {
	return eckey.ParseP256PrivateKey(d)
}
