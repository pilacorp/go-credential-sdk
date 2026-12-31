package didcore

// Test helpers for secp256k1 keys, through the library this module uses, so no
// test pulls another secp256k1 implementation into go.mod. The point forms are
// SEC 1 (uncompressed 0x04||X||Y, compressed 0x02/0x03||X), the same bytes any
// implementation writes.

import (
	"crypto/ecdsa"
	"testing"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// newK1Key returns a secp256k1 key.
func newK1Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return priv.ToECDSA()
}

// k1Uncompressed returns pub as 0x04 || X || Y.
func k1Uncompressed(pub *ecdsa.PublicKey) []byte {
	p := make([]byte, 65)
	p[0] = 4
	pub.X.FillBytes(p[1:33])
	pub.Y.FillBytes(p[33:])
	return p
}

// k1Compressed returns pub as 0x02 or 0x03 || X.
func k1Compressed(pub *ecdsa.PublicKey) []byte {
	p := make([]byte, 33)
	p[0] = byte(2 + pub.Y.Bit(0))
	pub.X.FillBytes(p[1:])
	return p
}
