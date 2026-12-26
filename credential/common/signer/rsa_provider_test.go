package signer_test

import (
	"crypto/rsa"
	"math/big"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
)

// A key over 8192 bits does not make a signer: no verifier of this SDK reads
// it, so every proof it made would be refused.
func TestNewRSAProvider_RefusesAKeyNoVerifierReads(t *testing.T) {
	n := new(big.Int).Lsh(big.NewInt(1), 8200)
	priv := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n.Sub(n, big.NewInt(1)), E: 65537}}
	if _, err := signer.NewRSAProvider(priv); err == nil {
		t.Fatal("an 8200-bit key made a signer")
	}
}
