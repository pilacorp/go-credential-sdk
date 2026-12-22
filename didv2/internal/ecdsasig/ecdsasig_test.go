package ecdsasig

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
)

func sigOf(r, s *big.Int, v byte) []byte {
	out := make([]byte, signatureLength)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:64])
	out[64] = v

	return out
}

// The bounds every caller relies on: r and s in [1, n-1], s at most n/2
// (n/2 itself accepted, n/2+1 refused), v one of 0, 1, 27, 28.
func TestCheckSignatureBounds(t *testing.T) {
	one := big.NewInt(1)
	halfPlus := new(big.Int).Add(secp256k1HalfN, one)

	if out, err := CheckSignature(sigOf(one, secp256k1HalfN, 0)); err != nil || out[64] != 27 {
		t.Errorf("s = n/2, v = 0: %v %v", out, err)
	}

	for name, sig := range map[string][]byte{
		"s = n/2 + 1": sigOf(one, halfPlus, 27),
		"s = n":       sigOf(one, secp256k1N, 27),
		"s = 0":       sigOf(one, big.NewInt(0), 27),
		"r = 0":       sigOf(big.NewInt(0), one, 27),
		"r = n":       sigOf(secp256k1N, one, 27),
		"v = 2":       sigOf(one, one, 2),
		"v = 29":      sigOf(one, one, 29),
		"64 bytes":    sigOf(one, one, 27)[:64],
	} {
		if _, err := CheckSignature(sig); err == nil {
			t.Errorf("CheckSignature accepted %s", name)
		}
	}
}

// NormalizeSignature folds a high s to n-s and flips the recovery id, for v
// written as 0/1 and as 27/28, and the result recovers to the same key. n/2
// is left as it is. Out-of-range r or s is still refused.
func TestNormalizeSignatureFoldsHighS(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	hash := crypto.Keccak256([]byte("payload"))

	low, err := crypto.Sign(hash, key)
	if err != nil {
		t.Fatal(err)
	}

	s := new(big.Int).SetBytes(low[32:64])
	high := sigOf(new(big.Int).SetBytes(low[:32]), new(big.Int).Sub(secp256k1N, s), low[64]^1)

	for _, offset := range []byte{0, 27} {
		in := append([]byte(nil), high...)
		in[64] += offset

		out, err := NormalizeSignature(in)
		if err != nil {
			t.Fatalf("v offset %d: %v", offset, err)
		}

		if !bytes.Equal(out[:64], low[:64]) || out[64] != low[64]+27 {
			t.Errorf("v offset %d: got %x, want %x with v+27", offset, out, low)
		}

		compact := append([]byte(nil), out...)
		compact[64] -= 27

		pub, err := crypto.SigToPub(hash, compact)
		if err != nil || crypto.PubkeyToAddress(*pub) != crypto.PubkeyToAddress(key.PublicKey) {
			t.Errorf("v offset %d: recovers to another key: %v", offset, err)
		}
	}

	one := big.NewInt(1)
	if out, err := NormalizeSignature(sigOf(one, secp256k1HalfN, 28)); err != nil || new(big.Int).SetBytes(out[32:64]).Cmp(secp256k1HalfN) != 0 || out[64] != 28 {
		t.Errorf("s = n/2 changed: %x %v", out, err)
	}

	for name, sig := range map[string][]byte{
		"s = n": sigOf(one, secp256k1N, 27),
		"s = 0": sigOf(one, big.NewInt(0), 27),
		"r = 0": sigOf(big.NewInt(0), one, 27),
	} {
		if _, err := NormalizeSignature(sig); err == nil {
			t.Errorf("NormalizeSignature accepted %s", name)
		}
	}
}
