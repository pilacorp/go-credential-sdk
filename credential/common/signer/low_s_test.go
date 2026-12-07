package signer

import (
	"bytes"
	"crypto/elliptic"
	"math/big"
	"testing"
)

// LowSSignature folds n/2 < s < n and nothing else: an s of n or more is no
// ECDSA signature (FIPS 186-5 §6.4.2 step 1), and folding it would make it a
// valid one.
func TestLowSSignature(t *testing.T) {
	n := elliptic.P256().Params().N
	sig := func(s *big.Int) []byte {
		out := make([]byte, 64)
		out[31] = 7
		s.FillBytes(out[32:])
		return out
	}
	half := new(big.Int).Rsh(n, 1)
	for _, tc := range []struct {
		name string
		s    *big.Int
		want *big.Int
	}{
		{"n/2 is kept", half, half},
		{"n/2+1 becomes n/2", new(big.Int).Add(half, big.NewInt(1)), half},
		{"n-1 becomes 1", new(big.Int).Sub(n, big.NewInt(1)), big.NewInt(1)},
		{"n is left for the verifier", n, n},
		{"n+5 is left for the verifier", new(big.Int).Add(n, big.NewInt(5)), new(big.Int).Add(n, big.NewInt(5))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := sig(tc.s)
			out := LowSSignature(elliptic.P256(), in)
			if got := new(big.Int).SetBytes(out[32:]); got.Cmp(tc.want) != 0 || !bytes.Equal(out[:32], in[:32]) {
				t.Fatalf("s = %s, want %s", got, tc.want)
			}
		})
	}
	if odd := []byte{1, 2, 3}; !bytes.Equal(LowSSignature(elliptic.P256(), odd), odd) {
		t.Fatal("a signature of another length changed")
	}
}

// Without a curve the order is unknown, so nothing is folded.
func TestLowSSignature_NilCurve(t *testing.T) {
	sig := bytes.Repeat([]byte{0xff}, 64)
	if got := LowSSignature(nil, sig); !bytes.Equal(got, sig) {
		t.Fatalf("got %x, want sig unchanged", got)
	}
}

func TestNormalizeLowS_NilCurveOrS(t *testing.T) {
	s := big.NewInt(7)
	if got := NormalizeLowS(nil, s); got != s {
		t.Fatalf("nil curve: got %v, want s unchanged", got)
	}
	if got := NormalizeLowS(elliptic.P256(), nil); got != nil {
		t.Fatalf("nil s: got %v, want nil", got)
	}
}
