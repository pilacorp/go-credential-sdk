// Package ecdsasig holds the rules module didv2 has for a secp256k1 signature
// r ‖ s ‖ v: its length, the range of r and s, low s, and v.
package ecdsasig

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/crypto"
)

// signatureLength is the length of an r ‖ s ‖ v signature.
const signatureLength = 65

var (
	secp256k1N     = crypto.S256().Params().N
	secp256k1HalfN = new(big.Int).Rsh(secp256k1N, 1)
)

// IsLowS reports whether s is at most n/2: the only s OpenZeppelin's
// ECDSA.recover accepts, and the only one go-ethereum accepts in a
// transaction (the homestead rule).
func IsLowS(s *big.Int) bool {
	return s.Cmp(secp256k1HalfN) <= 0
}

// InScalarRange reports whether x is in [1, n-1], the only r or s a
// secp256k1 signature can carry.
func InScalarRange(x *big.Int) bool {
	return x != nil && x.Sign() > 0 && x.Cmp(secp256k1N) < 0
}

// CheckSignature reads a 65-byte r ‖ s ‖ v signature someone else produced and
// returns a copy with v as 27 or 28. It refuses another length, a v outside
// {0, 1, 27, 28}, an r or s outside [1, n-1], and an s above n/2. It does not
// fold a high s: a reader that accepted (r, n-s) as well as (r, s) would take
// two encodings of one signature.
func CheckSignature(sig []byte) ([]byte, error) {
	if len(sig) != signatureLength {
		return nil, fmt.Errorf("signature is %d bytes, want %d", len(sig), signatureLength)
	}

	out := append([]byte(nil), sig...)
	switch v := out[64]; v {
	case 0, 1:
		out[64] = v + 27
	case 27, 28:
	default:
		return nil, fmt.Errorf("signature v = %d, want 0, 1, 27 or 28", v)
	}

	r := new(big.Int).SetBytes(out[:32])
	s := new(big.Int).SetBytes(out[32:64])

	if !InScalarRange(r) || !InScalarRange(s) {
		return nil, errors.New("signature r and s must be in [1, n-1]")
	}

	if !IsLowS(s) {
		return nil, errors.New("signature s is above n/2")
	}

	return out, nil
}

// NormalizeSignature is CheckSignature for a signature the caller's own
// SignerProvider just produced. A provider backed by an HSM or a cloud KMS may
// return a high s; (r, n-s) with the other recovery id is the same signature
// for the same key, so that is returned instead of an error.
func NormalizeSignature(sig []byte) ([]byte, error) {
	if len(sig) != signatureLength {
		return nil, fmt.Errorf("signature is %d bytes, want %d", len(sig), signatureLength)
	}

	out := append([]byte(nil), sig...)
	s := new(big.Int).SetBytes(out[32:64])

	if v := out[64]; s.Sign() > 0 && s.Cmp(secp256k1N) < 0 && !IsLowS(s) && (v == 0 || v == 1 || v == 27 || v == 28) {
		s.Sub(secp256k1N, s).FillBytes(out[32:64])
		if out[64] >= 27 {
			out[64] = 55 - out[64] // 27 <-> 28
		} else {
			out[64] ^= 1
		}
	}

	return CheckSignature(out)
}
