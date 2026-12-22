package signer

import (
	"crypto/elliptic"
	"math/big"
)

// LowSSignature returns sig, an r||s ECDSA signature on curve (64 bytes on
// P-256 and secp256k1, 96 on P-384), with s in the low half of the order. A
// signature and its high-S twin both verify, so without this one signed
// document has two signatures and two Hash() values. The credential module
// calls it wherever it attaches a signature it did not make: from a
// SignerProvider (Vault, KMS) or from AddCustomProof. Two paths do not: the
// deprecated jwt.JWTSigner, which does not know the key's curve, and module
// jose, which signs as asked. Any other length, or a nil curve, is returned
// unchanged for the caller to refuse.
func LowSSignature(curve elliptic.Curve, sig []byte) []byte {
	if curve == nil {
		return sig
	}
	size := (curve.Params().BitSize + 7) / 8
	if len(sig) != 2*size {
		return sig
	}
	s := new(big.Int).SetBytes(sig[size:])
	// An s of n or more is no ECDSA signature (FIPS 186-5 §6.4.2 step 1);
	// folding it would turn it into a valid one, so it is left for the
	// verifier to refuse.
	if s.Cmp(curve.Params().N) >= 0 {
		return sig
	}
	low := NormalizeLowS(curve, s)
	if low == s {
		return sig
	}
	out := make([]byte, 2*size)
	copy(out[:size], sig[:size])
	low.FillBytes(out[size:])
	return out
}

// NormalizeLowS returns s if s <= n/2, otherwise n-s, so signatures are
// accepted by verifiers that reject high-S (e.g. @noble/curves). A nil curve
// or s is returned unchanged for the caller to refuse.
func NormalizeLowS(curve elliptic.Curve, s *big.Int) *big.Int {
	if curve == nil || s == nil {
		return s
	}
	n := curve.Params().N
	halfN := new(big.Int).Rsh(n, 1)
	if s.Cmp(halfN) > 0 {
		return new(big.Int).Sub(n, s)
	}
	return s
}
