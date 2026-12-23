package issuer

import (
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/ecdsasig"
	"github.com/pilacorp/go-credential-sdk/didv2/signer"
)

var (
	secp256k1N     = crypto.S256().Params().N
	secp256k1HalfN = new(big.Int).Rsh(secp256k1N, 1)
)

// highSSigner signs as an HSM or cloud KMS may: the same signature as
// crypto.Sign, with s replaced by n-s and the recovery id flipped. It recovers
// to the same key under ecrecover, and OpenZeppelin's ECDSA.recover reverts on
// it.
type highSSigner struct{ signer.SignerProvider }

func (h highSSigner) Sign(payload []byte) ([]byte, error) {
	sig, err := h.SignerProvider.Sign(payload)
	if err != nil {
		return nil, err
	}

	s := new(big.Int).SetBytes(sig[32:64])
	if s.Cmp(secp256k1HalfN) <= 0 {
		s.Sub(secp256k1N, s)
		sig[64] ^= 1
	}

	s.FillBytes(sig[32:64])

	return sig, nil
}

// review-636 S5: a signer returning a high-S signature still yields a
// capability the contract accepts: low s, recovering to the issuer.
func TestUpdateCapabilityFromAHighSSignerIsLowS(t *testing.T) {
	inner := testSigner(t)
	s := highSSigner{inner}

	raw, err := s.Sign(crypto.Keccak256([]byte("x")))
	if err != nil || ecdsasig.IsLowS(new(big.Int).SetBytes(raw[32:64])) {
		t.Fatalf("the test signer does not return a high s: %v", err)
	}

	payload := &UpdateCapabilityPayload{
		ContractAddress: "0x" + strings.Repeat("00", 19) + "01",
		IssuerAddress:   inner.GetAddress(),
		DidAddress:      "0x" + strings.Repeat("00", 19) + "02",
		CapID:           "0x" + strings.Repeat("11", 32),
		Epoch:           3,
	}

	sig, err := GenerateUpdateCapabilitySignature(payload, s)
	if err != nil {
		t.Fatalf("GenerateUpdateCapabilitySignature: %v", err)
	}

	if !ecdsasig.IsLowS(sig.S) {
		t.Fatalf("s = %s is above n/2", sig.S)
	}

	data, err := BuildUpdateCapabilityPayload(payload)
	if err != nil {
		t.Fatal(err)
	}

	compact := make([]byte, 65)
	sig.R.FillBytes(compact[:32])
	sig.S.FillBytes(compact[32:64])
	compact[64] = byte(sig.V.Uint64() - 27)

	pub, err := crypto.SigToPub(crypto.Keccak256(data), compact)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}

	if crypto.PubkeyToAddress(*pub) != common.HexToAddress(inner.GetAddress()) {
		t.Errorf("recovers to %s, want the issuer %s", crypto.PubkeyToAddress(*pub).Hex(), inner.GetAddress())
	}
}

// review of the S5 fix: an r or s outside [1, n-1] is no signature. It is
// refused, not turned into a zero or negative s by the low-s flip.
func TestSignatureFromBytesRefusesOutOfRangeRS(t *testing.T) {
	word := func(x *big.Int) []byte { b := make([]byte, 32); x.FillBytes(b); return b }
	one := big.NewInt(1)

	for name, rs := range map[string][2]*big.Int{
		"s = n":     {one, secp256k1N},
		"s = n + 1": {one, new(big.Int).Add(secp256k1N, one)},
		"s = 0":     {one, big.NewInt(0)},
		"r = n":     {secp256k1N, one},
		"r = 0":     {big.NewInt(0), one},
	} {
		sig := append(append(word(rs[0]), word(rs[1])...), 0)
		if got, err := signatureFromBytes(sig); err == nil {
			t.Errorf("%s: accepted as r=%s s=%s", name, got.R, got.S)
		}
	}
}
