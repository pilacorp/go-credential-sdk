package didcontract

import (
	"context"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/pilacorp/go-credential-sdk/didv2/did"
	"github.com/pilacorp/go-credential-sdk/didv2/issuer"
	"github.com/pilacorp/go-credential-sdk/didv2/signer"
)

// The tx writes V as one byte and R, S as 32 bytes: a wider value is cut
// silently and the contract recovers another signer. Validate catches this
// before signing, on every request type that carries a signature.
func TestRequestsRefuseAnOutOfRangeSignature(t *testing.T) {
	hash := "0x" + strings.Repeat("a", 64)
	addr := "0x00000000000000000000000000000000000000a1"

	good := func() *issuer.Signature {
		return &issuer.Signature{V: big.NewInt(27), R: big.NewInt(1), S: big.NewInt(1)}
	}

	// V must be 27 or 28.
	for _, v := range []int64{0, 1, 26, 29, 256} {
		sig := good()
		sig.V = big.NewInt(v)
		err := (&SetAttributeRequest{IssuerAddress: addr, Name: "key/1", Value: []byte("v"),
			DocHash: hash, CapID: hash, CapabilitySig: sig}).Validate()
		if err == nil || err.Error() != fmt.Sprintf("capability signature V must be 27 or 28, got %d", v) {
			t.Errorf("V=%d: %v", v, err)
		}
	}

	// R and S wider than 32 bytes (257 bits).
	wide := new(big.Int).Lsh(big.NewInt(1), 257)
	for name, sig := range map[string]*issuer.Signature{
		"R wide": {V: big.NewInt(27), R: wide, S: big.NewInt(1)},
		"S wide": {V: big.NewInt(27), R: big.NewInt(1), S: wide},
	} {
		err := (&SetAttributeRequest{IssuerAddress: addr, Name: "key/1", Value: []byte("v"),
			DocHash: hash, CapID: hash, CapabilitySig: sig}).Validate()
		if err == nil || !strings.Contains(err.Error(), "in [1, n-1]") {
			t.Errorf("%s: %v", name, err)
		}
	}

	// R from n up fits 32 bytes but is no secp256k1 scalar: the contract
	// recovers no one and reverts with the nonce spent. n-1 is accepted.
	n, _ := new(big.Int).SetString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
	for name, r := range map[string]*big.Int{
		"R = n":       n,
		"R = 2^256-1": new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1)),
	} {
		err := (&SetAttributeRequest{IssuerAddress: addr, Name: "key/1", Value: []byte("v"),
			DocHash: hash, CapID: hash, CapabilitySig: &issuer.Signature{V: big.NewInt(27), R: r, S: big.NewInt(1)}}).Validate()
		if err == nil || !strings.Contains(err.Error(), "in [1, n-1]") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := (&SetAttributeRequest{IssuerAddress: addr, Name: "key/1", Value: []byte("v"), DocHash: hash, CapID: hash,
		CapabilitySig: &issuer.Signature{V: big.NewInt(27), R: new(big.Int).Sub(n, big.NewInt(1)), S: big.NewInt(1)}}).Validate(); err != nil {
		t.Errorf("R = n-1 refused: %v", err)
	}

	// R or S zero or negative.
	for name, sig := range map[string]*issuer.Signature{
		"R zero":     {V: big.NewInt(27), R: big.NewInt(0), S: big.NewInt(1)},
		"S zero":     {V: big.NewInt(27), R: big.NewInt(1), S: big.NewInt(0)},
		"R negative": {V: big.NewInt(27), R: big.NewInt(-1), S: big.NewInt(1)},
	} {
		err := (&SetAttributeRequest{IssuerAddress: addr, Name: "key/1", Value: []byte("v"),
			DocHash: hash, CapID: hash, CapabilitySig: sig}).Validate()
		if err == nil || !strings.Contains(err.Error(), "in [1, n-1]") {
			t.Errorf("%s: %v", name, err)
		}
	}

	// The same validation runs on CreateDIDRequest and SetDocumentHashRequest.
	for name, err := range map[string]error{
		"CreateDID V=0": (&CreateDIDRequest{IssuerAddress: addr, DocHash: hash, CapID: hash,
			IssuerSig: &issuer.Signature{V: big.NewInt(0), R: big.NewInt(1), S: big.NewInt(1)}}).Validate(),
		"SetDocumentHash V=0": (&SetDocumentHashRequest{DIDAddress: addr, DocHash: hash, CapID: hash,
			IssuerSig: &issuer.Signature{V: big.NewInt(0), R: big.NewInt(1), S: big.NewInt(1)}}).Validate(),
	} {
		if err == nil || err.Error() != "issuer signature V must be 27 or 28, got 0" {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Valid signatures pass.
	for _, v := range []int64{27, 28} {
		sig := good()
		sig.V = big.NewInt(v)
		err := (&SetAttributeRequest{IssuerAddress: addr, Name: "key/1", Value: []byte("v"),
			DocHash: hash, CapID: hash, CapabilitySig: sig}).Validate()
		if err != nil {
			t.Errorf("V=%d valid but refused: %v", v, err)
		}
	}
}

// The docHash and capID checks refuse non-hex themselves. hexToBytes32 refuses
// it a step later anyway, so only this test sees the request-level check go.
func TestRequestsRefuseAHashThatIsNotHex(t *testing.T) {
	notHex := "0x" + strings.Repeat("g", 64)
	hash := "0x" + strings.Repeat("a", 64)
	addr := "0x00000000000000000000000000000000000000a1"
	sig := &issuer.Signature{V: big.NewInt(27), R: big.NewInt(1), S: big.NewInt(1)}

	for name, err := range map[string]error{
		"by issuer, docHash": (&SetAttributeByIssuerRequest{DIDAddress: addr, Name: "key/1", Value: []byte("v"), DocHash: notHex}).Validate(),
		"by DID, docHash": (&SetAttributeRequest{IssuerAddress: addr, Name: "key/1", Value: []byte("v"),
			DocHash: notHex, CapID: hash, CapabilitySig: sig}).Validate(),
		"by DID, capID": (&SetAttributeRequest{IssuerAddress: addr, Name: "key/1", Value: []byte("v"),
			DocHash: hash, CapID: notHex, CapabilitySig: sig}).Validate(),
	} {
		if err == nil || !strings.Contains(err.Error(), "not hex") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// review-636 S5: the contract recovers with OpenZeppelin's ECDSA.recover, which
// reverts on s > n/2. A capability or issuer signature carrying one is refused
// before a transaction spends its nonce on it, on every request that carries
// one. n/2 itself is the largest s accepted.
func TestRequestsRefuseAHighSSignature(t *testing.T) {
	hash := "0x" + strings.Repeat("a", 64)
	addr := "0x00000000000000000000000000000000000000a1"

	n, _ := new(big.Int).SetString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
	half := new(big.Int).Rsh(n, 1)
	high := new(big.Int).Add(half, big.NewInt(1))

	sig := func(s *big.Int) *issuer.Signature {
		return &issuer.Signature{V: big.NewInt(27), R: big.NewInt(1), S: s}
	}

	for name, validate := range map[string]func(*issuer.Signature) error{
		"SetAttribute": func(s *issuer.Signature) error {
			return (&SetAttributeRequest{IssuerAddress: addr, Name: "key/1", Value: []byte("v"),
				DocHash: hash, CapID: hash, CapabilitySig: s}).Validate()
		},
		"CreateDID": func(s *issuer.Signature) error {
			return (&CreateDIDRequest{IssuerAddress: addr, DocHash: hash, CapID: hash, IssuerSig: s}).Validate()
		},
		"SetDocumentHash": func(s *issuer.Signature) error {
			return (&SetDocumentHashRequest{DIDAddress: addr, DocHash: hash, CapID: hash, IssuerSig: s}).Validate()
		},
	} {
		if err := validate(sig(high)); err == nil || !strings.Contains(err.Error(), "high-S") {
			t.Errorf("%s: s = n/2 + 1: %v", name, err)
		}

		if err := validate(sig(half)); err != nil {
			t.Errorf("%s: s = n/2 refused: %v", name, err)
		}
	}
}

// The contract's enum has four values: createDID with another one reverts.
func TestCreateDIDTxRefusesAnUnknownType(t *testing.T) {
	c, txSigner := newContract(t, &Config{ContractAddress: "0x00000000000000000000000000000000000000a1", ChainID: 1})

	for didType := range did.DIDType(6) {
		_, err := c.CreateDIDTx(context.Background(), createRequest(didType), txSigner)
		if known := didType <= did.DIDTypeActivity; known && err != nil || !known && (err == nil || !strings.Contains(err.Error(), "unknown DID type")) {
			t.Errorf("type %d: %v", didType, err)
		}
	}
}

func TestANilConfigIsAnError(t *testing.T) {
	if _, err := NewContract(nil); err == nil || err.Error() != "config is required" {
		t.Errorf("NewContract(nil): %v", err)
	}
}

// A client neither writes to the caller's Config nor reads it again.
func TestAContractOwnsItsConfig(t *testing.T) {
	empty := &Config{ContractAddress: "0x00000000000000000000000000000000000000a1", ChainID: 1}
	a, _ := newContract(t, empty)
	b, _ := newContract(t, empty)

	if empty.GasLimit != 0 || empty.GasPrice != nil {
		t.Errorf("NewContract wrote gas limit %d and price %v to the caller's Config", empty.GasLimit, empty.GasPrice)
	}
	if a.cfg.GasPrice == b.cfg.GasPrice {
		t.Error("two clients share one gas price")
	}

	priced := &Config{ContractAddress: empty.ContractAddress, ChainID: 1, GasPrice: big.NewInt(3), GasLimit: 50}
	c, txSigner := newContract(t, priced)
	priced.GasPrice.SetInt64(9)
	priced.GasLimit, priced.ChainID = 60, 2

	res, err := c.CreateDIDTx(context.Background(), createRequest(did.DIDTypeItem), txSigner)
	if err != nil {
		t.Fatal(err)
	}

	tx := new(types.Transaction)
	if err := tx.UnmarshalBinary(common.FromHex(res.TxHex)); err != nil {
		t.Fatal(err)
	}
	if tx.GasPrice().Int64() != 3 || tx.Gas() != 50 || tx.ChainId().Int64() != 1 {
		t.Errorf("price %s limit %d chain %s, want the 3, 50 and 1 the client was made with", tx.GasPrice(), tx.Gas(), tx.ChainId())
	}
}

func createRequest(didType did.DIDType) *CreateDIDRequest {
	hash := "0x" + strings.Repeat("a", 64)

	return &CreateDIDRequest{IssuerAddress: "0x00000000000000000000000000000000000000a1", DocHash: hash, CapID: hash, DIDType: didType,
		IssuerSig: &issuer.Signature{V: big.NewInt(27), R: big.NewInt(1), S: big.NewInt(1)}}
}

func newContract(t *testing.T, cfg *Config) (*Contract, signer.SignerProvider) {
	t.Helper()

	c, err := NewContract(cfg)
	if err != nil {
		t.Fatal(err)
	}

	s, err := signer.NewDefaultProvider(strings.Repeat("22", 32))
	if err != nil {
		t.Fatal(err)
	}

	return c, s
}
