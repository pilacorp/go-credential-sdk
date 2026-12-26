package subdid

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/didv2/did"
	"github.com/pilacorp/go-credential-sdk/didv2/signer"
)

func TestGenerateSubDID_Vectors(t *testing.T) {
	tests := []struct {
		name, subID, document, signature string
		metadata                         map[string]any
	}{
		{"Sub-DID document", subIDS1, createSubDIDJSON, createSignature, nil},
		{"subId, type and rootConsent set by GenerateSubDID", subIDS1, createSubDIDJSON, createSignature,
			map[string]any{"subId": "NV-00123", "type": "item", "rootConsent": "0x00"}},
	}
	for _, tt := range tests {
		res, err := GenerateSubDID(rootR1, tt.subID, row1PublicKeyHex, did.DIDTypePeople, tt.metadata,
			provider(t, rootR1PrivateKeyHex), provider(t, row1PrivateKeyHex))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}

		stored, err := json.Marshal(res.Document)
		if err != nil {
			t.Fatal(err)
		}
		if string(stored) != tt.document {
			t.Errorf("%s: document = %s, want the vector", tt.name, stored)
		}
		if res.Signature != tt.signature || res.DID != row1SubDID || res.Type != "people" {
			t.Errorf("%s: got DID %s, type %s, signature %s", tt.name, res.DID, res.Type, res.Signature)
		}
	}
}

func TestGenerateSubDID_Refuses(t *testing.T) {
	if _, err := GenerateSubDID(rootR1, subIDS1, row1PublicKeyHex, did.DIDTypePeople, nil,
		provider(t, row1PrivateKeyHex), provider(t, row1PrivateKeyHex)); err == nil {
		t.Error("a root signer without the root's primary key was accepted")
	}
	if _, err := GenerateSubDID(rootR1, subIDS1, row1PublicKeyHex, did.DIDTypePeople, nil,
		provider(t, rootR1PrivateKeyHex), provider(t, rootR1PrivateKeyHex)); err == nil {
		t.Error("a Sub-DID signer without the Sub-DID key was accepted")
	}
	if _, err := GenerateSubDID(rootR1, subIDS1, row1PublicKeyHex, did.DIDTypePeople, nil,
		(*signer.DefaultProvider)(nil), provider(t, row1PrivateKeyHex)); err == nil {
		t.Error("a root signer that a failed constructor returned was accepted")
	}
	if _, err := GenerateSubDID(rootR1, "", row1PublicKeyHex, did.DIDTypePeople, nil,
		provider(t, rootR1PrivateKeyHex), provider(t, row1PrivateKeyHex)); err == nil {
		t.Error("an empty subID was accepted")
	}
	if _, err := GenerateSubDID(rootR1, subIDS1, row1PublicKeyHex, did.DIDType(4), nil,
		provider(t, rootR1PrivateKeyHex), provider(t, row1PrivateKeyHex)); err == nil || !strings.HasPrefix(err.Error(), "subdid: unknown DID type 4") {
		t.Errorf("type 4: %v", err)
	}
}

type countedSigner struct {
	signer.SignerProvider
	calls int
}

func (s *countedSigner) Sign(payload []byte) ([]byte, error) {
	s.calls++

	return s.SignerProvider.Sign(payload)
}

// The root key signs only for a document that stands.
func TestGenerateSubDID_TheRootSignsLast(t *testing.T) {
	noController := did.NewSpec(did.VerificationMethod{Id: row1SubDID + "#key-2", Type: secp256k1VMType, PublicKeyHex: row1PublicKeyHex})

	for name, tt := range map[string]struct {
		metadata map[string]any
		options  []SubDIDOption
	}{
		"method without controller": {nil, []SubDIDOption{WithSubDIDVerificationMethods(noController)}},
		"negative zero in metadata": {map[string]any{"x": math.Copysign(0, -1)}, nil},
	} {
		root := &countedSigner{SignerProvider: provider(t, rootR1PrivateKeyHex)}

		_, err := GenerateSubDID(rootR1, subIDS1, row1PublicKeyHex, did.DIDTypePeople, tt.metadata, root, provider(t, row1PrivateKeyHex), tt.options...)
		if err == nil || root.calls != 0 {
			t.Errorf("%s: error %v, the root signed %d times", name, err, root.calls)
		}
	}
}

// The rootConsent of the caller's metadata is dropped before the document is
// hashed, so one that cannot be hashed is replaced like any other.
func TestGenerateSubDID_DropsTheCallersRootConsent(t *testing.T) {
	res, err := GenerateSubDID(rootR1, subIDS1, row1PublicKeyHex, did.DIDTypePeople, map[string]any{"rootConsent": math.Copysign(0, -1)},
		provider(t, rootR1PrivateKeyHex), provider(t, row1PrivateKeyHex))
	if err != nil {
		t.Fatal(err)
	}

	stored, err := json.Marshal(res.Document)
	if err != nil || string(stored) != createSubDIDJSON || res.Signature != createSignature {
		t.Errorf("document %s, signature %s, %v; want the vector", stored, res.Signature, err)
	}
}

func ExampleGenerateSubDID() {
	rootDID := "did:nda:0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	rootPrivateKeyHex := "1111111111111111111111111111111111111111111111111111111111111111"
	subID := "0b8e6f3c-5a1d-4c27-9f40-3e2a7d91c6b5"

	rootSigner, err := signer.NewDefaultProvider(rootPrivateKeyHex)
	if err != nil {
		panic(err)
	}

	subKey, err := DeriveSubDIDKey(rootPrivateKeyHex, subID)
	if err != nil {
		panic(err)
	}
	subSigner, err := signer.NewDefaultProvider(subKey.GetPrivateKeyHex())
	if err != nil {
		panic(err)
	}

	res, err := GenerateSubDID(rootDID, subID, subKey.GetPublicKeyHex(), did.DIDTypePeople, nil, rootSigner, subSigner)
	if err != nil {
		panic(err)
	}

	body, err := json.Marshal(map[string]any{"document": res.Document, "type": res.Type, "signature": res.Signature})
	if err != nil {
		panic(err)
	}

	fmt.Println(res.DID)
	fmt.Println(len(body) > 0)
	// Output:
	// did:nda:0x86b2efd244acb31eb238a65ca05476ab42558071
	// true
}

// highSProvider returns n-s with the recovery id flipped, as an HSM or cloud
// KMS signer may: the same signature for the same key.
type highSProvider struct{ signer.SignerProvider }

func (h highSProvider) Sign(payload []byte) ([]byte, error) {
	sig, err := h.SignerProvider.Sign(payload)
	if err != nil {
		return nil, err
	}

	s := new(big.Int).SetBytes(sig[32:64])
	s.Sub(crypto.S256().Params().N, s).FillBytes(sig[32:64])
	sig[64] ^= 1

	return sig, nil
}

// Review of #230 (F4): GenerateSubDID with signers that return a high s gives
// the same document and signature as the vector: the package folds its own
// signers' output, while the verifiers still refuse a high s they are given.
func TestGenerateSubDIDFoldsAHighSSigner(t *testing.T) {
	res, err := GenerateSubDID(rootR1, subIDS1, row1PublicKeyHex, did.DIDTypePeople, nil,
		highSProvider{provider(t, rootR1PrivateKeyHex)}, highSProvider{provider(t, row1PrivateKeyHex)})
	if err != nil {
		t.Fatalf("GenerateSubDID: %v", err)
	}

	stored, err := json.Marshal(res.Document)
	if err != nil {
		t.Fatal(err)
	}

	if string(stored) != createSubDIDJSON || res.Signature != createSignature {
		t.Errorf("document %s signature %s, want the vectors", stored, res.Signature)
	}
}
