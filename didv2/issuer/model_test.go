package issuer

import (
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/didv2/did"
	"github.com/pilacorp/go-credential-sdk/didv2/signer"
)

// Both capability payloads hold their id to validateCapID. The packer refuses
// non-hex later anyway, so only this test sees the check itself go.
func TestCapabilityPayloadsRefuseACapIDThatIsNotHex(t *testing.T) {
	addr := "0x00000000000000000000000000000000000000a1"
	notHex := "0x" + strings.Repeat("g", 64)

	update := (&UpdateCapabilityPayload{ContractAddress: addr, IssuerAddress: addr, DidAddress: addr, CapID: notHex}).Validate()
	create := (&IssueDIDPayload{ContractAddress: addr, IssuerAddress: addr, DidAddress: addr, CapID: notHex}).Validate()

	for name, err := range map[string]error{"update": update, "create": create} {
		if err == nil || !strings.Contains(err.Error(), "not hex") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func testSigner(t *testing.T) signer.SignerProvider {
	t.Helper()

	kp, err := did.GenerateECDSAKeyPair()
	if err != nil {
		t.Fatalf("key: %v", err)
	}

	s, err := signer.NewDefaultProvider(kp.GetPrivateKeyHex())
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	return s
}

// The issuer address comparison is an address comparison, not a string
// comparison: "0xAb…" and "0xab…" and "Ab…" are the same address.
func TestUpdateCapabilityAcceptsAddressWithDifferentPrefix(t *testing.T) {
	s := testSigner(t)
	addr := s.GetAddress() // "0xABcD..."

	capID := "0x" + strings.Repeat("11", 32)
	contract := "0x" + strings.Repeat("00", 19) + "01"

	// Same address without the 0x prefix.
	bare := strings.TrimPrefix(addr, "0x")
	_, err := GenerateUpdateCapabilitySignature(&UpdateCapabilityPayload{
		ContractAddress: contract,
		IssuerAddress:   bare,
		DidAddress:      addr,
		CapID:           capID,
	}, s)
	if err != nil {
		t.Errorf("address without 0x prefix was refused: %v", err)
	}

	// Same address in all-lowercase.
	lower := strings.ToLower(addr)
	_, err = GenerateUpdateCapabilitySignature(&UpdateCapabilityPayload{
		ContractAddress: contract,
		IssuerAddress:   lower,
		DidAddress:      addr,
		CapID:           capID,
	}, s)
	if err != nil {
		t.Errorf("address in lowercase was refused: %v", err)
	}
}
