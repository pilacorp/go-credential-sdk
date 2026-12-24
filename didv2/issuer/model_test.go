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

func TestANilIssuePayloadIsAnError(t *testing.T) {
	if _, err := GenerateIssueDIDSignature(nil, testSigner(t)); err == nil || !strings.Contains(err.Error(), "issue DID payload is required") {
		t.Errorf("nil payload: %v", err)
	}
}

// One long address is cut and escaped in the error of both payloads.
func TestCapabilityPayloadErrorsBoundTheAddress(t *testing.T) {
	const addr = "0x00000000000000000000000000000000000000a1"

	long := strings.Repeat("a\n", 1<<19)
	capID := "0x" + strings.Repeat("0", 64)

	for i, a := range [][3]string{{long, addr, addr}, {addr, long, addr}, {addr, addr, long}} {
		for name, err := range map[string]error{
			"update": (&UpdateCapabilityPayload{ContractAddress: a[0], IssuerAddress: a[1], DidAddress: a[2], CapID: capID}).Validate(),
			"create": (&IssueDIDPayload{ContractAddress: a[0], IssuerAddress: a[1], DidAddress: a[2], CapID: capID}).Validate(),
		} {
			if err == nil {
				t.Errorf("%s, address %d: accepted", name, i)
			} else if text := err.Error(); len(text) >= 1024 || strings.Contains(text, "\n") {
				t.Errorf("%s, address %d: an error of %d bytes: %.200q", name, i, len(text), text)
			}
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

// Both capabilities are signed by the issuer they name.
func TestIssueSignatureRefusesASignerForAnotherIssuer(t *testing.T) {
	s, other := testSigner(t), testSigner(t)
	payload := func(issuerAddr string, didType did.DIDType) *IssueDIDPayload {
		return &IssueDIDPayload{ContractAddress: other.GetAddress(), IssuerAddress: issuerAddr, DidAddress: other.GetAddress(),
			DidType: didType, CapID: "0x" + strings.Repeat("0", 64)}
	}

	if _, err := GenerateIssueDIDSignature(payload(other.GetAddress(), did.DIDTypeItem), s); err == nil ||
		!strings.Contains(err.Error(), s.GetAddress()) || !strings.Contains(err.Error(), other.GetAddress()) {
		t.Errorf("a signer for another issuer: %v", err)
	}
	if _, err := GenerateIssueDIDSignature(payload(strings.ToUpper(s.GetAddress()[2:]), did.DIDTypeItem), s); err != nil {
		t.Errorf("the issuer's address without 0x, in upper case: %v", err)
	}
	if _, err := BuildIssueDIDPayload(payload(s.GetAddress(), did.DIDType(4))); err == nil || !strings.Contains(err.Error(), "unknown DID type 4") {
		t.Errorf("type 4: %v", err)
	}
}
