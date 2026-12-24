package signeraddr

import (
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pilacorp/go-credential-sdk/didv2/signer"
)

const (
	zero  = "0x0000000000000000000000000000000000000000"
	addr  = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	other = "0x1563915e194d8cfba1943570603f7606a3115508"
)

type named struct {
	signer.SignerProvider
	addr string
}

func (n named) GetAddress() string { return n.addr }

func TestAddressOfASigner(t *testing.T) {
	for _, tt := range []struct {
		name, says  string
		valid, same bool
	}{
		{"the address", addr, true, true},
		{"upper case", "0x" + strings.ToUpper(addr[2:]), true, true},
		{"no 0x", addr[2:], true, true},
		{"another address", other, true, false},
		{"empty", "", false, false},
		{"a DID", "did:nda:" + addr, false, false},
		{"39 digits", addr[:41], false, false},
		{"32 bytes", "0x" + strings.Repeat("0", 24) + addr[2:], false, false},
	} {
		got, err := Of("issuer signer", named{addr: tt.says})
		if (err == nil) != tt.valid || tt.same && got != common.HexToAddress(addr) {
			t.Errorf("%s: Of gives %s, %v", tt.name, got.Hex(), err)
		}
		if err != nil && (!strings.HasPrefix(err.Error(), "issuer signer address ") || !strings.Contains(err.Error(), "GetAddress")) {
			t.Errorf("%s: %v does not say whose address to fix", tt.name, err)
		}

		required := Require("issuer signer", named{addr: tt.says}, addr)
		if (required == nil) != tt.same {
			t.Errorf("%s: Require gives %v", tt.name, required)
		}
		if err != nil && (required == nil || required.Error() != err.Error()) {
			t.Errorf("%s: Require says %v, Of %v", tt.name, required, err)
		}
		if tt.valid && !tt.same && !strings.Contains(required.Error(), "does not sign for") {
			t.Errorf("%s: %v does not name the other address", tt.name, required)
		}
	}

	// HexToAddress makes the zero address of "", which is not its signer.
	err := Require("did signer", named{addr: ""}, zero)
	if err == nil || !strings.Contains(err.Error(), `did signer address "" is not`) {
		t.Errorf("an empty address passes for the zero address: %v", err)
	}
}
