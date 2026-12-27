package did_test

import (
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/did"
	"github.com/pilacorp/go-credential-sdk/did/blockchain"
)

// A call that cannot be carried out answers with an error, not a panic.
func TestCallThatCannotBeCarriedOut(t *testing.T) {
	const key = "0101010101010101010101010101010101010101010101010101010101010101"
	// Nothing listens here: each call is refused before it dials.
	registry, err := blockchain.NewEthereumDIDRegistry("http://127.0.0.1:1", "0x0000000000000000000000000000000000018888", 1)
	if err != nil {
		t.Fatal(err)
	}
	for name, g := range map[string]struct {
		*did.DIDGenerator
		want string
	}{
		"nil option":    {did.NewDIDGenerator(nil), "a nil Option"},
		"nil generator": {nil, "generator is nil"},
	} {
		if _, err := g.GenerateDID(t.Context(), did.CreateDID{}); err == nil || !strings.Contains(err.Error(), g.want) {
			t.Errorf("%s: GenerateDID = %v, want %q", name, err, g.want)
		}
		if _, err := g.ReGenerateDIDTX(t.Context(), key, nil); err == nil || !strings.Contains(err.Error(), g.want) {
			t.Errorf("%s: ReGenerateDIDTX = %v, want %q", name, err, g.want)
		}
	}
	for name, tt := range map[string]struct {
		registry *blockchain.EthereumDIDRegistry
		key      string
		want     string
	}{
		"nil registry":  {nil, key, "not initialized"},
		"zero registry": {&blockchain.EthereumDIDRegistry{}, key, "not initialized"},
		"bad key":       {registry, "zz", "invalid"},
	} {
		if _, err := tt.registry.GenerateSetAttributeTx(t.Context(), tt.key, "0x01", "{}"); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: GenerateSetAttributeTx = %v, want %q", name, err, tt.want)
		}
		if _, err := tt.registry.ReGenerateSetAttributeTx(t.Context(), tt.key, "{}"); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: ReGenerateSetAttributeTx = %v, want %q", name, err, tt.want)
		}
	}
}
