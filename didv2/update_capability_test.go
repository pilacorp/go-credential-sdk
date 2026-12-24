package didv2

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"

	"github.com/pilacorp/go-credential-sdk/didv2/did"
	"github.com/pilacorp/go-credential-sdk/didv2/didcontract"
	"github.com/pilacorp/go-credential-sdk/didv2/issuer"
	"github.com/pilacorp/go-credential-sdk/didv2/signer"
)

const testCapID = "0x1111111111111111111111111111111111111111111111111111111111111111"

func newSigner(t *testing.T) signer.SignerProvider {
	t.Helper()

	kp, err := did.GenerateECDSAKeyPair()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	s, err := signer.NewDefaultProvider(kp.GetPrivateKeyHex())
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	return s
}

// capUpdateHash is DIdRegistry._requireValidCapUpdate's hash, built byte by byte
// from the contract source rather than through the SDK's packer:
//
//	keccak256(abi.encodePacked(bytes1(0x19), bytes1(0x00), address(this),
//	    "CAP_UPDATE", signer, did, _signerEpoch[signer] /* uint64 */, capId))
func capUpdateHash(registry, signerAddr, didAddr string, epoch uint64, capID string) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x19, 0x00})
	buf.Write(common.HexToAddress(registry).Bytes())
	buf.WriteString("CAP_UPDATE")
	buf.Write(common.HexToAddress(signerAddr).Bytes())
	buf.Write(common.HexToAddress(didAddr).Bytes())

	var e [8]byte
	binary.BigEndian.PutUint64(e[:], epoch)
	buf.Write(e[:])

	id, _ := hex.DecodeString(strings.TrimPrefix(capID, "0x"))
	buf.Write(id)

	return crypto.Keccak256(buf.Bytes())
}

// recoverSigner is what ECDSA.recover gives the contract for (v, r, s).
func recoverSigner(t *testing.T, hash []byte, sig *issuer.Signature) common.Address {
	t.Helper()

	raw := make([]byte, 65)
	sig.R.FillBytes(raw[:32])
	sig.S.FillBytes(raw[32:64])
	raw[64] = byte(sig.V.Uint64() - 27)

	pub, err := crypto.SigToPub(hash, raw)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}

	return crypto.PubkeyToAddress(*pub)
}

// authen-service#636 S3: the capability recovers to the issuer over the hash the
// contract computes, at a non-zero epoch so the uint64 packing is exercised.
// The creation signature over the same inputs does not, which is why the
// update needs its own: the contract would revert InvalidCapabilitySignature.
func TestUpdateCapabilityRecoversToTheIssuerOverTheContractsHash(t *testing.T) {
	issuerSigner := newSigner(t)
	didSigner := newSigner(t)

	g, err := NewDIDGenerator(WithIssuerSignerProvider(issuerSigner))
	if err != nil {
		t.Fatalf("new generator: %v", err)
	}

	capability, err := g.GenerateUpdateCapability(context.Background(), didSigner.GetAddress(),
		WithCapID(testCapID), WithEpoch(7))
	if err != nil {
		t.Fatalf("GenerateUpdateCapability: %v", err)
	}

	hash := capUpdateHash(DefaultDIDSMCAddress, issuerSigner.GetAddress(), didSigner.GetAddress(), 7, testCapID)

	if got := recoverSigner(t, hash, capability.Signature); got != common.HexToAddress(issuerSigner.GetAddress()) {
		t.Fatalf("capability recovers to %s, want the issuer %s", got.Hex(), issuerSigner.GetAddress())
	}

	if capability.CapID != testCapID || !strings.EqualFold(capability.IssuerAddress, issuerSigner.GetAddress()) {
		t.Fatalf("capability carries cap %s issuer %s", capability.CapID, capability.IssuerAddress)
	}

	creation, err := g.GenerateIssuerSignature(context.Background(), did.DIDTypePeople,
		didSigner.GetAddress(), issuerSigner.GetAddress(), WithCapID(testCapID), WithEpoch(7))
	if err != nil {
		t.Fatalf("GenerateIssuerSignature: %v", err)
	}

	if got := recoverSigner(t, hash, creation); got == common.HexToAddress(issuerSigner.GetAddress()) {
		t.Fatal("a CAP_CREATE signature recovers to the issuer over the CAP_UPDATE hash")
	}
}

// UpdateCapability serializes v, r, s as 0x hex, not as JSON numbers (which a
// JavaScript client would round). The round trip through JSON must preserve the
// exact signature values.
func TestUpdateCapabilityJSONRoundTrip(t *testing.T) {
	issuerSigner := newSigner(t)
	didSigner := newSigner(t)

	g, err := NewDIDGenerator(WithIssuerSignerProvider(issuerSigner))
	if err != nil {
		t.Fatalf("new generator: %v", err)
	}

	capability, err := g.GenerateUpdateCapability(context.Background(), didSigner.GetAddress(), WithCapID(testCapID), WithEpoch(5))
	if err != nil {
		t.Fatalf("GenerateUpdateCapability: %v", err)
	}

	data, err := json.Marshal(capability)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	// V, R, S must be 0x hex strings.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("unmarshal raw: %v", err)
	}
	for _, field := range []string{"v", "r", "s"} {
		s := string(raw[field])
		if len(s) < 4 || s[0] != '"' || s[1] != '0' || s[2] != 'x' {
			t.Errorf("%s is not a 0x hex string: %s", field, s)
		}
	}

	var back UpdateCapability
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if back.IssuerAddress != capability.IssuerAddress || back.DIDAddress != capability.DIDAddress || back.CapID != capability.CapID ||
		back.Registry != capability.Registry || back.Epoch != capability.Epoch {
		t.Errorf("fields differ: %+v vs %+v", back, capability)
	}
	if capability.Epoch != 5 || !strings.EqualFold(capability.Registry, DefaultDIDSMCAddress) {
		t.Errorf("capability records registry %s epoch %d, want %s and 5", capability.Registry, capability.Epoch, DefaultDIDSMCAddress)
	}
	if back.Signature.V.Cmp(capability.Signature.V) != 0 ||
		back.Signature.R.Cmp(capability.Signature.R) != 0 ||
		back.Signature.S.Cmp(capability.Signature.S) != 0 {
		t.Errorf("signature differs:\n  V: %s vs %s\n  R: %s vs %s\n  S: %s vs %s",
			back.Signature.V, capability.Signature.V,
			back.Signature.R, capability.Signature.R,
			back.Signature.S, capability.Signature.S)
	}
}

// A JavaScript client that sends r or s as 32 bytes writes "0x00ab…" when the
// leading byte is zero. hexutil.Big refuses that; signatureWord must accept it.
func TestUpdateCapabilityJSONLeadingZeros(t *testing.T) {
	// r with a leading zero byte: "0x00" + 62 hex digits.
	r := "0x00" + strings.Repeat("ab", 31)
	in := `{"issuer_address":"0x0000000000000000000000000000000000000001",` +
		`"did_address":"0x0000000000000000000000000000000000000002",` +
		`"cap_id":"` + testCapID + `",` +
		`"v":"0x1b",` +
		`"r":"` + r + `",` +
		`"s":"0x1"}`

	var cap UpdateCapability
	if err := json.Unmarshal([]byte(in), &cap); err != nil {
		t.Fatalf("unmarshal with leading zero r: %v", err)
	}

	// The value round-trips: marshal writes the shortest form, unmarshal reads it.
	data, err := json.Marshal(cap)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back UpdateCapability
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("unmarshal back: %v", err)
	}
	if cap.Signature.R.Cmp(back.Signature.R) != 0 {
		t.Errorf("R mismatch: %s vs %s", cap.Signature.R, back.Signature.R)
	}
}

// signatureWord refuses values that are empty, have no 0x prefix, exceed 32
// bytes, or contain non-hex digits.
func TestUpdateCapabilityJSONRefusals(t *testing.T) {
	for name, json := range map[string]string{
		"empty":     `{"v":"","r":"0x1b","s":"0x1"}`,
		"no prefix": `{"v":"1b","r":"0x1b","s":"0x1"}`,
		"too long":  `{"v":"0x1b","r":"0x` + strings.Repeat("ab", 33) + `","s":"0x1"}`,
		"non-hex":   `{"v":"0x1b","r":"0xgg","s":"0x1"}`,
	} {
		var cap UpdateCapability
		if err := (&cap).UnmarshalJSON([]byte(json)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

// A signer for one address cannot sign a capability naming another as issuer:
// the payload would claim an authority whose key did not sign it.
// A capability id the contract cannot read as bytes32 would be signed and then
// fail on chain; it is refused before signing.
func TestUpdateCapabilityRefusesACapIDThatIsNotHex(t *testing.T) {
	issuerSigner := newSigner(t)

	_, err := issuer.GenerateUpdateCapabilitySignature(&issuer.UpdateCapabilityPayload{
		ContractAddress: DefaultDIDSMCAddress,
		IssuerAddress:   issuerSigner.GetAddress(),
		DidAddress:      newSigner(t).GetAddress(),
		CapID:           "0x" + strings.Repeat("z", 64),
	}, issuerSigner)
	if err == nil {
		t.Fatal("signed a capability whose id is not hex")
	}

	// The creation capability is held to the same rule.
	_, err = issuer.GenerateIssueDIDSignature(&issuer.IssueDIDPayload{
		ContractAddress: DefaultDIDSMCAddress,
		IssuerAddress:   issuerSigner.GetAddress(),
		DidAddress:      newSigner(t).GetAddress(),
		CapID:           "0x" + strings.Repeat("z", 64),
	}, issuerSigner)
	if err == nil {
		t.Fatal("signed a creation capability whose id is not hex")
	}
}

func TestUpdateCapabilitySignatureRefusesASignerForAnotherIssuer(t *testing.T) {
	_, err := issuer.GenerateUpdateCapabilitySignature(&issuer.UpdateCapabilityPayload{
		ContractAddress: DefaultDIDSMCAddress,
		IssuerAddress:   newSigner(t).GetAddress(),
		DidAddress:      newSigner(t).GetAddress(),
		CapID:           testCapID,
	}, newSigner(t))
	if err == nil {
		t.Fatal("signed a capability for an issuer the signer is not")
	}
}

// decodeCall reads a raw tx the way did-registrar does: sender, chain id, nonce,
// method and arguments.
func decodeCall(t *testing.T, txHex string) (common.Address, *types.Transaction, string, []any) {
	t.Helper()

	raw, err := hex.DecodeString(strings.TrimPrefix(txHex, "0x"))
	if err != nil {
		t.Fatalf("hex: %v", err)
	}

	var tx types.Transaction
	if err := rlp.DecodeBytes(raw, &tx); err != nil {
		t.Fatalf("rlp: %v", err)
	}

	sender, err := types.Sender(types.NewEIP155Signer(tx.ChainId()), &tx)
	if err != nil {
		t.Fatalf("sender: %v", err)
	}

	contractABI := registryABI(t)

	method, err := contractABI.MethodById(tx.Data()[:4])
	if err != nil {
		t.Fatalf("method: %v", err)
	}

	args, err := method.Inputs.Unpack(tx.Data()[4:])
	if err != nil {
		t.Fatalf("unpack: %v", err)
	}

	return sender, &tx, method.Name, args
}

// registryABI reads the contract ABI from the artifact the SDK embeds, the way
// did-registrar reads its own copy, without going through the SDK's loader.
func registryABI(t *testing.T) abi.ABI {
	t.Helper()

	raw, err := os.ReadFile("didcontract/did_registry_smc_abi.json")
	if err != nil {
		t.Fatalf("read abi: %v", err)
	}

	var artifact struct {
		ABI json.RawMessage `json:"abi"`
	}
	if err := json.Unmarshal(raw, &artifact); err != nil {
		t.Fatalf("artifact: %v", err)
	}

	parsed, err := abi.JSON(bytes.NewReader(artifact.ABI))
	if err != nil {
		t.Fatalf("abi: %v", err)
	}

	return parsed
}

func bytes32(s string) [32]byte {
	var b [32]byte
	copy(b[:], s)

	return b
}

const testDocHash = "0x2222222222222222222222222222222222222222222222222222222222222222"

// S2: the DID sends setAttribute carrying the capability as signed, with the
// issuer as the contract's signer argument.
func TestSetAttributeTransactionCarriesTheCapability(t *testing.T) {
	issuerSigner := newSigner(t)
	didSigner := newSigner(t)

	g, err := NewDIDGenerator(WithIssuerSignerProvider(issuerSigner), WithDIDChainID(704))
	if err != nil {
		t.Fatalf("new generator: %v", err)
	}

	capability, err := g.GenerateUpdateCapability(context.Background(), didSigner.GetAddress(), WithCapID(testCapID))
	if err != nil {
		t.Fatalf("GenerateUpdateCapability: %v", err)
	}

	value := []byte(`{"k":"0x02aa","p":["auth"]}`)

	tx, err := g.GenerateSetAttributeTransaction(context.Background(), testDocHash, "key/2", value, capability,
		WithDIDSignerProvider(didSigner), WithNonce(7))
	if err != nil {
		t.Fatalf("GenerateSetAttributeTransaction: %v", err)
	}

	sender, raw, method, args := decodeCall(t, tx.TxHex)

	if sender != common.HexToAddress(didSigner.GetAddress()) {
		t.Errorf("sender %s, want the DID %s", sender.Hex(), didSigner.GetAddress())
	}
	if raw.ChainId().Cmp(big.NewInt(704)) != 0 || raw.Nonce() != 7 {
		t.Errorf("chain %s nonce %d, want 704 and 7", raw.ChainId(), raw.Nonce())
	}
	if method != "setAttribute" {
		t.Fatalf("method %s", method)
	}
	if args[0].(common.Address) != common.HexToAddress(issuerSigner.GetAddress()) {
		t.Errorf("signer argument %s, want the issuer", args[0].(common.Address).Hex())
	}
	if args[1].([32]byte) != bytes32("key/2") || !bytes.Equal(args[2].([]byte), value) {
		t.Errorf("attribute %q %q", args[1], args[2])
	}
	if common.Hash(args[3].([32]byte)).Hex() != testDocHash || common.Hash(args[4].([32]byte)).Hex() != testCapID {
		t.Errorf("docHash %x capId %x", args[3], args[4])
	}
	r, sv := args[6].([32]byte), args[7].([32]byte)
	if uint64(args[5].(uint8)) != capability.Signature.V.Uint64() ||
		new(big.Int).SetBytes(r[:]).Cmp(capability.Signature.R) != 0 ||
		new(big.Int).SetBytes(sv[:]).Cmp(capability.Signature.S) != 0 {
		t.Error("v, r, s do not match the capability")
	}
}

// A "vm" bundle keeps every revoked method, so each rotation adds about
// 175 bytes. Past roughly 6-7 KB the flat 200000 gas is not enough.
// attributeGasLimit sizes it from the value: DefaultGasLimit + 40 * len(value).
//
// At DefaultGasLimit=200000 and perValueByteGas=40:
//   - 0 bytes: 200000 (unchanged)
//   - 7000 bytes (~40 rotations): 200000 + 280000 = 480000
//   - without the fix, 200000 is exhausted after about 5000 bytes of calldata
//     overhead above base cost, roughly 35 rotations
//
// setAttributeByIssuer carries the same sizing.
func TestSetAttributeTransactionGasLimitGrowsWithValue(t *testing.T) {
	issuerSigner := newSigner(t)
	didSigner := newSigner(t)

	g, err := NewDIDGenerator(WithIssuerSignerProvider(issuerSigner), WithDIDChainID(704))
	if err != nil {
		t.Fatalf("new generator: %v", err)
	}

	capability, err := g.GenerateUpdateCapability(context.Background(), didSigner.GetAddress(), WithCapID(testCapID))
	if err != nil {
		t.Fatalf("GenerateUpdateCapability: %v", err)
	}

	small := []byte(`{"k":"0x02aa","p":["auth"]}`)
	large := make([]byte, 7000)
	for i := range large {
		large[i] = 'x'
	}

	txSmall, err := g.GenerateSetAttributeTransaction(context.Background(), testDocHash, "key/2", small, capability,
		WithDIDSignerProvider(didSigner), WithNonce(1))
	if err != nil {
		t.Fatalf("small: %v", err)
	}
	txLarge, err := g.GenerateSetAttributeTransaction(context.Background(), testDocHash, "key/2", large, capability,
		WithDIDSignerProvider(didSigner), WithNonce(2))
	if err != nil {
		t.Fatalf("large: %v", err)
	}

	_, rawSmall, _, _ := decodeCall(t, txSmall.TxHex)
	_, rawLarge, _, _ := decodeCall(t, txLarge.TxHex)

	// The gas limit must grow with the value: 200000 + 40 * len(value).
	wantSmall := uint64(200000 + 40*len(small))
	wantLarge := uint64(200000 + 40*len(large))

	if rawSmall.Gas() != wantSmall {
		t.Errorf("small gas %d, want %d", rawSmall.Gas(), wantSmall)
	}
	if rawLarge.Gas() != wantLarge {
		t.Errorf("large gas %d, want %d", rawLarge.Gas(), wantLarge)
	}
	if rawLarge.Gas() <= rawSmall.Gas() {
		t.Errorf("large gas %d <= small gas %d", rawLarge.Gas(), rawSmall.Gas())
	}

	// setAttributeByIssuer also sizes the gas from the value.
	txByIssuer, err := g.GenerateSetAttributeByIssuerTransaction(context.Background(), testDocHash,
		didSigner.GetAddress(), "key/2", large, WithNonce(3))
	if err != nil {
		t.Fatalf("by issuer: %v", err)
	}
	_, rawByIssuer, _, _ := decodeCall(t, txByIssuer.TxHex)
	if rawByIssuer.Gas() != wantLarge {
		t.Errorf("by issuer gas %d, want %d", rawByIssuer.Gas(), wantLarge)
	}
}

// The contract takes the DID from the tx sender, so a capability signed for
// another DID would revert after a nonce is spent. It is refused here.
func TestSetAttributeTransactionRefusesACapabilityForAnotherDID(t *testing.T) {
	issuerSigner := newSigner(t)

	g, err := NewDIDGenerator(WithIssuerSignerProvider(issuerSigner))
	if err != nil {
		t.Fatalf("new generator: %v", err)
	}

	capability, err := g.GenerateUpdateCapability(context.Background(), newSigner(t).GetAddress(), WithCapID(testCapID))
	if err != nil {
		t.Fatalf("GenerateUpdateCapability: %v", err)
	}

	_, err = g.GenerateSetAttributeTransaction(context.Background(), testDocHash, "key/2", []byte(`{"k":"0x02aa","p":[]}`),
		capability, WithDIDSignerProvider(newSigner(t)))
	if err == nil {
		t.Fatal("signed setAttribute under a capability for another DID")
	}
}

// S1: the issuer sends setAttributeByIssuer naming the DID.
func TestSetAttributeByIssuerTransactionNamesTheDID(t *testing.T) {
	issuerSigner := newSigner(t)
	didAddr := newSigner(t).GetAddress()

	g, err := NewDIDGenerator(WithIssuerSignerProvider(issuerSigner), WithDIDChainID(704))
	if err != nil {
		t.Fatalf("new generator: %v", err)
	}

	value := []byte(`{"k":"0x02aa","p":["auth"]}`)

	tx, err := g.GenerateSetAttributeByIssuerTransaction(context.Background(), testDocHash, didAddr, "key/2", value, WithNonce(7))
	if err != nil {
		t.Fatalf("GenerateSetAttributeByIssuerTransaction: %v", err)
	}

	sender, raw, method, args := decodeCall(t, tx.TxHex)

	if sender != common.HexToAddress(issuerSigner.GetAddress()) || raw.Nonce() != 7 || raw.ChainId().Int64() != 704 {
		t.Errorf("sender %s nonce %d chain %s", sender.Hex(), raw.Nonce(), raw.ChainId())
	}
	if method != "setAttributeByIssuer" ||
		args[0].(common.Address) != common.HexToAddress(didAddr) ||
		args[1].([32]byte) != bytes32("key/2") ||
		!bytes.Equal(args[2].([]byte), value) ||
		common.Hash(args[3].([32]byte)).Hex() != testDocHash {
		t.Errorf("%s(%v)", method, args)
	}
}

// An attribute name the contract would truncate, or an empty value, is refused
// before signing: either reaches the chain and did-registrar refuses it after.
func TestSetAttributeRequestsRefuseWhatTheRegistrarWould(t *testing.T) {
	g, err := NewDIDGenerator(WithIssuerSignerProvider(newSigner(t)))
	if err != nil {
		t.Fatalf("new generator: %v", err)
	}

	didAddr := newSigner(t).GetAddress()

	for name, tc := range map[string]struct {
		docHash string
		attr    string
		value   []byte
	}{
		"name over 32 bytes": {testDocHash, strings.Repeat("k", 33), []byte("v")},
		"empty name":         {testDocHash, "", []byte("v")},
		"empty value":        {testDocHash, "key/1", nil},
		"docHash not hex":    {"0x" + strings.Repeat("g", 64), "key/1", []byte("v")},
	} {
		if _, err := g.GenerateSetAttributeByIssuerTransaction(context.Background(), tc.docHash, didAddr, tc.attr, tc.value); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}

// WithDIDAddressSMC and WithDIDChainID passed to GenerateUpdateCapability,
// GenerateSetAttributeTransaction and GenerateSetAttributeByIssuerTransaction
// must override the contract address in the capability payload and the
// transaction target and chain id. Before the fix, these three read the shared
// base config instead.
func TestPerCallOverride_AttributeBuilders(t *testing.T) {
	baseContract := "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	baseChain := int64(111)
	overrideContract := "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	overrideChain := int64(999)

	g, issuerSigner := newTestGenerator(t, baseContract, baseChain)
	didSigner := newSigner(t)

	// GenerateUpdateCapability: the capability must be signed over the override
	// contract, so ECDSA.recover against that address returns the issuer.
	capability, err := g.GenerateUpdateCapability(context.Background(), didSigner.GetAddress(),
		WithCapID(testCapID), WithEpoch(0),
		WithDIDAddressSMC(overrideContract),
	)
	if err != nil {
		t.Fatalf("GenerateUpdateCapability: %v", err)
	}

	overrideHash := capUpdateHash(overrideContract, issuerSigner.GetAddress(), didSigner.GetAddress(), 0, testCapID)
	if got := recoverSigner(t, overrideHash, capability.Signature); got != common.HexToAddress(issuerSigner.GetAddress()) {
		t.Fatalf("capability recovers to %s over the override contract, want the issuer %s",
			got.Hex(), issuerSigner.GetAddress())
	}
	baseHash := capUpdateHash(baseContract, issuerSigner.GetAddress(), didSigner.GetAddress(), 0, testCapID)
	if got := recoverSigner(t, baseHash, capability.Signature); got == common.HexToAddress(issuerSigner.GetAddress()) {
		t.Fatal("capability also recovers the issuer over the base contract")
	}

	value := []byte(`{"k":"0x02aa","p":["auth"]}`)

	// GenerateSetAttributeTransaction: tx targets the override contract and chain.
	tx, err := g.GenerateSetAttributeTransaction(context.Background(), testDocHash, "key/2", value, capability,
		WithDIDSignerProvider(didSigner), WithNonce(1),
		WithDIDAddressSMC(overrideContract), WithDIDChainID(overrideChain),
	)
	if err != nil {
		t.Fatalf("GenerateSetAttributeTransaction: %v", err)
	}

	_, rawTx, _, _ := decodeCall(t, tx.TxHex)
	if got := rawTx.To(); got == nil || !strings.EqualFold(got.Hex(), common.HexToAddress(overrideContract).Hex()) {
		t.Errorf("setAttribute To() = %v, want %s", got, overrideContract)
	}
	if got := rawTx.ChainId().Int64(); got != overrideChain {
		t.Errorf("setAttribute ChainId() = %d, want %d", got, overrideChain)
	}

	// GenerateSetAttributeByIssuerTransaction: same check.
	txByIssuer, err := g.GenerateSetAttributeByIssuerTransaction(context.Background(), testDocHash,
		didSigner.GetAddress(), "key/2", value,
		WithNonce(2),
		WithDIDAddressSMC(overrideContract), WithDIDChainID(overrideChain),
	)
	if err != nil {
		t.Fatalf("GenerateSetAttributeByIssuerTransaction: %v", err)
	}

	_, rawByIssuer, _, _ := decodeCall(t, txByIssuer.TxHex)
	if got := rawByIssuer.To(); got == nil || !strings.EqualFold(got.Hex(), common.HexToAddress(overrideContract).Hex()) {
		t.Errorf("setAttributeByIssuer To() = %v, want %s", got, overrideContract)
	}
	if got := rawByIssuer.ChainId().Int64(); got != overrideChain {
		t.Errorf("setAttributeByIssuer ChainId() = %d, want %d", got, overrideChain)
	}
}

// review-636 S4: a capability is signed over one registry. Sent to another, the
// contract would recover another signer and revert with the nonce spent; the
// builder refuses it by name. One decoded without its registry is refused too.
func TestSetAttributeTransactionRefusesACapabilityForAnotherRegistry(t *testing.T) {
	issuerSigner := newSigner(t)
	didSigner := newSigner(t)
	chainA := "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	chainB := "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	genA, err := NewDIDGenerator(WithIssuerSignerProvider(issuerSigner), WithDIDAddressSMC(chainA))
	if err != nil {
		t.Fatal(err)
	}

	genB, err := NewDIDGenerator(WithIssuerSignerProvider(issuerSigner), WithDIDAddressSMC(chainB))
	if err != nil {
		t.Fatal(err)
	}

	capability, err := genA.GenerateUpdateCapability(context.Background(), didSigner.GetAddress(), WithCapID(testCapID))
	if err != nil {
		t.Fatalf("GenerateUpdateCapability: %v", err)
	}

	value := []byte(`{"k":"0x02aa","p":["auth"]}`)

	_, err = genB.GenerateSetAttributeTransaction(context.Background(), testDocHash, "key/2", value, capability,
		WithDIDSignerProvider(didSigner))
	if err == nil || !strings.Contains(err.Error(), "registry") {
		t.Errorf("capability for %s sent to %s: %v", chainA, chainB, err)
	}

	// The same capability on its own registry, in another case, is accepted.
	capability.Registry = strings.ToUpper(capability.Registry[2:])
	if _, err := genA.GenerateSetAttributeTransaction(context.Background(), testDocHash, "key/2", value, capability,
		WithDIDSignerProvider(didSigner)); err != nil {
		t.Errorf("capability on its own registry: %v", err)
	}

	// HexToAddress keeps the last 20 bytes of a longer value; that is not the
	// registry either.
	capability.Registry = "0x00" + chainA[2:]
	if _, err := genA.GenerateSetAttributeTransaction(context.Background(), testDocHash, "key/2", value, capability,
		WithDIDSignerProvider(didSigner)); err == nil {
		t.Error("a 21-byte registry was read as its last 20 bytes")
	}

	// The same for the DID the capability names.
	capability.Registry = chainA
	capability.DIDAddress = "0x00" + didSigner.GetAddress()[2:]
	if _, err := genA.GenerateSetAttributeTransaction(context.Background(), testDocHash, "key/2", value, capability,
		WithDIDSignerProvider(didSigner)); err == nil {
		t.Error("a 21-byte DID address was read as its last 20 bytes")
	}

	capability.DIDAddress = didSigner.GetAddress()
	capability.Registry = ""
	if _, err := genA.GenerateSetAttributeTransaction(context.Background(), testDocHash, "key/2", value, capability,
		WithDIDSignerProvider(didSigner)); err == nil {
		t.Error("a capability without a registry was accepted")
	}
}

// txSignerVariant re-encodes what a SignerProvider returns: a high s (n-s with
// the recovery id flipped), as an HSM or cloud KMS may, and/or v as 27/28.
type txSignerVariant struct {
	signer.SignerProvider
	highS, v27 bool
}

func (w txSignerVariant) Sign(payload []byte) ([]byte, error) {
	sig, err := w.SignerProvider.Sign(payload)
	if err != nil {
		return nil, err
	}

	if w.highS {
		n := crypto.S256().Params().N
		s := new(big.Int).SetBytes(sig[32:64])
		s.Sub(n, s).FillBytes(sig[32:64])
		sig[64] ^= 1
	}

	if w.v27 {
		sig[64] += 27
	}

	return sig, nil
}

// Review of #230 (F1, F2): the transaction signature from a provider that
// writes a high s, or v as 27/28, still gives a transaction whose sender is
// the signer on the configured chain. Without normalising, go-ethereum's
// Sender refuses the high s, and v = 27/28 lands as another chain id.
func TestTransactionFromAHighSOr27Signer(t *testing.T) {
	for name, variant := range map[string]txSignerVariant{
		"high s":        {highS: true},
		"v 27/28":       {v27: true},
		"high s, 27/28": {highS: true, v27: true},
	} {
		issuerSigner := newSigner(t)
		variant.SignerProvider = issuerSigner

		g, err := NewDIDGenerator(WithIssuerSignerProvider(variant), WithDIDChainID(704))
		if err != nil {
			t.Fatal(err)
		}

		tx, err := g.GenerateSetAttributeByIssuerTransaction(context.Background(), testDocHash, newSigner(t).GetAddress(),
			"key/2", []byte(`{"k":"0x02aa","p":["auth"]}`), WithNonce(1))
		if err != nil {
			t.Errorf("%s: %v", name, err)

			continue
		}

		raw := new(types.Transaction)
		if err := raw.UnmarshalBinary(common.FromHex(tx.TxHex)); err != nil {
			t.Fatalf("%s: decode: %v", name, err)
		}

		if raw.ChainId().Int64() != 704 {
			t.Errorf("%s: chain id %s, want 704", name, raw.ChainId())
		}

		sender, err := types.Sender(types.LatestSignerForChainID(big.NewInt(704)), raw)
		if err != nil || sender != common.HexToAddress(issuerSigner.GetAddress()) {
			t.Errorf("%s: sender %s (%v), want the issuer %s", name, sender.Hex(), err, issuerSigner.GetAddress())
		}
	}
}

// failingSigner has an address but cannot sign: the contract's last step,
// building the transaction, fails.
type failingSigner struct{ signer.SignerProvider }

func (failingSigner) Sign([]byte) ([]byte, error) { return nil, errSignerOffline }

var errSignerOffline = errors.New("signer offline")

// An error of the three calls names what could not be built, once and first,
// and keeps the cause; a value of the input is cut and escaped.
func TestAttributeCallErrorsNameWhatFailed(t *testing.T) {
	ctx := context.Background()
	issuerSigner, didSigner := newSigner(t), newSigner(t)

	g, err := NewDIDGenerator(WithIssuerSignerProvider(issuerSigner))
	if err != nil {
		t.Fatal(err)
	}

	noSigner, err := NewDIDGenerator()
	if err != nil {
		t.Fatal(err)
	}

	mint := func(didAddr string, options ...DIDOption) *UpdateCapability {
		t.Helper()

		capability, err := g.GenerateUpdateCapability(ctx, didAddr, append(options, WithCapID(testCapID))...)
		if err != nil {
			t.Fatal(err)
		}

		return capability
	}

	const (
		capabilityCall = "update capability"
		byDID          = "setAttribute Tx"
		byIssuer       = "setAttributeByIssuer Tx"
	)

	long := strings.Repeat("a\n", 1<<19)
	value := []byte(`{"k":"0x02aa","p":["auth"]}`)
	didAddr := didSigner.GetAddress()
	good := mint(didAddr)
	longDID, longRegistry, badV := *good, *good, *good
	longDID.DIDAddress, longRegistry.Registry = long, long
	badV.Signature = &issuer.Signature{R: good.Signature.R, S: good.Signature.S, V: new(big.Int).Lsh(big.NewInt(1), 8192)}
	unreachable := WithRPC("http://127.0.0.1:1")

	capability := func(g *DIDGenerator, didAddr string, options ...DIDOption) error {
		_, err := g.GenerateUpdateCapability(ctx, didAddr, append(options, WithCapID(testCapID))...)

		return err
	}
	did := func(docHash, name string, value []byte, c *UpdateCapability, options ...DIDOption) error {
		_, err := g.GenerateSetAttributeTransaction(ctx, docHash, name, value, c, options...)

		return err
	}
	byIssuerTx := func(g *DIDGenerator, docHash, didAddr, name string, value []byte, options ...DIDOption) error {
		_, err := g.GenerateSetAttributeByIssuerTransaction(ctx, docHash, didAddr, name, value, options...)

		return err
	}
	withDID := WithDIDSignerProvider(didSigner)

	for name, c := range map[string]struct {
		call  string
		err   error
		cause error
	}{
		"capability, no signer":      {capabilityCall, capability(noSigner, didAddr), nil},
		"capability, failing signer": {capabilityCall, capability(g, didAddr, WithIssuerSignerProvider(failingSigner{issuerSigner})), errSignerOffline},
		"capability, no RPC":         {capabilityCall, capability(g, didAddr, unreachable, WithSyncEpoch(true)), nil},
		"capability, long DID":       {capabilityCall, capability(g, long), nil},

		"setAttribute, no signer":        {byDID, did(testDocHash, "key/1", value, good), nil},
		"setAttribute, no capability":    {byDID, did(testDocHash, "key/1", value, nil, withDID), nil},
		"setAttribute, another DID":      {byDID, did(testDocHash, "key/1", value, mint(issuerSigner.GetAddress()), withDID), nil},
		"setAttribute, another registry": {byDID, did(testDocHash, "key/1", value, mint(didAddr, WithDIDAddressSMC("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")), withDID), nil},
		"setAttribute, bad hash":         {byDID, did("0x12", "key/1", value, good, withDID), nil},
		"setAttribute, empty value":      {byDID, did(testDocHash, "key/1", nil, good, withDID), nil},
		"setAttribute, failing signer":   {byDID, did(testDocHash, "key/1", value, good, WithDIDSignerProvider(failingSigner{didSigner})), errSignerOffline},
		"setAttribute, no RPC":           {byDID, did(testDocHash, "key/1", value, good, withDID, unreachable, WithSyncNonce(true)), nil},
		"setAttribute, long name":        {byDID, did(testDocHash, long, value, good, withDID), nil},
		"setAttribute, long hash":        {byDID, did(long, "key/1", value, good, withDID), nil},
		"setAttribute, long DID":         {byDID, did(testDocHash, "key/1", value, &longDID, withDID), nil},
		"setAttribute, long registry":    {byDID, did(testDocHash, "key/1", value, &longRegistry, withDID), nil},
		"setAttribute, long V":           {byDID, did(testDocHash, "key/1", value, &badV, withDID), nil},

		"byIssuer, no signer":      {byIssuer, byIssuerTx(noSigner, testDocHash, didAddr, "key/1", value), nil},
		"byIssuer, bad hash":       {byIssuer, byIssuerTx(g, "0x12", didAddr, "key/1", value), nil},
		"byIssuer, empty value":    {byIssuer, byIssuerTx(g, testDocHash, didAddr, "key/1", nil), nil},
		"byIssuer, failing signer": {byIssuer, byIssuerTx(g, testDocHash, didAddr, "key/1", value, WithIssuerSignerProvider(failingSigner{issuerSigner})), errSignerOffline},
		"byIssuer, no RPC":         {byIssuer, byIssuerTx(g, testDocHash, didAddr, "key/1", value, unreachable, WithSyncNonce(true)), nil},
		"byIssuer, long DID":       {byIssuer, byIssuerTx(g, testDocHash, long, "key/1", value), nil},
		"byIssuer, long name":      {byIssuer, byIssuerTx(g, testDocHash, didAddr, long, value), nil},
	} {
		if c.err == nil {
			t.Errorf("%s: accepted", name)

			continue
		}

		text := c.err.Error()
		if !strings.HasPrefix(text, c.call+": ") || strings.Count(text, c.call) != 1 {
			t.Errorf("%s: %.300q", name, text)
		}

		if c.cause != nil && !errors.Is(c.err, c.cause) {
			t.Errorf("%s: %v does not wrap the cause", name, c.err)
		}

		if len(text) >= 1024 || strings.Contains(text, "\n") {
			t.Errorf("%s: an error of %d bytes: %.200q", name, len(text), text)
		}
	}
}

// With sync on, the nonce is read for the address that signs the transaction
// and the epoch for the issuer.
func TestCallsReadTheSignersNonceAndTheIssuersEpoch(t *testing.T) {
	issuerSigner := newSigner(t)
	didKey, didSigner := fixedKey(t, "22")
	issuerHex := strings.ToLower(issuerSigner.GetAddress()[2:])
	didHex := strings.ToLower(didSigner.GetAddress()[2:])

	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("request: %v", err)
		}

		params, result := strings.ToLower(string(req.Params)), "0x63" // 99: not what the test expects
		switch {
		case req.Method == "eth_getTransactionCount" && strings.Contains(params, didHex):
			result = "0x5"
		case req.Method == "eth_getTransactionCount" && strings.Contains(params, issuerHex):
			result = "0x9"
		case req.Method == "eth_call" && strings.Contains(params, issuerHex):
			result = "0x" + strings.Repeat("0", 63) + "7"
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":"` + result + `"}`))
	}))
	defer rpc.Close()

	g, err := NewDIDGenerator(WithRPC(rpc.URL), WithIssuerSignerProvider(issuerSigner),
		WithSyncEpoch(true), WithSyncNonce(true))
	if err != nil {
		t.Fatal(err)
	}

	capability, err := g.GenerateUpdateCapability(t.Context(), didSigner.GetAddress(), WithCapID(testCapID))
	if err != nil {
		t.Fatal(err)
	}

	hash := capUpdateHash(DefaultDIDSMCAddress, issuerSigner.GetAddress(), didSigner.GetAddress(), 7, testCapID)
	if got := recoverSigner(t, hash, capability.Signature); got != common.HexToAddress(issuerSigner.GetAddress()) || capability.Epoch != 7 {
		t.Errorf("the capability is not signed at epoch 7, or says epoch %d", capability.Epoch)
	}

	issuerSig, err := g.GenerateIssuerSignature(t.Context(), did.DIDTypePeople, didSigner.GetAddress(), issuerSigner.GetAddress(), WithCapID(testCapID))
	if err != nil {
		t.Fatal(err)
	}

	hash = capCreateHash(issuerSigner.GetAddress(), didSigner.GetAddress(), 7)
	if got := recoverSigner(t, hash, issuerSig); got != common.HexToAddress(issuerSigner.GetAddress()) {
		t.Error("the issue capability is not signed at epoch 7")
	}

	created, err := g.GenerateDIDCreateTransaction(t.Context(), did.DIDTypePeople, testDocHash, didSigner.GetAddress(), issuerSigner.GetAddress(), issuerSig,
		WithCapID(testCapID), WithDIDSignerProvider(didSigner))
	if err != nil {
		t.Fatal(err)
	}

	if _, raw, _, _ := decodeCall(t, created.TxHex); raw.Nonce() != 5 {
		t.Errorf("createDID nonce %d, want 5", raw.Nonce())
	}

	issued, err := g.GenerateDIDTX(t.Context(), did.DIDTypePeople, didKey, "", nil, WithDIDSignerProvider(didSigner))
	if err != nil {
		t.Fatal(err)
	}

	if _, raw, _, _ := decodeCall(t, issued.Transaction.TxHex); raw.Nonce() != 5 {
		t.Errorf("GenerateDIDTX nonce %d, want 5", raw.Nonce())
	}

	value := []byte(`{"k":"0x02aa","p":["auth"]}`)

	tx, err := g.GenerateSetAttributeTransaction(t.Context(), testDocHash, "key/1", value, capability, WithDIDSignerProvider(didSigner))
	if err != nil {
		t.Fatal(err)
	}

	if _, raw, _, _ := decodeCall(t, tx.TxHex); raw.Nonce() != 5 {
		t.Errorf("setAttribute nonce %d, want 5", raw.Nonce())
	}

	tx, err = g.GenerateSetAttributeByIssuerTransaction(t.Context(), testDocHash, didSigner.GetAddress(), "key/1", value)
	if err != nil {
		t.Fatal(err)
	}

	if _, raw, _, _ := decodeCall(t, tx.TxHex); raw.Nonce() != 9 {
		t.Errorf("setAttributeByIssuer nonce %d, want 9", raw.Nonce())
	}
}

// capabilityCalls is a generator with every signer set, and one good value of
// each argument the calls below take.
type capabilityCalls struct {
	g                   *DIDGenerator
	didAddr, issuerAddr string
	capability          *UpdateCapability
	issuerSig           *issuer.Signature
}

func newCapabilityCalls(t *testing.T) capabilityCalls {
	t.Helper()

	issuerSigner, didSigner := newSigner(t), newSigner(t)

	g, err := NewDIDGenerator(WithIssuerSignerProvider(issuerSigner), WithDIDSignerProvider(didSigner))
	if err != nil {
		t.Fatal(err)
	}

	c := capabilityCalls{g: g, didAddr: didSigner.GetAddress(), issuerAddr: issuerSigner.GetAddress()}

	c.capability, err = g.GenerateUpdateCapability(t.Context(), c.didAddr, WithCapID(testCapID))
	if err != nil {
		t.Fatal(err)
	}

	c.issuerSig, err = g.GenerateIssuerSignature(t.Context(), did.DIDTypePeople, c.didAddr, c.issuerAddr, WithCapID(testCapID))
	if err != nil {
		t.Fatal(err)
	}

	return c
}

var testValue = []byte(`{"k":"02aa","p":["auth"]}`)

// The seven calls, each with its arguments and options.
func (c capabilityCalls) updateCapability(didAddr string, o ...DIDOption) (*UpdateCapability, error) {
	return c.g.GenerateUpdateCapability(context.Background(), didAddr, append([]DIDOption{WithCapID(testCapID)}, o...)...)
}

func (c capabilityCalls) issuerSignature(didAddr, issuerAddr string, o ...DIDOption) (*issuer.Signature, error) {
	return c.g.GenerateIssuerSignature(context.Background(), did.DIDTypePeople, didAddr, issuerAddr, append([]DIDOption{WithCapID(testCapID)}, o...)...)
}

func (c capabilityCalls) create(docHash, didAddr, issuerAddr string, o ...DIDOption) (*didcontract.Transaction, error) {
	return c.g.GenerateDIDCreateTransaction(context.Background(), did.DIDTypePeople, docHash, didAddr, issuerAddr, c.issuerSig,
		append([]DIDOption{WithCapID(testCapID)}, o...)...)
}

func (c capabilityCalls) setAttribute(docHash, name string, capability UpdateCapability, o ...DIDOption) (*didcontract.Transaction, error) {
	return c.g.GenerateSetAttributeTransaction(context.Background(), docHash, name, testValue, &capability, o...)
}

func (c capabilityCalls) setAttributeByIssuer(docHash, didAddr, name string, o ...DIDOption) (*didcontract.Transaction, error) {
	return c.g.GenerateSetAttributeByIssuerTransaction(context.Background(), docHash, didAddr, name, testValue, o...)
}

func (c capabilityCalls) setDocumentHash(didAddr string, o ...DIDOption) (*didcontract.Transaction, error) {
	return c.g.GenerateSetDocumentHashTransaction(context.Background(), testDocHash, didAddr, c.issuerSig,
		append([]DIDOption{WithCapID(testCapID)}, o...)...)
}

func (c capabilityCalls) setDocumentHashByIssuer(didAddr string, o ...DIDOption) (*didcontract.Transaction, error) {
	return c.g.GenerateSetDocumentHashByIssuerTransaction(context.Background(), testDocHash, didAddr, o...)
}

func errOf[T any](_ T, err error) error { return err }

// A malformed argument is reported as what it is, before the chain is read. A
// failed read is reported once.
func TestCallsCheckTheirArgumentsBeforeTheChain(t *testing.T) {
	var requests atomic.Int32

	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer rpc.Close()

	c := newCapabilityCalls(t)
	epoch := []DIDOption{WithRPC(rpc.URL), WithSyncEpoch(true)}
	nonce := []DIDOption{WithRPC(rpc.URL), WithSyncNonce(true)}

	badCapID := *c.capability
	badCapID.CapID = "0x12"

	refused := map[string]struct {
		err  error
		says string
	}{
		"updateCapability, capID": {errOf(c.updateCapability(c.didAddr, append(epoch, WithCapID("0x12"))...)), "cap"},
		"issuerSignature, capID":  {errOf(c.issuerSignature(c.didAddr, c.issuerAddr, append(epoch, WithCapID("0x12"))...)), "cap"},
		"create, capID":           {errOf(c.create(testDocHash, c.didAddr, c.issuerAddr, append(nonce, WithCapID("0x12"))...)), "capID"},
		"create, hash":            {errOf(c.create("0x12", c.didAddr, c.issuerAddr, nonce...)), "docHash"},
		"setAttribute, capID":     {errOf(c.setAttribute(testDocHash, "key/1", badCapID, nonce...)), "capID"},
		"setAttribute, hash":      {errOf(c.setAttribute("0x12", "key/1", *c.capability, nonce...)), "docHash"},
		"setAttribute, name":      {errOf(c.setAttribute(testDocHash, "", *c.capability, nonce...)), "attribute name"},
		"issuerSignature, signer": {errOf(c.issuerSignature(c.didAddr, c.didAddr, epoch...)), "issuer signer"},
		"setDocumentHash, hash": {errOf(c.g.GenerateSetDocumentHashTransaction(t.Context(), "0x12", c.issuerAddr, c.capability.Signature,
			append(nonce, WithCapID(testCapID))...)), "docHash"},
		"setDocumentHashByIssuer, hash": {errOf(c.g.GenerateSetDocumentHashByIssuerTransaction(t.Context(), "0x12", c.didAddr, nonce...)), "docHash"},
		"byIssuer, hash":                {errOf(c.setAttributeByIssuer("0x12", c.didAddr, "key/1", nonce...)), "docHash"},
		"byIssuer, name":                {errOf(c.setAttributeByIssuer(testDocHash, c.didAddr, strings.Repeat("k", 33), nonce...)), "attribute name"},
	}

	for _, addr := range []string{"bad", did.ToDID(DefaultMethod, c.didAddr), c.didAddr[:40]} {
		badDID, badIssuer := *c.capability, *c.capability
		badDID.DIDAddress, badIssuer.IssuerAddress = addr, addr

		for call, err := range map[string]error{
			"updateCapability":             errOf(c.updateCapability(addr, epoch...)),
			"issuerSignature":              errOf(c.issuerSignature(addr, c.issuerAddr, epoch...)),
			"issuerSignature, issuer":      errOf(c.issuerSignature(c.didAddr, addr, epoch...)),
			"create, issuer":               errOf(c.create(testDocHash, c.didAddr, addr, nonce...)),
			"create":                       errOf(c.create(testDocHash, addr, c.issuerAddr, nonce...)),
			"setAttribute, capability DID": errOf(c.setAttribute(testDocHash, "key/1", badDID, nonce...)),
			"setAttribute, issuer":         errOf(c.setAttribute(testDocHash, "key/1", badIssuer, nonce...)),
			"byIssuer":                     errOf(c.setAttributeByIssuer(testDocHash, addr, "key/1", nonce...)),
			"setDocumentHash":              errOf(c.setDocumentHash(addr, nonce...)),
			"setDocumentHashByIssuer":      errOf(c.setDocumentHashByIssuer(addr, nonce...)),
		} {
			refused[call+", address "+addr] = struct {
				err  error
				says string
			}{err, strconv.Quote(addr)}
		}
	}

	for name, r := range refused {
		if r.err == nil || !strings.Contains(r.err.Error(), r.says) {
			t.Errorf("%s: %v, want it to name %s", name, r.err, r.says)
		}
	}

	if n := requests.Load(); n != 0 {
		t.Errorf("%d requests for malformed arguments", n)
	}

	const nonceText, epochText = "failed to get nonce", "failed to get capability epoch"

	for _, url := range []string{rpc.URL, "foo://rpc.example"} {
		epoch, nonce := []DIDOption{WithRPC(url), WithSyncEpoch(true)}, []DIDOption{WithRPC(url), WithSyncNonce(true)}

		for name, r := range map[string]struct {
			err  error
			says string
		}{
			"updateCapability":        {errOf(c.updateCapability(c.didAddr, epoch...)), epochText},
			"issuerSignature":         {errOf(c.issuerSignature(c.didAddr, c.issuerAddr, epoch...)), epochText},
			"create":                  {errOf(c.create(testDocHash, c.didAddr, c.issuerAddr, nonce...)), nonceText},
			"setAttribute":            {errOf(c.setAttribute(testDocHash, "key/1", *c.capability, nonce...)), nonceText},
			"byIssuer":                {errOf(c.setAttributeByIssuer(testDocHash, c.didAddr, "key/1", nonce...)), nonceText},
			"setDocumentHash":         {errOf(c.setDocumentHash(c.didAddr, nonce...)), nonceText},
			"setDocumentHashByIssuer": {errOf(c.setDocumentHashByIssuer(c.didAddr, nonce...)), nonceText},
		} {
			if r.err == nil || strings.Count(r.err.Error(), r.says) != 1 {
				t.Errorf("%s at %s: %v", name, url, r.err)
			}
		}
	}

	if _, err := c.create(testDocHash, "bad", c.issuerAddr); err == nil || !strings.Contains(err.Error(), `invalid did address: "bad"`) {
		t.Errorf("create without syncing: %v", err)
	}
}

// capCreateHash is what the issuer signs to let didAddr be created as a person
// under testCapID, for the default registry:
// 0x19 0x00 ‖ registry ‖ "CAP_CREATE" ‖ issuer ‖ did ‖ uint8 type ‖ uint64 epoch ‖ capId.
func capCreateHash(issuerAddr, didAddr string, epoch uint64) []byte {
	return crypto.Keccak256([]byte{0x19, 0x00}, common.FromHex(DefaultDIDSMCAddress), []byte("CAP_CREATE"),
		common.FromHex(issuerAddr), common.FromHex(didAddr), []byte{byte(did.DIDTypePeople)},
		binary.BigEndian.AppendUint64(nil, epoch), common.FromHex(testCapID))
}

// A nonce and an epoch are signed as given over the whole range of uint64.
func TestNonceAndEpochAreSignedAsGiven(t *testing.T) {
	c := newCapabilityCalls(t)

	for _, n := range []uint64{1<<64 - 1, 1<<63 + 5, 1 << 63} {
		for name, call := range map[string]func(...DIDOption) (*didcontract.Transaction, error){
			"create": func(o ...DIDOption) (*didcontract.Transaction, error) {
				return c.create(testDocHash, c.didAddr, c.issuerAddr, o...)
			},
			"setAttribute": func(o ...DIDOption) (*didcontract.Transaction, error) {
				return c.setAttribute(testDocHash, "key/1", *c.capability, o...)
			},
			"setAttributeByIssuer": func(o ...DIDOption) (*didcontract.Transaction, error) {
				return c.setAttributeByIssuer(testDocHash, c.didAddr, "key/1", o...)
			},
			"setDocumentHash": func(o ...DIDOption) (*didcontract.Transaction, error) { return c.setDocumentHash(c.didAddr, o...) },
			"setDocumentHashByIssuer": func(o ...DIDOption) (*didcontract.Transaction, error) {
				return c.setDocumentHashByIssuer(c.didAddr, o...)
			},
		} {
			tx, err := call(WithNonce(n))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}

			if _, raw, _, _ := decodeCall(t, tx.TxHex); raw.Nonce() != n {
				t.Errorf("%s: nonce %d signed as %d", name, n, raw.Nonce())
			}
		}
	}

	const epoch = 1<<64 - 1

	capability, err := c.updateCapability(c.didAddr, WithEpoch(epoch))
	if err != nil {
		t.Fatal(err)
	}

	hash := capUpdateHash(DefaultDIDSMCAddress, c.issuerAddr, c.didAddr, epoch, testCapID)
	if got := recoverSigner(t, hash, capability.Signature); got != common.HexToAddress(c.issuerAddr) {
		t.Error("the update capability is not signed at the epoch given")
	}

	sig, err := c.issuerSignature(c.didAddr, c.issuerAddr, WithEpoch(epoch))
	if err != nil {
		t.Fatal(err)
	}

	if got := recoverSigner(t, capCreateHash(c.issuerAddr, c.didAddr, epoch), sig); got != common.HexToAddress(c.issuerAddr) {
		t.Error("the issue capability is not signed at the epoch given")
	}
}

// One long value of the input is cut and escaped in an error of the requests
// and of a capability's JSON.
func TestRequestErrorsBoundTheInput(t *testing.T) {
	c := newCapabilityCalls(t)
	long := strings.Repeat("a\n", 1<<19)
	sync := WithSyncNonce(true)

	quoted, err := json.Marshal(long)
	if err != nil {
		t.Fatal(err)
	}

	decode := func(text string) error { return new(UpdateCapability).UnmarshalJSON([]byte(text)) }
	jsonErrors := map[string]error{
		"v":          decode(`{"v":` + string(quoted) + `}`),
		"epoch":      decode("{\n\"epoch\":" + strings.Repeat("9", 1<<20) + "}"),
		"not JSON":   decode("\n"),
		"wrong type": decode(`{"cap_id":{}}`),
	}
	errs := map[string]error{
		"issuerSignature, DID":      errOf(c.issuerSignature(long, c.issuerAddr)),
		"issuerSignature, issuer":   errOf(c.issuerSignature(c.didAddr, long)),
		"issuerSignature, registry": errOf(c.issuerSignature(c.didAddr, c.issuerAddr, WithDIDAddressSMC(long))),
		"create, issuer":            errOf(c.create(testDocHash, c.didAddr, long)),
		"create, hash":              errOf(c.create(long, c.didAddr, c.issuerAddr)),
		"create, DID":               errOf(c.create(testDocHash, long, c.issuerAddr, sync)),
		"setDocumentHash":           errOf(c.setDocumentHash(long)),
		"setDocumentHashByIssuer":   errOf(c.setDocumentHashByIssuer(long)),
	}

	for name, err := range jsonErrors {
		errs[name] = err

		if err == nil || !strings.HasPrefix(err.Error(), "update capability: ") {
			t.Errorf("%s: %.300v", name, err)
		}
	}

	for name, err := range errs {
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if text := err.Error(); len(text) >= 1024 || strings.Contains(text, "\n") {
			t.Errorf("%s: an error of %d bytes: %.200q", name, len(text), text)
		}
	}
}
