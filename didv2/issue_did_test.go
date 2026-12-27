package didv2

import (
	"encoding/hex"
	"encoding/json"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/gorilla/websocket"

	"github.com/pilacorp/go-credential-sdk/didv2/did"
	"github.com/pilacorp/go-credential-sdk/didv2/issuer"
	"github.com/pilacorp/go-credential-sdk/didv2/signer"
)

// fixedKey is a key whose scalar is the byte b 32 times, so that what is signed
// with it is the same in every run.
func fixedKey(t *testing.T, b string) (publicKeyHex string, s signer.SignerProvider) {
	t.Helper()

	scalar := strings.Repeat(b, 32)

	priv, err := crypto.HexToECDSA(scalar)
	if err != nil {
		t.Fatal(err)
	}

	s, err = signer.NewDefaultProvider(scalar)
	if err != nil {
		t.Fatal(err)
	}

	return "0x" + hex.EncodeToString(crypto.CompressPubkey(&priv.PublicKey)), s
}

// The documents, signatures and transactions of valid calls keep their bytes.
// The digests were taken at af5f884b, before the checks of this file existed; those
// of GenerateDIDTX from the same code with the JsonWebKey passed in at #key-2.
func TestIssuingKeepsItsBytes(t *testing.T) {
	ctx := t.Context()
	didKey, didSigner := fixedKey(t, "22")
	extraKey, _ := fixedKey(t, "33")
	_, issuerSigner := fixedKey(t, "11")
	didAddr, issuerAddr := didSigner.GetAddress(), issuerSigner.GetAddress()

	g, err := NewDIDGenerator(WithRPC(""), WithIssuerSignerProvider(issuerSigner), WithDIDSignerProvider(didSigner),
		WithCapID(testCapID), WithNonce(5), WithEpoch(7))
	if err != nil {
		t.Fatal(err)
	}

	issuerSig, err := g.GenerateIssuerSignature(ctx, did.DIDTypeItem, didAddr, issuerAddr)
	if err != nil {
		t.Fatal(err)
	}

	capability, err := g.GenerateUpdateCapability(ctx, didAddr)
	if err != nil {
		t.Fatal(err)
	}

	id := did.ToDID(DefaultMethod, didAddr)
	full := func(didType did.DIDType) any {
		res, err := g.GenerateDIDTX(ctx, didType, didKey, "0xabc", map[string]any{"name": "n"},
			WithVerificationMethods(did.NewSpec(did.NewSecp256k1VM(id, "#key-4", extraKey))), WithSecp256k1JsonWebKeyVerificationMethod())
		if err != nil {
			t.Fatal(err)
		}

		return res
	}
	must := func(v any, err error) any {
		if err != nil {
			t.Fatal(err)
		}

		return v
	}

	for _, tt := range []struct {
		name, digest string
		got          any
	}{
		{"GenerateDIDTX, people", "bc302e20989a655a", full(did.DIDTypePeople)},
		{"GenerateDIDTX, item", "8e5701f369bfc8cf", full(did.DIDTypeItem)},
		{"GenerateDIDTX, location", "050ca776921f6d84", full(did.DIDTypeLocation)},
		{"GenerateDIDTX, activity", "dca58b6503a5b24e", full(did.DIDTypeActivity)},
		{"GenerateIssuerSignature", "759095563a3abce0", issuerSig},
		{"GenerateDIDCreateTransaction", "1f69978db2e9c15e",
			must(g.GenerateDIDCreateTransaction(ctx, did.DIDTypeItem, testDocHash, didAddr, issuerAddr, issuerSig))},
		{"GenerateSetDocumentHashTransaction", "a1f71f258342d6f2",
			must(g.GenerateSetDocumentHashTransaction(ctx, testDocHash, issuerAddr, capability.Signature, WithCapID(capability.CapID)))},
		{"GenerateUpdateCapability", "0efbbfbe185794cc", capability},
	} {
		raw, err := json.Marshal(tt.got)
		if err != nil {
			t.Fatal(err)
		}

		if digest := hex.EncodeToString(crypto.Keccak256(raw)[:8]); digest != tt.digest {
			t.Errorf("%s: digest %s, want %s", tt.name, digest, tt.digest)
		}
	}
}

// GenerateDID adds its own signer and method to a copy of the caller's options,
// and runs each option once.
func TestGenerateDIDLeavesTheOptionsAlone(t *testing.T) {
	g := newOfflineGenerator(t)

	var runs int

	options := make([]DIDOption, 1, 4)
	options[0] = func(*DIDConfig) { runs++ }

	if _, err := g.GenerateDID(t.Context(), did.DIDTypeItem, "", nil, append(options, WithP256VerificationMethod())...); err != nil {
		t.Fatal(err)
	}

	if spare := options[:4]; spare[2] != nil || spare[3] != nil {
		t.Error("GenerateDID wrote to the caller's slice")
	}
	if runs != 1 {
		t.Errorf("an option ran %d times", runs)
	}
}

// The methods stand in the document as #key-1, the caller's, the P-256 key, the
// JsonWebKey.
func TestGenerateDIDOrdersTheMethods(t *testing.T) {
	extraKey, _ := fixedKey(t, "33")
	extra := did.NewSecp256k1VM("did:nda:0xabc", "#key-9", extraKey)

	res, err := newOfflineGenerator(t).GenerateDID(t.Context(), did.DIDTypeItem, "", nil,
		WithSecp256k1JsonWebKeyVerificationMethod(), WithP256VerificationMethod(), WithVerificationMethods(did.NewSpec(extra)))
	if err != nil {
		t.Fatal(err)
	}

	want := []string{res.DID + "#key-1", extra.Id, res.DID + "#key-2", res.DID + "#key-3"}
	if got := vmIDs(res.Document); !slices.Equal(got, want) {
		t.Errorf("methods %v, want %v", got, want)
	}
}

// The signature and the transaction are made by two calls, so only the caller
// can give both the same CapID. Without one neither is made, and the chain is
// not read.
func TestSplitFlowNeedsACapID(t *testing.T) {
	var requests atomic.Int32

	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer rpc.Close()

	c := newCapabilityCalls(t)
	noCapID := []DIDOption{WithCapID(""), WithRPC(rpc.URL), WithSyncEpoch(true), WithSyncNonce(true)}

	for name, err := range map[string]error{
		"issuerSignature": errOf(c.issuerSignature(c.didAddr, c.issuerAddr, noCapID...)),
		"create":          errOf(c.create(testDocHash, c.didAddr, c.issuerAddr, noCapID...)),
		"setDocumentHash": errOf(c.setDocumentHash(c.didAddr, noCapID...)),
	} {
		if err == nil || !strings.Contains(err.Error(), "WithCapID") || !strings.Contains(err.Error(), "issuer.GenerateCapID") {
			t.Errorf("%s: %v", name, err)
		}
	}

	if n := requests.Load(); n != 0 {
		t.Errorf("%d requests before the CapID was asked for", n)
	}
}

// createdBy is the issuer the contract recovers from a createDID transaction, at
// epoch 0, and the capId the transaction carries.
func createdBy(t *testing.T, txHex string) (issuerAddr common.Address, capID string) {
	t.Helper()

	sender, _, method, args := decodeCall(t, txHex)
	if method != "createDID" {
		t.Fatalf("method %s", method)
	}

	id := args[3].([32]byte)
	r, s := args[5].([32]byte), args[6].([32]byte)
	capID = "0x" + hex.EncodeToString(id[:])

	payload, err := issuer.BuildIssueDIDPayload(&issuer.IssueDIDPayload{
		ContractAddress: DefaultDIDSMCAddress,
		IssuerAddress:   args[0].(common.Address).Hex(),
		DidAddress:      sender.Hex(),
		DidType:         did.DIDType(args[1].(uint8)),
		CapID:           capID,
	})
	if err != nil {
		t.Fatal(err)
	}

	return recoverSigner(t, crypto.Keccak256(payload), &issuer.Signature{
		V: big.NewInt(int64(args[4].(uint8))),
		R: new(big.Int).SetBytes(r[:]),
		S: new(big.Int).SetBytes(s[:]),
	}), capID
}

// One CapID in both calls, from an option or from the generator's own config,
// gives a transaction the contract accepts.
func TestSplitFlowWithOneCapID(t *testing.T) {
	issuerSigner, didSigner := newSigner(t), newSigner(t)
	didAddr, issuerAddr := didSigner.GetAddress(), issuerSigner.GetAddress()

	for name, o := range map[string]struct{ generator, call []DIDOption }{
		"option":    {nil, []DIDOption{WithCapID(testCapID)}},
		"generator": {[]DIDOption{WithCapID(testCapID)}, nil},
	} {
		g, err := NewDIDGenerator(append([]DIDOption{WithRPC(""), WithIssuerSignerProvider(issuerSigner), WithDIDSignerProvider(didSigner)}, o.generator...)...)
		if err != nil {
			t.Fatal(err)
		}

		sig, err := g.GenerateIssuerSignature(t.Context(), did.DIDTypeItem, didAddr, issuerAddr, o.call...)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		tx, err := g.GenerateDIDCreateTransaction(t.Context(), did.DIDTypeItem, testDocHash, didAddr, issuerAddr, sig, o.call...)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if by, capID := createdBy(t, tx.TxHex); by != common.HexToAddress(issuerAddr) || capID != testCapID {
			t.Errorf("%s: recovers to %s over %s", name, by.Hex(), capID)
		}
	}
}

// The calls that use or return the id themselves still make one.
func TestACapIDIsMadeWhereItIsReturned(t *testing.T) {
	issuerSigner, didSigner := newSigner(t), newSigner(t)
	issuerAddr := common.HexToAddress(issuerSigner.GetAddress())
	didKey, fixed := fixedKey(t, "22")

	g, err := NewDIDGenerator(WithRPC(""), WithIssuerSignerProvider(issuerSigner))
	if err != nil {
		t.Fatal(err)
	}

	var ids []string

	for range 2 {
		res, err := g.GenerateDIDTX(t.Context(), did.DIDTypeItem, didKey, "", nil, WithDIDSignerProvider(fixed))
		if err != nil {
			t.Fatal(err)
		}

		by, capID := createdBy(t, res.Transaction.TxHex)
		if by != issuerAddr {
			t.Errorf("GenerateDIDTX: recovers to %s", by.Hex())
		}

		capability, err := g.GenerateUpdateCapability(t.Context(), didSigner.GetAddress())
		if err != nil {
			t.Fatal(err)
		}

		hash := capUpdateHash(DefaultDIDSMCAddress, issuerSigner.GetAddress(), didSigner.GetAddress(), 0, capability.CapID)
		if got := recoverSigner(t, hash, capability.Signature); got != issuerAddr {
			t.Errorf("GenerateUpdateCapability: recovers to %s over the id it returned", got.Hex())
		}

		ids = append(ids, capID, capability.CapID)
	}

	slices.Sort(ids)
	if len(slices.Compact(ids)) != 4 {
		t.Errorf("an id was used twice: %v", ids)
	}
}

// countingSigner counts what it is asked to sign.
type countingSigner struct {
	signer.SignerProvider
	calls *atomic.Int32
}

func (s countingSigner) Sign(payload []byte) ([]byte, error) {
	s.calls.Add(1)

	return s.SignerProvider.Sign(payload)
}

// namedSigner says it is another address than its key's.
type namedSigner struct {
	signer.SignerProvider
	addr string
}

func (s namedSigner) GetAddress() string { return s.addr }

// The contract recovers the issuer from the signature and takes the DID from the
// sender. A signer for another address is refused before anything is signed.
func TestIssuingRefusesASignerForAnotherAddress(t *testing.T) {
	didKey, didSigner := fixedKey(t, "22")
	_, otherSigner := fixedKey(t, "33")
	c := newCapabilityCalls(t)
	didAddr, otherAddr := didSigner.GetAddress(), otherSigner.GetAddress()

	var signed atomic.Int32

	counting := WithIssuerSignerProvider(countingSigner{newSigner(t), &signed})
	didTX := func(o ...DIDOption) error {
		_, err := c.g.GenerateDIDTX(t.Context(), did.DIDTypeItem, didKey, "", nil, o...)

		return err
	}

	for name, r := range map[string]struct {
		err  error
		says []string
	}{
		"GenerateIssuerSignature":      {errOf(c.issuerSignature(c.didAddr, otherAddr)), []string{"issuer signer", c.issuerAddr, otherAddr}},
		"GenerateDIDTX":                {didTX(counting, WithDIDSignerProvider(otherSigner)), []string{"did signer", "second address", didAddr, otherAddr}},
		"GenerateDIDTX, no address":    {didTX(counting, WithDIDSignerProvider(namedSigner{didSigner, ""})), []string{`did signer address ""`, "GetAddress"}},
		"GenerateDIDTX, no signer":     {didTX(counting, WithDIDSignerProvider(nil)), []string{"did signer is required"}},
		"GenerateDIDCreateTransaction": {errOf(c.create(testDocHash, otherAddr, c.issuerAddr)), []string{"did signer", "second address", c.didAddr, otherAddr}},
		"GenerateDIDCreateTransaction, no signer": {errOf(c.create(testDocHash, c.didAddr, c.issuerAddr, WithDIDSignerProvider(nil))),
			[]string{"did signer is required"}},
	} {
		for _, says := range r.says {
			if r.err == nil || !strings.Contains(r.err.Error(), says) {
				t.Errorf("%s: %v, want it to name %s", name, r.err, says)
			}
		}
	}

	if n := signed.Load(); n != 0 {
		t.Errorf("the issuer signed %d times for a DID that cannot send the transaction", n)
	}

	// An address is compared, not its spelling.
	bare := strings.ToUpper(c.didAddr[2:])
	if _, err := c.create(testDocHash, bare, strings.ToUpper(c.issuerAddr[2:])); err != nil {
		t.Errorf("a DID address without 0x, in upper case: %v", err)
	}
	if _, err := c.issuerSignature(bare, strings.ToUpper(c.issuerAddr[2:])); err != nil {
		t.Errorf("an issuer address without 0x, in upper case: %v", err)
	}
}

// The contract's enum has four values; a type outside them reverts on chain.
func TestIssuingRefusesAnUnknownType(t *testing.T) {
	c := newCapabilityCalls(t)

	for _, unknown := range []did.DIDType{4, 9, 255} {
		for name, err := range map[string]error{
			"GenerateDID":             errOf(c.g.GenerateDID(t.Context(), unknown, "", nil)),
			"GenerateIssuerSignature": errOf(c.g.GenerateIssuerSignature(t.Context(), unknown, c.didAddr, c.issuerAddr, WithCapID(testCapID))),
			"GenerateDIDCreateTransaction": errOf(c.g.GenerateDIDCreateTransaction(t.Context(), unknown, testDocHash, c.didAddr, c.issuerAddr,
				c.issuerSig, WithCapID(testCapID))),
		} {
			if err == nil || !strings.Contains(err.Error(), "unknown DID type") {
				t.Errorf("%s, type %d: %v", name, unknown, err)
			}
		}
	}
}

// The DID signer sends setDocumentHash, so its nonce is the one that is read;
// didAddr is the contract's signer argument.
func TestSetDocumentHashReadsTheSendersNonce(t *testing.T) {
	c := newCapabilityCalls(t)
	senderHex := strings.ToLower(c.didAddr[2:])

	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("request: %v", err)
		}

		nonce := "0x63"
		if strings.Contains(strings.ToLower(string(req.Params)), senderHex) {
			nonce = "0x5"
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":"` + nonce + `"}`))
	}))
	defer rpc.Close()

	tx, err := c.setDocumentHash(c.issuerAddr, WithRPC(rpc.URL), WithSyncNonce(true))
	if err != nil {
		t.Fatal(err)
	}

	sender, raw, _, args := decodeCall(t, tx.TxHex)
	if sender != common.HexToAddress(c.didAddr) || raw.Nonce() != 5 || args[0].(common.Address) != common.HexToAddress(c.issuerAddr) {
		t.Errorf("sender %s nonce %d signer argument %v", sender.Hex(), raw.Nonce(), args[0])
	}

	byIssuer, err := c.setDocumentHashByIssuer(c.didAddr, WithRPC(rpc.URL), WithSyncNonce(true))
	if err != nil {
		t.Fatal(err)
	}

	sender, raw, _, _ = decodeCall(t, byIssuer.TxHex)
	if sender != common.HexToAddress(c.issuerAddr) || raw.Nonce() != 0x63 {
		t.Errorf("by the issuer: sender %s nonce %d", sender.Hex(), raw.Nonce())
	}
}

// chainOf is an RPC server that counts the requests and answers each with 0x5.
func chainOf(t *testing.T) (url string, requests *atomic.Int32) {
	t.Helper()

	requests = new(atomic.Int32)
	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)

		var req struct {
			ID json.RawMessage `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("request: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":"0x5"}`))
	}))
	t.Cleanup(rpc.Close)

	return rpc.URL, requests
}

// The nonce is the sender's. A signer that does not say which address it signs
// for gets no transaction with the nonce of another account.
func TestTheNonceNeedsTheSendersAddress(t *testing.T) {
	c := newCapabilityCalls(t)
	url, requests := chainOf(t)
	ownKey, own := fixedKey(t, "22")

	for _, addr := range []string{"", did.ToDID(DefaultMethod, own.GetAddress())} {
		signers := []DIDOption{WithIssuerSignerProvider(namedSigner{own, addr}), WithDIDSignerProvider(namedSigner{own, addr})}
		synced := append([]DIDOption{WithRPC(url), WithSyncNonce(true)}, signers...)

		for name, err := range map[string]error{
			"create":                  errOf(c.create(testDocHash, c.didAddr, c.issuerAddr, synced...)),
			"setAttribute":            errOf(c.setAttribute(testDocHash, "key/1", *c.capability, synced...)),
			"setAttributeByIssuer":    errOf(c.setAttributeByIssuer(testDocHash, c.didAddr, "key/1", synced...)),
			"setDocumentHash":         errOf(c.setDocumentHash(c.issuerAddr, synced...)),
			"setDocumentHashByIssuer": errOf(c.setDocumentHashByIssuer(c.didAddr, synced...)),
			"GenerateDIDTX": errOf(c.g.GenerateDIDTX(t.Context(), did.DIDTypeItem, ownKey, "", nil,
				append(synced, WithIssuerSignerProvider(newSigner(t)))...)),
		} {
			if err == nil || !strings.Contains(err.Error(), strconv.Quote(addr)) {
				t.Errorf("%s, signer %q: %v", name, addr, err)
			}
		}

		// With the caller's nonce the address is not used.
		for name, err := range map[string]error{
			"setAttributeByIssuer":    errOf(c.setAttributeByIssuer(testDocHash, c.didAddr, "key/1", signers...)),
			"setDocumentHash":         errOf(c.setDocumentHash(c.issuerAddr, signers...)),
			"setDocumentHashByIssuer": errOf(c.setDocumentHashByIssuer(c.didAddr, signers...)),
		} {
			if err != nil {
				t.Errorf("%s with its own nonce, signer %q: %v", name, addr, err)
			}
		}
	}

	// common.HexToAddress makes the capability's DID address of these two.
	zero := *c.capability
	zero.DIDAddress = common.Address{}.Hex()
	padded := "0x" + strings.Repeat("0", 24) + c.didAddr[2:]

	for name, err := range map[string]error{
		"empty for the zero address": errOf(c.setAttribute(testDocHash, "key/1", zero, WithRPC(url), WithSyncNonce(true), WithDIDSignerProvider(namedSigner{own, ""}))),
		"32 bytes":                   errOf(c.setAttribute(testDocHash, "key/1", *c.capability, WithRPC(url), WithSyncNonce(true), WithDIDSignerProvider(namedSigner{own, padded}))),
	} {
		if err == nil || !strings.Contains(err.Error(), "GetAddress") {
			t.Errorf("setAttribute, %s: %v", name, err)
		}
	}

	if n := requests.Load(); n != 0 {
		t.Errorf("%d nonces read for a sender without an address", n)
	}
}

// A document that is refused costs no signature and no read of the chain.
func TestTheDocumentStandsBeforeAnyoneSigns(t *testing.T) {
	url, requests := chainOf(t)
	didKey, didSigner := fixedKey(t, "22")

	var signed atomic.Int32

	g, err := NewDIDGenerator(WithRPC(url), WithSyncEpoch(true), WithSyncNonce(true),
		WithIssuerSignerProvider(countingSigner{newSigner(t), &signed}), WithDIDSignerProvider(countingSigner{didSigner, &signed}))
	if err != nil {
		t.Fatal(err)
	}

	noController := WithVerificationMethods(did.NewSpec(did.VerificationMethod{Id: "#key-4", Type: "EcdsaSecp256k1VerificationKey2019", PublicKeyHex: didKey}))
	negativeZero := map[string]any{"x": math.Copysign(0, -1)}

	for name, err := range map[string]error{
		"GenerateDID, method":     errOf(g.GenerateDID(t.Context(), did.DIDTypeItem, "", nil, noController)),
		"GenerateDID, metadata":   errOf(g.GenerateDID(t.Context(), did.DIDTypeItem, "", negativeZero)),
		"GenerateDIDTX, method":   errOf(g.GenerateDIDTX(t.Context(), did.DIDTypeItem, didKey, "", nil, noController)),
		"GenerateDIDTX, metadata": errOf(g.GenerateDIDTX(t.Context(), did.DIDTypeItem, didKey, "", negativeZero)),
	} {
		if err == nil || !strings.Contains(err.Error(), "DID document") {
			t.Errorf("%s: %v", name, err)
		}
	}

	if s, r := signed.Load(), requests.Load(); s != 0 || r != 0 {
		t.Errorf("%d signatures and %d requests for a document that is refused", s, r)
	}
}

// The controller is the issuer's DID however its signer writes the address.
func TestTheControllerIsTheIssuersDID(t *testing.T) {
	didKey, didSigner := fixedKey(t, "22")
	_, issuerSigner := fixedKey(t, "11")
	want := did.ToDID(DefaultMethod, issuerSigner.GetAddress())
	bare := namedSigner{issuerSigner, strings.ToUpper(issuerSigner.GetAddress()[2:])}

	res, err := newOfflineGenerator(t).GenerateDIDTX(t.Context(), did.DIDTypeItem, didKey, "", nil,
		WithIssuerSignerProvider(bare), WithDIDSignerProvider(didSigner))
	if err != nil {
		t.Fatal(err)
	}

	if res.Document.Controller != want {
		t.Errorf("controller %s, want %s", res.Document.Controller, want)
	}

	_, err = newOfflineGenerator(t).GenerateDIDTX(t.Context(), did.DIDTypeItem, didKey, "", nil,
		WithIssuerSignerProvider(namedSigner{issuerSigner, ""}), WithDIDSignerProvider(didSigner))
	if err == nil || !strings.Contains(err.Error(), "issuer signer") {
		t.Errorf("an issuer without an address: %v", err)
	}
}

// countingListener is an RPC that counts a connection and then closes it, so a
// call that dials it fails, and only after it was counted.
func countingListener(t *testing.T) (rpcURL string, connections *atomic.Int32) {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })

	connections = new(atomic.Int32)

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}

			connections.Add(1)
			_ = conn.Close()
		}
	}()

	return "ws://" + l.Addr().String(), connections
}

// A ws or ipc RPC given to one call is dialled when its client is made. A call
// that refuses its arguments, or a signer without an address, opens none.
func TestNothingIsDialledForARefusedArgument(t *testing.T) {
	c := newCapabilityCalls(t)
	url, connections := countingListener(t)
	didKey, didSigner := fixedKey(t, "22")
	nameless := namedSigner{didSigner, ""}
	noIssuer, noDID := WithIssuerSignerProvider(nameless), WithDIDSignerProvider(nameless)

	const issuerRole, didRole = `issuer signer address ""`, `did signer address ""`

	// with is the sync options, the listener as RPC, and those of the case.
	with := func(o ...DIDOption) []DIDOption {
		return append([]DIDOption{WithRPC(url), WithSyncEpoch(true), WithSyncNonce(true), WithCapID(testCapID)}, o...)
	}
	sign := func(didType did.DIDType, didAddr, issuerAddr string, o ...DIDOption) func() error {
		return func() error {
			return errOf(c.g.GenerateIssuerSignature(t.Context(), didType, didAddr, issuerAddr, with(o...)...))
		}
	}
	create := func(didType did.DIDType, docHash, didAddr, issuerAddr string, sig *issuer.Signature, o ...DIDOption) func() error {
		return func() error {
			return errOf(c.g.GenerateDIDCreateTransaction(t.Context(), didType, docHash, didAddr, issuerAddr, sig, with(o...)...))
		}
	}
	didTX := func(didType did.DIDType, o ...DIDOption) func() error {
		return func() error {
			return errOf(c.g.GenerateDIDTX(t.Context(), didType, didKey, "", nil, with(append([]DIDOption{WithDIDSignerProvider(didSigner)}, o...)...)...))
		}
	}
	generate := func(didType did.DIDType, o ...DIDOption) func() error {
		return func() error { return errOf(c.g.GenerateDID(t.Context(), didType, "", nil, with(o...)...)) }
	}
	setHash := func(docHash string, sig *issuer.Signature, o ...DIDOption) func() error {
		return func() error {
			return errOf(c.g.GenerateSetDocumentHashTransaction(t.Context(), docHash, c.issuerAddr, sig, with(o...)...))
		}
	}

	const item, unknown = did.DIDTypeItem, did.DIDType(9)

	for name, tt := range map[string]struct {
		call func() error
		says string
	}{
		"issuer signature, type":          {sign(unknown, c.didAddr, c.issuerAddr), "unknown DID type 9"},
		"issuer signature, DID":           {sign(item, "bad", c.issuerAddr), `"bad"`},
		"issuer signature, issuer":        {sign(item, c.didAddr, c.didAddr), "issuer signer"},
		"issuer signature, capID":         {sign(item, c.didAddr, c.issuerAddr, WithCapID("0x12")), "cap"},
		"issuer signature, signer":        {sign(item, c.didAddr, c.issuerAddr, noIssuer), issuerRole},
		"create, type":                    {create(unknown, testDocHash, c.didAddr, c.issuerAddr, c.issuerSig), "unknown DID type 9"},
		"create, hash":                    {create(item, "0x12", c.didAddr, c.issuerAddr, c.issuerSig), "docHash"},
		"create, DID":                     {create(item, testDocHash, "bad", c.issuerAddr, c.issuerSig), `"bad"`},
		"create, issuer":                  {create(item, testDocHash, c.didAddr, "bad", c.issuerSig), `"bad"`},
		"create, capID":                   {create(item, testDocHash, c.didAddr, c.issuerAddr, c.issuerSig, WithCapID("0x12")), "capID"},
		"create, no signature":            {create(item, testDocHash, c.didAddr, c.issuerAddr, nil), "signature"},
		"create, signer":                  {create(item, testDocHash, c.didAddr, c.issuerAddr, c.issuerSig, noDID), didRole},
		"GenerateDIDTX, type":             {didTX(unknown), "unknown DID type 9"},
		"GenerateDIDTX, capID":            {didTX(item, WithCapID("0x12")), "cap"},
		"GenerateDIDTX, issuer":           {didTX(item, noIssuer), issuerRole},
		"GenerateDIDTX, DID signer":       {didTX(item, noDID), didRole},
		"GenerateDID, type":               {generate(unknown), "unknown DID type 9"},
		"GenerateDID, capID":              {generate(item, WithCapID("0x12")), "cap"},
		"GenerateDID, issuer":             {generate(item, noIssuer), issuerRole},
		"setDocumentHash, hash":           {setHash("0x12", c.issuerSig), "docHash"},
		"setDocumentHash, signature":      {setHash(testDocHash, nil), "signature"},
		"setDocumentHash, capID":          {setHash(testDocHash, c.issuerSig, WithCapID("0x12")), "capID"},
		"setDocumentHash, signer":         {setHash(testDocHash, c.issuerSig, noDID), didRole},
		"setDocumentHashByIssuer, DID":    {func() error { return errOf(c.setDocumentHashByIssuer("bad", with()...)) }, `"bad"`},
		"setDocumentHashByIssuer, signer": {func() error { return errOf(c.setDocumentHashByIssuer(c.didAddr, with(noIssuer)...)) }, issuerRole},
		"setAttribute, hash":              {func() error { return errOf(c.setAttribute("0x12", "key/1", *c.capability, with()...)) }, "docHash"},
		"setAttribute, signer":            {func() error { return errOf(c.setAttribute(testDocHash, "key/1", *c.capability, with(noDID)...)) }, didRole},
		"setAttributeByIssuer, DID":       {func() error { return errOf(c.setAttributeByIssuer(testDocHash, "bad", "key/1", with()...)) }, `"bad"`},
		"setAttributeByIssuer, signer": {func() error {
			return errOf(c.setAttributeByIssuer(testDocHash, c.didAddr, "key/1", with(noIssuer)...))
		}, issuerRole},
		"update capability, DID":    {func() error { return errOf(c.updateCapability("bad", with()...)) }, `"bad"`},
		"update capability, signer": {func() error { return errOf(c.updateCapability(c.didAddr, with(noIssuer)...)) }, issuerRole},
	} {
		connections.Store(0)

		if err := tt.call(); err == nil || !strings.Contains(err.Error(), tt.says) || strings.Contains(tt.says, "signer address") && !strings.Contains(err.Error(), "GetAddress must return") {
			t.Errorf("%s: %v, want it to name %s", name, err, tt.says)
		}
		if n := connections.Load(); n != 0 {
			t.Errorf("%s: %d connections", name, n)
		}
	}

	// The listener does count: arguments that pass are dialled for.
	connections.Store(0)

	if err := sign(item, c.didAddr, c.issuerAddr)(); err == nil || connections.Load() != 1 {
		t.Errorf("good arguments: %d connections, %v", connections.Load(), err)
	}
}

// clients counts the connections a server got and those still open.
type clients struct{ got, open atomic.Int32 }

// webSocketRPC is an RPC server over ws that gives each request answer, the
// member of a JSON-RPC response after the id.
func webSocketRPC(t *testing.T, answer string) (rpcURL string, conns *clients) {
	t.Helper()

	conns = new(clients)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := new(websocket.Upgrader).Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade: %v", err)

			return
		}

		conns.got.Add(1)
		conns.open.Add(1)
		defer conns.open.Add(-1)
		defer func() { _ = conn.Close() }()

		for {
			var req struct {
				ID json.RawMessage `json:"id"`
			}
			if conn.ReadJSON(&req) != nil {
				return
			}
			if conn.WriteMessage(websocket.TextMessage, []byte(`{"jsonrpc":"2.0","id":`+string(req.ID)+`,`+answer+`}`)) != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)

	return "ws" + strings.TrimPrefix(server.URL, "http"), conns
}

// The client a call opens for itself is closed however the call ends. Each row
// reads one thing alone, so a call that ignores one of the two options opens no
// connection and is counted here.
func TestAPerCallClientIsClosed(t *testing.T) {
	c := newCapabilityCalls(t)
	key, didSigner := fixedKey(t, "22")
	createDIDTX := func(o ...DIDOption) error {
		return errOf(c.g.GenerateDIDTX(t.Context(), did.DIDTypePeople, key, "", nil, append(o, WithDIDSignerProvider(didSigner))...))
	}

	// The epoch is a contract's answer, one 32-byte word; the nonce is a number.
	const epoch = `"result":"0x0000000000000000000000000000000000000000000000000000000000000005"`
	const nonce = `"result":"0x5"`
	const failure = `"error":{"code":-32000,"message":"not today"}`

	for _, tc := range []struct {
		reads  string
		answer string
		option DIDOption
		calls  map[string]func(...DIDOption) error
	}{
		{"nonce", nonce, WithSyncNonce(true), map[string]func(...DIDOption) error{
			"GenerateDIDTX": createDIDTX,
			"create": func(o ...DIDOption) error {
				return errOf(c.create(testDocHash, c.didAddr, c.issuerAddr, o...))
			},
			"setDocumentHash":         func(o ...DIDOption) error { return errOf(c.setDocumentHash(c.issuerAddr, o...)) },
			"setDocumentHashByIssuer": func(o ...DIDOption) error { return errOf(c.setDocumentHashByIssuer(c.didAddr, o...)) },
			"setAttribute": func(o ...DIDOption) error {
				return errOf(c.setAttribute(testDocHash, "key/1", *c.capability, o...))
			},
			"setAttributeByIssuer": func(o ...DIDOption) error {
				return errOf(c.setAttributeByIssuer(testDocHash, c.didAddr, "key/1", o...))
			},
		}},
		{"epoch", epoch, WithSyncEpoch(true), map[string]func(...DIDOption) error{
			"GenerateDIDTX":    createDIDTX,
			"issuerSignature":  func(o ...DIDOption) error { return errOf(c.issuerSignature(c.didAddr, c.issuerAddr, o...)) },
			"updateCapability": func(o ...DIDOption) error { return errOf(c.updateCapability(c.didAddr, o...)) },
		}},
	} {
		for name, call := range tc.calls {
			for _, answer := range []string{tc.answer, failure} {
				url, conns := webSocketRPC(t, answer)
				if err := call(WithRPC(url), tc.option); (answer == failure) != (err != nil) {
					t.Errorf("%s reading the %s, answered %s: %v", name, tc.reads, answer, err)
				}

				// The server sees the end of a connection a moment after the call.
				for end := time.Now().Add(5 * time.Second); conns.open.Load() != 0 && time.Now().Before(end); {
					time.Sleep(time.Millisecond)
				}
				if got, open := conns.got.Load(), conns.open.Load(); got != 1 || open != 0 {
					t.Errorf("%s reading the %s, answered %s: %d connections, %d still open; want 1 and 0", name, tc.reads, answer, got, open)
				}
			}
		}
	}
}

// A call that reads nothing from the chain works with no endpoint to reach.
func TestNothingToReadOpensNoConnection(t *testing.T) {
	c := newCapabilityCalls(t)
	key, didSigner := fixedKey(t, "22")
	url, dials := countingListener(t)

	for name, err := range map[string]error{
		"GenerateDIDTX": errOf(c.g.GenerateDIDTX(t.Context(), did.DIDTypePeople, key, "", nil,
			WithDIDSignerProvider(didSigner), WithRPC(url))),
		"issuerSignature":         errOf(c.issuerSignature(c.didAddr, c.issuerAddr, WithRPC(url))),
		"updateCapability":        errOf(c.updateCapability(c.didAddr, WithRPC(url))),
		"create":                  errOf(c.create(testDocHash, c.didAddr, c.issuerAddr, WithRPC(url))),
		"setDocumentHash":         errOf(c.setDocumentHash(c.issuerAddr, WithRPC(url))),
		"setDocumentHashByIssuer": errOf(c.setDocumentHashByIssuer(c.didAddr, WithRPC(url))),
		"setAttribute":            errOf(c.setAttribute(testDocHash, "key/1", *c.capability, WithRPC(url))),
		"setAttributeByIssuer":    errOf(c.setAttributeByIssuer(testDocHash, c.didAddr, "key/1", WithRPC(url))),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := dials.Load(); got != 0 {
		t.Errorf("%d connections, want none", got)
	}
}
