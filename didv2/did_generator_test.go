package didv2

import (
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/mr-tron/base58"

	"github.com/pilacorp/go-credential-sdk/didv2/did"
	"github.com/pilacorp/go-credential-sdk/didv2/signer"
)

// resolveConfig hands every caller a copy of baseConfig; the copy must own its
// ExtraVMs backing array, or per-call WithVerificationMethods appends (which
// GenerateDID always does) land in the shared one. Run under -race.
func TestResolveConfig_ExtraVMsCopyIsIndependent(t *testing.T) {
	var base []did.VerificationMethodSpec
	for i := 0; i < 3; i++ { // 3 appends leave spare capacity (len 3, cap 4)
		base = append(base, did.NewSpec(did.NewSecp256k1VM("did:nda:0xabc", fmt.Sprintf("#base-%d", i), "0x02aa")))
	}
	if cap(base) == len(base) {
		t.Skip("runtime left no spare capacity; the shared-slot scenario cannot be exercised")
	}
	g := &DIDGenerator{baseConfig: &DIDConfig{Method: "did:nda", CapID: "cap", ExtraVMs: base}}

	const n = 50
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			mine := did.NewSpec(did.NewSecp256k1VM("did:nda:0xabc", fmt.Sprintf("#mine-%d", i), "0x02aa"))
			cfg := g.resolveConfig(WithVerificationMethods(mine))
			if len(cfg.ExtraVMs) != 4 || cfg.ExtraVMs[3].VM.Id != mine.VM.Id {
				t.Errorf("goroutine %d: ExtraVMs = %d entries, last %q; want 4 ending in %q",
					i, len(cfg.ExtraVMs), cfg.ExtraVMs[len(cfg.ExtraVMs)-1].VM.Id, mine.VM.Id)
			}
		}(i)
	}
	wg.Wait()

	if len(g.baseConfig.ExtraVMs) != 3 {
		t.Errorf("baseConfig.ExtraVMs grew to %d entries", len(g.baseConfig.ExtraVMs))
	}
}

// newOfflineGenerator builds a generator that never touches the chain: epoch and
// nonce stay at their defaults, so only the local signers are exercised.
func newOfflineGenerator(t *testing.T) *DIDGenerator {
	t.Helper()

	issuerKey, err := did.GenerateECDSAKeyPair()
	if err != nil {
		t.Fatalf("generate issuer key: %v", err)
	}
	issuerSigner, err := signer.NewDefaultProvider(issuerKey.GetPrivateKeyHex())
	if err != nil {
		t.Fatalf("issuer signer: %v", err)
	}

	g, err := NewDIDGenerator(WithIssuerSignerProvider(issuerSigner))
	if err != nil {
		t.Fatalf("new generator: %v", err)
	}
	return g
}

func vmIDs(doc *did.DIDDocument) []string {
	ids := make([]string, 0, len(doc.VerificationMethod))
	for _, vm := range doc.VerificationMethod {
		ids = append(ids, vm.Id)
	}
	return ids
}

// Default GenerateDID must publish only #key-1, so one on-chain attribute record
// still describes the document and the CID context stays out.
func TestGenerateDID_DefaultPublishesOneVM(t *testing.T) {
	res, err := newOfflineGenerator(t).GenerateDID(t.Context(), did.DIDTypeItem, "", nil)
	if err != nil {
		t.Fatalf("GenerateDID: %v", err)
	}

	if got := len(res.Document.VerificationMethod); got != 1 {
		t.Fatalf("got %d verification methods %v, want 1", got, vmIDs(res.Document))
	}
	if vm := res.Document.VerificationMethod[0]; vm.PublicKeyHex == "" || vm.PublicKeyMultibase != "" {
		t.Errorf("#key-1 must carry hex only: %+v", vm)
	}
	for _, ctx := range res.Document.Context {
		if ctx == "https://www.w3.org/ns/cid/v1" {
			t.Error("CID context published without a Multikey VM")
		}
	}
	if res.Secret == nil || res.Secret.PrivateKeyHex == "" {
		t.Error("secret missing: #key-2 could not be derived later")
	}
}

// WithP256VerificationMethod adds #key-2 as a Multikey and pulls in the CID context.
func TestGenerateDID_WithP256VM(t *testing.T) {
	res, err := newOfflineGenerator(t).GenerateDID(t.Context(), did.DIDTypeItem, "", nil, WithP256VerificationMethod())
	if err != nil {
		t.Fatalf("GenerateDID: %v", err)
	}

	if got := len(res.Document.VerificationMethod); got != 2 {
		t.Fatalf("got %d verification methods %v, want 2", got, vmIDs(res.Document))
	}

	var key2 did.VerificationMethod
	for _, vm := range res.Document.VerificationMethod {
		if vm.Id == res.DID+"#key-2" {
			key2 = vm
		}
	}
	if key2.Id == "" {
		t.Fatalf("no #key-2 in %v", vmIDs(res.Document))
	}
	if key2.Type != "Multikey" || key2.PublicKeyMultibase == "" || key2.PublicKeyHex != "" {
		t.Errorf("#key-2 must be a Multikey carrying multibase only: %+v", key2)
	}

	var hasCID bool
	for _, ctx := range res.Document.Context {
		if ctx == "https://www.w3.org/ns/cid/v1" {
			hasCID = true
		}
	}
	if !hasCID {
		t.Error("CID context missing for a Multikey VM")
	}
}

// WithSecp256k1JsonWebKeyVerificationMethod adds the secp256k1 key of #key-1 as a
// JsonWebKey, at the number after the P-256 key when that is asked for too.
func TestGenerateDID_WithJsonWebKeyVM(t *testing.T) {
	for name, tc := range map[string]struct {
		opts []DIDOption
		want []string
	}{
		"jwk only":   {[]DIDOption{WithSecp256k1JsonWebKeyVerificationMethod()}, []string{"#key-1", "#key-2"}},
		"p256 + jwk": {[]DIDOption{WithP256VerificationMethod(), WithSecp256k1JsonWebKeyVerificationMethod()}, []string{"#key-1", "#key-2", "#key-3"}},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := newOfflineGenerator(t).GenerateDID(t.Context(), did.DIDTypeItem, "", nil, tc.opts...)
			if err != nil {
				t.Fatalf("GenerateDID: %v", err)
			}

			var got []string
			for _, vm := range res.Document.VerificationMethod {
				got = append(got, strings.TrimPrefix(vm.Id, res.DID))
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("verification methods %v, want %v", got, tc.want)
			}

			key1 := res.Document.FindVerificationMethod("#key-1")
			kid := tc.want[len(tc.want)-1]
			jwkVM := res.Document.FindVerificationMethod(kid)
			if jwkVM.Type != "JsonWebKey" || jwkVM.PublicKeyHex != "" || len(jwkVM.PublicKeyJwk) != 5 {
				t.Fatalf("%s must be a JsonWebKey carrying a JWK only: %+v", kid, jwkVM)
			}
			same, err := did.NewSecp256k1JsonWebKeyVM(res.DID, kid, key1.PublicKeyHex)
			if err != nil {
				t.Fatal(err)
			}
			if jwkVM.PublicKeyJwk["x"] != same.PublicKeyJwk["x"] || jwkVM.PublicKeyJwk["y"] != same.PublicKeyJwk["y"] {
				t.Fatalf("%s does not hold the key of #key-1", kid)
			}

			// The chain record keeps crv, x and y only: a document rebuilt from
			// them has the published hash.
			want, err := res.Document.Hash()
			if err != nil {
				t.Fatal(err)
			}
			crv, x, y := jwkVM.PublicKeyJwk["crv"].(string), jwkVM.PublicKeyJwk["x"].(string), jwkVM.PublicKeyJwk["y"].(string)
			jwkVM.PublicKeyJwk, err = did.PublicKeyJwk(crv, x, y)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := res.Document.Hash(); err != nil || got != want {
				t.Errorf("hash after a rebuild %s, %v, want %s", got, err, want)
			}
			for _, rel := range [][]string{res.Document.Authentication, res.Document.AssertionMethod} {
				if !slices.Contains(rel, res.DID+kid) {
					t.Errorf("%s missing from %v", kid, rel)
				}
			}
			if err := res.Document.Validate(); err != nil {
				t.Fatalf("Validate: %v", err)
			}
		})
	}
}

// GenerateDIDTX numbers the JsonWebKey as GenerateDID does, so a transaction rebuilt
// from the public key has the document hash of the first one.
func TestGenerateDIDTX_RebuildsTheDocumentOfGenerateDID(t *testing.T) {
	g := newOfflineGenerator(t)
	res, err := g.GenerateDID(t.Context(), did.DIDTypeItem, "", nil,
		WithP256VerificationMethod(), WithSecp256k1JsonWebKeyVerificationMethod())
	if err != nil {
		t.Fatalf("GenerateDID: %v", err)
	}
	didSigner, err := signer.NewDefaultProvider(res.Secret.PrivateKeyHex)
	if err != nil {
		t.Fatal(err)
	}

	key1 := res.Document.FindVerificationMethod("#key-1")
	key2 := res.Document.FindVerificationMethod("#key-2")
	again, err := g.GenerateDIDTX(t.Context(), did.DIDTypeItem, key1.PublicKeyHex, "", nil,
		WithDIDSignerProvider(didSigner),
		WithVerificationMethods(did.NewSpec(*key2)),
		WithP256VerificationMethod(), // no effect: there is no P-256 key here
		WithSecp256k1JsonWebKeyVerificationMethod())
	if err != nil {
		t.Fatalf("GenerateDIDTX: %v", err)
	}

	if got, want := strings.Join(vmIDs(again.Document), " "), strings.Join(vmIDs(res.Document), " "); got != want {
		t.Fatalf("verification methods %s, want %s", got, want)
	}
	want, err := res.Document.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := again.Document.Hash(); err != nil || got != want {
		t.Errorf("hash %s, %v, want %s", got, err, want)
	}
}

// #key-1 is the DID key; each method the generator adds takes the lowest number
// that is free, the P-256 key before the JsonWebKey. The caller's ids stay.
func TestGenerateDID_NumbersItsKeys(t *testing.T) {
	const p256, jwk = "Multikey", "JsonWebKey"

	extraKeys := []string{}
	for _, b := range []string{"33", "44"} {
		key, _ := fixedKey(t, b)
		extraKeys = append(extraKeys, key)
	}

	for name, tc := range map[string]struct {
		extra     []string
		p256, jwk string // the wanted ids; "" leaves the option out
	}{
		"P-256":                         {nil, "#key-2", ""},
		"JsonWebKey":                    {nil, "", "#key-2"},
		"both":                          {nil, "#key-2", "#key-3"},
		"beside #key-9":                 {[]string{"#key-9"}, "#key-2", "#key-3"},
		"beside #key-3":                 {[]string{"#key-3"}, "#key-2", "#key-4"},
		"beside #key-2":                 {[]string{"#key-2"}, "#key-3", "#key-4"},
		"beside #key-3 and #key-2":      {[]string{"#key-3", "#key-2"}, "#key-4", "#key-5"},
		"JsonWebKey beside #key-2":      {[]string{"#key-2"}, "", "#key-3"},
		"beside #KEY-2":                 {[]string{"#KEY-2"}, "#key-3", "#key-4"},
		"beside #auth and #key-02":      {[]string{"#auth", "#key-02"}, "#key-2", "#key-3"},
		"beside a method of other DIDs": {[]string{"did:nda:0xabc#key-2"}, "#key-2", "#key-3"},
	} {
		t.Run(name, func(t *testing.T) {
			var (
				options []DIDOption
				want    = []string{"#key-1"}
			)

			// The JsonWebKey option comes first, to show the order does not count.
			if tc.jwk != "" {
				options = append(options, WithSecp256k1JsonWebKeyVerificationMethod())
			}
			if tc.p256 != "" {
				options = append(options, WithP256VerificationMethod())
			}
			for i, id := range tc.extra {
				vm := did.NewSecp256k1VM("did:nda:0xabc", id, extraKeys[i])
				vm.Id = id
				options = append(options, WithVerificationMethods(did.NewSpec(vm)))
				want = append(want, id)
			}

			res, err := newOfflineGenerator(t).GenerateDID(t.Context(), did.DIDTypeItem, "", nil, options...)
			if err != nil {
				t.Fatal(err)
			}

			for _, added := range []struct{ id, vmType string }{{tc.p256, p256}, {tc.jwk, jwk}} {
				if added.id == "" {
					continue
				}
				want = append(want, added.id)
				if vm := res.Document.FindVerificationMethod(added.id); vm == nil || vm.Type != added.vmType {
					t.Errorf("%s = %+v, want a %s", added.id, vm, added.vmType)
				}
			}

			got := vmIDs(res.Document)
			for i := range got {
				got[i] = strings.TrimPrefix(got[i], res.DID)
			}
			if !slices.Equal(got, want) {
				t.Errorf("methods %v, want %v", got, want)
			}
		})
	}
}

// #key-1 is the DID key, so a method of the caller cannot have that id.
func TestGenerateDID_RefusesASecondKey1(t *testing.T) {
	extraKey, _ := fixedKey(t, "33")
	extra := did.NewSecp256k1VM("did:nda:0xabc", "#key-1", extraKey)
	extra.Id = "#key-1"

	_, err := newOfflineGenerator(t).GenerateDID(t.Context(), did.DIDTypeItem, "", nil,
		WithVerificationMethods(did.NewSpec(extra)), WithP256VerificationMethod())
	if err == nil || !strings.Contains(err.Error(), "duplicate id") {
		t.Errorf("error %v, want a duplicate id", err)
	}
}

// The two documents are what didv2 v1.10.0 wrote for a DID with the P-256 option,
// alone and beside the caller's #key-9 and #key-4, with the DID, the issuer and the
// keys replaced by a name. The purposes keep the order of the methods.
func TestGenerateDID_KeepsTheDocumentsOfV1_10_0(t *testing.T) {
	const (
		head = `{"@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/v1","https://www.w3.org/ns/cid/v1"],"id":"DID","controller":"ISSUER","verificationMethod":[{"id":"DID#key-1","type":"EcdsaSecp256k1VerificationKey2019","controller":"DID","publicKeyHex":"KEY1"},`
		p256 = `{"id":"DID#key-2","type":"Multikey","controller":"DID","publicKeyMultibase":"P256"}],`
		tail = `"didDocumentMetadata":{"hash":"0xabc","name":"n","type":"item"}}`
	)

	key9, _ := fixedKey(t, "33")
	key4, _ := fixedKey(t, "44")
	_, issuerSigner := fixedKey(t, "11")

	g, err := NewDIDGenerator(WithRPC(""), WithIssuerSignerProvider(issuerSigner), WithCapID(testCapID))
	if err != nil {
		t.Fatal(err)
	}

	extra := func(id, key string, purposes ...did.VerificationPurpose) DIDOption {
		return WithVerificationMethods(did.NewSpec(did.NewSecp256k1VM("did:nda:0xabc", id, key), purposes...))
	}

	for name, tc := range map[string]struct {
		options []DIDOption
		want    string
	}{
		"alone": {nil,
			head + p256 + `"authentication":["DID#key-1","DID#key-2"],"assertionMethod":["DID#key-1","DID#key-2"],` + tail},
		"beside extra methods": {
			[]DIDOption{extra("#key-9", key9, did.PurposeAuthentication), extra("#key-4", key4)},
			head +
				`{"id":"did:nda:0xabc#key-9","type":"EcdsaSecp256k1VerificationKey2019","controller":"did:nda:0xabc","publicKeyHex":"` + key9 + `"},` +
				`{"id":"did:nda:0xabc#key-4","type":"EcdsaSecp256k1VerificationKey2019","controller":"did:nda:0xabc","publicKeyHex":"` + key4 + `"},` +
				p256 +
				`"authentication":["DID#key-1","did:nda:0xabc#key-9","did:nda:0xabc#key-4","DID#key-2"],` +
				`"assertionMethod":["DID#key-1","did:nda:0xabc#key-4","DID#key-2"],` + tail},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := g.GenerateDID(t.Context(), did.DIDTypeItem, "0xabc", map[string]any{"name": "n"},
				append(tc.options, WithP256VerificationMethod())...)
			if err != nil {
				t.Fatal(err)
			}

			got, err := json.Marshal(res.Document)
			if err != nil {
				t.Fatal(err)
			}

			scalar, err := hex.DecodeString(strings.TrimPrefix(res.Secret.PrivateKeyHex, "0x"))
			if err != nil {
				t.Fatal(err)
			}
			secp, err := crypto.ToECDSA(scalar)
			if err != nil {
				t.Fatal(err)
			}
			p256Key, err := ecdh.P256().NewPrivateKey(scalar)
			if err != nil {
				t.Fatal(err)
			}
			point := p256Key.PublicKey().Bytes() // 0x04 || x || y
			// CID 1.0 §2.2.2: "z", then base58btc of 0x8024 and the compressed key.
			compressed := append([]byte{0x80, 0x24, 2 + point[64]&1}, point[1:33]...)

			want := strings.NewReplacer(
				"DID", "did:nda:"+strings.ToLower(crypto.PubkeyToAddress(secp.PublicKey).Hex()),
				"ISSUER", "did:nda:"+strings.ToLower(issuerSigner.GetAddress()),
				"KEY1", "0x"+hex.EncodeToString(crypto.CompressPubkey(&secp.PublicKey)),
				"P256", "z"+base58.Encode(compressed),
			).Replace(tc.want)
			if string(got) != want {
				t.Errorf("document\n%s\nwant\n%s", got, want)
			}
		})
	}
}
