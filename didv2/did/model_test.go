package did

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
)

func TestDIDDocument_Validate(t *testing.T) {
	vm := func(fragment string) VerificationMethod { return NewSecp256k1VM(testDID, fragment, "0x02aa") }

	tests := []struct {
		name    string
		doc     *DIDDocument
		wantErr string // empty means valid
	}{
		{"nil document", nil, "nil"},
		{"empty document", &DIDDocument{}, `id "" is not a DID`},
		{"a DID alone", &DIDDocument{Id: testDID, Controller: testDID}, ""},
		{"single vm with both purposes",
			&DIDDocument{
				Id: testDID, Controller: testDID,
				VerificationMethod: []VerificationMethod{vm("#key-1")},
				Authentication:     []string{testDID + "#key-1"},
				AssertionMethod:    []string{testDID + "#key-1"},
			}, ""},
		{"two distinct vms",
			&DIDDocument{
				Id: testDID, Controller: testDID,
				VerificationMethod: []VerificationMethod{vm("#key-1"), vm("#key-2")},
				Authentication:     []string{testDID + "#key-1", testDID + "#key-2"},
			}, ""},
		{"empty vm id",
			&DIDDocument{Id: testDID, Controller: testDID, VerificationMethod: []VerificationMethod{{Type: "EcdsaSecp256k1VerificationKey2019"}}},
			"verificationMethod[0]: id is empty"},
		{"duplicate vm id",
			&DIDDocument{Id: testDID, Controller: testDID, VerificationMethod: []VerificationMethod{vm("#key-1"), vm("#key-1")}},
			`duplicate id "` + testDID + `#key-1" (#key-1 is reserved by GenerateDID)`},
		{"relationships use relative fragment references",
			&DIDDocument{
				Id: testDID, Controller: testDID,
				VerificationMethod: []VerificationMethod{vm("#key-1"), vm("#key-2")},
				Authentication:     []string{"#key-1", testDID + "#key-2"},
				AssertionMethod:    []string{"#key-2"},
			}, ""},
		{"relative fragment references unknown vm",
			&DIDDocument{
				Id: testDID, Controller: testDID,
				VerificationMethod: []VerificationMethod{vm("#key-1")},
				Authentication:     []string{"#ghost"},
			}, `authentication references unknown verification method "#ghost"`},
		{"authentication references unknown vm",
			&DIDDocument{
				Id: testDID, Controller: testDID,
				VerificationMethod: []VerificationMethod{vm("#key-1")},
				Authentication:     []string{testDID + "#ghost"},
			}, `authentication references unknown verification method "` + testDID + `#ghost"`},
		{"assertionMethod references unknown vm",
			&DIDDocument{
				Id: testDID, Controller: testDID,
				VerificationMethod: []VerificationMethod{vm("#key-1")},
				AssertionMethod:    []string{testDID + "#ghost"},
			}, `assertionMethod references unknown verification method "` + testDID + `#ghost"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.doc.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate: unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Validate: expected error containing %q, got nil", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Validate: error %q does not contain %q", err, tt.wantErr)
			}
		})
	}
}

// DID Core 1.0 §5.1.1, §5.1.2 and §5.2: the document's id, its controller and the
// controller of each method are DIDs, by the syntax of §3.1.
func TestDIDDocument_Validate_DIDs(t *testing.T) {
	places := map[string]func(*DIDDocument, string){
		`id `:         func(d *DIDDocument, s string) { d.Id = s },
		`controller `: func(d *DIDDocument, s string) { d.Controller = s },
		`verificationMethod[1] ("` + keysDID + `#key-2"): controller `: func(d *DIDDocument, s string) {
			d.VerificationMethod[1].Controller = s
		},
	}

	for did, valid := range map[string]bool{
		"did:nda:0x11": true, "did:nda:testnet:0xAb": true, "did:web:a.example": true, "did:web:a::b": true,
		"did:x::a": true, "did:x:%3a": true, "did:9:a": true, "did:x:-._": true,

		"": false, "nda": false, "did:x": false, "did:x:": false, "did:x:a:": false, "did::a": false, "did:X:a": false,
		"DID:x:a": false, "did:x-y:a": false, "did:x:%zz": false, "did:x:%2": false, "did:x:a\n": false, " did:x:a": false,
		"did:x:a b": false, "did:x:a#k": false, "did:x:a/p": false, "did:x:a?q": false, "did:x:é": false,
	} {
		for place, set := range places {
			for _, revoked := range []bool{false, true} {
				doc := docWith(hexVM("#key-1", kHex), hexVM("#key-2", otherHex))
				if revoked {
					doc.VerificationMethod[1].Revoked = &t1
				}
				set(doc, did)

				err := doc.Validate()
				if valid && err != nil {
					t.Errorf("%s%q: %v", place, did, err)
				}
				if !valid && (err == nil || !strings.HasPrefix(err.Error(), place+strconv.Quote(did)+" is not a DID")) {
					t.Errorf("%s%q, revoked %v: %v", place, did, revoked, err)
				}
			}
		}
	}
}

// The type writes the member even when it is empty, so a document that leaves its
// optional controller out is refused before it is hashed as "controller":"".
func TestDIDDocument_Validate_NoController(t *testing.T) {
	var doc DIDDocument
	if err := json.Unmarshal([]byte(`{"id":"`+keysDID+`"}`), &doc); err != nil {
		t.Fatal(err)
	}
	if err := doc.Validate(); err == nil || !strings.Contains(err.Error(), "set it to the DID of the issuer") {
		t.Errorf("Validate: %v", err)
	}
}

// CID 1.0 §2.3.1 and §2.3.2: a purpose list may be left out; one that is present
// has one or more methods.
func TestDIDDocument_Validate_PurposeListWithoutMethod(t *testing.T) {
	const method = `"id":"` + keysDID + `","controller":"` + keysDID + `","verificationMethod":[{"id":"` + keysDID + `#key-1","type":"EcdsaSecp256k1VerificationKey2019","controller":"` + keysDID + `","publicKeyHex":"` + kHex + `"}]`

	for lists, refused := range map[string]string{
		`"authentication":[],"assertionMethod":["#key-1"]`:   "authentication §2.3.1",
		`"authentication":["#key-1"],"assertionMethod":[]`:   "assertionMethod §2.3.2",
		`"authentication":[],"assertionMethod":[]`:           "authentication §2.3.1",
		`"assertionMethod":[]`:                               "assertionMethod §2.3.2",
		`"assertionMethod":["#key-1"]`:                       "",
		`"authentication":["#key-1"]`:                        "",
		`"authentication":null,"assertionMethod":["#key-1"]`: "",
		`"authentication":["#key-1"],"assertionMethod":null`: "",
	} {
		t.Run(lists, func(t *testing.T) {
			var doc DIDDocument
			if err := json.Unmarshal([]byte("{"+method+","+lists+"}"), &doc); err != nil {
				t.Fatal(err)
			}
			err := doc.Validate()
			if refused == "" {
				if err != nil {
					t.Errorf("Validate: %v", err)
				}
				return
			}

			list, section, _ := strings.Cut(refused, " ")
			if err == nil || !strings.HasPrefix(err.Error(), list+" lists no verification method") || !strings.Contains(err.Error(), section) {
				t.Errorf("Validate: %v, want %s refused by %s", err, list, section)
			}
		})
	}
}

// GenerateDIDDocument still builds whatever it is given — Validate is what
// catches an extra VM colliding with the generator's own #key-1 / #key-2.
func TestGenerateDIDDocument_ValidateCatchesReservedFragment(t *testing.T) {
	for _, fragment := range []string{"#key-1", "#key-2"} {
		t.Run(fragment, func(t *testing.T) {
			extra := NewSpec(NewSecp256k1VM(testDID, fragment, "0x03bb"))
			p256, err := NewP256MultikeyVM(testDID, "#key-2", p256PubFromSecretMultibase(t, w3cP256SecretMultibase))
			if err != nil {
				t.Fatalf("p256 vm: %v", err)
			}
			// Mirror GenerateDID: caller extras first, then the generator's P-256 VM.
			doc := GenerateDIDDocument("0x02aa", testDID, "", testIssuer, DIDTypePeople, nil, extra, NewSpec(p256))

			err = doc.Validate()
			if err == nil {
				t.Fatalf("expected duplicate %s to be rejected, got valid document with %d VMs", fragment, len(doc.VerificationMethod))
			}
			if !strings.Contains(err.Error(), `duplicate id "`+testDID+fragment+`"`) {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestGenerateDIDDocument_DefaultIsValid(t *testing.T) {
	p256, err := NewP256MultikeyVM(testDID, "#key-2", p256PubFromSecretMultibase(t, w3cP256SecretMultibase))
	if err != nil {
		t.Fatalf("p256 vm: %v", err)
	}
	doc := GenerateDIDDocument("0x02aa", testDID, "", testIssuer, DIDTypePeople, nil, NewSpec(p256))
	if err := doc.Validate(); err != nil {
		t.Fatalf("default generator document should validate: %v", err)
	}
}

// TestDIDDocument_Validate_KeyMaterial guards that the key material rule
// AddVerificationMethod enforces also covers documents built by other routes
// — GenerateDIDDocument with caller-supplied VMs, or one unmarshalled from a
// registrar or the chain.
func TestDIDDocument_Validate_KeyMaterial(t *testing.T) {
	tests := map[string]VerificationMethod{
		"no key material": {
			Id: testDID + "#key-1", Type: secp256k1VMType, Controller: testDID,
		},
		"both hex and multibase": {
			Id: testDID + "#key-1", Type: secp256k1VMType, Controller: testDID,
			PublicKeyHex:       "0x02aa",
			PublicKeyMultibase: w3cP256PublicMultibase,
		},
		"jwk without x, y": {
			Id: testDID + "#key-1", Type: "JsonWebKey2020", Controller: testDID,
			PublicKeyJwk: map[string]any{"kty": "EC", "crv": "P-256"},
		},
		"multibase typed as secp256k1": {
			Id: testDID + "#key-1", Type: secp256k1VMType, Controller: testDID,
			PublicKeyMultibase: w3cP256PublicMultibase,
		},
		"hex typed as Multikey": {
			Id: testDID + "#key-1", Type: multikeyVMType, Controller: testDID,
			PublicKeyHex: "0x02aa",
		},
		"empty type": {
			Id: testDID + "#key-1", Controller: testDID,
			PublicKeyHex: "0x02aa",
		},
	}

	for name, vm := range tests {
		t.Run(name, func(t *testing.T) {
			doc := &DIDDocument{Id: testDID, Controller: testDID, VerificationMethod: []VerificationMethod{vm}}
			if err := doc.Validate(); err == nil || strings.Contains(err.Error(), "is not a DID") {
				t.Fatalf("expected Validate to reject %s for its key material, got %v", name, err)
			}
		})
	}
}

// A document whose keys each sit in one method and that has no JsonWebKey gets
// the results it got before keys were linked across methods. The hashes were
// taken from commit 8db8f15e.
func TestOneMethodPerKey_KeepsHashes(t *testing.T) {
	// CID 1.0 §2.2.2, Example 9: a key this package does not read as a point.
	const ed25519 = "z6MkmM42vxfqZQsv4ehtTjFFxQ4sQKS2w6WR7emozFAn5cxu"

	for name, tc := range map[string]struct {
		key2 string
		want []string // after: nothing, add, rotate, revoke, raise, a refused revoke
	}{
		"P-256": {pMultikey, []string{
			"0x5bebce36ccd9711b87ecba5938481b2ad8240fb2108ed765a53025d015eef07d",
			"0x9905824d008df2a7670b4ac97df3043334a63f19b18984e86be395111b2d9de9",
			"0xd32094e7bafab1e659099e61417bad1dde081bbca024fd02fb6336d2fcc6ecb6",
			"0x523dcc71e0e8f12c9057d9b6c2cf80f6307bd88abcb01053b4a3586cc5688dd6",
			"0xad3f2384cfba3e6e08f5384fdb44ec2ec8a15cbd72a3d109e9adfc4f11180f9d",
			"0xad3f2384cfba3e6e08f5384fdb44ec2ec8a15cbd72a3d109e9adfc4f11180f9d",
		}},
		"Ed25519": {ed25519, []string{
			"0xe0fb4f283ff53816bfd5586015ac4c1106a551c91caa9b9d1a744a41ac6cf7b8",
			"0xfe53a952c653905ef1b57a341ef679427cd07e4d7b83b27eeaa6bb470804ba39",
			"0x6ae4bdb7b243711c7cbe124fdfb0b1962ca6dbde2d7483908f3375bf32411c1d",
			"0x7ef4310e5a9f204ba558856474d3950944f35dea85acadee28473c0dc648fa93",
			"0x97ea60db525bd25b3a36f324030d38f8c40f56c84d6ec7110875b3299ed192cb",
			"0x97ea60db525bd25b3a36f324030d38f8c40f56c84d6ec7110875b3299ed192cb",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			doc := docWith(hexVM("#key-1", "0x"+kHex), multikeyVM("#key-2", tc.key2))
			steps := []func() error{
				func() error { return doc.Validate() },
				func() error {
					_, err := doc.AddVerificationMethod(VerificationMethod{PublicKeyHex: otherHex}, bothPurposes[:1])
					return err
				},
				func() error {
					// The point of otherHex with the other y: a key not in the document.
					_, err := doc.RotateVerificationMethod("#key-1", VerificationMethod{PublicKeyHex: "03" + otherHex[2:]}, "", t1)
					return err
				},
				func() error { return doc.RevokeVerificationMethod("#key-2", "superseded", t2) },
				func() error { return doc.RevokeVerificationMethod("#key-2", "keyCompromise", t3) },
				func() error {
					if err := doc.RevokeVerificationMethod("#key-2", "keyCompromise", t1); !errors.Is(err, ErrAlreadyRevoked) {
						t.Errorf("third revoke: %v, want ErrAlreadyRevoked", err)
					}
					return nil
				},
			}
			for i, step := range steps {
				if err := step(); err != nil {
					t.Fatalf("step %d: %v", i, err)
				}
				got, err := doc.Hash()
				if err != nil {
					t.Fatal(err)
				}
				if got != tc.want[i] {
					t.Errorf("step %d: hash %s, want %s", i, got, tc.want[i])
				}
			}
		})
	}
}

// A nil list of methods is left out of the JSON and an empty one stays. The hash
// is the one that didv2 v1.10.0 gives, and a list that is absent counts there as
// null.
func TestDIDDocument_NilLists(t *testing.T) {
	const (
		head    = `{"@context":["https://www.w3.org/ns/did/v1"],"id":"did:nda:0xabc","controller":"did:nda:0xissuer"`
		methods = `,"verificationMethod":[{"id":"did:nda:0xabc#key-1","type":"EcdsaSecp256k1VerificationKey2019","controller":"did:nda:0xabc","publicKeyHex":"0x02aa"}]`
		auth    = `,"authentication":["#key-1"]`
		assert  = `,"assertionMethod":["#key-2"]`
		tail    = `,"didDocumentMetadata":{"type":"item"}}`
	)

	for name, tt := range map[string]struct {
		read, written, hash string
	}{
		"filled": {
			head + methods + auth + assert + tail, "",
			"0x346ce1ec34ccd7e2a7aa70ab250a9ea134eefa022a57f222e9bf4d540b34ab82",
		},
		"no authentication": {
			head + methods + assert + tail, "",
			"0xb51b24fca447dc1e8520875de4a765a4a23bc2351c3118385568284dd75610cc",
		},
		"null authentication": {
			head + methods + `,"authentication":null` + assert + tail, head + methods + assert + tail,
			"0xb51b24fca447dc1e8520875de4a765a4a23bc2351c3118385568284dd75610cc",
		},
		"no assertionMethod": {
			head + methods + auth + tail, "",
			"0xa0cfefe000d333ea54334cfc4a9b382d56c90fa79abb8bbdd93f889b9369fb9a",
		},
		"no list": {
			head + tail, "",
			"0x8b1c5a928de8e08035fac428f028a032d149c8e432634c8971438f714358d63d",
		},
		"empty lists": {
			head + `,"verificationMethod":[],"authentication":[],"assertionMethod":[]` + tail, "",
			"0xe870eeb25dbfbb8175930d8afdea15ed31d6f71d5942415e49d595b0e37b9572",
		},
		"no @context, no metadata": {
			`{"id":"did:nda:0xabc","controller":"did:nda:0xissuer"` + methods + auth + assert + `}`,
			`{"@context":null,"id":"did:nda:0xabc","controller":"did:nda:0xissuer"` + methods + auth + assert + `,"didDocumentMetadata":null}`,
			"0xf8027653fa4d294535952359c85f9b8cfbd8c483faeb10311dbcc8b6deaa831f",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if tt.written == "" {
				tt.written = tt.read
			}

			// The second pass hashes the document as this package published it.
			for _, doc := range []string{tt.read, tt.written} {
				var d DIDDocument
				if err := json.Unmarshal([]byte(doc), &d); err != nil {
					t.Fatal(err)
				}
				if got, err := json.Marshal(&d); err != nil || string(got) != tt.written {
					t.Errorf("JSON: %s, %v\nwant  %s", got, err, tt.written)
				}
				if got, err := d.Hash(); err != nil || got != tt.hash {
					t.Errorf("Hash: %s, %v, want %s", got, err, tt.hash)
				}
			}
		})
	}
}

// "#key-1" and "<did>#key-1" are one id, in a method as in a reference. The
// fragment keeps its case.
func TestDIDDocument_Validate_RelativeMethodIDs(t *testing.T) {
	const id = "did:nda:0xabc"

	a, b := "0x02aa", "0x02bb"
	method := func(vmID, key string) VerificationMethod {
		vm := NewSecp256k1VM(id, "#key-1", key)
		vm.Id = vmID

		return vm
	}

	for name, tt := range map[string]struct {
		methods []VerificationMethod
		ref     string
		says    string
	}{
		"relative id, relative reference": {[]VerificationMethod{method("#key-1", a)}, "#key-1", ""},
		"relative id, full reference":     {[]VerificationMethod{method("#key-1", a)}, id + "#key-1", ""},
		"full id, relative reference":     {[]VerificationMethod{method(id+"#key-1", a)}, "#key-1", ""},
		"two cases":                       {[]VerificationMethod{method("#key-1", a), method("#KEY-1", b)}, "#KEY-1", ""},
		"two forms of one id":             {[]VerificationMethod{method(id+"#key-1", a), method("#key-1", b)}, "#key-1", `duplicate id "` + id + `#key-1"`},
		"a character no URL holds":        {[]VerificationMethod{method("#key 1", a)}, "#key 1", `verificationMethod[0]: verification method id "` + id + `#key 1" is not a DID URL`},
		"a reference to nothing":          {[]VerificationMethod{method("#key-1", a)}, "#key-2", "unknown verification method"},
	} {
		doc := &DIDDocument{Id: id, Controller: id, VerificationMethod: tt.methods, Authentication: []string{tt.ref}}

		err := doc.Validate()
		if tt.says == "" && err != nil || tt.says != "" && (err == nil || !strings.Contains(err.Error(), tt.says)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDIDType_Validate(t *testing.T) {
	for didType := range DIDType(6) {
		if err := didType.Validate(); (err == nil) != (didType <= DIDTypeActivity) {
			t.Errorf("type %d: %v", didType, err)
		}
	}
}

// A KeyPair in a log or a response shows no private key.
func TestKeyPair_JSONHasNoPrivateKey(t *testing.T) {
	k, err := GenerateDualCurveKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	raw, err := json.Marshal(k)
	if err != nil {
		t.Fatal(err)
	}

	text := strings.ToLower(string(raw))
	for _, secret := range []string{"privatekey", k.PrivateKey.D.String(), strings.TrimLeft(k.GetPrivateKeyHex()[2:], "0")} {
		if strings.Contains(text, secret) {
			t.Error("the JSON of a KeyPair carries the private key")
		}
	}
	if !strings.Contains(text, `"publickey"`) {
		t.Error("the JSON of a KeyPair lost its public key")
	}
}
