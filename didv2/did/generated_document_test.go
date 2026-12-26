package did

import (
	"encoding/json"
	"testing"
)

// A document this package generates keeps its bytes and its hash, also after it
// was read back. Both were taken from commit c700e010.
func TestGeneratedDocumentKeepsBytesAndHash(t *testing.T) {
	for name, tc := range map[string]struct {
		extra      []VerificationMethodSpec
		json, hash string
	}{
		"hex key":              {nil, `{"@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/v1"],"id":"did:nda:testnet:0x70997970c51812dc3a010c7d01b50e0d17dc79c8","controller":"did:nda:testnet:0x70997970c51812dc3a010c7d01b50e0d17dc79c8","verificationMethod":[{"id":"did:nda:testnet:0x70997970c51812dc3a010c7d01b50e0d17dc79c8#key-1","type":"EcdsaSecp256k1VerificationKey2019","controller":"did:nda:testnet:0x70997970c51812dc3a010c7d01b50e0d17dc79c8","publicKeyHex":"0x02ba5734d8f7091719471e7f7ed6b9df170dc70cc661ca05e688601ad984f068b0"}],"authentication":["did:nda:testnet:0x70997970c51812dc3a010c7d01b50e0d17dc79c8#key-1"],"assertionMethod":["did:nda:testnet:0x70997970c51812dc3a010c7d01b50e0d17dc79c8#key-1"],"didDocumentMetadata":{"name":"A \u0026 B","type":"people"}}`, "0x75cd3adc61aca4dfa81b1d320c5b1d0bfb7a178e17823db32b085152c265a2b1"},
		"hex key and Multikey": {[]VerificationMethodSpec{NewSpec(multikeyVM("#key-2", pMultikey), PurposeAssertionMethod)}, `{"@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/v1","https://www.w3.org/ns/cid/v1"],"id":"did:nda:testnet:0x70997970c51812dc3a010c7d01b50e0d17dc79c8","controller":"did:nda:testnet:0x70997970c51812dc3a010c7d01b50e0d17dc79c8","verificationMethod":[{"id":"did:nda:testnet:0x70997970c51812dc3a010c7d01b50e0d17dc79c8#key-1","type":"EcdsaSecp256k1VerificationKey2019","controller":"did:nda:testnet:0x70997970c51812dc3a010c7d01b50e0d17dc79c8","publicKeyHex":"0x02ba5734d8f7091719471e7f7ed6b9df170dc70cc661ca05e688601ad984f068b0"},{"id":"did:nda:testnet:0x70997970c51812dc3a010c7d01b50e0d17dc79c8#key-2","type":"Multikey","controller":"did:nda:testnet:0x70997970c51812dc3a010c7d01b50e0d17dc79c8","publicKeyMultibase":"zDnaepBuvsQ8cpsWrVKw8fbpGpvPeNSjVPTWoq6cRqaYzBKVP"}],"authentication":["did:nda:testnet:0x70997970c51812dc3a010c7d01b50e0d17dc79c8#key-1"],"assertionMethod":["did:nda:testnet:0x70997970c51812dc3a010c7d01b50e0d17dc79c8#key-1","did:nda:testnet:0x70997970c51812dc3a010c7d01b50e0d17dc79c8#key-2"],"didDocumentMetadata":{"name":"A \u0026 B","type":"people"}}`, "0x5b8b0f3cf94474e2b2d19ce8a7e8712df09d84f39c5c235dc3d9a29ae6e3371e"},
	} {
		t.Run(name, func(t *testing.T) {
			doc := GenerateDIDDocument("0x"+kHex, keysDID, "", keysDID, DIDTypePeople, map[string]any{"name": "A & B"}, tc.extra...)
			for _, step := range []string{"generated", "read back"} {
				raw, err := json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				hash, err := doc.Hash()
				if err != nil {
					t.Fatal(err)
				}
				if string(raw) != tc.json {
					t.Errorf("%s: %s, want %s", step, raw, tc.json)
				}
				if hash != tc.hash {
					t.Errorf("%s: hash %s, want %s", step, hash, tc.hash)
				}

				doc = new(DIDDocument)
				if err := json.Unmarshal(raw, doc); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
