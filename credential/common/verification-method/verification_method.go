package verificationmethod

import (
	"encoding/json"
	"fmt"
	"reflect"
	"time"
)

// JWK represents a JSON Web Key. It supports EC (secp256k1) and RSA keys.
type JWK struct {
	Kty string `json:"kty"`           // "EC" or "RSA"
	Crv string `json:"crv,omitempty"` // EC curve ("secp256k1")
	X   string `json:"x,omitempty"`   // EC X coordinate (base64url, raw)
	Y   string `json:"y,omitempty"`   // EC Y coordinate (base64url, raw)
	N   string `json:"n,omitempty"`   // RSA modulus (base64url)
	E   string `json:"e,omitempty"`   // RSA public exponent (base64url)
	// hasPrivate records that the decoded JWK carried d, the private key, so
	// the key parsers refuse it (RFC 7517; JsonWebSignature2020 §3.2.1 "MUST
	// never contain d"). The value itself is never kept, so it is never
	// marshalled again.
	hasPrivate bool
}

// UnmarshalJSON decodes a JWK and notes whether it carried d without keeping
// it.
func (j *JWK) UnmarshalJSON(b []byte) error {
	type plain JWK
	var aux struct {
		plain
		D json.RawMessage `json:"d"` // "d": null counts as present too
	}
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	*j = JWK(aux.plain)
	j.hasPrivate = len(aux.D) > 0
	return nil
}

// VerificationMethodEntry represents a single verification method in a
// DID Document. Conforms to W3C CID 1.0 §2.2 — id/type/controller plus
// verification material (publicKeyHex for EcdsaSecp256k1VerificationKey2019,
// publicKeyJwk for JWK-encoded keys).
//
// Revoked and RevocationReason are Pila extensions following W3C MAY
// guidance for additional properties; see revocation.go for taxonomy.
type VerificationMethodEntry struct {
	ID                 string     `json:"id"`
	Type               string     `json:"type"`
	Controller         string     `json:"controller"`
	PublicKeyHex       string     `json:"publicKeyHex,omitempty"`
	PublicKeyJwk       *JWK       `json:"publicKeyJwk,omitempty"`
	PublicKeyMultibase string     `json:"publicKeyMultibase,omitempty"`
	Revoked            *time.Time `json:"revoked,omitempty"`
	RevocationReason   string     `json:"revocationReason,omitempty"`
}

// DIDDocument represents the structure of a resolved DID Document. Only
// the relationship arrays Pila exposes (`authentication`, `assertionMethod`)
// are typed; other W3C-defined arrays (keyAgreement, capabilityInvocation,
// capabilityDelegation) are intentionally omitted — see Pila's multi-VM
// design Option A.
//
// The relationship arrays (Authentication, AssertionMethod) may contain either
// a string VM id or an embedded VM object (DID Core §5.3.1). UnmarshalJSON
// handles both: a string is kept as-is, an object is decoded as a
// VerificationMethodEntry, its id is kept in the relationship array and the
// full entry is appended to VerificationMethod if not already present.
type DIDDocument struct {
	Context             []string                  `json:"@context"`
	ID                  string                    `json:"id"`
	VerificationMethod  []VerificationMethodEntry `json:"verificationMethod"`
	Authentication      []string                  `json:"authentication"`
	AssertionMethod     []string                  `json:"assertionMethod"`
	Controller          interface{}               `json:"controller"` // string or []string
	DIDDocumentMetadata map[string]interface{}    `json:"didDocumentMetadata"`
}

// UnmarshalJSON decodes a DID document, accepting both string references and
// embedded VM objects in the authentication and assertionMethod arrays.
func (d *DIDDocument) UnmarshalJSON(data []byte) error {
	// Use a plain struct with json.RawMessage for the mixed arrays.
	var raw struct {
		Context             []string                  `json:"@context"`
		ID                  string                    `json:"id"`
		VerificationMethod  []VerificationMethodEntry `json:"verificationMethod"`
		Authentication      []json.RawMessage         `json:"authentication"`
		AssertionMethod     []json.RawMessage         `json:"assertionMethod"`
		Controller          interface{}               `json:"controller"`
		DIDDocumentMetadata map[string]interface{}    `json:"didDocumentMetadata"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	d.Context = raw.Context
	d.ID = raw.ID
	d.VerificationMethod = raw.VerificationMethod
	d.Controller = raw.Controller
	d.DIDDocumentMetadata = raw.DIDDocumentMetadata

	vmIndex := make(map[string]int, len(d.VerificationMethod))
	for i, vm := range d.VerificationMethod {
		vmIndex[vm.ID] = i
	}

	unmarshalRelationship := func(elems []json.RawMessage) ([]string, error) {
		ids := make([]string, 0, len(elems))
		for _, elem := range elems {
			// Try string first.
			var s string
			if err := json.Unmarshal(elem, &s); err == nil {
				ids = append(ids, s)
				continue
			}
			// Must be an embedded VM object.
			var vm VerificationMethodEntry
			if err := json.Unmarshal(elem, &vm); err != nil {
				return nil, err
			}
			// CID 1.0 §2.2: a verification method has an id. One id stands
			// for one method: a second, different method under the same id
			// is refused rather than one of the two picked, since another
			// reader (didresolver) takes the embedded one.
			if vm.ID == "" {
				return nil, fmt.Errorf("embedded verification method has no id")
			}
			if i, seen := vmIndex[vm.ID]; seen {
				if !reflect.DeepEqual(d.VerificationMethod[i], vm) {
					return nil, fmt.Errorf("verification method %.64q is defined twice with different contents", vm.ID)
				}
			} else {
				vmIndex[vm.ID] = len(d.VerificationMethod)
				d.VerificationMethod = append(d.VerificationMethod, vm)
			}
			ids = append(ids, vm.ID)
		}
		return ids, nil
	}

	var err error
	d.Authentication, err = unmarshalRelationship(raw.Authentication)
	if err != nil {
		return err
	}
	d.AssertionMethod, err = unmarshalRelationship(raw.AssertionMethod)
	if err != nil {
		return err
	}

	return nil
}
