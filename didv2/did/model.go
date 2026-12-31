package did

import (
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/pilacorp/go-credential-sdk/didv2/did/jsoncanonicalizer"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/ecpoint"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/vmid"
)

// DIDType represents the type of DID being issued.
//
// Different DID types serve different purposes in the system:
//   - People: For individuals/persons
//   - Item: For products/items
//   - Location: For physical locations
//   - Activity: For activities/events
type DIDType uint8

// DID type constants. On this platform 2 is a location and 3 an activity; the
// enum in the registry contract's source names those two the other way round.
// Grant an issuer its types by these constants, not by the contract's names: an
// issuer granted the contract's LOCATION (3) cannot create a DIDTypeLocation (2).
const (
	// DIDTypePeople represents a DID for a person or individual.
	DIDTypePeople DIDType = 0
	// DIDTypeItem represents a DID for an item or product.
	DIDTypeItem DIDType = 1
	// DIDTypeLocation represents a DID for a location.
	DIDTypeLocation DIDType = 2
	// DIDTypeActivity represents a DID for an activity or event.
	DIDTypeActivity DIDType = 3
)

// DIDDocument represents a W3C-compliant DID Document.
//
// A DID Document is the core identity document that:
//   - Declares the DID identifier
//   - Publishes verification methods (public keys)
//   - Specifies the controller (Issuer)
//   - Includes authentication and assertion methods
//   - Contains metadata about the DID
//
// The document is canonicalized and hashed to create an immutable DocHash
// that binds the document content to signatures and on-chain records.
type DIDDocument struct {
	// Context is @context: context URLs, and definitions as JSON text (see
	// ContextList).
	Context ContextList `json:"@context"`
	// Id is the full DID identifier (e.g., "did:nda:0x1234...").
	Id string `json:"id"`
	// Controller is the DID identifier of the Issuer who controls this DID.
	Controller string `json:"controller"`
	// VerificationMethod contains the public keys and verification methods
	// that can be used to verify signatures related to this DID. A nil list is
	// left out of the JSON, here and in the two lists below.
	VerificationMethod []VerificationMethod `json:"verificationMethod,omitzero"`
	// Authentication lists the verification methods that can be used for authentication.
	Authentication []string `json:"authentication,omitzero"`
	// AssertionMethod lists the verification methods that can be used for assertions.
	AssertionMethod []string `json:"assertionMethod,omitzero"`
	// DocumentMetadata contains additional metadata about the DID Document,
	// such as type, hash, and custom key-value pairs.
	DocumentMetadata map[string]any `json:"didDocumentMetadata"`
}

// VerificationMethod represents a public key verification method in a DID Document.
//
// It specifies how signatures related to this DID can be verified using the
// published public key.
type VerificationMethod struct {
	// Id is the unique identifier of this verification method (e.g., "did:nda:0x...#key-1").
	Id string `json:"id"`
	// Type specifies the verification method type, derived from the key
	// material field: "EcdsaSecp256k1VerificationKey2019" (publicKeyHex),
	// "Multikey" (publicKeyMultibase) or "JsonWebKey" (publicKeyJwk).
	Type string `json:"type"`
	// Controller is the DID that controls this verification method.
	Controller string `json:"controller"`
	// PublicKeyHex is the hex-encoded public key (compressed format).
	// Mutually exclusive with PublicKeyJwk and PublicKeyMultibase.
	PublicKeyHex string `json:"publicKeyHex,omitempty"`
	// PublicKeyJwk is the key of a JsonWebKey method: a public EC JWK with
	// exactly kty, crv (secp256k1 or P-256), alg, x and y. VC-JOSE-COSE §4.2
	// requires this field when the key comes from a DID document. PublicKeyJwk builds it
	// from a point, and NewSecp256k1JsonWebKeyVM the whole method from the hex a
	// secp256k1 method publishes.
	// Mutually exclusive with PublicKeyHex and PublicKeyMultibase.
	PublicKeyJwk map[string]any `json:"publicKeyJwk,omitempty"`
	// PublicKeyMultibase is the Multikey encoding used for P-256 keys.
	// Mutually exclusive with PublicKeyHex and PublicKeyJwk.
	PublicKeyMultibase string `json:"publicKeyMultibase,omitempty"`
	// Revoked, when present, marks the moment this verification method was
	// retired (CID 1.0 §2.2). The verifiers of go-credential-sdk judge the key
	// at the time of verifying: it verifies nothing from this time on,
	// whatever time the proof states, unless the verifier accepts
	// RevocationReason. Empty for
	// active keys. Every method that holds the same key has the same value:
	// RevokeVerificationMethod and RotateVerificationMethod set all of them.
	Revoked *time.Time `json:"revoked,omitempty"`
	// RevocationReason carries the reason code (RFC 5280 §5.3.1) for the
	// revocation. The verifiers of go-credential-sdk refuse a revoked key
	// whatever the reason (CID 1.0 §2.2); one may name a reason it accepts, but
	// not keyCompromise or none (vc.WithAcceptRevokedKeys), or bring a
	// rule of its own (vc.WithAcceptKey). Neither lets the key sign.
	// The property is an NDA extension: CID and DID Core define none.
	// RevokeVerificationMethod can raise a soft reason to it later.
	RevocationReason string `json:"revocationReason,omitempty"`
}

// VerificationMethodSpec pairs a verification method with the relationship arrays
// it joins. Empty Purposes means both.
type VerificationMethodSpec struct {
	VM       VerificationMethod
	Purposes []VerificationPurpose
}

// purposes defaults an empty spec to both relationship arrays.
func (s VerificationMethodSpec) purposes() []VerificationPurpose {
	if len(s.Purposes) == 0 {
		return []VerificationPurpose{PurposeAuthentication, PurposeAssertionMethod}
	}

	return s.Purposes
}

// KeyPair represents an ECDSA key pair for a DID.
//
// The key pair consists of a public key (used in DID Documents) and a private key
// (used for signing and proving ownership). The private key must be stored securely.
type KeyPair struct {
	// PublicKey is the ECDSA public key used in DID Documents and for verification.
	PublicKey *ecdsa.PublicKey `json:"publicKey"`
	// PrivateKey is the ECDSA private key used for signing and proving DID ownership.
	// This must be stored securely and never exposed, so it is not in the JSON of a
	// KeyPair: store it with GetPrivateKeyHex.
	PrivateKey *ecdsa.PrivateKey `json:"-"`
	// P256PublicKey shares PublicKey's scalar; set only by GenerateDualCurveKeyPair.
	P256PublicKey *ecdsa.PublicKey `json:"p256PublicKey,omitempty"`
}

// Validate rejects a document that cannot be published:
// an id, a controller or a controller of a VM that is no DID (DID Core 1.0
// §3.1), an empty or duplicate VM id ("#key-1" and "<did>#key-1" are one), a VM
// whose key material is missing, ambiguous or contradicts its type, a
// publicKeyJwk of another shape than PublicKeyJwk builds, one key in two
// JsonWebKey methods, or an authentication / assertionMethod that is empty or
// refers to a VM the document does not carry.
// It accepts a document without either list, and a key revoked in one form and
// valid in another, which RevokeVerificationMethod repairs.
//
// DID Core 1.0 §5.1.2 lets a document leave its controller out; Validate does
// not, because DIDDocument would write and hash it as "controller":"". Set it to
// the DID of the issuer that registered the document, or to the document's id when
// the DID is its own issuer.
//
// To repair a published document with an empty list, set the list to nil: no key
// gets more authority. Or give the purpose to a method, before revoking or
// rotating a key: a revoked key takes no purpose, and a new key gets only those
// of the old one.
//
// A VM that is not revoked is also refused for the ids and the key text that
// AddVerificationMethod refuses to publish. A revoked one passes, so that a DID
// that published a private key can revoke it and go on. Never mark a key revoked
// to get a new document past this check: it would be public.
//
// GenerateDIDTX runs it before hashing so such a document never reaches the
// chain; callers building documents with GenerateDIDDocument directly, or
// unmarshalling one from a registrar or the chain, should call it themselves.
func (doc *DIDDocument) Validate() error {
	if doc == nil {
		return fmt.Errorf("DID document is nil")
	}
	if err := checkDID(doc.Id); err != nil {
		return fmt.Errorf("id %w (DID Core 1.0 §5.1.1)", err)
	}
	if err := checkDID(doc.Controller); err != nil {
		return fmt.Errorf("controller %w: set it to the DID of the issuer that registered the document, or to the document's id when the DID is its own issuer (DID Core 1.0 §5.1.2)", err)
	}

	seen := make(map[string]struct{}, len(doc.VerificationMethod)) // vmid.Short
	jwks := make(map[keyID]string)                                 // the id of the JsonWebKey method of each key
	for i, vm := range doc.VerificationMethod {
		if vm.Id == "" {
			return fmt.Errorf("verificationMethod[%d]: id is empty", i)
		}
		// "#key-1" and "<did>#key-1" name one resource (DID Core 1.0 §3.2.2), and
		// several methods with one id are undefined (CID 1.0 §3.4).
		id := vmid.Short(doc.Id, vm.Id)
		if _, dup := seen[id]; dup {
			return fmt.Errorf("verificationMethod: duplicate id %s (#key-1 is reserved by GenerateDID)", errtext.Quote(canonicalVMID(doc.Id, id)))
		}
		seen[id] = struct{}{}
		// A revoked method is not held to checkMethodID and checkPublished:
		// did-registrar refuses a document that drops it, so the DID could
		// never be updated again.
		if vm.Revoked == nil {
			// checkDID holds the DID to characters a DID URL may have, so the
			// short id fails exactly when the full one does, which the error names.
			if checkMethodID(id) != nil {
				return fmt.Errorf("verificationMethod[%d]: %w", i, checkMethodID(canonicalVMID(doc.Id, id)))
			}
		}
		if err := checkDID(vm.Controller); err != nil {
			return fmt.Errorf("verificationMethod[%d] (%s): controller %w: set it to the document's id (DID Core 1.0 §5.2)", i, errtext.Quote(vm.Id), err)
		}

		// Same rule AddVerificationMethod enforces, applied here so a
		// document built or unmarshalled by any other route is held to it too.
		expectedType, err := vmTypeFor(vm)
		if err != nil {
			return fmt.Errorf("verificationMethod[%d] (%s): %w", i, errtext.Quote(vm.Id), err)
		}
		if vm.Type != expectedType {
			return fmt.Errorf("verificationMethod[%d] (%s): type %s does not match its key material: expected %s",
				i, errtext.Quote(vm.Id), errtext.Quote(vm.Type), expectedType)
		}
		if vm.Revoked == nil {
			if err := checkPublished(vm); err != nil {
				return fmt.Errorf("verificationMethod[%d] (%s): %w: remove the method or publish its public key in an accepted form; only if a published document shows a private key here, revoke the method instead with the reason keyCompromise",
					i, errtext.Quote(vm.Id), err)
			}
		}
		if formOf(vm) == formJWK {
			key := keyOf(vm)
			if other, dup := jwks[key]; dup {
				return fmt.Errorf("verificationMethod[%d] (%s): %s is a JsonWebKey of the same public key",
					i, errtext.Quote(vm.Id), errtext.Quote(other))
			}
			jwks[key] = vm.Id
		}
	}
	for _, rel := range []struct {
		name    string
		section string // of CID 1.0
		refs    []string
	}{{"authentication", "§2.3.1", doc.Authentication}, {"assertionMethod", "§2.3.2", doc.AssertionMethod}} {
		if rel.refs != nil && len(rel.refs) == 0 {
			return fmt.Errorf("%s lists no verification method: set the list to nil, or give the purpose to a method (CID 1.0 %s)", rel.name, rel.section)
		}
		for _, ref := range rel.refs {
			if _, ok := seen[vmid.Short(doc.Id, ref)]; !ok {
				return fmt.Errorf("%s references unknown verification method %s", rel.name, errtext.Quote(ref))
			}
		}
	}
	return nil
}

// hashedDocument is DIDDocument as Hash writes it: a list that is nil is null.
// The published docHash of every document was computed over this form, so its
// tags never change.
type hashedDocument struct {
	Context            ContextList          `json:"@context"`
	Id                 string               `json:"id"`
	Controller         string               `json:"controller"`
	VerificationMethod []VerificationMethod `json:"verificationMethod"`
	Authentication     []string             `json:"authentication"`
	AssertionMethod    []string             `json:"assertionMethod"`
	DocumentMetadata   map[string]any       `json:"didDocumentMetadata"`
}

// Hash calculates the Keccak256 hash of the canonicalized DID Document.
//
// The document is first canonicalized using JSON canonicalization to ensure
// consistent hashing regardless of formatting. This hash (DocHash) is used to:
//   - Bind the document content to issuer signatures
//   - Create an immutable reference in on-chain transactions
//   - Verify document integrity
//
// A list that the JSON of the document leaves out counts as null: to check a
// document that was read as JSON, unmarshal it and call Hash. An @context that is
// one string counts as a list of that string.
//
// Returns the hash as a lowercase hex string (with "0x" prefix).
func (doc *DIDDocument) Hash() (string, error) {
	if doc == nil {
		return "", fmt.Errorf("DID document is nil")
	}
	docJSON, err := json.Marshal(hashedDocument(*doc))
	if err != nil {
		return "", fmt.Errorf("failed to marshal DID document: %w", err)
	}

	docToHash, err := jsoncanonicalizer.Transform(docJSON)
	if err != nil {
		return "", fmt.Errorf("failed to transform DID document: %w", err)
	}

	hash := crypto.Keccak256Hash(docToHash)

	return strings.ToLower(hash.Hex()), nil
}

// GetAddress returns the Ethereum address derived from the public key.
//
// The address is computed using the standard Ethereum address derivation:
// Keccak256 hash of the public key, taking the last 20 bytes.
//
// Returns the address as a lowercase hex string (with "0x" prefix).
// Returns empty string if the public key is invalid.
func (k *KeyPair) GetAddress() string {
	if !ecpoint.OnSecp256k1(k.PublicKey) {
		fmt.Println("invalid public key")

		return ""
	}

	return strings.ToLower(crypto.PubkeyToAddress(*k.PublicKey).Hex())
}

// GetDID returns the full DID identifier for this key pair.
//
// The DID is constructed as: "{method}:{address}" (e.g., "did:nda:0x1234...").
//
// The method parameter is the DID method identifier (e.g., "did:nda").
// Returns the DID as a lowercase string.
// Returns empty string if the public key is invalid or method is empty.
func (k *KeyPair) GetDID(method string) string {
	if !ecpoint.OnSecp256k1(k.PublicKey) || method == "" {
		fmt.Println("invalid public key or method: public key is not a point on secp256k1 or method is empty")

		return ""
	}

	return strings.ToLower(fmt.Sprintf("%s:%s", method, k.GetAddress()))
}

// GetPublicKeyHex returns the public key in compressed hex format.
//
// The public key is compressed to 33 bytes (0x02 or 0x03 prefix + 32 bytes).
// This format is used in DID Documents and for address derivation.
//
// Returns the public key as a lowercase hex string (with "0x" prefix).
// Returns empty string if the public key is invalid.
func (k *KeyPair) GetPublicKeyHex() string {
	if !ecpoint.OnSecp256k1(k.PublicKey) {
		fmt.Println("invalid public key")

		return ""
	}

	return strings.ToLower("0x" + fmt.Sprintf("%x", crypto.CompressPubkey(k.PublicKey)))
}

// GetPrivateKeyHex returns the private key in hex format.
//
// WARNING: The private key is sensitive information that proves ownership of the DID.
// Store this securely and never expose it in logs, error messages, or public APIs.
//
// Returns the private key as a lowercase hex string (with "0x" prefix).
// Returns empty string if the private key is invalid.
func (k *KeyPair) GetPrivateKeyHex() string {
	// FromECDSA reads the curve's size and the scalar.
	if k.PrivateKey == nil || k.PrivateKey.Curve == nil || k.PrivateKey.D == nil {
		fmt.Println("invalid private key")

		return ""
	}

	return strings.ToLower("0x" + fmt.Sprintf("%x", crypto.FromECDSA(k.PrivateKey)))
}

// Validate refuses a type that is none of the four: the registry contract has no
// value for it, and a transaction that carries it reverts.
func (d DIDType) Validate() error {
	if d.String() == "unknown" {
		return fmt.Errorf("unknown DID type %d: use DIDTypePeople, DIDTypeItem, DIDTypeLocation or DIDTypeActivity", uint8(d))
	}

	return nil
}

// String returns the string representation of the DIDType.
//
// Returns "people", "item", "activity", "location", or "unknown" for invalid types.
func (d DIDType) String() string {
	switch d {
	case DIDTypeItem:
		return "item"
	case DIDTypePeople:
		return "people"
	case DIDTypeLocation:
		return "location"
	case DIDTypeActivity:
		return "activity"
	default:
		return "unknown"
	}
}

// ToDID constructs a full DID identifier from a method and Ethereum address.
//
// The DID format is: "{method}:{address}" (e.g., "did:nda:0x1234...").
//
// The method parameter is the DID method identifier (e.g., "did:nda").
// The address parameter is the Ethereum address (with or without "0x" prefix).
//
// Returns the DID as a lowercase string.
func ToDID(method, address string) string {
	return strings.ToLower(fmt.Sprintf("%s:%s", method, address))
}
