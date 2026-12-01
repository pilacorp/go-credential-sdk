package verificationmethod

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	josejwk "github.com/pilacorp/go-credential-sdk/jose/jwk"
)

// JWK represents a JSON Web Key. It supports EC (secp256k1, P-256, P-384) and
// RSA keys.
type JWK struct {
	Kty string `json:"kty"`           // "EC" or "RSA"
	Crv string `json:"crv,omitempty"` // EC curve ("secp256k1")
	X   string `json:"x,omitempty"`   // EC X coordinate (base64url, raw)
	Y   string `json:"y,omitempty"`   // EC Y coordinate (base64url, raw)
	N   string `json:"n,omitempty"`   // RSA modulus (base64url)
	E   string `json:"e,omitempty"`   // RSA public exponent (base64url)
	// others holds, as a JSON object, the members the decoded JWK carried
	// besides the six above, so a JWK written back, to a cache or to
	// digitalcredential's didresolver, says what it said: alg, use and
	// key_ops decide whether jose uses a secp256k1 key (RFC 8812 §3.2). They
	// are written as decoded, whatever is done to the typed fields since. A
	// string keeps JWK comparable.
	others string
	// hasPrivate records that the decoded JWK carried a member of the JWK
	// private information class (jose/jwk.IsPrivateMember), so the key
	// parsers refuse it (CID 1.0 §2.2.3). The values are never kept; others
	// holds an empty d in their place, so a JWK written back is still refused.
	hasPrivate bool
}

// typedMembers are the names JWK decodes into its fields. encoding/json
// matches them regardless of case, so a member that differs only in case is
// the one the field holds or one it dropped, and is not kept apart.
var typedMembers = jsonNames(reflect.TypeOf(JWK{}))

// MarshalJSON encodes the typed members followed by the others the decoded
// JWK carried.
func (j JWK) MarshalJSON() ([]byte, error) {
	type plain JWK
	b, err := json.Marshal(plain(j))
	if err != nil || j.others == "" {
		return b, err
	}
	// Two JSON objects whose names differ: join their members. b always holds
	// kty, which has no omitempty.
	return append(append(b[:len(b)-1], ','), j.others[1:]...), nil
}

// UnmarshalJSON decodes a JWK, keeping its other members and dropping the
// values of its private ones.
func (j *JWK) UnmarshalJSON(b []byte) error {
	type plain JWK
	var typed plain
	if err := json.Unmarshal(b, &typed); err != nil {
		return err
	}
	// Decoded as values, not kept as raw bytes, so that what is written back
	// is valid UTF-8 as the typed fields are, and numbers keep their digits.
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var members map[string]any
	if err := dec.Decode(&members); err != nil {
		return err
	}
	hasPrivate := false
	for name := range members {
		is := func(m string) bool { return strings.EqualFold(name, m) }
		switch {
		case slices.ContainsFunc(typedMembers, is):
			delete(members, name)
		// CID 1.0 §2.2.3 forbids the private class in publicKeyJwk; jose
		// names it, as written (RFC 7517 §8.1.1), so both paths read one list.
		case josejwk.IsPrivateMember(name): // a null value counts too
			hasPrivate = true
			delete(members, name)
		}
	}
	if hasPrivate {
		members["d"] = ""
	}
	*j = JWK(typed)
	j.hasPrivate = hasPrivate
	if len(members) > 0 {
		others, err := marshalUnescaped(members)
		if err != nil {
			return err
		}
		j.others = string(others)
	}
	return nil
}

// members is the JWK as the JSON object jose reads: its typed members and
// the others it was decoded with. Numbers are read as json.Number, as
// UnmarshalJSON kept them, so a member like 1e1000 that no float64 holds is
// read and ignored, not an error (RFC 7517 §4).
func (j *JWK) members() (map[string]any, error) {
	m := map[string]any{}
	if j.others != "" {
		dec := json.NewDecoder(strings.NewReader(j.others))
		dec.UseNumber()
		if err := dec.Decode(&m); err != nil {
			return nil, fmt.Errorf("jwk: read its other members: %w", err)
		}
	}
	for name, v := range map[string]string{"kty": j.Kty, "crv": j.Crv, "x": j.X, "y": j.Y, "n": j.N, "e": j.E} {
		if v != "" {
			m[name] = v
		}
	}
	return m, nil
}

// marshalUnescaped is json.Marshal without HTML escaping, which writes
// each <, > and & as six bytes. What it writes can still be up to three times
// larger than what was read: invalid UTF-8 becomes U+FFFD, and U+2028 and
// U+2029 are always escaped.
func marshalUnescaped(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// VerificationMethodEntry represents a single verification method in a
// DID Document. Conforms to W3C CID 1.0 §2.2 — id/type/controller plus
// verification material (publicKeyHex for EcdsaSecp256k1VerificationKey2019,
// publicKeyJwk for JWK-encoded keys).
//
// Revoked and Expires are the CID 1.0 §2.2 properties. RevocationReason is a
// Pila extension, which CID allows; see revocation.go for the reasons.
//
// A document whose method is not conforming does not decode (CID 1.0 §1.3,
// §3.3 raise an error for the whole document): a revoked or expires value
// that is not an XML Schema dateTimeStamp (CID 1.0 §2.2), null included, or a
// controller that is not a string. HTTPResolver also holds the document to
// didresolver.CheckDocument.
type VerificationMethodEntry struct {
	ID                 string     `json:"id"`
	Type               string     `json:"type"`
	Controller         string     `json:"controller"`
	PublicKeyHex       string     `json:"publicKeyHex,omitempty"`
	PublicKeyJwk       *JWK       `json:"publicKeyJwk,omitempty"`
	PublicKeyMultibase string     `json:"publicKeyMultibase,omitempty"`
	Revoked            *time.Time `json:"revoked,omitempty"`
	RevocationReason   string     `json:"revocationReason,omitempty"`
	Expires            *time.Time `json:"expires,omitempty"`
}

// UnmarshalJSON decodes a verification method and refuses a revoked or
// expires value that is not a dateTimeStamp string, null included: CID 1.0
// §2.2 says each "MUST be an [XMLSCHEMA11-2] dateTimeStamp string".
func (vm *VerificationMethodEntry) UnmarshalJSON(b []byte) error {
	type plain VerificationMethodEntry
	var aux struct {
		plain
		Revoked json.RawMessage `json:"revoked"`
		Expires json.RawMessage `json:"expires"`
	}
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	*vm = VerificationMethodEntry(aux.plain)
	var err error
	if vm.Revoked, err = dateTimeStamp("revoked", aux.Revoked); err != nil {
		return err
	}
	vm.Expires, err = dateTimeStamp("expires", aux.Expires)
	return err
}

// dateTimeStamp reads an optional date-time member: nil when absent, an error
// when present but not a dateTimeStamp string as didresolver.ParseDateTimeStamp
// reads one, so both paths read one time the same way.
func dateTimeStamp(name string, raw json.RawMessage) (*time.Time, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var s string
	if string(raw) == "null" || json.Unmarshal(raw, &s) != nil {
		return nil, fmt.Errorf("verification method %s is not a dateTimeStamp string (CID 1.0 §2.2)", name)
	}
	t, err := didresolver.ParseDateTimeStamp(s)
	if err != nil {
		return nil, fmt.Errorf("verification method %s is %v", name, err)
	}
	return &t, nil
}

// ExpiredAt reports whether the method is past its expires time at t.
// A method is expired at exactly its expires instant.
func (vm *VerificationMethodEntry) ExpiredAt(t time.Time) bool {
	return vm.Expires != nil && !t.Before(*vm.Expires)
}

// RequireNotExpiredAt returns an error naming the method and its expires when
// ExpiredAt(t) holds. The id comes from a resolved document, so it is clipped.
func (vm *VerificationMethodEntry) RequireNotExpiredAt(t time.Time) error {
	if !vm.ExpiredAt(t) {
		return nil
	}
	return fmt.Errorf("verification method %q expired at %s", errtext.Clip(vm.ID), vm.Expires.UTC().Format(time.RFC3339))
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
