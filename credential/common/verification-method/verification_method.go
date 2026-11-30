package verificationmethod

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"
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
	// private information class, so the key parsers refuse it (CID 1.0
	// §2.2.3). The values are never kept; others holds an empty d in their
	// place, so a JWK written back is still refused.
	hasPrivate bool
}

// typedMembers are the names JWK decodes into its fields. encoding/json
// matches them regardless of case, so a member that differs only in case is
// the one the field holds or one it dropped, and is not kept apart.
var typedMembers = jsonNames(reflect.TypeOf(JWK{}))

// privateMembers is the private information class of the IANA JSON Web Key
// Parameters registry: the members CID 1.0 §2.2.3 forbids in publicKeyJwk.
// They are matched regardless of case, as the typed members are.
var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}

// MarshalJSON encodes the typed members followed by the others the decoded
// JWK carried.
func (j JWK) MarshalJSON() ([]byte, error) {
	type plain JWK
	b, err := json.Marshal(plain(j))
	if err != nil || j.others == "" {
		return b, err
	}
	// Two JSON objects whose names differ: join their members.
	if len(b) == 2 {
		return []byte(j.others), nil
	}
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
		case slices.ContainsFunc(privateMembers, is): // a null value counts too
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
// that is not an RFC 3339 date-time, null included, or a controller that is
// not a string.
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
// expires value that is not an RFC 3339 date-time, null included: CID 1.0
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
// when present but not an RFC 3339 date-time.
func dateTimeStamp(name string, raw json.RawMessage) (*time.Time, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var t time.Time
	if string(raw) == "null" || json.Unmarshal(raw, &t) != nil {
		return nil, fmt.Errorf("verification method %s is not an RFC 3339 date-time (CID 1.0 §2.2)", name)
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
	return fmt.Errorf("verification method %.64q expired at %s", vm.ID, vm.Expires.UTC().Format(time.RFC3339))
}

// DIDDocument represents the structure of a resolved DID Document. Only
// the relationship arrays Pila exposes (`authentication`, `assertionMethod`)
// are typed; other W3C-defined arrays (keyAgreement, capabilityInvocation,
// capabilityDelegation) are intentionally omitted — see Pila's multi-VM
// design Option A.
type DIDDocument struct {
	Context             []string                  `json:"@context"`
	ID                  string                    `json:"id"`
	VerificationMethod  []VerificationMethodEntry `json:"verificationMethod"`
	Authentication      []string                  `json:"authentication"`
	AssertionMethod     []string                  `json:"assertionMethod"`
	Controller          interface{}               `json:"controller"` // string or []string
	DIDDocumentMetadata map[string]interface{}    `json:"didDocumentMetadata"`
}
