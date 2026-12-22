package dto

import (
	"encoding/json"
	"reflect"
	"strings"
)

// Proof represents a Linked Data Proof for a Verifiable Credential.
//
// The typed fields cover the full property set of W3C Data Integrity 1.0
// § 2.1. Any other property is kept in Extra so that a proof round-trips
// unchanged through parse and serialize: § 4.4 hashes the whole proof object
// minus proofValue, so dropping a property the SDK does not model would break
// the signature of proofs issued by other implementations.
type Proof struct {
	// Data Integrity 1.0 § 2.1 properties.
	Id                 string          `json:"id,omitempty"`
	Type               string          `json:"type,omitempty"`
	Created            string          `json:"created,omitempty"`
	Expires            string          `json:"expires,omitempty"`
	VerificationMethod string          `json:"verificationMethod,omitempty"`
	ProofPurpose       string          `json:"proofPurpose,omitempty"`
	Cryptosuite        string          `json:"cryptosuite,omitempty"`
	Challenge          string          `json:"challenge,omitempty"`
	Domain             StringOrStrings `json:"domain,omitempty"`
	Nonce              string          `json:"nonce,omitempty"`
	PreviousProof      StringOrStrings `json:"previousProof,omitempty"`
	ProofValue         string          `json:"proofValue,omitempty"`

	// JWS is the detached JWS a JsonWebSignature2020 proof carries instead of
	// proofValue.
	JWS string `json:"jws,omitempty"`
	// Signature carries the raw signature for the JWT external signing
	// workflow (AddCustomProof). Never serialized into a proof object.
	Signature []byte `json:"-"`

	// Extra keeps every other proof property so it survives parse and
	// serialize; a set typed field wins over the same key here.
	Extra map[string]interface{} `json:"-"`
}

// StringOrStrings is the "string or set of strings" value shape § 2.1 allows
// for domain and previousProof. A single value round-trips as a plain string.
type StringOrStrings []string

func (s *StringOrStrings) UnmarshalJSON(data []byte) error {
	// null is "not set", not a single empty string.
	if string(data) == "null" {
		return nil
	}
	var one string
	if json.Unmarshal(data, &one) == nil {
		*s = StringOrStrings{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	*s = many
	return nil
}

func (s StringOrStrings) MarshalJSON() ([]byte, error) {
	if len(s) == 1 {
		return json.Marshal(s[0])
	}
	return json.Marshal([]string(s))
}

// proofProperties are the JSON names of Proof's typed fields.
var proofProperties = func() map[string]bool {
	names := map[string]bool{}
	for t, i := reflect.TypeOf(Proof{}), 0; i < t.NumField(); i++ {
		if name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ","); name != "-" {
			names[name] = true
		}
	}
	return names
}()

// ProofFromMap builds a Proof from a JSON proof object. A property lands in
// its typed field when its name is the field's JSON name, exactly, and the
// value fits it; otherwise in Extra. encoding/json alone also takes a name that
// differs by case, so "Challenge" beside "challenge" would share a field and
// map order would pick the value, another one on each call.
// Keys are decoded one at a time so a bad value (e.g. an object under
// previousProof) affects only that key, not every key after it.
func ProofFromMap(m map[string]interface{}) Proof {
	var p Proof
	for key, value := range m {
		if proofProperties[key] {
			raw, _ := json.Marshal(map[string]interface{}{key: value})
			if json.Unmarshal(raw, &p) == nil {
				continue
			}
		}
		if p.Extra == nil {
			p.Extra = make(map[string]interface{})
		}
		p.Extra[key] = value
	}
	return p
}

// ToMap serializes the proof as a JSON proof object: Extra first, then every
// non-empty typed field on top.
func (p Proof) ToMap() map[string]interface{} {
	out := make(map[string]interface{}, len(p.Extra)+12)
	for key, value := range p.Extra {
		out[key] = value
	}

	var typed map[string]interface{}
	raw, _ := json.Marshal(p)
	_ = json.Unmarshal(raw, &typed)
	for key, value := range typed {
		out[key] = value
	}
	return out
}
