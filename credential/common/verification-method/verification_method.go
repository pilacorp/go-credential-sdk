package verificationmethod

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vmurl"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/jose"
	josejwk "github.com/pilacorp/go-credential-sdk/jose/jwk"
)

// errNilMethod is what the checks of a nil *VerificationMethodEntry answer: a
// key nobody named is not one that is still valid.
var errNilMethod = fmt.Errorf("%w: verification method is nil", jose.ErrInvalidArgument)

// JWK represents a JSON Web Key. It supports EC (secp256k1, P-256, P-384) and
// RSA keys.
//
// Hold a JWK in a named field of a Go struct, do not embed it. A struct that
// embeds one takes over its MarshalJSON and UnmarshalJSON: encoding/json does
// not write or read the struct's own fields, and returns no error. One that
// embeds a nil *JWK panics when written and is an error when read. One that
// embeds a VerificationMethodEntry or a DIDDocument beside it takes over neither
// UnmarshalJSON, and the key is read without its checks.
//
// Compare two keys by their fields, not with ==, which also compares the other
// members a decoded JWK carried. Those are written back as decoded, whatever they
// hold, but for a private member (RFC 7517 §8.1.1), which is left out: an empty d is written in its place.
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
	// key_ops decide whether didresolver uses the key (RFC 7517 §4.2 to §4.4,
	// RFC 8812 §3.2). They are written as decoded, whatever is done to the
	// typed fields since. A string keeps JWK comparable.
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

// isNull reports whether data is the JSON null, which by encoding/json's
// convention leaves the value it is read into as it is.
func isNull(data []byte) bool { return string(bytes.TrimSpace(data)) == "null" }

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
	if isNull(b) {
		return nil
	}
	if j == nil {
		return fmt.Errorf("%w: JSON read into a nil *JWK", jose.ErrInvalidArgument)
	}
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
//
// Hold an entry in a named field of a Go struct, do not embed it. A struct that
// embeds one takes over its UnmarshalJSON: encoding/json does not read the
// struct's own fields, and returns no error. One that embeds a nil
// *VerificationMethodEntry is an error when read. One that embeds a JWK or a
// DIDDocument beside it takes over neither UnmarshalJSON, and the entry is read
// without its checks.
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
	if isNull(b) {
		return nil
	}
	if vm == nil {
		return fmt.Errorf("%w: JSON read into a nil *VerificationMethodEntry", jose.ErrInvalidArgument)
	}
	type plain VerificationMethodEntry
	var aux struct {
		plain
		Revoked json.RawMessage `json:"revoked"`
		Expires json.RawMessage `json:"expires"`
	}
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	read := VerificationMethodEntry(aux.plain) // vm keeps what it holds when a time is refused
	var err error
	if read.Revoked, err = dateTimeStamp("revoked", aux.Revoked); err != nil {
		return err
	}
	if read.Expires, err = dateTimeStamp("expires", aux.Expires); err != nil {
		return err
	}
	*vm = read
	return nil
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
	if vm == nil {
		return errNilMethod
	}
	if !vm.ExpiredAt(t) {
		return nil
	}
	return fmt.Errorf("verification method %q expired at %s", errtext.Clip(vm.ID), vm.Expires.UTC().Format(time.RFC3339Nano))
}

// DIDDocument represents the structure of a resolved DID Document. Only
// the relationship arrays Pila exposes (`authentication`, `assertionMethod`)
// are typed; other W3C-defined arrays (keyAgreement, capabilityInvocation,
// capabilityDelegation) are intentionally omitted — see Pila's multi-VM
// design Option A.
//
// A relationship (authentication, assertionMethod) may list a method by
// reference or embed it as an object (CID 1.0 §2.3.1, §2.3.2). An embedded
// method is kept with its relationship and read as written, so it stands for
// its id within that relationship only, whatever verificationMethod holds for
// the same id: CID §3.4 leaves two methods of one id undefined, and this is
// the reading didresolver takes, so the VC and DC paths read one method. But
// one revoked under any of the five relationships CID §2.3 names revokes its id, and one that
// verificationMethod lists as expired is expired in every relationship. An embedded id
// is kept in the []string list; look a method up for a purpose with MethodFor.
// An id may be written relative ("#k1"), in verificationMethod or in a
// relationship; it is read as the document id followed by "#k1", as
// didresolver reads it, and "k1" as a path, for a DID did/k1, where one list may not hold two different methods. The fields keep ids as written; MethodFor,
// FindVerificationMethod and the selectors return the method with its id made
// absolute, whether the document was decoded from JSON or built in Go. A
// document built in Go may list one id both ways ("#k1" and did#k1); the entry
// written in full is the one read for did#k1.
//
// Store a document as its JSON: encoding/gob, and encoding/json on a type defined from this one, write the fields
// only, and a key revoked elsewhere in the document is usable again once read back.
//
// Hold a document in a named field of a Go struct, do not embed it. A struct
// that embeds one takes over its MarshalJSON and UnmarshalJSON: encoding/json
// does not write or read the struct's own fields, and returns no error. One that
// embeds a nil *DIDDocument panics when written and is an error when read. One
// that embeds a JWK or a VerificationMethodEntry beside it takes over neither
// UnmarshalJSON, and the document is read without its checks.
type DIDDocument struct {
	// Context holds the strings of @context. A single string is written back as
	// a list of one, and whatever is not a string is left out; an @context that
	// is neither a string nor a list is written as null. So a document decoded
	// here and written again can differ from the one published: hash or publish
	// the document received, not this one written again.
	Context             []string                  `json:"@context"`
	ID                  string                    `json:"id"`
	VerificationMethod  []VerificationMethodEntry `json:"verificationMethod"`
	Authentication      []string                  `json:"authentication"`
	AssertionMethod     []string                  `json:"assertionMethod"`
	Controller          interface{}               `json:"controller"` // string or []string
	DIDDocumentMetadata map[string]interface{}    `json:"didDocumentMetadata"`

	// embedded holds, per relationship name, the methods that relationship
	// embeds, as written: within one relationship an id has one meaning
	// (UnmarshalJSON), so the entry survives any edit of the list that keeps
	// its id.
	embedded map[string]embeddedMethods
	// others holds what MarshalJSON writes of the relationships with no field here, by name: the methods they revoke.
	others map[string][]any
	// elsewhere holds, by id as written, the id and times of each of those methods.
	elsewhere map[string][]VerificationMethodEntry
}

// embeddedMethods holds the methods one relationship embeds, by vmurl.Fragment:
// "#k" and did#k are one entry, "k1" and did/k1 are two, which MethodFor compares.
type embeddedMethods struct {
	document string // the document id the methods were read under
	byID     map[string]embeddedMethod
}

// embeddedMethod is a method and its place in the relationship as read, where an unedited list still has it.
type embeddedMethod struct {
	VerificationMethodEntry
	at int
}

// get returns the method of id, which is absolute or a path segment.
func (e embeddedMethods) get(id string) (embeddedMethod, bool) {
	if fragment, ok := vmurl.CutDocument(e.document, id); ok {
		id = fragment
	} else if strings.HasPrefix(id, "#") {
		return embeddedMethod{}, false // relative, so no key by itself
	}
	vm, ok := e.byID[id]
	return vm, ok
}

// listed returns the method of id, as a list of the document writes it. "#k" is read
// against document, the id the document has now, so once a caller edits that id
// it no longer names a method read under the old one.
func (e embeddedMethods) listed(document, id string) (VerificationMethodEntry, bool) {
	if len(e.byID) == 0 {
		return VerificationMethodEntry{}, false
	}
	if strings.HasPrefix(id, "#") {
		if e.document == document { // as decoded: nothing to join, however long the list
			vm, ok := e.byID[id]
			return vm.VerificationMethodEntry, ok
		}
		id = document + id
	}
	vm, ok := e.get(id)
	return vm.VerificationMethodEntry, ok
}

// relationship returns the id list of the relationship name, or nil.
func (d *DIDDocument) relationship(name string) []string {
	switch name {
	case "authentication":
		return d.Authentication
	case "assertionMethod":
		return d.AssertionMethod
	}
	return nil
}

// embeddedFor returns the methods relationship name embeds, each with its id
// made absolute against the document id.
func (d *DIDDocument) embeddedFor(name string) []VerificationMethodEntry {
	if d == nil || len(d.embedded[name].byID) == 0 {
		return nil
	}
	embedded := d.embedded[name]
	out := make([]VerificationMethodEntry, 0, len(embedded.byID))
	seen := map[string]bool{}
	base := vmurl.At(d.ID) // once: it reads the whole id of the document
	for _, id := range d.relationship(name) {
		vm, ok := embedded.listed(d.ID, id)
		key := vmurl.Fragment(d.ID, id)
		if !ok || seen[key] {
			continue // listed by reference, or already taken
		}
		seen[key] = true
		vm.ID = base.Resolve(id)
		out = append(out, vm)
	}
	return out
}

// MethodFor returns the verification method url names for purpose
// (authentication or assertionMethod): the method that relationship embeds
// under that id if it embeds one, otherwise the one verificationMethod lists.
// It does not check that the relationship grants the method; see
// EnsureVMAuthorizedForPurpose. Neither checks that the DID is active; see
// RequireDocumentOf. url is read as FindVerificationMethod reads
// it: "#k1" as did#k1, and a bare "k1" as a path, for a DID did/k1; normalize a bare fragment first, as
// SelectVMForPurpose does. Two different methods under url in one list, one written "k1", are ErrInvalidDocument.
func (d *DIDDocument) MethodFor(purpose, url string) (*VerificationMethodEntry, error) {
	if d == nil {
		return nil, fmt.Errorf("did document is nil")
	}
	name := vmurl.At(d.ID).Name(url)
	abs := name.URL
	listed, err := FindVerificationMethod(d, url)
	if err != nil && !errors.Is(err, ErrMethodNotFound) {
		return nil, err
	}
	var found *VerificationMethodEntry
	seen := map[bool]bool{} // a repeated id is not compared again: "k1" is one entry, every other form the other
	for _, id := range d.relationship(purpose) {
		if seen[vmurl.IsSegment(id)] || !name.Is(id) {
			continue
		}
		seen[vmurl.IsSegment(id)] = true
		vm, embeds := d.embedded[purpose].listed(d.ID, id)
		if !embeds && err != nil {
			continue
		}
		if vm.ID = abs; !embeds {
			vm = *listed
		}
		if found != nil && !reflect.DeepEqual(*found, vm) {
			return nil, errTwoMethods(abs)
		}
		found = &vm
	}
	if found != nil {
		return found, nil
	}
	return listed, err
}

// UnmarshalJSON decodes a DID document whose relationships hold references,
// embedded methods or both. It holds the document to the rule
// didresolver.CheckDocument applies on the DC path and drops member names
// that differ only in case from one this type reads, as HTTPResolver does,
// so a document decoded from JSON, by HTTPResolver or by a caller's own
// provider or cache, is read the way the DC path reads it. A document built in
// Go code is not checked here; didkeys writes it out, so didresolver checks it
// on that path.
func (d *DIDDocument) UnmarshalJSON(data []byte) error {
	if isNull(data) {
		return nil
	}
	if d == nil {
		return fmt.Errorf("%w: JSON read into a nil *DIDDocument", jose.ErrInvalidArgument)
	}
	obj, err := jose.DecodeJSONObject(data)
	if err != nil {
		return err
	}
	id, _ := obj["id"].(string)
	if err := didresolver.CheckDocument(obj, id); err != nil {
		return err
	}
	if err := checkElsewhere(obj); err != nil {
		return err
	}
	dropCaseVariants(obj)
	obj["@context"] = vcdm.ContextStrings(obj["@context"]) // its form is not checked
	if data, err = marshalUnescaped(obj); err != nil {
		return err
	}

	type plain DIDDocument
	var raw struct {
		plain
		Authentication  []json.RawMessage `json:"authentication"`
		AssertionMethod []json.RawMessage `json:"assertionMethod"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return decodeError(err)
	}
	doc := DIDDocument(raw.plain) // d keeps what it holds when an entry below is refused
	doc.Authentication, doc.AssertionMethod, doc.embedded = nil, nil, nil
	doc.readElsewhere(obj)

	read := func(name string, elems []json.RawMessage) ([]string, error) {
		if elems == nil {
			return nil, nil
		}
		ids := make([]string, 0, len(elems))
		for i, elem := range elems {
			var s string
			if err := json.Unmarshal(elem, &s); err == nil {
				ids = append(ids, s)
				continue
			}
			var vm VerificationMethodEntry
			if err := json.Unmarshal(elem, &vm); err != nil {
				return nil, fmt.Errorf("%s entry %d: %w", name, i, err)
			}
			if doc.embedded == nil {
				doc.embedded = map[string]embeddedMethods{}
			}
			if doc.embedded[name].byID == nil {
				doc.embedded[name] = embeddedMethods{doc.ID, map[string]embeddedMethod{}}
			}
			doc.embedded[name].byID[vmurl.Fragment(doc.ID, vm.ID)] = embeddedMethod{vm, i}
			ids = append(ids, vm.ID)
		}
		return ids, nil
	}
	if doc.Authentication, err = read("authentication", raw.Authentication); err != nil {
		return err
	}
	if doc.AssertionMethod, err = read("assertionMethod", raw.AssertionMethod); err != nil {
		return err
	}
	*d = doc
	return nil
}

// elsewhereNames are the relationships of CID 1.0 §2.3 with no field in DIDDocument.
var elsewhereNames = []string{"keyAgreement", "capabilityInvocation", "capabilityDelegation"}

// checkElsewhere refuses obj, a DID document, when one of elsewhereNames is not
// an array of strings and of objects with a string id (CID 1.0 §2.2, §2.3.3 to
// §2.3.5, §3.3).
// didresolver.CheckDocument does the same from the release of digitalcredential
// after v0.2.2-0.20261226101115; delete this once go.mod requires it.
func checkElsewhere(obj map[string]any) error {
	for _, name := range elsewhereNames {
		v, present := obj[name]
		list, ok := v.([]any)
		if present && !ok {
			return fmt.Errorf("%s is not an array", name)
		}
		for _, e := range list {
			switch e := e.(type) {
			case string:
			case map[string]any:
				if _, ok := e["id"].(string); !ok {
					return fmt.Errorf("%s has an entry whose verification method id is missing or not a string", name)
				}
			default:
				return fmt.Errorf("%s has an entry that is neither a string nor an object", name)
			}
		}
	}
	return nil
}

// readElsewhere fills d.others and d.elsewhere, nil until then, from obj, a DID document checkElsewhere passed, with
// the methods elsewhereNames list as revoked. They are not checked, so a time that is no dateTimeStamp is kept as the
// zero time, which refuses its id, not the document.
func (d *DIDDocument) readElsewhere(obj map[string]any) {
	for _, name := range elsewhereNames {
		list, _ := obj[name].([]any)
		for _, e := range list {
			m, _ := e.(map[string]any)
			id, _ := m["id"].(string)
			if id == "" {
				continue // a reference, whose m is nil, or the document itself, which is no key
			}
			vm := VerificationMethodEntry{ID: id}
			vm.RevocationReason, _ = m["revocationReason"].(string)
			for name, at := range map[string]**time.Time{"revoked": &vm.Revoked, "expires": &vm.Expires} {
				if v, present := m[name]; present {
					s, _ := v.(string)
					t, _ := vcdm.ParseDateTimeStampOfAnyYear(s)
					*at = &t
				}
			}
			if !vm.saysRevoked() {
				continue
			}
			// Only these are written, and only as strings: another member, or an object in one, may hold a secret.
			// "" is no dateTimeStamp either, so a time that is no string refuses the id when read again.
			texts := map[string]any{}
			for _, member := range []string{"id", "type", "controller", "revoked", "revocationReason", "expires"} {
				if v, present := m[member]; present {
					texts[member], _ = v.(string)
				}
			}
			if d.elsewhere == nil { // else a document without one equals its copy built in Go
				d.elsewhere, d.others = map[string][]VerificationMethodEntry{}, map[string][]any{}
			}
			d.elsewhere[id] = append(d.elsewhere[id], vm)
			d.others[name] = append(d.others[name], texts)
		}
	}
}

// decodeError words an encoding/json error of a DIDDocument without what the
// document holds: encoding/json quotes a number too long for a float64 in full,
// and from Go 1.27 the member names above it. Only the member of DIDDocument is
// named.
func decodeError(err error) error {
	var typeErr *json.UnmarshalTypeError
	if !errors.As(err, &typeErr) {
		return errtext.Reworded(errtext.Line(err.Error()), err)
	}
	member := ""
	for _, name := range strings.Split(typeErr.Field, ".") {
		if slices.Contains(documentMembers, name) {
			member = name
			break
		}
	}
	return errtext.Reworded(fmt.Sprintf("member %q does not decode as %s", member, typeErr.Type), err)
}

// MarshalJSON writes the document back with each embedded method as the
// object it was decoded from, so a reader of the JSON (didkeys hands it to
// didresolver) sees the embedded methods as written. A nil list
// (verificationMethod, a relationship) is left out, where encoding/json would
// write null, which UnmarshalJSON refuses; an empty one is written [] as
// before. Earlier versions wrote nil as null. didv2's DIDDocument.Hash counts a
// list left out as null, so leaving it out does not change that hash; a hash
// taken over the JSON itself does change. A document that conforms to CID 1.0
// reads back what it wrote; one built in code that does not (two materials in
// one method, say) is refused when read back, as on the DC path. Of keyAgreement,
// capabilityInvocation and capabilityDelegation only the methods they revoke are written: id, type, controller,
// times and reason, without the key. Other members of the document with no field here are left out.
func (d DIDDocument) MarshalJSON() ([]byte, error) {
	type plain DIDDocument
	out := struct {
		plain
		VerificationMethod *[]VerificationMethodEntry `json:"verificationMethod,omitempty"`
		Authentication     *[]any                     `json:"authentication,omitempty"`
		AssertionMethod    *[]any                     `json:"assertionMethod,omitempty"`
	}{plain: plain(d)}
	if d.VerificationMethod != nil {
		out.VerificationMethod = &d.VerificationMethod
	}
	write := func(name string, ids []string) *[]any {
		if ids == nil {
			return nil
		}
		list, embedded := make([]any, len(ids)), d.embedded[name]
		for i, id := range ids {
			if vm, ok := embedded.listed(d.ID, id); ok {
				list[i] = vm
			} else {
				list[i] = id
			}
		}
		return &list
	}
	out.Authentication = write("authentication", d.Authentication)
	out.AssertionMethod = write("assertionMethod", d.AssertionMethod)
	b, err := marshalUnescaped(out)
	if err != nil || len(d.others) == 0 {
		return b, err
	}
	others, err := marshalUnescaped(d.others)
	if err != nil {
		return nil, err
	}
	return append(append(b[:len(b)-1], ','), others[1:]...), nil // two objects whose names differ, as in JWK
}

// listedMethod returns verificationMethod entry i with its id made absolute
// against base, that of the document: the entry itself when its id already is, else a copy, so a
// method written "#k1" reaches its caller, and RequireController, as did#k1.
func (d *DIDDocument) listedMethod(base vmurl.Base, i int) *VerificationMethodEntry {
	vm := &d.VerificationMethod[i]
	if abs := base.Resolve(vm.ID); abs != vm.ID {
		cp := *vm
		cp.ID = abs
		return &cp
	}
	return vm
}
