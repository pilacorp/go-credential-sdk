package verificationmethod

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/internal/urlref"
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
// An id may be written relative, in verificationMethod or in a relationship. It is
// resolved against the document id (DID Core 1.0 §3.2.2, RFC 3986 §5), as didresolver
// does: "#k1" is did#k1, and "k1" is a path, did/k1 for a DID. Ids that resolve to one URL
// name one method, and two different methods of one URL are refused, except those a verificationMethod built in Go
// writes "#k1" or did#k1. The id of the document itself, also written "", names no key, so no lookup gives a method
// with it. Letter case and percent-encoding are compared as written. The fields keep ids as written; MethodFor,
// FindVerificationMethod and the selectors return the method with its id made
// absolute, whether the document was decoded from JSON or built in Go. Compare documents by the JSON they were
// decoded from: an embedded method is in no field. A document built in Go may list one id both ways ("#k1" and
// did#k1); the entry written in full is the one read for did#k1.
//
// Do not edit in Go a decoded document that says what no field shows: that embeds a method, or that revokes one under
// keyAgreement, capabilityInvocation or capabilityDelegation (revocationReason keyCompromise counts without revoked).
// Once its ID, VerificationMethod, Authentication or AssertionMethod is not what was read, whatever reads or writes the
// document returns an error that wraps ErrInvalidDocument: edit its JSON and decode that. A document built from its
// fields does not hold what they do not show.
// So store a document as its JSON: encoding/gob, and encoding/json on a type defined from this one, write the fields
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

	// asRead is set for a decoded document that says what no field shows.
	asRead *asRead
	// index is set by read, on a copy that no caller gets.
	index *index
}

// asRead is a document as decoded. Nothing writes to it afterwards, and a caller is given no pointer into it.
type asRead struct {
	id      string
	methods []VerificationMethodEntry // verificationMethod
	lists   [len(purposes)][]entry
	// elsewhere holds the id as written and the times of each revoked method under elsewhereNames, and
	// others what MarshalJSON writes of them, by relationship.
	elsewhere []VerificationMethodEntry
	others    map[string][]any
}

// entry is an element of a relationship: a method, or a reference to one.
type entry struct {
	written string                   // its id
	method  *VerificationMethodEntry // the one embedded here, else nil
}

// readable refuses a nil document and one that says what no field shows and was edited: what an entry of an edited list
// means, and whether its key is revoked, can then not be told. Every reader asks it, and MarshalJSON.
func (d *DIDDocument) readable() error {
	if d == nil {
		return fmt.Errorf("did document is nil")
	}
	if d.asRead == nil || d.index != nil {
		return nil
	}
	same := d.ID == d.asRead.id && slices.EqualFunc(d.VerificationMethod, d.asRead.methods, sameEntry)
	for p, name := range purposes {
		same = same && slices.EqualFunc(d.relationship(name), d.asRead.lists[p], func(ref string, e entry) bool { return ref == e.written })
	}
	if same {
		return nil
	}
	return fmt.Errorf("DID document %q was edited in Go after it was decoded, and it embeds a verification method or revokes one in a relationship that no field holds: edit its JSON and decode that: %w", errtext.Clip(d.asRead.id), ErrInvalidDocument)
}

// sameEntry tells whether a and b say the same, whatever they point to.
func sameEntry(a, b VerificationMethodEntry) bool {
	at := func(a, b *time.Time) bool { return a == b || a != nil && b != nil && a.Equal(*b) }
	if !at(a.Revoked, b.Revoked) || !at(a.Expires, b.Expires) || (a.PublicKeyJwk == nil) != (b.PublicKeyJwk == nil) ||
		a.PublicKeyJwk != nil && *a.PublicKeyJwk != *b.PublicKeyJwk {
		return false
	}
	a.Revoked, a.Expires, a.PublicKeyJwk = b.Revoked, b.Expires, b.PublicKeyJwk
	return a == b
}

// clone returns vm with what it points to copied too.
func (vm VerificationMethodEntry) clone() VerificationMethodEntry {
	vm.PublicKeyJwk, vm.Revoked, vm.Expires = copied(vm.PublicKeyJwk), copied(vm.Revoked), copied(vm.Expires)
	return vm
}

func copied[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// inShort returns "#k" for ref written document#k, and any other ref as it is.
func inShort(document, ref string) string {
	if fragment, ok := strings.CutPrefix(ref, document); ok && strings.HasPrefix(fragment, "#") {
		return fragment
	}
	return ref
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

// MethodFor returns the verification method url names for purpose
// (authentication or assertionMethod): the method that relationship embeds
// under that id if it embeds one, otherwise the one verificationMethod lists.
// It does not check that the relationship grants the method; see
// EnsureVMAuthorizedForPurpose. Neither checks that the DID is active; see
// RequireDocumentOf. url is read as FindVerificationMethod reads
// it: "#k1" as did#k1, and a bare "k1" as a path, for a DID did/k1; normalize a bare fragment first, as
// SelectVMForPurpose does. Two different methods of that URL are refused as FindVerificationMethod says, and so are
// one embedded and another referred to.
func (d *DIDDocument) MethodFor(purpose, url string) (*VerificationMethodEntry, error) {
	k, base, err := d.key(url)
	if err != nil {
		return nil, err
	}
	return d.methodFor(base, purpose, url, k)
}

// methodFor is MethodFor for a caller that has k, the key of url.
func (d *DIDDocument) methodFor(base *urlref.Base, purpose, url string, k *key) (*VerificationMethodEntry, error) {
	listed, err := d.find(base, url, k)
	if err != nil && !errors.Is(err, ErrMethodNotFound) {
		return nil, err
	}
	p := slices.Index(purposes[:], purpose)
	if p < 0 || k.in[p].embedded == nil {
		return listed, err
	}
	embedded := k.in[p].embedded.clone()
	embedded.ID = base.URL(url, k.id)
	if k.in[p].referenced && listed != nil && !reflect.DeepEqual(*listed, embedded) {
		return nil, errTwoMethods(embedded.ID)
	}
	return &embedded, nil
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
	if err := cmp.Or(didresolver.CheckDocument(obj, id), checkElsewhere(obj)); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidDocument, err)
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
	base, r, embedded := urlref.At(doc.ID), &asRead{id: doc.ID, others: map[string][]any{}}, false
	r.readOthers(obj)
	read := func(p int, elems []json.RawMessage) ([]string, error) {
		if elems == nil {
			return nil, nil
		}
		l, embeds := make([]entry, len(elems)), map[urlref.ID]int{}
		r.lists[p] = l
		ids := make([]string, 0, len(elems))
		for i, elem := range elems {
			if json.Unmarshal(elem, &l[i].written) == nil {
				ids = append(ids, l[i].written)
				continue
			}
			var vm VerificationMethodEntry
			if err := json.Unmarshal(elem, &vm); err != nil {
				return nil, fmt.Errorf("%s entry %d: %w", purposes[p], i, err)
			}
			id := base.ID(vm.ID)
			// didresolver.CheckDocument refuses this too from the release of digitalcredential after
			// v0.2.2-0.20261226101115; until go.mod requires it, it compares "#k" and did#k only.
			if at, repeated := embeds[id]; repeated && id != base.ID("") {
				if differ(vm, *l[at].method) {
					return nil, fmt.Errorf("%w: two keys have the same id", ErrInvalidDocument)
				}
			} else {
				embeds[id] = i
			}
			ids = append(ids, vm.ID)
			l[i], embedded = entry{vm.ID, &vm}, true
		}
		return ids, nil
	}
	if doc.Authentication, err = read(0, raw.Authentication); err != nil {
		return err
	}
	if doc.AssertionMethod, err = read(1, raw.AssertionMethod); err != nil {
		return err
	}
	if embedded || r.elsewhere != nil {
		for _, vm := range doc.VerificationMethod {
			r.methods = append(r.methods, vm.clone())
		}
		doc.asRead = r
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

// readOthers reads from obj, a DID document checkElsewhere passed, each method elsewhereNames list as revoked. They are
// not checked, so a time that is no dateTimeStamp is kept as the zero time, which refuses its id, not the document.
func (r *asRead) readOthers(obj map[string]any) {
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
			r.elsewhere, r.others[name] = append(r.elsewhere, vm), append(r.others[name], texts)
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

// MarshalJSON writes the document back with each embedded method as an
// object, its id as the list has it, so a reader of the JSON (didkeys hands it to
// didresolver) sees the embedded methods, and with each method that keyAgreement, capabilityInvocation or
// capabilityDelegation revokes: its id, type, controller, times and reason, without its key. A document DIDDocument says not to edit, edited, is an error. A nil list
// (verificationMethod, a relationship) is left out, where encoding/json would
// write null, which UnmarshalJSON refuses; an empty one is written [] as
// before. Earlier versions wrote nil as null. didv2's DIDDocument.Hash counts a
// list left out as null, so leaving it out does not change that hash; a hash
// taken over the JSON itself does change. A document that conforms to CID 1.0
// reads back what it wrote; one built in code that does not (two materials in
// one method, say) is refused when read back, as on the DC path. What has no field here and is not
// named above is left out.
func (d DIDDocument) MarshalJSON() ([]byte, error) {
	if err := d.readable(); err != nil {
		return nil, err
	}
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
	write := func(p int, ids []string) *[]any {
		if ids == nil {
			return nil
		}
		list := make([]any, len(ids))
		for i, id := range ids {
			list[i] = id
			if d.asRead != nil && d.asRead.lists[p][i].method != nil {
				list[i] = d.asRead.lists[p][i].method
			}
		}
		return &list
	}
	out.Authentication, out.AssertionMethod = write(0, d.Authentication), write(1, d.AssertionMethod)
	b, err := marshalUnescaped(out)
	if err != nil || d.asRead == nil || len(d.asRead.others) == 0 {
		return b, err
	}
	others, err := marshalUnescaped(d.asRead.others)
	if err != nil {
		return nil, err
	}
	return append(append(b[:len(b)-1], ','), others[1:]...), nil // two objects whose names differ, as in JWK
}

// listedMethod returns verificationMethod entry i with its id made absolute
// against base, that of the document: the entry itself when its id already is, else a copy, so a
// method written "#k1" reaches its caller, and RequireController, as did#k1.
func (d *DIDDocument) listedMethod(base *urlref.Base, i int, id urlref.ID) *VerificationMethodEntry {
	vm := &d.VerificationMethod[i]
	if abs := base.URL(vm.ID, id); abs != vm.ID {
		cp := *vm
		cp.ID = abs
		return &cp
	}
	return vm
}
