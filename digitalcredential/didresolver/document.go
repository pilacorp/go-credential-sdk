// Reading a DID Resolution Result or DID document: DID Resolution §4, §7, §8,
// the status table of §9.1, and W3C Controlled Identifiers v1.0 (CID) §2.2,
// §2.3, §3.3. ReadResolution, StatusAnswer, CheckDocument and CheckMethod are
// exported so the root module's verification-method package reads a DID
// document by the same rules.

package didresolver

import (
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/digitalcredential/internal/urlref"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/issuerkey"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// Answer is what a DID resolver's response says of the DID, by the status
// table of DID Resolution §9.1, however the response came.
type Answer int

const (
	// AnswerDocument: the response holds the DID document.
	AnswerDocument Answer = iota
	// AnswerNotFound: the DID does not exist (404, error type NOT_FOUND).
	AnswerNotFound
	// AnswerDeactivated: the DID is deactivated (410, or didDocumentMetadata
	// deactivated true, DID Resolution §4.3).
	AnswerDeactivated
	// AnswerRefused: the resolver refuses this DID (400 and 501, and the
	// error types §9.1 gives those statuses).
	AnswerRefused
	// AnswerNone: any other status or error type, or an error type outside
	// the namespace of §8. It says nothing of the DID: a failed retrieval.
	AnswerNone
)

// StatusAnswer is what an HTTP status of a DID resolver says by the table of
// DID Resolution §9.1: 200 a document, 404 not found, 410 deactivated, 400
// and 501 refused, any other none.
func StatusAnswer(status int) Answer {
	switch status {
	case http.StatusOK:
		return AnswerDocument
	case http.StatusNotFound:
		return AnswerNotFound
	case http.StatusGone:
		return AnswerDeactivated
	case http.StatusBadRequest, http.StatusNotImplemented:
		return AnswerRefused
	}
	return AnswerNone
}

// Resolution is a DID resolver's response as ReadResolution reads it.
type Resolution struct {
	Answer Answer
	// ErrorType is the §8 error type the response gave, such as NOT_FOUND,
	// or "" when it gave none or one outside the namespace of §8.
	ErrorType string
	// Document is the DID document, set when Answer is AnswerDocument. It is
	// as jose.DecodeJSONObject decodes it; CheckDocument checks it.
	Document map[string]any
}

// statusOf is the table of DID Resolution §9.1: the HTTP status of each
// error type of §8. A result read from any transport goes through it, as the
// HTTP binding does, so one answer of a resolver means the same however it
// came.
var statusOf = map[string]int{
	"INVALID_DID":                  http.StatusBadRequest,
	"INVALID_DID_URL":              http.StatusBadRequest,
	"INVALID_OPTIONS":              http.StatusBadRequest,
	"NOT_FOUND":                    http.StatusNotFound,
	"REPRESENTATION_NOT_SUPPORTED": http.StatusNotAcceptable,
	"INVALID_DID_DOCUMENT":         http.StatusInternalServerError,
	"METHOD_NOT_SUPPORTED":         http.StatusNotImplemented,
	"FEATURE_NOT_SUPPORTED":        http.StatusNotImplemented,
	"INTERNAL_ERROR":               http.StatusInternalServerError,
}

// ReadResolution reads body, the JSON of a DID Resolution Result (DID
// Resolution §7) or of a DID document alone: §9.1 lets a resolver send
// either, and a result is told by its didDocument member, not by
// Content-Type. didDocumentMetadata is read at the top level of both forms and
// in a result's didDocument, since some resolvers embed it in the document.
//
// The body must be one JSON object as jose.DecodeJSONObject reads it, with
// didResolutionMetadata an object when given and not null. Then, in this order:
//   - deactivated true in either didDocumentMetadata is AnswerDeactivated;
//   - a didResolutionMetadata error answers by the table of §9.1;
//   - a result's didDocument that is not an object is an error, and so is a
//     didDocumentMetadata that breaks §4 or §4.3: one that is neither an object
//     nor null, or a deactivated other than true and false, null included, which
//     does not say whether the DID is active;
//   - the document is the answer.
//
// The resolver's own error comes before those faults, so an outage reads as an
// outage. The errors of ReadResolution name no text of the body. It does not
// check the document: see CheckDocument, and that its id is the DID (§4).
func ReadResolution(body []byte) (Resolution, error) {
	top, err := jose.DecodeJSONObject(body)
	if err != nil {
		return Resolution{}, errors.New("not one JSON object in valid UTF-8 with unique member names, within the nesting limit")
	}
	metadata, isObject := top["didResolutionMetadata"].(map[string]any)
	if !isObject && top["didResolutionMetadata"] != nil {
		return Resolution{}, errors.New("didResolutionMetadata is not a JSON object")
	}
	doc, isResult := top, false
	if v, present := top["didDocument"]; present {
		isResult = true
		doc, _ = v.(map[string]any)
	}
	if saysDeactivated(top) || saysDeactivated(doc) {
		return Resolution{Answer: AnswerDeactivated}, nil
	}
	if e := metadata["error"]; e != nil {
		return errorAnswer(e), nil
	}
	if isResult && doc == nil {
		return Resolution{}, errors.New("didDocument is not a JSON object")
	}
	for _, holder := range []map[string]any{top, doc} {
		if err := checkDocumentMetadata(holder["didDocumentMetadata"]); err != nil {
			return Resolution{}, err
		}
	}
	return Resolution{Answer: AnswerDocument, Document: doc}, nil
}

// saysDeactivated reports whether the didDocumentMetadata of holder, a result or
// a DID document, says the DID is deactivated.
func saysDeactivated(holder map[string]any) bool {
	metadata, _ := holder["didDocumentMetadata"].(map[string]any)
	return metadata["deactivated"] == true
}

// checkDocumentMetadata refuses a didDocumentMetadata that does not say whether
// the DID is active. An absent one, nil here, and null are no metadata.
func checkDocumentMetadata(v any) error {
	metadata, isObject := v.(map[string]any)
	if !isObject && v != nil {
		return errors.New("didDocumentMetadata is not a JSON object")
	}
	if v, present := metadata["deactivated"]; present {
		if _, isBool := v.(bool); !isBool {
			return errors.New("didDocumentMetadata.deactivated is not a boolean")
		}
	}
	return nil
}

// errorAnswer is the answer of e, a didResolutionMetadata error, by its type
// (DID Resolution §8) and the table of §9.1.
func errorAnswer(e any) Resolution {
	obj, _ := e.(map[string]any)
	typ, _ := obj["type"].(string)
	name, ok := strings.CutPrefix(typ, "https://www.w3.org/ns/did#")
	status, known := statusOf[name]
	if !ok || !known {
		return Resolution{Answer: AnswerNone}
	}
	return Resolution{Answer: StatusAnswer(status), ErrorType: name}
}

// parseResolution returns the DID document of did held in body, reading it
// as ReadResolution does and requiring its id to be did (DID Resolution §4).
// A document has its id at the top level, so reading a result as a document
// finds no document.
func parseResolution(body []byte, did string) (map[string]any, error) {
	r, err := ReadResolution(body)
	if err != nil {
		// The text is this package's own: it quotes nothing of the body.
		return nil, fault("invalid resolver response: %v", err)
	}
	if r.Answer != AnswerDocument {
		said := r.ErrorType
		if said == "" && r.Answer == AnswerNone {
			return nil, errors.New("didresolver: resolver returned an unknown error")
		}
		return nil, answerError(r.Answer, said)
	}
	if id, _ := r.Document["id"].(string); id != did {
		return nil, fault("invalid DID document: id does not match the DID")
	}
	return r.Document, nil
}

// answerError is the error of issuerkey.Resolver for an answer other than a
// document: a refused DID is ErrIssuerNotSupported, a missing or deactivated
// one ErrNoUsableKey, and no answer a failed retrieval, so an outage never
// reads as a missing key. said names what the resolver sent, for the text.
func answerError(a Answer, said string) error {
	switch a {
	case AnswerRefused:
		return fmt.Errorf("%w: didresolver: resolver refused this DID (%s)", issuerkey.ErrIssuerNotSupported, said)
	case AnswerNotFound:
		return fault("DID not found")
	case AnswerDeactivated:
		return fault("DID is deactivated")
	}
	return fmt.Errorf("didresolver: resolver returned %s", said)
}

// assertionKeys walks assertionMethod in its order. As RFC 7517 §5 does for a
// JWK, a method this SDK cannot use is skipped so the others still verify,
// and a document whose structure is wrong is not used at all.
func assertionKeys(doc map[string]any, did string, now time.Time, accept AcceptKeyFunc) ([]issuerkey.PublicKey, error) {
	base := urlref.At(did)
	refs, err := index(doc, base)
	if err != nil {
		return nil, fault("invalid DID document: %v", err)
	}
	keys := []issuerkey.PublicKey{}
	ended := endedEntries(doc, base, now)
	// A method is judged once, and only one this SDK can use reaches accept,
	// so Config.AcceptKey is asked only about a key it could accept.
	judged := map[urlref.ID]bool{} // not sized: a list can repeat one reference
	for _, r := range refs {
		if judged[r.id] {
			continue
		}
		judged[r.id] = true
		fragment, ok := belongs(r.vm, r.id, base)
		if !ok {
			continue
		}
		pub := publicKey(r.vm)
		if pub == nil {
			continue
		}
		kid := did + fragment
		info, ok := keyInfo(r.vm, kid, now)
		ok = ok && accept(info)
		for _, other := range ended[r.id] {
			if ok && !sameMethod(other, r.vm) {
				info, ok = keyInfo(other, kid, now)
				ok = ok && accept(info)
			}
		}
		if ok {
			keys = append(keys, issuerkey.PublicKey{KID: kid, Public: pub})
		}
	}
	return keys, nil
}

// endedEntries returns, by id, the entries of doc that end their id by now: those
// revoked, listed or under any relationship of CID 1.0 §2.3, and those expired in
// verificationMethod, which defines the key. A revoked that is no time counts as revoked.
// DIDDocument of the root module holds the same rule.
func endedEntries(doc map[string]any, base *urlref.Base, now time.Time) map[urlref.ID][]map[string]any {
	ended := map[urlref.ID][]map[string]any{}
	for _, name := range []string{"verificationMethod", "authentication", "assertionMethod", "keyAgreement", "capabilityInvocation", "capabilityDelegation"} {
		list, _ := doc[name].([]any)
		for _, e := range list {
			vm, _ := e.(map[string]any) // nil for a reference
			if past(vm, "revoked", now) || name == "verificationMethod" && past(vm, "expires", now) {
				written, _ := vm["id"].(string)
				id := base.ID(written)
				ended[id] = append(ended[id], vm)
			}
		}
	}
	return ended
}

// past reports whether vm states the time name and it is now or earlier, or no time.
func past(vm map[string]any, name string, now time.Time) bool {
	at, stated := vm[name]
	s, _ := at.(string)
	t, _ := ParseDateTimeStamp(s)
	return stated && !t.After(now)
}

// CheckDocument reports, with an error naming the member, whether doc, a DID
// document of did as jose.DecodeJSONObject decodes it, has the structure this
// SDK reads: verificationMethod and the five relationships arrays when given
// (CID 1.0 §2.2, §2.3), each entry of a relationship a string or an object with a string id, each
// method in verificationMethod, authentication and assertionMethod conforming
// (CheckMethod), and no two different methods of one id within one of
// those three lists, a reference standing for the method verificationMethod lists. Methods with the id of the
// document itself name no key and are not compared. Ids are compared as the
// URLs RFC 3986 §5 makes of them (DID Core 1.0 §3.2.2), so "./k" and did/k are one; percent-encoding and letter
// case are compared as written.
// CID forbids a repeated id for a service, not for a verification method, so
// the last is stricter than the text: two definitions of one id in one list
// leave a reference with no single meaning. An equal copy is no conflict.
// Across lists CID §3.4 leaves two methods of one id undefined; Keys reads the
// key of a method embedded in a relationship as written, and refuses it when any
// entry of its id, under any relationship, is revoked, or verificationMethod lists it as expired. An empty
// relationship reads as no method, looser than CID §2.3 (one or more), so a document written with empty defaults
// still reads. Keys refuses a document
// CheckDocument refuses; the root module's verification-method package calls
// it too, so both readers hold a document to one rule.
// @context is not checked, neither its form nor which context comes first: DID
// Core 1.0 §6.3.1 binds the producer, and nothing in §6.3.2 has a reader refuse
// the document for it.
func CheckDocument(doc map[string]any, did string) error {
	_, err := index(doc, urlref.At(did))
	return err
}

type assertionRef struct {
	id urlref.ID
	vm map[string]any
}

// index checks doc as CheckDocument says and returns assertionMethod's
// methods in order, each with its id; a reference to no method is
// left out.
func index(doc map[string]any, base *urlref.Base) ([]assertionRef, error) {
	methods := map[urlref.ID]map[string]any{}
	list, err := arrayOrAbsent(doc, "verificationMethod")
	if err != nil {
		return nil, err
	}
	for _, e := range list {
		vm, ok := e.(map[string]any)
		if !ok {
			return nil, errors.New("verificationMethod has an entry that is not an object")
		}
		id, _ := vm["id"].(string)
		if err := define(methods, base, base.ID(id), vm); err != nil {
			return nil, err
		}
	}
	if _, err := relationship(doc, "authentication", base, methods); err != nil {
		return nil, err
	}
	refs, err := relationship(doc, "assertionMethod", base, methods)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"keyAgreement", "capabilityInvocation", "capabilityDelegation"} {
		list, err := arrayOrAbsent(doc, name)
		if err != nil {
			return nil, err
		}
		for _, e := range list {
			switch e := e.(type) {
			case string:
			case map[string]any: // of which only the id is checked
				if _, ok := e["id"].(string); !ok {
					return nil, fmt.Errorf("%s has an entry whose verification method id is missing or not a string", name)
				}
			default:
				return nil, notAMethod(name)
			}
		}
	}
	return refs, nil
}

func notAMethod(name string) error {
	return fmt.Errorf("%s has an entry that is neither a string nor an object", name)
}

// relationship reads the verification relationship name (CID 1.0 §2.3) as
// index says: a reference stands for the method listed under its id, and an
// embedded method is checked and read as written. A repeated reference is
// looked up and not compared again, so it costs the same whatever the size of
// the method it names.
func relationship(doc map[string]any, name string, base *urlref.Base, methods map[urlref.ID]map[string]any) ([]assertionRef, error) {
	list, err := arrayOrAbsent(doc, name)
	if err != nil {
		return nil, err
	}
	refs := make([]assertionRef, 0, len(list))
	set := map[urlref.ID]map[string]any{} // not sized: most entries are references
	referenced := map[urlref.ID]bool{}
	for _, e := range list {
		var r assertionRef
		switch e := e.(type) {
		case string:
			r.id = base.ID(e)
			if r.vm = methods[r.id]; r.vm == nil {
				continue
			}
			if !referenced[r.id] {
				referenced[r.id] = true
				if err := file(set, base, r.id, r.vm); err != nil {
					return nil, err
				}
			}
		case map[string]any:
			id, _ := e["id"].(string)
			r.id = base.ID(id)
			r.vm = e
			if err := define(set, base, r.id, e); err != nil {
				return nil, err
			}
		default:
			return nil, notAMethod(name)
		}
		refs = append(refs, r)
	}
	return refs, nil
}

// arrayOrAbsent returns doc[name] as an array: CID 1.0 §2.2 and §2.3 make each
// a set, so a value that is not an array, null included, is refused. An empty
// array is read; for a relationship that is looser than §2.3, which asks for one
// or more (see CheckDocument).
func arrayOrAbsent(doc map[string]any, name string) ([]any, error) {
	v, present := doc[name]
	if !present {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%s is not an array", name)
	}
	return list, nil
}

// define adds vm under id after CheckMethod, as file does.
func define(methods map[urlref.ID]map[string]any, base *urlref.Base, id urlref.ID, vm map[string]any) error {
	if err := CheckMethod(vm); err != nil {
		return err
	}
	return file(methods, base, id, vm)
}

// file adds vm under id, refusing a different method already under id (see
// CheckDocument). The id of the document itself, also written "", names no key, so methods with it are not compared.
func file(methods map[urlref.ID]map[string]any, base *urlref.Base, id urlref.ID, vm map[string]any) error {
	if prev, dup := methods[id]; dup && id != base.ID("") && !sameMethod(prev, vm) {
		return errors.New("two keys have the same id")
	}
	methods[id] = vm
	return nil
}

// CheckMethod reports, with an error naming the member, whether vm, a
// verification method decoded as jose.DecodeJSONObject decodes JSON, is in
// the form CID 1.0 §2.2 sets for what this SDK reads: id, type and
// controller present as strings; revoked and expires, when present,
// dateTimeStamp strings (ParseDateTimeStamp); at most one verification
// material (§2.2.1); publicKeyJwk, when present, a JWK object whose kty,
// crv, x, y, n and e are strings when present (RFC 7517 §4, RFC 7518 §6);
// publicKeyHex, publicKeyMultibase and the revocationReason extension
// strings when present. A member given as null is not in that form; members
// this SDK does not read are not checked.
//
// CID §1.3 and §3.3 raise an error for a document that does not conform, so
// Keys refuses a whole document with such a method. The root module's
// verification-method package calls CheckMethod too, so both readers of a
// DID document hold a method to this one rule.
func CheckMethod(vm map[string]any) error {
	for _, name := range []string{"id", "type", "controller"} {
		if _, ok := vm[name].(string); !ok {
			return fmt.Errorf("verification method %s is missing or not a string", name)
		}
	}
	if err := stringsOrAbsent(vm, "verification method", "publicKeyHex", "publicKeyMultibase", "revocationReason"); err != nil {
		return err
	}
	for _, name := range []string{"revoked", "expires"} {
		if v, present := vm[name]; present {
			s, _ := v.(string)
			if _, err := ParseDateTimeStamp(s); err != nil {
				return fmt.Errorf("verification method %s is %v", name, err)
			}
		}
	}
	// CID 1.0 §2.2.1: one verification material per method. An empty string
	// counts as absent, as publicKey reads it.
	materials := 0
	if _, present := vm["publicKeyJwk"]; present {
		materials++
	}
	for _, name := range []string{"publicKeyMultibase", "publicKeyHex"} {
		if v, _ := vm[name].(string); v != "" {
			materials++
		}
	}
	if materials > 1 {
		return errors.New("verification method has more than one verification material")
	}
	if v, present := vm["publicKeyJwk"]; present {
		m, ok := v.(map[string]any)
		if !ok {
			return errors.New("verification method publicKeyJwk is not a JSON object")
		}
		if err := stringsOrAbsent(m, "publicKeyJwk", "kty", "crv", "x", "y", "n", "e"); err != nil {
			return err
		}
	}
	return nil
}

// dateTimeStampForm is the lexical space of an XML Schema 1.1 dateTimeStamp
// (XSD 1.1 Part 2 §3.4.28): a dateTime (§3.3.7) whose time zone is required.
var dateTimeStampForm = regexp.MustCompile(`^-?([1-9][0-9]{3,}|0[0-9]{3})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T(([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?|24:00:00(\.0+)?)(Z|[+-]((0[0-9]|1[0-3]):[0-5][0-9]|14:00))$`)

// ParseDateTimeStamp parses s as an XML Schema 1.1 dateTimeStamp, the form
// CID 1.0 §2.2 sets for revoked and expires. A year past 9999 and a negative one
// are read, and 24:00:00 is the start of the next day (§3.3.7.2). It refuses a day
// the month does not have, and a year of more than 9 digits, which this SDK does
// not read.
func ParseDateTimeStamp(s string) (time.Time, error) {
	if !dateTimeStampForm.MatchString(s) {
		return time.Time{}, errors.New("not an XML Schema dateTimeStamp (CID 1.0 §2.2)")
	}
	end := strings.Index(s[1:], "-") + 1 // of the year, which may start with a sign
	year, rest, days := s[:end], s[end:], 0
	if len(strings.TrimPrefix(year, "-")) > 9 {
		return time.Time{}, errors.New("a dateTimeStamp this SDK does not read: its year has more than 9 digits")
	}
	if strings.Contains(rest, "T24") {
		rest, days = strings.Replace(rest, "T24", "T00", 1), 1
	}
	shift := 0
	if len(year) != 4 {
		// time.Parse reads four digits. The calendar repeats every 400 years.
		y, _ := strconv.Atoi(year)
		like := 2000 + y%400
		year, shift = strconv.Itoa(like), y-like
	}
	t, err := time.Parse(time.RFC3339, year+rest)
	if err != nil {
		return time.Time{}, errors.New("not an XML Schema dateTimeStamp (CID 1.0 §2.2): the month does not have that day")
	}
	if shift != 0 || days != 0 {
		t = t.UTC().AddDate(shift, 0, days)
	}
	return t, nil
}

// stringsOrAbsent returns an error for the first of names that is in m and
// not a string.
func stringsOrAbsent(m map[string]any, of string, names ...string) error {
	for _, name := range names {
		if v, present := m[name]; present {
			if _, ok := v.(string); !ok {
				return fmt.Errorf("%s %s is not a string", of, name)
			}
		}
	}
	return nil
}

// sameMethod reports whether a and b, two methods filed under one id,
// are one method. Their id members name that id already, relative or absolute,
// so only the other members are compared, one by one: a small copy of a large
// method costs the size of the small one.
func sameMethod(a, b map[string]any) bool {
	if len(a) != len(b) {
		return false
	}
	for name, va := range a {
		if name == "id" {
			continue
		}
		vb, ok := b[name]
		if !ok || !reflect.DeepEqual(va, vb) {
			return false
		}
	}
	return true
}

// belongs applies the binding of CID §3.3: the method lives in this document
// and names it as controller. A method of another document would have to be
// fetched from there, which this resolver does not do, so it is not trusted
// on this document's word. fragment is the "#fragment" of id.
func belongs(vm map[string]any, id urlref.ID, base *urlref.Base) (fragment string, ok bool) {
	fragment, ok = id.Fragment()
	return fragment, ok && vm["controller"] == base.Document()
}

// keyInfo reads what vm says of its key's lifetime (CID §2.2). CheckMethod
// has refused a revoked or expires that is not a dateTimeStamp; the zero time
// is one, but KeyInfo would show it as no time at all and turn a key revoked
// long ago into one in force, so ok is false and the key is dropped before
// any AcceptKeyFunc sees it.
func keyInfo(vm map[string]any, id string, now time.Time) (info KeyInfo, ok bool) {
	info = KeyInfo{ID: id, At: now}
	for _, f := range []struct {
		name string
		at   *time.Time
	}{{"revoked", &info.Revoked}, {"expires", &info.Expires}} {
		v, present := vm[f.name]
		if !present {
			continue
		}
		s, _ := v.(string)
		t, err := ParseDateTimeStamp(s)
		if err != nil || t.IsZero() {
			return KeyInfo{}, false
		}
		*f.at = t
	}
	info.RevocationReason, _ = vm["revocationReason"].(string)
	return info, true
}
