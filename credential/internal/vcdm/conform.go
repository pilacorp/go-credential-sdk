package vcdm

import (
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/urlx"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// ErrNonConformingDocument is wrapped by the error CheckCredential and
// CheckPresentation return for a document that breaks a MUST of its data
// model. It wraps jose.ErrMalformed, which the SDK's other document checks
// return.
var ErrNonConformingDocument = fmt.Errorf("document does not conform to its data model: %w", jose.ErrMalformed)

// Options says who is asking.
type Options struct {
	// Sign is set when the document is about to be signed. A VC Data Model
	// 2.0 date without a time zone is then refused (§4.9: a dateTimeStamp).
	// A verifier reads such a date as UTC, as §5.8 requires.
	Sign bool
}

// dataModel is the version a document's @context names.
type dataModel struct {
	context string // the URL that comes first in @context
	spec    string // how error text cites it
	v2      bool
}

var (
	modelV2 = dataModel{context: ContextV2, spec: "VC Data Model 2.0", v2: true}
	modelV1 = dataModel{context: ContextV1, spec: "VC Data Model 1.1"}
)

// CheckCredential holds a credential to the MUST statements its data model
// makes about the document: VC Data Model 2.0 §4.3 to §4.11, §5.3 to §5.6,
// §5.10 and §11.1, or VC Data Model 1.1 §4.1 to §4.9 and §5.4 to §5.7. The
// version is the one @context names first.
//
// doc is the document the data model speaks of. A format that carries part of
// it elsewhere (the claims of a VC Data Model 1.1 JWT, §6.3.1) is decoded by
// its caller first.
//
// It reads members by name, so it does not see what only JSON-LD processing
// sees: a type or a term no context defines (§5.2), a term a context
// redefines. internal/jsonldform holds those.
//
// A date of a year the SDK does not read is reported, with an error that wraps
// ErrUnsupportedYear alone, only when no rule here refuses the document.
func CheckCredential(doc map[string]interface{}, o Options) error {
	m, err := checkContext(doc)
	if err != nil {
		return err
	}
	if err := checkID(doc, "id", m, "§4.4", "§4.2"); err != nil {
		return err
	}
	if err := checkCredentialType(doc, m); err != nil {
		return err
	}
	if err := checkIssuer(doc, m); err != nil {
		return err
	}
	if err := checkSubjects(doc, m); err != nil {
		return err
	}
	for _, t := range typedMembers(m) {
		if err := checkTyped(doc, "", t, m); err != nil {
			return err
		}
	}
	if m.v2 {
		if err := checkReserved(doc, "", m); err != nil {
			return err
		}
		if err := checkText(doc, ""); err != nil {
			return err
		}
		if err := CheckRelatedResources(doc); err != nil {
			return err
		}
	}
	// Last: its ErrUnsupportedYear says nothing against the document.
	return checkDates(doc, m, o)
}

// CheckPresentation holds a presentation to VC Data Model 2.0 §4.3 to §4.5,
// §4.13, §5.4 and §5.5, or VC Data Model 1.1 §4.1 to §4.3 and §5.6. What it
// carries in verifiableCredential is the caller's to check.
func CheckPresentation(doc map[string]interface{}, o Options) error {
	m, err := checkContext(doc)
	if err != nil {
		return err
	}
	if err := checkID(doc, "id", m, "§4.4", "§4.2"); err != nil {
		return err
	}
	if err := checkTypeShape(doc["type"], "type", m); err != nil {
		return err
	}
	if err := RequirePresentationType(doc["type"]); err != nil {
		return err
	}
	// VCDM 1.1 §4.10 says what holder "is expected to be" and binds nothing.
	if holder, ok := doc["holder"]; ok && m.v2 {
		if err := checkIdentified(holder, "holder", m, "§4.13", ""); err != nil {
			return err
		}
	}
	if err := checkTyped(doc, "", typedMember{name: "termsOfUse", v2: "§5.5", v1: "§5.6"}, m); err != nil {
		return err
	}
	if !m.v2 {
		return nil
	}
	// VCDM 2.0 §5.4 lets a presentation carry refreshService as well.
	if err := checkTyped(doc, "", typedMember{name: "refreshService", v2: "§5.4"}, m); err != nil {
		return err
	}
	return checkReserved(doc, "", m)
}

func nonConforming(format string, a ...interface{}) error {
	return fmt.Errorf(format+": %w", append(a, ErrNonConformingDocument)...)
}

func (m dataModel) cite(v2, v1 string) string {
	if m.v2 {
		return m.spec + " " + v2
	}
	return m.spec + " " + v1
}

// checkContext enforces VCDM 2.0 §4.3 and VCDM 1.1 §4.1: @context is there,
// the version URL comes first, and every later item is a URL or an object.
// A lone string is read as a set of one.
func checkContext(doc map[string]interface{}) (dataModel, error) {
	v, ok := doc["@context"]
	if !ok || v == nil {
		return dataModel{}, nonConforming("@context is missing; it must start with %q or %q (VC Data Model 2.0 §4.3, 1.1 §4.1)", ContextV2, ContextV1)
	}
	var m dataModel
	switch FirstContext(v) {
	case ContextV2:
		m = modelV2
	case ContextV1:
		m = modelV1
	default:
		return dataModel{}, nonConforming("@context must start with %q or %q, got %s (VC Data Model 2.0 §4.3, 1.1 §4.1)", ContextV2, ContextV1, errtext.Value(v))
	}
	items, _ := v.([]interface{})
	for i, item := range items {
		switch c := item.(type) {
		case string:
			if err := urlx.CheckAnyLength(c, "@context["+strconv.Itoa(i)+"]"); err != nil {
				return dataModel{}, nonConforming("%v (%s)", err, m.cite("§4.3", "§4.1"))
			}
		case map[string]interface{}:
		default:
			return dataModel{}, nonConforming("@context[%d] must be a URL or an object, got %s (%s)", i, errtext.Value(item), m.cite("§4.3", "§4.1"))
		}
	}
	return m, nil
}

// checkID enforces "the id property's value MUST be a single URL" on a member
// that is there (VCDM 2.0 §4.4, VCDM 1.1 §4.2).
func checkID(obj map[string]interface{}, path string, m dataModel, v2, v1 string) error {
	v, ok := obj["id"]
	if !ok {
		return nil
	}
	return checkURL(v, path, m, v2, v1)
}

func checkURL(v interface{}, path string, m dataModel, v2, v1 string) error {
	s, ok := v.(string)
	if !ok {
		return nonConforming("%s must be one URL, got %s (%s)", path, errtext.Value(v), m.cite(v2, v1))
	}
	if err := urlx.CheckAnyLength(s, path); err != nil {
		return nonConforming("%v (%s)", err, m.cite(v2, v1))
	}
	return nil
}

// checkIdentified enforces the form issuer and holder share: a URL, or an
// object whose id is a URL (VCDM 2.0 §4.7, §4.13; VCDM 1.1 §4.5, §4.10).
func checkIdentified(v interface{}, name string, m dataModel, v2, v1 string) error {
	switch t := v.(type) {
	case string:
		return checkURL(t, name, m, v2, v1)
	case map[string]interface{}:
		id, ok := t["id"]
		if !ok {
			return nonConforming("%s is an object, so it must have an id (%s)", name, m.cite(v2, v1))
		}
		return checkURL(id, name+".id", m, v2, v1)
	}
	return nonConforming("%s must be a URL or an object with an id, got %s (%s)", name, errtext.Value(v), m.cite(v2, v1))
}

// checkTypeShape enforces the JSON form of a type: one string or strings,
// none empty (VCDM 2.0 §4.5, VCDM 1.1 §4.3). Whether each is a term a context
// defines or an absolute URL is for JSON-LD processing to say.
func checkTypeShape(v interface{}, path string, m dataModel) error {
	ok := false
	switch t := v.(type) {
	case string:
		ok = t != ""
	case []interface{}:
		ok = len(t) > 0
		for _, e := range t {
			if s, isString := e.(string); !isString || s == "" {
				ok = false
			}
		}
	case []string:
		ok = len(t) > 0
		for _, s := range t {
			if s == "" {
				ok = false
			}
		}
	}
	if !ok {
		return nonConforming("%s must be one type or a list of types, each a non-empty string, got %s (%s)", path, errtext.Value(v), m.cite("§4.5", "§4.3"))
	}
	return nil
}

func checkCredentialType(doc map[string]interface{}, m dataModel) error {
	if err := checkTypeShape(doc["type"], "type", m); err != nil {
		return err
	}
	return RequireCredentialType(doc["type"])
}

// checkIssuer enforces VCDM 2.0 §4.7 and VCDM 1.1 §4.5. The name and the
// description of a 2.0 issuer follow §4.6 and §11.1, as the W3C test suite
// holds them to (issuer-name-extra-prop-en-fail).
func checkIssuer(doc map[string]interface{}, m dataModel) error {
	issuer, ok := doc["issuer"]
	if !ok || issuer == nil {
		return nonConforming("issuer is missing (%s)", m.cite("§4.7", "§4.5"))
	}
	if err := checkIdentified(issuer, "issuer", m, "§4.7", "§4.5"); err != nil {
		return err
	}
	if obj, isObject := issuer.(map[string]interface{}); isObject && m.v2 {
		return checkText(obj, "issuer.")
	}
	return nil
}

// checkSubjects enforces VCDM 2.0 §4.8 and VCDM 1.1 §4.4: credentialSubject
// is one object or a set of them, each the subject of at least one claim. A
// subject holding only its id passes: the W3C test suite's valid inputs are
// such subjects (credential-ok), and refuse only the empty object.
func checkSubjects(doc map[string]interface{}, m dataModel) error {
	v, ok := doc["credentialSubject"]
	if !ok || v == nil {
		return nonConforming("credentialSubject is missing (%s)", m.cite("§4.8", "§4.4"))
	}
	subjects, paths, err := objects(v, "credentialSubject", m, "§4.8", "§4.4")
	if err != nil {
		return err
	}
	for i, s := range subjects {
		if len(s) == 0 {
			return nonConforming("%s is empty; each subject must carry at least one claim (%s)", paths[i], m.cite("§4.8", "§4.4"))
		}
		if err := checkID(s, paths[i]+".id", m, "§4.4", "§4.2"); err != nil {
			return err
		}
		if m.v2 {
			if err := checkReserved(s, paths[i]+".", m); err != nil {
				return err
			}
		}
	}
	return nil
}

// objects reads a member that is one object or a non-empty set of objects.
func objects(v interface{}, name string, m dataModel, v2, v1 string) ([]map[string]interface{}, []string, error) {
	switch t := v.(type) {
	case map[string]interface{}:
		return []map[string]interface{}{t}, []string{name}, nil
	case []interface{}:
		if len(t) == 0 {
			break
		}
		out := make([]map[string]interface{}, len(t))
		paths := make([]string, len(t))
		for i, e := range t {
			obj, ok := e.(map[string]interface{})
			if !ok {
				return nil, nil, nonConforming("%s[%d] must be an object, got %s (%s)", name, i, errtext.Value(e), m.cite(v2, v1))
			}
			out[i], paths[i] = obj, name+"["+strconv.Itoa(i)+"]"
		}
		return out, paths, nil
	}
	return nil, nil, nonConforming("%s must be an object or a list of objects, got %s (%s)", name, errtext.Value(v), m.cite(v2, v1))
}

// modelDate is a date the data model defines, with the section that says
// what it holds.
type modelDate struct{ name, section string }

// modelDates lists them: validFrom and validUntil of VCDM 2.0 (§4.9),
// issuanceDate and expirationDate of VCDM 1.1 (§4.6, §4.8). A date member of
// the other version is no member of this one, and no rule here reads it.
func modelDates(m dataModel) []modelDate {
	if m.v2 {
		return []modelDate{{ValidFrom, "§4.9"}, {ValidUntil, "§4.9"}}
	}
	return []modelDate{{IssuanceDate, "§4.6"}, {ExpirationDate, "§4.8"}}
}

// checkDates enforces the date members. VCDM 2.0 §4.9: validFrom and
// validUntil are dateTimeStamp strings, validFrom not after validUntil.
// VCDM 1.1 §4.6, §4.8: issuanceDate is there, and it and expirationDate are
// XML Schema date-time strings, whose time zone is optional.
//
// A year time.Time cannot hold is a valid XML Schema value this SDK does not
// read (XML Schema 1.1 Part 2 §5.4: not to be treated as invalid). The error
// then wraps ErrUnsupportedYear and not ErrNonConformingDocument, and is
// returned only when every other rule here holds.
//
// A time.Time is a date the caller has read already: one a JWT states as a
// NumericDate (jwtbind.Decode), which has no such limit on its year.
func checkDates(doc map[string]interface{}, m dataModel, o Options) error {
	parsed := map[string]time.Time{}
	var unsupported error
	for _, d := range modelDates(m) {
		v, ok := doc[d.name]
		if !ok {
			continue
		}
		if t, isTime := v.(time.Time); isTime {
			parsed[d.name] = t
			continue
		}
		s, _ := v.(string)
		read := ParseDateTime
		if m.v2 && o.Sign {
			read = ParseDateTimeStamp
		}
		t, err := read(s)
		if errors.Is(err, ErrUnsupportedYear) {
			if unsupported == nil {
				unsupported = fmt.Errorf("%s is %s: %w", d.name, errtext.Value(v), err)
			}
			continue
		}
		if err != nil {
			return nonConforming("%s is %s: %v (%s %s)", d.name, errtext.Value(v), err, m.spec, d.section)
		}
		parsed[d.name] = t
	}
	if m.v2 {
		from, hasFrom := parsed[ValidFrom]
		until, hasUntil := parsed[ValidUntil]
		if hasFrom && hasUntil && from.After(until) {
			return nonConforming("validFrom %s is after validUntil %s (VC Data Model 2.0 §4.9)", errtext.Value(doc[ValidFrom]), errtext.Value(doc[ValidUntil]))
		}
		return unsupported
	}
	if _, ok := doc[IssuanceDate]; !ok {
		return nonConforming("issuanceDate is missing (VC Data Model 1.1 §4.6)")
	}
	return unsupported
}

// typedMember is a member whose every value must state its type.
type typedMember struct {
	name   string
	v2, v1 string // the sections that say so
	// idV2, idV1 report that the section also requires an id, a URL.
	idV2, idV1 bool
}

// typedMembers lists the ones a credential holds. VCDM 2.0: §4.10, §4.11,
// §5.4 to §5.6. VCDM 1.1: §4.9, §5.4 to §5.7 and the table of §4.3.
func typedMembers(m dataModel) []typedMember {
	return []typedMember{
		{name: "credentialStatus", v2: "§4.10", v1: "§4.9", idV1: true},
		{name: "credentialSchema", v2: "§4.11", v1: "§5.4", idV2: true, idV1: true},
		{name: "refreshService", v2: "§5.4", v1: "§5.5", idV1: true},
		{name: "termsOfUse", v2: "§5.5", v1: "§5.6"},
		{name: "evidence", v2: "§5.6", v1: "§4.3"},
	}
}

// reservedMembers are the extension points VCDM 2.0 §5.10 reserves:
// "implementations MUST specify a type property in the value associated with
// the reserved property". The section does not say on which objects the
// properties sit. This SDK holds the rule where they are in use: on a
// credential, on each of its subjects and on a presentation.
var reservedMembers = []typedMember{
	{name: "renderMethod", v2: "§5.10"},
	{name: "confidenceMethod", v2: "§5.10"},
}

// checkReserved enforces §5.10 on obj, a 2.0 object; prefix names it in
// error text.
func checkReserved(obj map[string]interface{}, prefix string, m dataModel) error {
	for _, t := range reservedMembers {
		if err := checkTyped(obj, prefix, t, m); err != nil {
			return err
		}
	}
	return nil
}

func checkTyped(doc map[string]interface{}, prefix string, t typedMember, m dataModel) error {
	v, ok := doc[t.name]
	if !ok {
		return nil
	}
	entries, paths, err := objects(v, prefix+t.name, m, t.v2, t.v1)
	if err != nil {
		return err
	}
	for i, e := range entries {
		typ, ok := e["type"]
		if !ok {
			return nonConforming("%s must have a type (%s)", paths[i], m.cite(t.v2, t.v1))
		}
		if err := checkTypeShape(typ, paths[i]+".type", m); err != nil {
			return err
		}
		if _, ok := e["id"]; !ok && ((m.v2 && t.idV2) || (!m.v2 && t.idV1)) {
			return nonConforming("%s must have an id (%s)", paths[i], m.cite(t.v2, t.v1))
		}
		if err := checkID(e, paths[i]+".id", m, t.v2, t.v1); err != nil {
			return err
		}
	}
	return nil
}

// checkText enforces VCDM 2.0 §4.6 on name and description: a string or a
// language value object, or a list of language value objects ("Multiple
// language value objects MAY be provided as an array", §11.1). prefix names
// the object in error text.
func checkText(obj map[string]interface{}, prefix string) error {
	for _, name := range []string{"name", "description"} {
		v, ok := obj[name]
		if !ok {
			continue
		}
		path := prefix + name
		items, isList := v.([]interface{})
		if !isList {
			if err := checkLanguageValue(v, path); err != nil {
				return err
			}
			continue
		}
		if len(items) == 0 {
			return nonConforming("%s is an empty list; it must be a string or a language value object (VC Data Model 2.0 §4.6)", path)
		}
		for _, item := range items {
			if _, isObject := item.(map[string]interface{}); !isObject {
				return nonConforming("%s is a list, so each entry must be a language value object, got %s (VC Data Model 2.0 §11.1)", path, errtext.Value(item))
			}
			if err := checkLanguageValue(item, path); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkLanguageValue enforces VCDM 2.0 §11.1 on one value: a string, or an
// object with a string @value and no key beyond @value, @language and
// @direction. A null @language or @direction is what JSON-LD 1.1 §9.5 allows.
func checkLanguageValue(v interface{}, path string) error {
	switch t := v.(type) {
	case string:
		return nil
	case map[string]interface{}:
		if _, ok := t["@value"].(string); !ok {
			return nonConforming("%s is a language value object, so its @value must be a string (VC Data Model 2.0 §11.1)", path)
		}
		for k, val := range t {
			switch k {
			case "@value":
			case "@language":
				if _, ok := val.(string); !ok && val != nil {
					return nonConforming("%s has a @language that is not a string (VC Data Model 2.0 §11.1)", path)
				}
			case "@direction":
				if val != "ltr" && val != "rtl" && val != nil {
					return nonConforming("%s has a @direction other than ltr or rtl (VC Data Model 2.0 §11.1)", path)
				}
			default:
				return nonConforming("%s is a language value object with the key %q; it takes only @value, @language and @direction (VC Data Model 2.0 §11.1)", path, errtext.Clip(k))
			}
		}
		return nil
	}
	return nonConforming("%s must be a string or a language value object, got %s (VC Data Model 2.0 §4.6)", path, errtext.Value(v))
}

// isDigest reports whether v is a digest, or a list of them: both members of
// §5.3 hold "one or more cryptographic digests". Whether the string is a digest
// of a known algorithm is for whoever compares it with the resource.
func isDigest(v interface{}) bool {
	list, isList := v.([]interface{})
	if !isList {
		list = []interface{}{v}
	}
	for _, d := range list {
		if s, isString := d.(string); !isString || s == "" {
			return false
		}
	}
	return len(list) > 0
}

// CheckRelatedResources enforces VCDM 2.0 §5.3: each entry is an object with
// a URL id no other entry has, and a digestSRI or a digestMultibase. The status
// list client calls it too: it holds a list to no other rule of this file.
func CheckRelatedResources(doc map[string]interface{}) error {
	v, ok := doc["relatedResource"]
	if !ok {
		return nil
	}
	entries, paths, err := objects(v, "relatedResource", modelV2, "§5.3", "")
	if err != nil {
		return err
	}
	seen := make(map[string]bool, len(entries))
	for i, e := range entries {
		id, ok := e["id"]
		if !ok {
			return nonConforming("%s must have an id (VC Data Model 2.0 §5.3)", paths[i])
		}
		if err := checkURL(id, paths[i]+".id", modelV2, "§5.3", ""); err != nil {
			return err
		}
		if seen[id.(string)] {
			return nonConforming("%s repeats the id %q; each related resource has its own (VC Data Model 2.0 §5.3)", paths[i], errtext.Clip(id.(string)))
		}
		seen[id.(string)] = true
		digests := 0
		for _, name := range []string{"digestSRI", "digestMultibase"} {
			v, stated := e[name]
			if !stated {
				continue
			}
			if !isDigest(v) {
				return nonConforming("%s.%s must be a digest or a list of digests, got %s (VC Data Model 2.0 §5.3)", paths[i], name, errtext.Value(v))
			}
			digests++
		}
		if digests == 0 {
			return nonConforming("%s must have a digestSRI or a digestMultibase (VC Data Model 2.0 §5.3)", paths[i])
		}
	}
	return nil
}
