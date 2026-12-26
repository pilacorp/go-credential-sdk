// Package vcdm holds the small Verifiable Credentials Data Model helpers that
// both the vc and vp packages need.
//
// It lives under internal/ on purpose. These are not API: nothing outside this
// module should depend on them, and anything exported from credential/vc or
// credential/vp has to be kept working forever once a version is tagged. The
// alternative — a copy in each package — is how two checks that must agree drift
// apart, which is a bug this repository has already shipped once.
package vcdm

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// ContextV2 is the @context VC Data Model 2.0 §4.3 requires first on every
// credential and presentation.
const ContextV2 = "https://www.w3.org/ns/credentials/v2"

// ContextV1 is the VC 1.1 base context. Recognised, never written.
const ContextV1 = "https://www.w3.org/2018/credentials/v1"

// ContextUndefinedTermsV2 is the context VC Data Model 2.0 §5.2 requires as
// the last value of @context when the others do not define every term.
const ContextUndefinedTermsV2 = "https://www.w3.org/ns/credentials/undefined-terms/v2"

// RefuseCaseVariant refuses a document with a member whose name differs from
// name only by case. Members are looked up here by their exact name, while
// encoding/json matches a struct field in any case, so a consumer would read
// as name a value no check looked at. EqualFold folds as encoding/json does,
// including the ſ in "iſſuer". what names the document in the error,
// which wraps jose.ErrMalformed.
func RefuseCaseVariant(what string, doc map[string]interface{}, name string) error {
	for k := range doc {
		if k != name && strings.EqualFold(k, name) {
			return fmt.Errorf("%s carries %q, which differs from %s only by case: %w", what, k, name, jose.ErrMalformed)
		}
	}
	return nil
}

// RefusePartyVariant is RefuseCaseVariant for the member that names an issuer or
// a holder, and for the id inside it when it is an object: {"id": B, "ID": A}
// names B here and A to a consumer whose struct is filled last by "ID".
func RefusePartyVariant(what string, doc map[string]interface{}, field string) error {
	if err := RefuseCaseVariant(what, doc, field); err != nil {
		return err
	}
	if party, ok := doc[field].(map[string]interface{}); ok {
		return RefuseCaseVariant(what+"'s "+field, party, "id")
	}
	return nil
}

// RefuseSignerVariants refuses a JSON document about to be signed with a variant
// of proof or of field, the member naming its signer. Verify refuses a variant of
// proof and of issuer always, but one of holder only on a JwtProof2020 proof or
// under vp.WithRequireHolderMatch: the SDK does not sign what those would refuse.
func RefuseSignerVariants(doc map[string]interface{}, field string) error {
	if err := RefuseCaseVariant("the document", doc, "proof"); err != nil {
		return err
	}
	return RefusePartyVariant("the document", doc, field)
}

// HasType reports whether a type property names want. The data model defines the
// property as an array, but a single type is commonly written as a bare string,
// so both shapes are read.
func HasType(v interface{}, want string) bool {
	switch t := v.(type) {
	case string:
		return t == want
	case []interface{}:
		for _, e := range t {
			if s, ok := e.(string); ok && s == want {
				return true
			}
		}
	case []string:
		for _, s := range t {
			if s == want {
				return true
			}
		}
	}

	return false
}

// RequireCredentialType refuses a document whose type property does not name a
// credential. VC Data Model 1.1 §4.3 and 2.0 §4.5 require VerifiableCredential
// there; without it a document signed as something else would be read as a
// credential. The refusal wraps ErrNonConformingDocument.
func RequireCredentialType(typ interface{}) error {
	return requireType("credential", typ, "VerifiableCredential")
}

// RequirePresentationType is RequireCredentialType for a presentation and
// VerifiablePresentation (1.1 §4.3, 2.0 §4.13).
func RequirePresentationType(typ interface{}) error {
	return requireType("presentation", typ, "VerifiablePresentation")
}

// requireType asks TypeKind first: a type naming both kinds is neither.
func requireType(what string, typ interface{}, want string) error {
	if _, _, err := TypeKind(typ); err != nil {
		return err
	}
	if HasType(typ, want) {
		return nil
	}
	return fmt.Errorf("%s type must include %s, got %s: %w", what, want, errtext.Value(typ), ErrNonConformingDocument)
}

// TypeKind reports whether a type property names a credential
// (VerifiableCredential) or a presentation (VerifiablePresentation). Every
// entry has to agree, so a type naming both is refused: returning the first
// match would let the order of the array pick the kind, and with it whether
// the signer is compared with issuer or with holder. A type naming neither
// returns false, false. It reads the shapes HasType reads. The refusal wraps
// ErrNonConformingDocument: no document is both.
func TypeKind(typ interface{}) (vc, vp bool, err error) {
	vc = HasType(typ, "VerifiableCredential")
	vp = HasType(typ, "VerifiablePresentation")
	if vc && vp {
		return false, false, fmt.Errorf("type names both a credential and a presentation; its kind is ambiguous: %w", ErrNonConformingDocument)
	}
	return vc, vp, nil
}

// StartsWithV2 reports whether an @context value names the VCDM 2.0 context
// first: the rule for a VCDM 2.0 credential or presentation, and the one place
// both presentation formats check it.
func StartsWithV2(v interface{}) bool {
	return FirstContext(v) == ContextV2
}

// FirstContext returns the first entry of an @context property, which is the one
// the data model pins. A bare string counts as its own first entry; anything
// else yields "" and the caller reports it.
func FirstContext(v interface{}) string {
	switch c := v.(type) {
	case string:
		return c
	case []interface{}:
		if len(c) > 0 {
			first, _ := c[0].(string)

			return first
		}
	case []string:
		if len(c) > 0 {
			return c[0]
		}
	}

	return ""
}

// ContextStrings returns the strings of an @context, for a type that holds only
// those: the string, or the strings of the list, without anything else. ok is
// whether the @context has a form JSON-LD 1.1 §9.2 allows: null, a string, an
// object, or an array of those.
func ContextStrings(v interface{}) (strs []string, ok bool) {
	list, isList := v.([]interface{})
	if isList {
		strs = make([]string, 0, len(list)) // [] is written back as [], not as null
	} else {
		list = []interface{}{v}
	}
	ok = true
	for _, e := range list {
		switch e := e.(type) {
		case string:
			strs = append(strs, e)
		case nil, map[string]interface{}:
		default:
			ok = false
		}
	}

	return strs, ok
}

// dateTimePattern is the lexical space of XML Schema 1.1 Part 2 dateTime
// (§3.3.7.2). The zone group is optional there and required in dateTimeStamp
// (§3.4.28). Years outside 0000-9999 match but cannot be read as time.Time.
var dateTimePattern = regexp.MustCompile(
	`^-?(?P<year>[1-9][0-9]{3,}|0[0-9]{3})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])` +
		`T(([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?|24:00:00(\.0+)?)` +
		`(?P<zone>Z|[+-]((0[0-9]|1[0-3]):[0-5][0-9]|14:00))?$`)

var (
	yearGroup = dateTimePattern.SubexpIndex("year")
	zoneGroup = dateTimePattern.SubexpIndex("zone")
)

// ParseDateTimeStamp reads a date-time with a time zone, as a Data Integrity
// proof's created (DI 1.0 §2.1, a dateTimeStamp). DI 1.0 lets a processor
// consume a value serialized without an offset; this reader refuses it.
// T24:00:00 is the start of the next day.
func ParseDateTimeStamp(s string) (time.Time, error) {
	return parseDateTime(s, true)
}

// ParseDateTime reads a date-time whose time zone may be left out, and reads
// such a value as UTC. VC Data Model 2.0 §5.8 requires that for validFrom and
// validUntil (§4.9, dateTimeStamp values serialized without an offset). For
// VCDM 1.1 issuanceDate (§4.6) and expirationDate (§4.8), XML Schema dateTime
// values, it is this SDK's choice: XML Schema leaves the order against a zoned
// value partial (§3.3.7.1), and one instant keeps every verifier in step.
// T24:00:00 is the start of the next day.
func ParseDateTime(s string) (time.Time, error) {
	return parseDateTime(s, false)
}

// Date members of a credential or presentation: validFrom and validUntil
// (VCDM 2.0 §4.9) and issuanceDate and expirationDate (VCDM 1.1 §4.6, §4.8).
const (
	ValidFrom      = "validFrom"
	ValidUntil     = "validUntil"
	IssuanceDate   = "issuanceDate"
	ExpirationDate = "expirationDate"
)

// IsDateMember reports whether name is one of the date members.
func IsDateMember(name string) bool {
	switch name {
	case ValidFrom, ValidUntil, IssuanceDate, ExpirationDate:
		return true
	}
	return false
}

// ErrUnsupportedYear is wrapped by the error for a date-time whose year lies
// outside 0000 to 9999: a value XML Schema allows (dateTime §3.3.7.2) and
// time.Time does not hold. XML Schema 1.1 Part 2 §5.4 lets a processor limit
// the years it supports, and says the value "must not be treated as invalid".
var ErrUnsupportedYear = errors.New("unsupported year")

func parseDateTime(s string, zoneRequired bool) (time.Time, error) {
	m := dateTimePattern.FindStringSubmatch(s)
	if m == nil || (zoneRequired && m[zoneGroup] == "") {
		if zoneRequired {
			return time.Time{}, fmt.Errorf("want a date-time with a time zone, such as 2026-01-01T00:00:00Z")
		}
		return time.Time{}, fmt.Errorf("want a date-time, such as 2026-01-01T00:00:00Z")
	}
	if strings.HasPrefix(s, "-") || len(m[yearGroup]) > 4 {
		return time.Time{}, fmt.Errorf("want a year from 0000 to 9999, the years this SDK reads: %w", ErrUnsupportedYear)
	}
	if m[zoneGroup] == "" {
		s += "Z"
	}
	endOfDay := strings.Contains(s, "T24:00:00")
	if endOfDay {
		s = strings.Replace(s, "T24:00:00", "T00:00:00", 1)
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		// The pattern takes dates the calendar does not have (February 30).
		return time.Time{}, fmt.Errorf("want a date the calendar has, such as 2026-01-01T00:00:00Z")
	}
	if endOfDay {
		t = t.AddDate(0, 0, 1)
	}
	return t, nil
}

// ValidityPairs are the members CheckValidity reads, from and until, in the
// order it reads them.
var ValidityPairs = [][2]string{{ValidFrom, ValidUntil}, {IssuanceDate, ExpirationDate}}

// CheckValidity enforces the validity period a credential or presentation
// states, at the current time widened by leeway on both sides: validFrom and
// validUntil (VCDM 2.0), and issuanceDate and expirationDate (VCDM 1.1 §4.6,
// §4.8). Each pair is read when present, whatever @context says, so a
// document that mixes contexts cannot move its dates out of view. what names
// the document in the error ("credential", "presentation").
func CheckValidity(what string, doc map[string]interface{}, leeway time.Duration) error {
	for _, pair := range ValidityPairs {
		from, err := dateMember(doc, pair[0])
		if err != nil {
			return err
		}
		until, err := dateMember(doc, pair[1])
		if err != nil {
			return err
		}
		if err := checkBounds(what, from, until, leeway); err != nil {
			return err
		}
	}
	return nil
}

// dateBound is one end of a validity period: the member name, its value, and
// whether the member is there.
type dateBound struct {
	name, value string
	present     bool
}

func checkBounds(what string, from, until dateBound, leeway time.Duration) error {
	now := time.Now()
	if from.present {
		t, err := ParseDateTime(from.value)
		if err != nil {
			return fmt.Errorf("failed to parse %s: %w", from.name, err)
		}
		if now.Add(leeway).Before(t) {
			return fmt.Errorf("%s is not valid yet", what)
		}
	}
	if until.present {
		t, err := ParseDateTime(until.value)
		if err != nil {
			return fmt.Errorf("failed to parse %s: %w", until.name, err)
		}
		if now.Add(-leeway).After(t) {
			return fmt.Errorf("%s is expired", what)
		}
	}
	return nil
}

// dateMember reads a date member of doc. A member that is there must be a
// date-time string, empty included (VCDM 1.1 §4.6: issuanceDate "MUST be";
// §4.8 and VCDM 2.0 §4.9: "If present ... MUST be").
func dateMember(doc map[string]interface{}, name string) (dateBound, error) {
	v, ok := doc[name]
	if !ok {
		return dateBound{name: name}, nil
	}
	s, ok := v.(string)
	if !ok {
		return dateBound{}, fmt.Errorf("failed to parse %s: field %q must be a string, got %T", name, name, v)
	}
	return dateBound{name: name, value: s, present: true}, nil
}
