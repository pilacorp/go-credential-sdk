package jwtbind

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

// Decode returns the credential, or with presentation the presentation, that a
// VC Data Model 1.1 JWT stands for: "JWT Decoding" of §6.3.1. container is the
// vc or vp claim, as JSON values, and claims are the registered claims beside
// it. The moves are the ones mapping.go marks decoded. Neither argument is
// written to.
//
// A claim sets a member the container lacks, or holds as null, which JSON-LD
// reads as absent. (A null issuer or holder does not get here: parsing and the
// signer's lookup refuse it, whatever iss says.) Where the container has a value too, the two must say the
// same, or the error wraps vcdm.ErrNonConformingDocument. That refusal is the
// SDK's rule: §6.3.1 only has the claim set the member. The encoding part has
// the claim "represent" the member, so a pair that disagrees is not what an
// issuer following it writes, and taking the claim would judge a document the
// SDK does not return, since readers are given the container as it is.
//
// sub stands for the first subject: §6.3.1 has no claim for a second one. With
// no credentialSubject it states the whole subject, {"id": sub}. A date is set
// as a time.Time, since a NumericDate has years no date-time string the SDK
// reads can hold; vcdm.CheckCredential reads both. A claim that is no
// NumericDate is copied as it is, for that check to refuse.
func Decode(container, claims map[string]interface{}, presentation bool) (map[string]interface{}, error) {
	doc := maps.Clone(container)
	if doc == nil {
		doc = map[string]interface{}{}
	}
	for _, m := range movesFor(presentation) {
		claim, stated := claims[m.claim]
		if !m.decoded || !stated {
			continue
		}
		member, present := memberAt(doc, m.member)
		if !present || member == nil {
			setMember(doc, m.member, claim)
			continue
		}
		if isParty(m.member) {
			member = partyID(member)
		}
		if unsupportedYear(m.member, member) || sameAsClaim(m.member, member, claim) {
			continue
		}
		return nil, fmt.Errorf("%s is %s and the JWT's %s claim, which represents it, is %s (VC Data Model 1.1 §6.3.1): %w",
			m.member, errtext.Value(member), m.claim, errtext.Value(claim), vcdm.ErrNonConformingDocument)
	}
	return doc, nil
}

// setMember writes what claim says into a member doc does not have.
func setMember(doc map[string]interface{}, member string, claim interface{}) {
	switch {
	case member == subjectID:
		setSubjectID(doc, claim)
	case vcdm.IsDateMember(member):
		doc[member] = claim
		if seconds, err := jwtutil.NumericDate(claim); err == nil {
			doc[member] = time.Unix(seconds, 0).UTC()
		}
	default:
		doc[member] = claim
	}
}

// setSubjectID gives the first subject the id sub states. A credentialSubject
// of another shape is left for the data model's rule to refuse.
func setSubjectID(doc map[string]interface{}, sub interface{}) {
	subject := doc["credentialSubject"]
	if subject == nil {
		doc["credentialSubject"] = map[string]interface{}{"id": sub}
		return
	}
	withID := func(obj map[string]interface{}) map[string]interface{} {
		out := make(map[string]interface{}, len(obj)+1)
		maps.Copy(out, obj)
		out["id"] = sub
		return out
	}
	switch s := subject.(type) {
	case map[string]interface{}:
		doc["credentialSubject"] = withID(s)
	case []interface{}:
		if len(s) == 0 {
			return
		}
		if first, isObject := s[0].(map[string]interface{}); isObject {
			list := slices.Clone(s)
			list[0] = withID(first)
			doc["credentialSubject"] = list
		}
	}
}

// unsupportedYear reports a date the SDK cannot read, so cannot compare: the
// data model check reports it as that.
func unsupportedYear(member string, v interface{}) bool {
	s, isString := v.(string)
	if !isString || !vcdm.IsDateMember(member) {
		return false
	}
	_, err := vcdm.ParseDateTime(s)
	return errors.Is(err, vcdm.ErrUnsupportedYear)
}
