package compactform

import (
	"slices"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/ldproc"
)

// CheckSigned is Check for a document whose signature covers its JSON: the
// payload of a JWT, an SD-JWT or a COSE_Sign1, or the body of a JwtProof2020.
//
// Nobody but the signer wrote that JSON, so nothing is compared with the own
// form: how the signer writes a claim in a context of their own (a typed value
// object, @nest, a second term for one IRI) is theirs to say. What remains is
// what a reader by name depends on: a property in rules is there under its
// name, with the value and the number of values its JSON-LD meaning has.
//
//   - Single values, type, Counts, Members and the VC Data Model terms are
//     compared with the known form as Check compares them.
//   - A node in rules.Nodes must be an object or the id of one, as many times
//     as in the known form, each under its known id.
//   - A node also in rules.Read is compared at any depth, for the members the
//     known contexts name.
//   - OwnSingle, Nodes, Counts and Members are also looked for under their VC
//     Data Model IRI, which is how the known form names one its contexts do not
//     define there or whose value their term does not fit.
//
// Check refuses every document CheckSigned refuses: a JwtProof2020 is attached
// under the first and verified under the second. The error is that of Check.
func CheckSigned(body map[string]interface{}, rules Rules, jsonld processor.JSONLDOptions) error {
	known, err := ldproc.KnownForm(body, jsonld)
	if err != nil {
		return err
	}
	for _, k := range rules.Single {
		if !sameValue(single(body[k]), single(known[k]), true) {
			return notCompacted(k)
		}
	}
	if !sameTypes(body["type"], known["type"]) {
		return notCompacted("type")
	}
	for _, k := range slices.Concat(rules.OwnSingle...) {
		// One no bundled context defines is the signer's own.
		if want, defined := known[k]; defined && !sameValue(single(body[k]), single(want), true) {
			return notCompacted(k)
		}
	}
	if k, ok := sameByName(body, known, rules); !ok {
		return notCompacted(k)
	}
	for _, k := range rules.Read {
		if path, ok := bound(body[k], known[k], document.member(k)); !ok {
			return notCompacted(path.String())
		}
	}
	if path, ok := unnamed(withoutCounts(known, rules), document, false, rules.NamedVCDMTerms); !ok {
		return notCompacted(path.String())
	}
	return nil
}

// sameNodes reports whether raw holds as many nodes as known, each one under
// the id known has for it. Compaction keeps the order of an array.
func sameNodes(raw, known interface{}) bool {
	r, k := values(raw), values(known)
	if len(r) != len(k) {
		return false
	}
	for i := range r {
		if !isNode(r[i]) || !sameValue(single(r[i]), single(k[i]), true) {
			return false
		}
	}
	return true
}

// isNode reports whether a raw value is the id of a node or a node object. An
// object that is a value or a container (@value, @list, @set) or a graph holds
// its members one level below where a reader looks.
func isNode(raw interface{}) bool {
	m, isObject := raw.(map[string]interface{})
	if !isObject {
		_, isID := raw.(string)
		return isID
	}
	for _, keyword := range []string{"@value", "@list", "@set", "@graph"} {
		if _, ok := m[keyword]; ok {
			return false
		}
	}
	return true
}
