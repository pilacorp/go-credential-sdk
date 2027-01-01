package ecdsasd

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/nquads"
)

// This file ports the selective-disclosure label primitives from the
// digitalbazaar di-sd-primitives reference (skolemize.js, canonicalize.js,
// group.js) so blank-node identity survives JSON-pointer selection and the
// HMAC-relabeled canonical N-Quads match between the full document and its
// selections.

var (
	urnBnidRe = regexp.MustCompile(`<urn:bnid:([^>]+)>`)
	bnodeRe   = regexp.MustCompile(`_:([^\s]+)`)
)

type skolemLabeler struct {
	prefix string
	random string
	count  int
}

// skolemizeExpanded recursively replaces blank nodes in an expanded JSON-LD
// document with stable `urn:bnid:` IRIs (ports skolemizeExpandedJsonLd).
func skolemizeExpanded(expanded []interface{}, l *skolemLabeler) []interface{} {
	out := make([]interface{}, 0, len(expanded))
	for _, element := range expanded {
		m, isObj := element.(map[string]interface{})
		if !isObj {
			out = append(out, deepCopy(element))
			continue
		}
		if _, hasValue := m["@value"]; hasValue {
			out = append(out, deepCopy(element))
			continue
		}
		node := make(map[string]interface{}, len(m))
		for prop, value := range m {
			if arr, ok := value.([]interface{}); ok {
				node[prop] = skolemizeExpanded(arr, l)
			} else {
				node[prop] = skolemizeExpanded([]interface{}{value}, l)[0]
			}
		}
		if id, ok := node["@id"].(string); !ok {
			node["@id"] = fmt.Sprintf("%s_%s_%d", l.prefix, l.random, l.count)
			l.count++
		} else if strings.HasPrefix(id, "_:") {
			node["@id"] = l.prefix + id[2:]
		}
		out = append(out, node)
	}
	return out
}

// skolemizeCompactJsonLd expands, skolemizes, then re-compacts the document.
// Returns the skolemized expanded and compact forms.
func skolemizeCompactJsonLd(document map[string]interface{}, jsonld processor.JSONLDOptions) ([]interface{}, map[string]interface{}, error) {
	expanded, err := processor.ExpandJSONLD(document, jsonld)
	if err != nil {
		return nil, nil, err
	}
	random, err := randomHex(16)
	if err != nil {
		return nil, nil, err
	}
	labeler := &skolemLabeler{prefix: "urn:bnid:", random: random}
	skolemized := skolemizeExpanded(expanded, labeler)
	compact, err := processor.CompactJSONLD(skolemized, document["@context"], jsonld)
	if err != nil {
		// Skolemizing gives a list object an @id (VC DI ECDSA 1.0 §3.4.7), and a
		// list object that has one is not valid JSON-LD (JSON-LD 1.1 §9.7).
		if member, ok := listMember("", expanded); ok {
			return nil, nil, fmt.Errorf("ecdsasd: %q is an ordered list (@list), which ecdsa-sd-2023 does not support here; the issuer can sign with ecdsa-rdfc-2019, or put the array inside an object, under a term of type @json with no @container: %w", errtext.Clip(member), err)
		}
		return nil, nil, err
	}
	return skolemized, compact, nil
}

// listMember returns the name of the first member, in name order, that holds a
// list object in value, which is part of an expanded document under name. The
// content of a literal is not looked at: "@list" is no keyword in @json.
func listMember(name string, value interface{}) (string, bool) {
	switch v := value.(type) {
	case []interface{}:
		for _, element := range v {
			if member, ok := listMember(name, element); ok {
				return member, true
			}
		}
	case map[string]interface{}:
		if _, isList := v["@list"]; isList {
			return name, true
		}
		if _, isLiteral := v["@value"]; isLiteral {
			return "", false
		}
		for _, key := range slices.Sorted(maps.Keys(v)) {
			if member, ok := listMember(key, v[key]); ok {
				return member, true
			}
		}
	}
	return "", false
}

// deskolemizeNQuads converts `<urn:bnid:X>` IRIs back to `_:X` blank nodes.
func deskolemizeNQuads(lines []string) []string {
	out := make([]string, len(lines))
	for i, nq := range lines {
		out[i] = nquads.ReplaceTerms(nq, func(terms string) string {
			return urnBnidRe.ReplaceAllString(terms, "_:$1")
		})
	}
	return out
}

// toDeskolemizedNQuads converts a (skolemized) JSON-LD document to N-Quads with
// blank-node labels restored. The document is a form skolemizeCompactJsonLd
// made, which has more values and longer names than the one the caller gave;
// that one was held to MaxValues and MaxPathBytes when it was expanded.
func toDeskolemizedNQuads(document interface{}, jsonld processor.JSONLDOptions) ([]string, error) {
	jsonld.MaxValues, jsonld.MaxPathBytes = 0, 0
	lines, err := processor.ToRDFNQuads(document, jsonld)
	if err != nil {
		return nil, err
	}
	return deskolemizeNQuads(lines), nil
}

// relabelBlankNodes replaces each `_:label` using labelMap[label] -> `_:newLabel`.
func relabelBlankNodes(lines []string, labelMap map[string]string) []string {
	relabel := func(match string) string {
		label := match[2:] // strip "_:"
		if nl, ok := labelMap[label]; ok {
			return "_:" + nl
		}
		return match
	}
	out := make([]string, len(lines))
	for i, nq := range lines {
		out[i] = nquads.ReplaceTerms(nq, func(terms string) string {
			return bnodeRe.ReplaceAllStringFunc(terms, relabel)
		})
	}
	return out
}

// createHmacLabelMap maps each input blank-node label to "u"+base64url(HMAC of
// its canonical label) (ports createHmacIdLabelMapFunction).
func createHmacLabelMap(canonicalIdMap map[string]string, hmacKey []byte) map[string]string {
	out := make(map[string]string, len(canonicalIdMap))
	for input, c14n := range canonicalIdMap {
		mac := hmac.New(sha256.New, hmacKey)
		mac.Write([]byte(c14n))
		out[input] = "u" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	}
	return out
}

// labelReplacementCanonicalizeNQuads canonicalizes nquads, HMAC-relabels the
// blank nodes, sorts, and returns the relabeled N-Quads plus the label map
// (keyed by input blank-node label).
func labelReplacementCanonicalizeNQuads(nquads []string, hmacKey []byte) ([]string, map[string]string, error) {
	canonicalNQuads, rawIDMap, err := processor.CanonicalizeNQuadsWithIdMap(nquads)
	if err != nil {
		return nil, nil, err
	}
	canonicalIDMap := make(map[string]string, len(rawIDMap))
	for k, v := range rawIDMap {
		canonicalIDMap[strings.TrimPrefix(k, "_:")] = strings.TrimPrefix(v, "_:")
	}
	labelMap := createHmacLabelMap(canonicalIDMap, hmacKey)

	c14nToNew := make(map[string]string, len(labelMap))
	for input, newLabel := range labelMap {
		c14nToNew[canonicalIDMap[input]] = newLabel
	}
	out := relabelBlankNodes(canonicalNQuads, c14nToNew)
	sort.Strings(out)
	return out, labelMap, nil
}

// selectCanonicalNQuads selects a sub-document by pointers and returns its
// deskolemized N-Quads (input bnode labels) and the HMAC-relabeled N-Quads
// (consistent with the full document).
func selectCanonicalNQuads(compact map[string]interface{}, pointers []string, labelMap map[string]string, jsonld processor.JSONLDOptions) (deskolemized, relabeled []string, err error) {
	selection, err := selectJsonLd(compact, pointers)
	if err != nil {
		return nil, nil, err
	}
	if selection == nil {
		return nil, nil, nil
	}
	deskolemized, err = toDeskolemizedNQuads(selection, jsonld)
	if err != nil {
		return nil, nil, err
	}
	return deskolemized, relabelBlankNodes(deskolemized, labelMap), nil
}

type groupIndexes struct {
	matching           map[int]string
	nonMatching        map[int]string
	deskolemizedNQuads []string
	selected           []string // the statements the pointers select, HMAC-relabeled
}

type groupedCanon struct {
	hmacNQuads        []string
	labelMap          map[string]string
	skolemizedCompact map[string]interface{}
	groups            map[string]*groupIndexes
}

// canonicalizeAndGroup produces the HMAC-relabeled canonical N-Quads for the
// document and, for each named group of JSON pointers, the indexes of the
// matching (selected) and non-matching N-Quads (ports canonicalizeAndGroup).
func canonicalizeAndGroup(document map[string]interface{}, hmacKey []byte, groups map[string][]string, jsonld processor.JSONLDOptions) (*groupedCanon, error) {
	expanded, compact, err := skolemizeCompactJsonLd(document, jsonld)
	if err != nil {
		return nil, err
	}
	deskolemized, err := toDeskolemizedNQuads(expanded, jsonld)
	if err != nil {
		return nil, err
	}
	hmacNQuads, labelMap, err := labelReplacementCanonicalizeNQuads(deskolemized, hmacKey)
	if err != nil {
		return nil, err
	}

	result := &groupedCanon{
		hmacNQuads:        hmacNQuads,
		labelMap:          labelMap,
		skolemizedCompact: compact,
		groups:            make(map[string]*groupIndexes, len(groups)),
	}
	for name, pointers := range groups {
		deskolemized, selNQuads, err := selectCanonicalNQuads(compact, pointers, labelMap, jsonld)
		if err != nil {
			return nil, err
		}
		selSet := make(map[string]bool, len(selNQuads))
		for _, nq := range selNQuads {
			selSet[nq] = true
		}
		gi := &groupIndexes{matching: map[int]string{}, nonMatching: map[int]string{}, deskolemizedNQuads: deskolemized, selected: selNQuads}
		for idx, nq := range hmacNQuads {
			if selSet[nq] {
				gi.matching[idx] = nq
			} else {
				gi.nonMatching[idx] = nq
			}
		}
		result.groups[name] = gi
	}
	return result, nil
}

// onlyStatements refuses a group that selects a statement the document does not
// make. Pointing at a part of a value does so: "/name/@value" of a name with a
// @language selects the plain string. A proof derived from that selection does
// not verify, so whoever makes a proof asks; a verifier does not, since a base
// proof may already store such a pointer and still hold.
func (g *groupedCanon) onlyStatements(group string) error {
	stated := make(map[string]bool, len(g.hmacNQuads))
	for _, nq := range g.hmacNQuads {
		stated[nq] = true
	}
	for _, nq := range g.groups[group].selected {
		if !stated[nq] {
			return fmt.Errorf("ecdsasd: the pointers select part of a value, which says something else than the whole; point at the whole value (statement %.200q)", nq)
		}
	}
	return nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func sortedIndexes(m map[int]string) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
