package diproof

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/pilacorp/json-gold/ld"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
)

// CollectSigned returns the jsonmap.ProofVerifyOpt that has VerifyProof store in
// form the canonical N-Quads that the signature of the first proof it accepts
// covers; a JwtProof2020 proof, which signs a JWT, stores none. Set by jsonmap's
// init, so that package exports no option for it.
var CollectSigned func(form *[]string) any

const (
	credentialsVocab = "https://www.w3.org/2018/credentials#"
	statusVocab      = "https://www.w3.org/ns/credentials/status#"
	statusListVocab  = "https://w3id.org/vc/status-list#"
	examplesVocab    = "https://www.w3.org/ns/credentials/examples#"
	undefinedVocab   = "https://www.w3.org/ns/credentials/undefined-term#"
)

// documentMembers are the members of a credential, a presentation or a status
// list that the checks of the SDK act on, by property. A name has one property for
// each vocabulary a bundled context gives it, the @vocab of examples/v2 and of
// undefined-terms/v2 included. A check that acts on one more member adds it here.
var documentMembers = func() map[string]string {
	dates := []string{"validFrom", "validUntil", "issuanceDate", "expirationDate"}
	status := []string{"statusPurpose", "statusListCredential", "statusListIndex", "statusSize", "encodedList"}
	table := map[string]string{securityVocab + "digestMultibase": "digestMultibase", securityVocab + "proof": "proof"}
	for vocab, names := range map[string][]string{
		credentialsVocab: append([]string{"issuer", "credentialSubject", "credentialStatus", "credentialSchema",
			"relatedResource", "digestSRI", "verifiableCredential"}, dates...),
		statusVocab:     status,
		statusListVocab: status,
		examplesVocab:   slices.Concat(dates, status),
		undefinedVocab:  slices.Concat(dates, status),
	} {
		for _, name := range names {
			table[vocab+name] = name
		}
	}
	return table
}()

// Node is one node of the statements a proof signs, read by IRI, so what it holds
// does not depend on the names or the places the JSON gives them. A nil Node, that
// of a document no statement is read for, holds nothing.
type Node struct {
	id     string
	graph  statements
	values map[string][]ld.Node // by name in documentMembers
}

// SignedDocument returns the node of the document in form, the N-Quads
// CollectSigned stored: the one of type kind, VerifiableCredential or
// VerifiablePresentation. It returns nil when form is empty or has no such node.
//
// A document can embed others of its kind, which it reaches and which do not reach it.
// When one leads back, as an endorsement of the credential that carries it does, the
// document is the one that shows no proof, for a document is signed without its own;
// the SDK refuses a proof chain, whose proofs sign others (previousProof).
// The proof of an embedded one tells nothing where hidesProof says that a holder can
// leave it out. If doc, the JSON, is not the document, the error is
// processor.ErrNotCompactedForm.
func SignedDocument(form []string, kind string, doc map[string]interface{}, hidesProof bool) (*Node, error) {
	if len(form) == 0 {
		return nil, nil
	}
	graph, err := readStatements(strings.Join(form, ""))
	if err != nil {
		return nil, err
	}
	typed := graph.typed(credentialsVocab + kind)
	if len(typed) == 0 {
		return nil, nil
	}
	top, other := graph.above(typed)
	if other == "" {
		return graph.node(top), nil
	}
	rest := slices.DeleteFunc(typed, func(id string) bool { return graph.node(id).Values("proof") != nil })
	if len(rest) > 0 {
		one, tie := graph.above(rest)
		if tie == "" && doc["id"] == one && !hidesProof {
			return graph.node(one), nil
		}
		if tie != "" { // these two lack a proof, which top or other may have
			top, other = one, tie
		}
	}
	return nil, fmt.Errorf("%w: the signed statements do not say that this %s is the document: of %q and %q (\"_:\" starts the name of one without an id) neither stands above the other, and then the document is the one that shows no proof. Embed every other one with its own proof, sign the document under a cryptosuite that signs every statement, and leave out any proof of the document that is quoted in it", processor.ErrNotCompactedForm, kind, errtext.Clip(top), errtext.Clip(other))
}

// above returns the one of ids that reaches every other and that no other reaches,
// with "", or two of them when there is none, in linear time.
func (s statements) above(ids []string) (string, string) {
	next, back := map[string][]string{}, map[string][]string{}
	for id, quads := range s {
		for _, q := range quads {
			if !ld.IsLiteral(q.Object) {
				to := q.Object.GetValue()
				next[id] = append(next[id], to)
				back[to] = append(back[to], id)
			}
		}
	}
	// If one reaches all, no walk before its own has seen it and none is needed
	// after: it is the last start.
	top, seen := "", map[string]bool{}
	for _, id := range ids {
		if !seen[id] {
			top = id
			walk(next, id, seen)
		}
	}
	below, over := walk(next, top, map[string]bool{}), walk(back, top, map[string]bool{})
	for _, id := range ids {
		if id != top && (!below[id] || over[id]) {
			return top, id
		}
	}
	return top, ""
}

// walk adds to seen what edges reach from id, id included, and returns it.
func walk(edges map[string][]string, id string, seen map[string]bool) map[string]bool {
	for todo := []string{id}; len(todo) > 0; {
		from := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if !seen[from] {
			seen[from] = true
			todo = append(todo, edges[from]...)
		}
	}
	return seen
}

// node reads the node id once.
func (s statements) node(id string) *Node {
	n := &Node{id: id, graph: s, values: map[string][]ld.Node{}}
	for _, q := range s[id] {
		if name, ok := documentMembers[q.Predicate.GetValue()]; ok {
			n.values[name] = append(n.values[name], q.Object)
		}
	}
	return n
}

// Nodes returns the nodes that are values of the member name.
func (n *Node) Nodes(name string) []*Node {
	if n == nil {
		return nil
	}
	var nodes []*Node
	for _, v := range n.values[name] {
		if !ld.IsLiteral(v) {
			nodes = append(nodes, n.graph.node(v.GetValue()))
		}
	}
	return nodes
}

// Values returns the values of the member name in the form the checks read from
// JSON: a string each, or a json.Number for statusSize, whose datatype in
// credentials/v2 is an IRI of its own.
func (n *Node) Values(name string) []interface{} {
	if n == nil {
		return nil
	}
	var values []interface{}
	for _, v := range n.values[name] {
		var value interface{} = v.GetValue()
		if name == "statusSize" {
			value = json.Number(v.GetValue())
		}
		values = append(values, value)
	}
	return values
}

// Members returns those of names the node has, each with its value, or with a
// list when it has more than one. "id" is the node's own IRI.
func (n *Node) Members(names ...string) map[string]interface{} {
	members := map[string]interface{}{}
	for _, name := range names {
		if name == "id" && n != nil && !strings.HasPrefix(n.id, "_:") {
			members[name] = n.id
		}
		if values := n.Values(name); len(values) == 1 {
			members[name] = values[0]
		} else if len(values) > 1 {
			members[name] = values
		}
	}
	return members
}

// CheckListSubject refuses a status list whose statements give its credentialSubject
// other bits or other purposes than that object does in the JSON, which holds
// encodedList and serves what serves says. Values of no known IRI are not read.
func (n *Node) CheckListSubject(encodedList string, serves func(purpose string) bool) error {
	subjects := n.Nodes("credentialSubject")
	if len(subjects) > 1 {
		return fmt.Errorf("%w: the proof signs %d subjects and credentialSubject holds one", processor.ErrNotCompactedForm, len(subjects))
	}
	for _, subject := range subjects {
		differs, purposes := "", subject.Values("statusPurpose")
		if list := subject.Members("encodedList")["encodedList"]; list != nil && list != encodedList {
			differs = "encodedList"
		} else if signs := func(p string) bool { return slices.Contains(purposes, any(p)) }; purposes != nil &&
			(signs("revocation") != serves("revocation") || signs("suspension") != serves("suspension")) {
			differs = "statusPurpose"
		}
		if differs != "" {
			return fmt.Errorf("%w: %s is not the one the proof signs for credentialSubject %q; write it in credentialSubject alone, not in another object with its id", processor.ErrNotCompactedForm, differs, errtext.Clip(subject.id))
		}
	}
	return nil
}

// Validity returns the dates the node states.
func (n *Node) Validity() map[string]interface{} {
	return n.Members("validFrom", "validUntil", "issuanceDate", "expirationDate")
}

// RelatedResource returns, as a relatedResource member, the resources the node
// relates that have a digest, each with every digest the statements give it,
// wherever in the document the digest is written.
func (n *Node) RelatedResource() map[string]interface{} {
	var entries []interface{}
	for _, r := range n.Nodes("relatedResource") {
		if entry := r.Members("id", "digestSRI", "digestMultibase"); entry["digestSRI"] != nil || entry["digestMultibase"] != nil {
			entries = append(entries, entry)
		}
	}
	if entries == nil {
		return nil
	}
	return map[string]interface{}{"relatedResource": entries}
}
