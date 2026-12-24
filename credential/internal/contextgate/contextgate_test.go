package contextgate

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/legacyctx"
)

const v2 = "https://www.w3.org/ns/credentials/v2"

// check runs Check on doc, which gets a proof over its RDF when it has none.
func check(doc map[string]interface{}, approved, carried []interface{}) error {
	if doc["proof"] == nil {
		doc["proof"] = map[string]interface{}{"type": "DataIntegrityProof"}
	}
	m := jsonmap.JSONMap(doc)
	return Check(&m, approved, carried, processor.JSONLDOptions{})
}

// A JwtProof2020 signs @context key by key, and a document with no proof, or
// one that cannot be read, is refused by the proof check, which loads nothing.
func TestCheck_LeavesADocumentWithoutAProofOverItsRDF(t *testing.T) {
	jwt := map[string]interface{}{"type": "JwtProof2020", "jwt": "a.b.c"}
	for name, proof := range map[string]interface{}{
		"JwtProof2020": jwt, "two JwtProof2020": []interface{}{jwt, jwt}, "none": nil, "not a proof": "x",
	} {
		m := jsonmap.JSONMap{"@context": "https://attacker.example/ctx", "proof": proof}
		if err := Check(&m, nil, nil, processor.JSONLDOptions{}); err != nil {
			t.Errorf("%s: err = %v, want none", name, err)
		}
	}
}

func TestCheck_RefusedOnAnUnknownContext(t *testing.T) {
	for name, doc := range map[string]map[string]interface{}{
		"root":                  {"@context": []interface{}{v2, "https://attacker.example/ctx"}},
		"subject":               {"@context": []interface{}{v2}, "credentialSubject": map[string]interface{}{"@context": "https://attacker.example/ctx"}},
		"inline below an array": {"@context": []interface{}{v2}, "evidence": []interface{}{map[string]interface{}{"@context": map[string]interface{}{"x": "https://attacker.example/x"}}}},
	} {
		err := check(doc, nil, nil)
		if !errors.Is(err, processor.ErrUnknownContext) {
			t.Errorf("%s: err = %v, want ErrUnknownContext", name, err)
		}
	}
}

func TestCheck_PassesWhatItShould(t *testing.T) {
	approved := map[string]interface{}{"x": "https://issuer.example/x"}
	doc := map[string]interface{}{
		"@context": []interface{}{v2, "https://www.w3.org/ns/credentials/examples/v2"},
		// ecdsa-jcs-2019 writes the document's @context into the proof.
		"proof": []interface{}{
			map[string]interface{}{"type": "DataIntegrityProof", "@context": []interface{}{v2, "https://www.w3.org/ns/credentials/examples/v2"}},
			map[string]interface{}{"type": "DataIntegrityProof", "@context": approved},
		},
		// An approved @context below the root passes, as at the root.
		"credentialSubject": map[string]interface{}{"@context": approved},
	}
	if err := check(doc, []interface{}{approved}, nil); err != nil {
		t.Fatalf("err = %v", err)
	}
}

func TestCheck_RefusedOnAnUnknownContextInsideTheProof(t *testing.T) {
	included := []interface{}{map[string]interface{}{"@context": "https://attacker.example/ctx", "id": "urn:x"}}
	for name, proof := range map[string]interface{}{
		"proof object":   map[string]interface{}{"type": "EcdsaSecp256k1Signature2019", "@included": included},
		"proof array":    []interface{}{map[string]interface{}{"type": "EcdsaSecp256k1Signature2019", "@included": included}},
		"member's value": map[string]interface{}{"type": "EcdsaSecp256k1Signature2019", "x": map[string]interface{}{"@context": "https://attacker.example/ctx"}},
	} {
		doc := map[string]interface{}{"@context": []interface{}{v2}, "proof": proof}
		if err := check(doc, nil, nil); !errors.Is(err, processor.ErrUnknownContext) {
			t.Errorf("%s: err = %v, want ErrUnknownContext", name, err)
		}
	}
}

// A document that repeats an approved @context in many nodes costs about what
// it costs once per node, however large the approved list: 10000 copies under
// a 140 KB approved context took 8.8 s when each node was held to the whole list.
func TestCheck_RepeatedNestedContextsDoNotRecheckTheApprovedList(t *testing.T) {
	big := map[string]interface{}{}
	for i := 0; i < 3000; i++ {
		big[fmt.Sprintf("term%04d", i)] = fmt.Sprintf("https://issuer.example/vocab#term%04d", i)
	}
	small := map[string]interface{}{"x": "https://issuer.example/x"}
	nodes := make([]interface{}, 10000)
	for i := range nodes {
		nodes[i] = map[string]interface{}{"@context": []interface{}{small}, "id": fmt.Sprintf("urn:i:%d", i)}
	}
	doc := map[string]interface{}{"@context": []interface{}{v2}, "evidence": nodes}
	start := time.Now()
	err := check(doc, []interface{}{big, []interface{}{small}}, nil)
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Check took %v over 10000 nodes, want well under 2s", d)
	}
}

// The suite replaces a root proof's own @context, but the credential keeps the
// proof and later calls, such as Hash, load what it names (§2.4.1: the contexts
// of the secured document).
func TestCheck_RefusesARootProofsOwnContext(t *testing.T) {
	proof := func(ctx interface{}) map[string]interface{} {
		return map[string]interface{}{"type": "EcdsaSecp256k1Signature2019", "@context": ctx}
	}
	const attacker = "https://attacker.example/ctx"
	scoped := map[string]interface{}{"t": map[string]interface{}{"@id": "https://attacker.example/t", "@context": "https://attacker.example/scoped"}}
	for name, tc := range map[string]struct {
		proof interface{}
		want  error
		path  string
	}{
		"proof object":      {proof(attacker), processor.ErrUnknownContext, "/proof"},
		"second of a list":  {[]interface{}{proof(v2), proof(attacker)}, processor.ErrUnknownContext, "/proof/1"},
		"scoped in its own": {proof(scoped), processor.ErrUnknownContext, "/proof"},
		"null":              {proof(nil), processor.ErrEmptyContext, "/proof"},
		"empty list":        {proof([]interface{}{}), processor.ErrEmptyContext, "/proof"},
	} {
		err := check(map[string]interface{}{"@context": []interface{}{v2}, "proof": tc.proof}, nil, nil)
		if !errors.Is(err, tc.want) || !strings.HasPrefix(fmt.Sprint(err), fmt.Sprintf("@context at %q: ", tc.path)) {
			t.Errorf("%s: err = %v, want %v at %s", name, err, tc.want, tc.path)
		}
	}
}

const issuerCtx = "https://issuer-ctx.example/v1"

// A credential the presentation carries meets the contexts approved for
// credentials too; nothing else in the presentation does.
func TestCheck_CarriedCredentialsMeetTheCarriedList(t *testing.T) {
	// An approved value is a whole @context: the credential root's and the
	// single URL its nodes name.
	carried := []interface{}{[]interface{}{v2, issuerCtx}, issuerCtx}
	cred := func() map[string]interface{} {
		return map[string]interface{}{
			"@context":          []interface{}{v2, issuerCtx},
			"credentialSubject": map[string]interface{}{"@context": issuerCtx},
			"proof": map[string]interface{}{
				"type":      "EcdsaSecp256k1Signature2019",
				"@context":  issuerCtx,
				"@included": []interface{}{map[string]interface{}{"@context": issuerCtx, "id": "urn:x"}},
			},
		}
	}
	for name, vcs := range map[string]interface{}{
		"array":  []interface{}{cred()},
		"object": cred(),
	} {
		doc := map[string]interface{}{"@context": []interface{}{v2}, "verifiableCredential": vcs}
		if err := check(doc, nil, carried); err != nil {
			t.Errorf("%s: err = %v, want none: the carried list approves it", name, err)
		}
		if err := check(doc, nil, nil); !errors.Is(err, processor.ErrUnknownContext) {
			t.Errorf("%s, no carried list: err = %v, want ErrUnknownContext", name, err)
		}
	}
}

func TestCheck_CarriedListDoesNotReachThePresentation(t *testing.T) {
	// An approved value is a whole @context: the credential root's and the
	// single URL its nodes name.
	carried := []interface{}{[]interface{}{v2, issuerCtx}, issuerCtx}
	vcs := []interface{}{map[string]interface{}{
		"@context":          []interface{}{v2, issuerCtx},
		"credentialSubject": map[string]interface{}{"@context": issuerCtx},
	}}
	// "witness" sorts after "verifiableCredential", so issuerCtx alone has
	// already passed under the carried list, in credentialSubject, when the
	// presentation's node is checked; "evidence" sorts before it.
	for _, member := range []string{"witness", "evidence"} {
		doc := map[string]interface{}{
			"@context":             []interface{}{v2},
			"verifiableCredential": vcs,
			member:                 map[string]interface{}{"@context": issuerCtx},
		}
		err := check(doc, nil, carried)
		if !errors.Is(err, processor.ErrUnknownContext) {
			t.Errorf("%s: err = %v, want ErrUnknownContext", member, err)
		}
	}
	root := map[string]interface{}{"@context": []interface{}{v2, issuerCtx}, "verifiableCredential": vcs}
	if err := check(root, nil, carried); !errors.Is(err, processor.ErrUnknownContext) {
		t.Errorf("presentation root: err = %v, want ErrUnknownContext", err)
	}
}

// Below verifiableCredential the vp list still approves, beside the carried
// list: a node of a carried credential that vc does not check again must not be
// refused for passing only the vp list.
func TestCheck_CarriedNodesMeetBothLists(t *testing.T) {
	const vpCtx = "https://vp-ctx.example/v1"
	doc := map[string]interface{}{
		"@context": []interface{}{v2},
		"verifiableCredential": []interface{}{map[string]interface{}{
			"@context": []interface{}{v2, issuerCtx},
			"proof":    map[string]interface{}{"@context": vpCtx},
		}},
	}
	approved := []interface{}{vpCtx}
	carried := []interface{}{[]interface{}{v2, issuerCtx}}
	if err := check(doc, approved, carried); err != nil {
		t.Errorf("err = %v, want none: the vp list approves the carried proof's own @context", err)
	}
}

func TestCheck_NamesTheNodeItRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		doc  map[string]interface{}
		want string
	}{
		"escaped member": {
			doc:  map[string]interface{}{"@context": []interface{}{v2}, "a/b~c": []interface{}{map[string]interface{}{"x": map[string]interface{}{"@context": "https://attacker.example/ctx"}}}},
			want: `@context at "/a~1b~0c/0/x": `,
		},
		"root proof member": {
			doc:  map[string]interface{}{"@context": []interface{}{v2}, "proof": []interface{}{map[string]interface{}{"@included": []interface{}{map[string]interface{}{"@context": "https://attacker.example/ctx"}}}}},
			want: `@context at "/proof/0/@included/0": `,
		},
		"carried credential": {
			doc:  map[string]interface{}{"@context": []interface{}{v2}, "verifiableCredential": []interface{}{map[string]interface{}{"@context": []interface{}{v2, "https://attacker.example/ctx"}}}},
			want: `@context at "/verifiableCredential/0": `,
		},
		// VCDM 2.0 §4.13: verifiableCredential holds one or more objects, so
		// one object is the credential itself and its root @context is checked.
		"single carried credential": {
			doc:  map[string]interface{}{"@context": []interface{}{v2}, "verifiableCredential": map[string]interface{}{"@context": []interface{}{v2, "https://attacker.example/ctx"}}},
			want: `@context at "/verifiableCredential": `,
		},
		"newline in a member": {
			doc:  map[string]interface{}{"@context": []interface{}{v2}, "a\nb": map[string]interface{}{"@context": "https://attacker.example/ctx"}},
			want: `@context at "/a\nb": `,
		},
		"empty nested": {
			doc:  map[string]interface{}{"@context": []interface{}{v2}, "credentialSubject": map[string]interface{}{"@context": nil}},
			want: `@context at "/credentialSubject": `,
		},
	} {
		err := check(tc.doc, nil, []interface{}{issuerCtx})
		if !errors.Is(err, processor.ErrUnknownContext) {
			t.Errorf("%s: err = %v, want ErrUnknownContext", name, err)
			continue
		}
		if !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("%s: err = %q, want it to start with %q", name, err, tc.want)
		}
	}
}

func TestCheck_EmptyNestedContextIsNamedAsEmpty(t *testing.T) {
	for name, ctx := range map[string]interface{}{"null": nil, "empty list": []interface{}{}} {
		doc := map[string]interface{}{"@context": []interface{}{v2}, "credentialSubject": map[string]interface{}{"@context": ctx}}
		err := check(doc, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "the @context is empty or missing") {
			t.Errorf("%s: err = %v, want it to say the @context is empty or missing", name, err)
		}
	}
}

// The path of a refused node is collected as the walk unwinds. A presentation
// that reaches the gate needs no signature, and encoding/json decodes 10000
// levels: copying the path at every level made that about 800 MB.
func TestCheck_DeepRefusalCostsLinearMemory(t *testing.T) {
	const depth = 9990
	var leaf interface{} = map[string]interface{}{"@context": "https://attacker.example/ctx"}
	for i := 0; i < depth; i++ {
		leaf = map[string]interface{}{"n": leaf}
	}
	doc := map[string]interface{}{"@context": []interface{}{v2}, "body": leaf}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	err := check(doc, nil, nil)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, processor.ErrUnknownContext) {
		t.Fatalf("err = %v, want ErrUnknownContext", err)
	}
	if !strings.HasPrefix(err.Error(), `@context at "/body/n/n/`) {
		t.Fatalf("err = %.80q, want the path of the node", err)
	}
	// The path is the presenter's: cut, so a deep one does not fill a log.
	if msg := err.Error(); len(msg) > 1<<10 || !strings.Contains(msg, `..."`) {
		t.Fatalf("error is %d bytes, want the path cut under 1 KB", len(msg))
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 20<<20 {
		t.Fatalf("Check allocated %d MB on a refusal %d levels deep, want under 20 MB", got>>20, depth)
	}
}

// Only the presentation's own root member carries credentials: the same name
// anywhere else is a node of the presentation and meets its list alone.
func TestCheck_CarriedListAppliesAtTheRootMemberOnly(t *testing.T) {
	// An approved value is a whole @context: the credential root's and the
	// single URL its nodes name.
	carried := []interface{}{[]interface{}{v2, issuerCtx}, issuerCtx}
	inner := map[string]interface{}{"verifiableCredential": map[string]interface{}{"@context": issuerCtx}}
	for name, doc := range map[string]map[string]interface{}{
		"in a body member":       {"@context": []interface{}{v2}, "evidence": inner},
		"in a root proof member": {"@context": []interface{}{v2}, "proof": map[string]interface{}{"type": "EcdsaSecp256k1Signature2019", "x": inner}},
	} {
		if err := check(doc, nil, carried); !errors.Is(err, processor.ErrUnknownContext) {
			t.Errorf("%s: err = %v, want ErrUnknownContext", name, err)
		}
	}
}

// The limits decide at every node, as at the root, whether the .jsonld
// spellings of v1.15.1 and earlier count as bundled.
func TestCheck_OldSpellingsBelowTheRootFollowTheLimits(t *testing.T) {
	m := jsonmap.JSONMap{
		"@context":          []interface{}{v2},
		"credentialSubject": map[string]interface{}{"@context": v2 + ".jsonld"},
		"proof":             map[string]interface{}{"type": "DataIntegrityProof"},
	}
	if err := Check(&m, nil, nil, processor.JSONLDOptions{}); !errors.Is(err, processor.ErrUnknownContext) {
		t.Errorf("without the spellings: err = %v, want ErrUnknownContext", err)
	}
	if err := Check(&m, nil, nil, processor.JSONLDOptions{}.LegacyContextSpellings(legacyctx.New())); err != nil {
		t.Errorf("with them: %v", err)
	}
}
