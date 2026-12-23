package legacydoc

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

const v2 = "https://www.w3.org/ns/credentials/v2"

func TestGate_WithoutTheOptionChangesNothing(t *testing.T) {
	limits := processor.JSONLDLimits{MaxValues: 7}
	doc := map[string]interface{}{
		"@context":          []interface{}{v2 + ".jsonld"},
		"credentialSubject": map[string]interface{}{"@context": "https://attacker.example/ctx"},
	}
	opts, got, err := Gate(false, doc, true, nil, nil, limits)
	if err != nil || opts != nil || got != limits {
		t.Fatalf("Gate(false) = %d opts, %+v, %v; want no option, the limits given and no error", len(opts), got, err)
	}
	// The limits it returns do not turn the spellings on.
	if err := processor.ValidateContext(doc["@context"], nil, got); !errors.Is(err, processor.ErrUnknownContext) {
		t.Fatalf("ValidateContext with the returned limits: err = %v, want ErrUnknownContext", err)
	}
}

func TestGate_HexRefusedOnAnUnknownContext(t *testing.T) {
	for name, doc := range map[string]map[string]interface{}{
		"root":                  {"@context": []interface{}{v2, "https://attacker.example/ctx"}},
		"subject":               {"@context": []interface{}{v2}, "credentialSubject": map[string]interface{}{"@context": "https://attacker.example/ctx"}},
		"inline below an array": {"@context": []interface{}{v2}, "evidence": []interface{}{map[string]interface{}{"@context": map[string]interface{}{"x": "https://attacker.example/x"}}}},
	} {
		_, _, err := Gate(true, doc, true, nil, nil, processor.JSONLDLimits{})
		if !errors.Is(err, processor.ErrUnknownContext) {
			t.Errorf("%s: err = %v, want ErrUnknownContext", name, err)
		}
		// Any other proof is not refused here: the standard checks refuse it.
		if _, _, err := Gate(true, doc, false, nil, nil, processor.JSONLDLimits{}); err != nil {
			t.Errorf("%s, not hex: err = %v, want none", name, err)
		}
	}
}

func TestGate_PassesWhatItShould(t *testing.T) {
	approved := map[string]interface{}{"x": "https://issuer.example/x"}
	doc := map[string]interface{}{
		"@context": []interface{}{v2 + ".jsonld", "https://www.w3.org/ns/credentials/examples/v2.jsonld"},
		// The suite replaces the root proof's @context.
		"proof": map[string]interface{}{"@context": "https://attacker.example/ctx"},
		// An approved @context below the root passes, as at the root.
		"credentialSubject": map[string]interface{}{"@context": approved},
	}
	opts, _, err := Gate(true, doc, true, []interface{}{approved}, nil, processor.JSONLDLimits{})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if len(opts) != 2 {
		t.Fatalf("got %d options, want WithLossyLegacyHex and WithLegacyCanonicalForm", len(opts))
	}
}

func TestGate_HexRefusedOnAnUnknownContextInsideTheProof(t *testing.T) {
	included := []interface{}{map[string]interface{}{"@context": "https://attacker.example/ctx", "id": "urn:x"}}
	for name, proof := range map[string]interface{}{
		"proof object":   map[string]interface{}{"type": "EcdsaSecp256k1Signature2019", "@included": included},
		"proof array":    []interface{}{map[string]interface{}{"type": "EcdsaSecp256k1Signature2019", "@included": included}},
		"member's value": map[string]interface{}{"type": "EcdsaSecp256k1Signature2019", "x": map[string]interface{}{"@context": "https://attacker.example/ctx"}},
	} {
		doc := map[string]interface{}{"@context": []interface{}{v2}, "proof": proof}
		if _, _, err := Gate(true, doc, true, nil, nil, processor.JSONLDLimits{}); !errors.Is(err, processor.ErrUnknownContext) {
			t.Errorf("%s: err = %v, want ErrUnknownContext", name, err)
		}
	}
}

// A document that repeats an approved @context in many nodes costs about what
// it costs once per node, however large the approved list: 10000 copies under
// a 140 KB approved context took 8.8 s when each node was held to the whole list.
func TestGate_RepeatedNestedContextsDoNotRecheckTheApprovedList(t *testing.T) {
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
	_, _, err := Gate(true, doc, true, []interface{}{big, []interface{}{small}}, nil, processor.JSONLDLimits{})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Gate took %v over 10000 nodes, want well under 2s", d)
	}
}

func TestGate_SkipsEachRootProofsOwnContext(t *testing.T) {
	own := map[string]interface{}{"type": "EcdsaSecp256k1Signature2019", "@context": "https://attacker.example/ctx"}
	// Not looked into either: a scoped context in it is the proof's own.
	scoped := map[string]interface{}{"type": "EcdsaSecp256k1Signature2019", "@context": map[string]interface{}{
		"t": map[string]interface{}{"@id": "https://attacker.example/t", "@context": "https://attacker.example/scoped"},
	}}
	for name, proof := range map[string]interface{}{
		"proof object":        own,
		"proof array":         []interface{}{own, own},
		"scoped in its own":   scoped,
		"scoped, proof array": []interface{}{scoped},
	} {
		doc := map[string]interface{}{"@context": []interface{}{v2}, "proof": proof}
		if _, _, err := Gate(true, doc, true, nil, nil, processor.JSONLDLimits{}); err != nil {
			t.Errorf("%s: err = %v, want none: the suite replaces a proof's own @context", name, err)
		}
	}
}

const issuerCtx = "https://issuer-ctx.example/v1"

// A credential the presentation carries meets the contexts approved for
// credentials too; nothing else in the presentation does.
func TestGate_CarriedCredentialsMeetTheCarriedList(t *testing.T) {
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
		if _, _, err := Gate(true, doc, true, nil, carried, processor.JSONLDLimits{}); err != nil {
			t.Errorf("%s: err = %v, want none: the carried list approves it", name, err)
		}
		if _, _, err := Gate(true, doc, true, nil, nil, processor.JSONLDLimits{}); !errors.Is(err, processor.ErrUnknownContext) {
			t.Errorf("%s, no carried list: err = %v, want ErrUnknownContext", name, err)
		}
	}
}

func TestGate_CarriedListDoesNotReachThePresentation(t *testing.T) {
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
		_, _, err := Gate(true, doc, true, nil, carried, processor.JSONLDLimits{})
		if !errors.Is(err, processor.ErrUnknownContext) {
			t.Errorf("%s: err = %v, want ErrUnknownContext", member, err)
		}
	}
	root := map[string]interface{}{"@context": []interface{}{v2, issuerCtx}, "verifiableCredential": vcs}
	if _, _, err := Gate(true, root, true, nil, carried, processor.JSONLDLimits{}); !errors.Is(err, processor.ErrUnknownContext) {
		t.Errorf("presentation root: err = %v, want ErrUnknownContext", err)
	}
}

// Below verifiableCredential the vp list still approves, beside the carried
// list: a carried proof's own @context, which vc never checks again, must not
// be refused for passing only the vp list.
func TestGate_CarriedNodesMeetBothLists(t *testing.T) {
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
	if _, _, err := Gate(true, doc, true, approved, carried, processor.JSONLDLimits{}); err != nil {
		t.Errorf("err = %v, want none: the vp list approves the carried proof's own @context", err)
	}
}

func TestGate_NamesTheNodeItRefuses(t *testing.T) {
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
		_, _, err := Gate(true, tc.doc, true, nil, []interface{}{issuerCtx}, processor.JSONLDLimits{})
		if !errors.Is(err, processor.ErrUnknownContext) {
			t.Errorf("%s: err = %v, want ErrUnknownContext", name, err)
			continue
		}
		if !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("%s: err = %q, want it to start with %q", name, err, tc.want)
		}
	}
}

func TestGate_EmptyNestedContextIsNamedAsEmpty(t *testing.T) {
	for name, ctx := range map[string]interface{}{"null": nil, "empty list": []interface{}{}} {
		doc := map[string]interface{}{"@context": []interface{}{v2}, "credentialSubject": map[string]interface{}{"@context": ctx}}
		_, _, err := Gate(true, doc, true, nil, nil, processor.JSONLDLimits{})
		if err == nil || !strings.Contains(err.Error(), "the @context is empty or missing") {
			t.Errorf("%s: err = %v, want it to say the @context is empty or missing", name, err)
		}
	}
}

// The path of a refused node is collected as the walk unwinds. A presentation
// that reaches the gate needs no signature, and encoding/json decodes 10000
// levels: copying the path at every level made that about 800 MB.
func TestGate_DeepRefusalCostsLinearMemory(t *testing.T) {
	const depth = 9990
	var leaf interface{} = map[string]interface{}{"@context": "https://attacker.example/ctx"}
	for i := 0; i < depth; i++ {
		leaf = map[string]interface{}{"n": leaf}
	}
	doc := map[string]interface{}{"@context": []interface{}{v2}, "body": leaf}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, _, err := Gate(true, doc, true, nil, nil, processor.JSONLDLimits{})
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
		t.Fatalf("Gate allocated %d MB on a refusal %d levels deep, want under 20 MB", got>>20, depth)
	}
}

// Only the presentation's own root member carries credentials: the same name
// anywhere else is a node of the presentation and meets its list alone.
func TestGate_CarriedListAppliesAtTheRootMemberOnly(t *testing.T) {
	// An approved value is a whole @context: the credential root's and the
	// single URL its nodes name.
	carried := []interface{}{[]interface{}{v2, issuerCtx}, issuerCtx}
	inner := map[string]interface{}{"verifiableCredential": map[string]interface{}{"@context": issuerCtx}}
	for name, doc := range map[string]map[string]interface{}{
		"in a body member":       {"@context": []interface{}{v2}, "evidence": inner},
		"in a root proof member": {"@context": []interface{}{v2}, "proof": map[string]interface{}{"type": "EcdsaSecp256k1Signature2019", "x": inner}},
	} {
		if _, _, err := Gate(true, doc, true, nil, carried, processor.JSONLDLimits{}); !errors.Is(err, processor.ErrUnknownContext) {
			t.Errorf("%s: err = %v, want ErrUnknownContext", name, err)
		}
	}
}
