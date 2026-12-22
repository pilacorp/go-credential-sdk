package legacydoc

import (
	"errors"
	"fmt"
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
	opts, got, err := Gate(false, doc, true, nil, limits)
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
		_, _, err := Gate(true, doc, true, nil, processor.JSONLDLimits{})
		if !errors.Is(err, processor.ErrUnknownContext) {
			t.Errorf("%s: err = %v, want ErrUnknownContext", name, err)
		}
		// Any other proof is not refused here: the standard checks refuse it.
		if _, _, err := Gate(true, doc, false, nil, processor.JSONLDLimits{}); err != nil {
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
	opts, _, err := Gate(true, doc, true, []interface{}{approved}, processor.JSONLDLimits{})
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
		if _, _, err := Gate(true, doc, true, nil, processor.JSONLDLimits{}); !errors.Is(err, processor.ErrUnknownContext) {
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
	_, _, err := Gate(true, doc, true, []interface{}{big, []interface{}{small}}, processor.JSONLDLimits{})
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
		if _, _, err := Gate(true, doc, true, nil, processor.JSONLDLimits{}); err != nil {
			t.Errorf("%s: err = %v, want none: the suite replaces a proof's own @context", name, err)
		}
	}
}
