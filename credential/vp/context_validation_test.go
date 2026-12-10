package vp_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// The presentation's Data Integrity proof is over its RDF, so its @context is
// validated as a credential's is (VC Data Integrity 1.0 §4.6). The context
// added here defines a term the presentation does not use, so the RDF and the
// proof are unchanged: only the gate refuses it.
func TestVerifyPresentation_ContextValidation(t *testing.T) {
	raw, opts := signTestPresentation(t)
	var doc map[string]interface{}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	ctx := append(doc["@context"].([]interface{}), map[string]interface{}{"unused": "https://holder.example/unused"})
	doc["@context"] = ctx
	edited, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(opts ...vp.PresentationOpt) error {
		pres, err := vp.ParseJSONPresentation(edited)
		if err != nil {
			t.Fatal(err)
		}
		return pres.Verify(opts...)
	}
	if err := verify(opts...); !errors.Is(err, vp.ErrUnknownContext) {
		t.Fatalf("not approved: err = %v, want ErrUnknownContext", err)
	}
	if err := verify(append(opts, vp.WithKnownContexts(ctx))...); err != nil {
		t.Fatalf("approved: %v", err)
	}
}
