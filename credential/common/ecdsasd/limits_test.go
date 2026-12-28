package ecdsasd

import (
	"errors"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

// The limits measure the document the caller gives. The forms made of it on
// the way hold more values and longer names, and are not measured again.
func TestLimitsMeasureTheCallersDocument(t *testing.T) {
	issuer, _ := w3cIssuer(t)
	doc := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", map[string]interface{}{"@vocab": "https://example.org/a/long/vocabulary#"}},
		"type":     []interface{}{"VerifiableCredential"},
		"issuer":   "did:example:issuer",
		"credentialSubject": map[string]interface{}{
			"list": []interface{}{map[string]interface{}{"p": "1"}, map[string]interface{}{"p": "2"}, map[string]interface{}{"p": "3"}},
		},
	}
	config := map[string]interface{}{"@context": "https://www.w3.org/ns/credentials/v2", "type": "DataIntegrityProof"}
	for _, field := range []struct {
		name string
		set  func(n int) processor.JSONLDLimits
		want error
	}{
		{"MaxValues", func(n int) processor.JSONLDLimits { return processor.JSONLDLimits{MaxValues: n} }, processor.ErrTooManyValues},
		{"MaxPathBytes", func(n int) processor.JSONLDLimits { return processor.JSONLDLimits{MaxPathBytes: n} }, processor.ErrPathsTooLong},
	} {
		t.Run(field.name, func(t *testing.T) {
			least := 1
			for processor.CheckJSONLDLimits(doc, field.set(least)) != nil {
				least++
			}
			at := processor.JSONLDOptions{JSONLDLimits: field.set(least)}
			below := processor.JSONLDOptions{JSONLDLimits: field.set(least - 1)}

			base, err := CreateBaseProofWithOptions(doc, config, nil, issuer, nil, at)
			if err != nil {
				t.Fatalf("create at the limit: %v", err)
			}
			if _, _, err := DeriveProof(doc, base, []string{"/credentialSubject"}, at); err != nil {
				t.Errorf("derive at the limit: %v", err)
			}
			if _, err := CreateBaseProofWithOptions(doc, config, nil, issuer, nil, below); !errors.Is(err, field.want) {
				t.Errorf("create over the limit: err = %v, want %v", err, field.want)
			}
			if _, _, err := DeriveProof(doc, base, []string{"/credentialSubject"}, below); !errors.Is(err, field.want) {
				t.Errorf("derive over the limit: err = %v, want %v", err, field.want)
			}
		})
	}
}

// Only the two measures of the caller's document are lifted for the forms made
// of it: MaxScopedContextUses counts work and stays.
func TestToDeskolemizedNQuads_KeepsMaxScopedContextUses(t *testing.T) {
	doc := map[string]interface{}{
		"@context": map[string]interface{}{"p": map[string]interface{}{"@id": "x:p", "@context": map[string]interface{}{"q": "x:q"}}},
		"p":        []interface{}{map[string]interface{}{"q": "1"}, map[string]interface{}{"q": "2"}, map[string]interface{}{"q": "3"}},
	}
	limits := processor.JSONLDLimits{MaxValues: 1, MaxPathBytes: 1, MaxScopedContextUses: 5}
	if _, err := toDeskolemizedNQuads(doc, processor.JSONLDOptions{JSONLDLimits: limits}); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	limits.MaxScopedContextUses = 4
	if _, err := toDeskolemizedNQuads(doc, processor.JSONLDOptions{JSONLDLimits: limits}); !errors.Is(err, processor.ErrTooManyScopedContextUses) {
		t.Errorf("err = %v, want ErrTooManyScopedContextUses", err)
	}
}
