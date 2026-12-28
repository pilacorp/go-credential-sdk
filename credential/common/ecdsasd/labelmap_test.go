package ecdsasd

import (
	"errors"
	"strings"
	"testing"

	"github.com/piprate/json-gold/ld"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

// The step that fails on an ordered list also fails on a reverse member, which
// vc refuses before it gets here. Only a list is reported as one, and the
// JSON-LD error stays in the chain.
func TestSkolemizeCompactJsonLd_BlamesAListOnlyForAList(t *testing.T) {
	type m = map[string]interface{}
	contexts := m{
		"steps":  m{"@id": "urn:v:steps", "@container": "@list"},
		"raw":    m{"@id": "urn:v:raw", "@type": "@json"},
		"partOf": m{"@reverse": "urn:v:part"},
	}

	_, _, err := skolemizeCompactJsonLd(m{"@context": contexts, "steps": []interface{}{"a"}}, processor.JSONLDOptions{})
	var jsonldErr *ld.JsonLdError
	if !errors.As(err, &jsonldErr) || jsonldErr.Code != ld.InvalidSetOrListObject || !strings.Contains(err.Error(), "ordered list") {
		t.Errorf("a list: err = %v, want it named, over the code %q", err, ld.InvalidSetOrListObject)
	}

	// Of several lists the error names the same one each time.
	lists := m{"@context": m{}}
	for _, name := range []string{"h", "c", "f", "b", "g", "e", "d", "i"} {
		lists["@context"].(m)[name] = m{"@id": "urn:v:" + name, "@container": "@list"}
		lists[name] = []interface{}{"a"}
	}
	for range 20 {
		if _, _, err := skolemizeCompactJsonLd(lists, processor.JSONLDOptions{}); err == nil || !strings.Contains(err.Error(), `"urn:v:b" is an ordered list`) {
			t.Fatalf("several lists: err = %v, want the first by name", err)
		}
	}

	// "@list" is no keyword in a value of type @json.
	reverse := m{"@context": contexts, "raw": m{"@list": []interface{}{"a"}}, "partOf": m{"@id": "urn:whole"}}
	if _, _, err := skolemizeCompactJsonLd(reverse, processor.JSONLDOptions{}); err == nil || strings.Contains(err.Error(), "ordered list") {
		t.Errorf("a reverse member: err = %v, want an error that names no list", err)
	}
}
