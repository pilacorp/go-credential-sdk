package diproof

import (
	"errors"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

// A document can sign other nodes of its type. The document is the one that reaches the
// others and that none of them reaches, once those with a proof are left out.
func TestSignedDocument(t *testing.T) {
	const (
		isVC  = "<http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://www.w3.org/2018/credentials#VerifiableCredential> .\n"
		names = " <urn:names> "
		proof = " <https://w3id.org/security#proof> _:p .\n"
	)
	two := []string{"<urn:a> " + isVC, "<urn:b> " + isVC}
	pair := func(more ...string) []string {
		return append([]string{two[0], two[1], "<urn:a>" + names + "<urn:b> .\n", "<urn:b>" + names + "_:x .\n", "_:x" + names + "<urn:a> .\n"}, more...)
	}
	for name, c := range map[string]struct {
		form  []string
		hides bool
		id    interface{} // of the JSON
		want  string      // "" is a refusal that names two
	}{
		"one":                              {form: two[:1], id: "urn:x", want: "urn:a"},
		"one that names another":           {form: append(two[:2:2], "<urn:b>"+names+"_:x .\n", "_:x"+names+"<urn:a> .\n"), id: "urn:a", want: "urn:b"},
		"the same, with a proof":           {form: append(two[:2:2], "<urn:b>"+names+"<urn:a> .\n", "<urn:b>"+proof), id: "urn:b", want: "urn:b"},
		"two that name each other":         {form: pair(), id: "urn:a"},
		"the other has a proof":            {form: pair("<urn:b>" + proof), id: "urn:a", want: "urn:a"},
		"the first has a proof":            {form: pair("<urn:a>" + proof), id: "urn:b", want: "urn:b"},
		"both have a proof":                {form: pair("<urn:a>"+proof, "<urn:b>"+proof), id: "urn:a"},
		"both, and the JSON's id is empty": {form: pair("<urn:a>"+proof, "<urn:b>"+proof), id: ""},
		"its proof can be left out":        {form: pair("<urn:b>" + proof), hides: true, id: "urn:a"},
		"a third with a proof":             {form: pair("<urn:c> "+isVC, "<urn:a>"+names+"<urn:c> .\n", "<urn:c>"+names+"<urn:a> .\n", "<urn:c>"+proof), id: "urn:a"},
		"a third below":                    {form: pair("<urn:b>"+proof, "<urn:c> "+isVC, "<urn:b>"+names+"<urn:c> .\n"), id: "urn:a", want: "urn:a"},
		"a third without one below":        {form: pair("<urn:a>"+proof, "<urn:b>"+proof, "<urn:c> "+isVC, "<urn:b>"+names+"<urn:c> .\n"), id: "urn:a"},
		"two apart":                        {form: two, id: "urn:x"},
		"one names a second, not third":    {form: append(two[:2:2], "<urn:c> "+isVC, "<urn:a>"+names+"<urn:b> .\n"), id: "urn:x"},
	} {
		n, err := SignedDocument(c.form, "VerifiableCredential", map[string]interface{}{"id": c.id}, c.hides)
		if c.want == "" {
			if !errors.Is(err, processor.ErrNotCompactedForm) || !strings.Contains(err.Error(), `"urn:`) || !strings.Contains(err.Error(), `and "urn:`) {
				t.Errorf("%s: %v, want a refusal that names two", name, err)
			}
		} else if err != nil || n.id != c.want {
			t.Errorf("%s: %+v, %v, want %s", name, n, err, c.want)
		}
	}
	// a names b, which has a proof, b names c, which has none, and c names a.
	chain := []string{two[0], two[1], "<urn:c> " + isVC, "<urn:a>" + names + "<urn:b> .\n", "<urn:b>" + proof, "<urn:b>" + names + "<urn:c> .\n", "<urn:c>" + names + "<urn:a> .\n"}
	for _, hides := range []bool{false, true} {
		_, err := SignedDocument(chain, "VerifiableCredential", map[string]interface{}{"id": "urn:a"}, hides)
		if err == nil || !strings.Contains(err.Error(), `"urn:a"`) || !strings.Contains(err.Error(), `"urn:c"`) || strings.Contains(err.Error(), `"urn:b"`) {
			t.Errorf("a chain of three: %v, want a refusal that names the two without a proof", err)
		}
	}
	for _, id := range []interface{}{"urn:b", "urn:x", nil} {
		_, err := SignedDocument(pair("<urn:b>"+proof), "VerifiableCredential", map[string]interface{}{"id": id}, false)
		if !errors.Is(err, processor.ErrNotCompactedForm) || !strings.Contains(err.Error(), "do not say that this") {
			t.Errorf("JSON of %v: %v, want a refusal", id, err)
		}
	}
	for name, form := range map[string][]string{"no statements": nil, "none of the type": {"<urn:a>" + names + "<urn:b> .\n"}} {
		if n, err := SignedDocument(form, "VerifiableCredential", nil, false); n != nil || err != nil {
			t.Errorf("%s: %+v, %v, want nothing", name, n, err)
		}
	}
	if _, err := SignedDocument([]string{"no statement"}, "VerifiableCredential", nil, false); err == nil {
		t.Error("a form that is no N-Quads is accepted")
	}
}

// A resource counts only when the statements give it a digest.
func TestNode_RelatedResource(t *testing.T) {
	const cred = "<https://www.w3.org/2018/credentials#"
	form := []string{"<urn:a> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> " + cred + "VerifiableCredential> .\n",
		"<urn:a> " + cred + "relatedResource> <urn:r> .\n"}
	n, err := SignedDocument(form, "VerifiableCredential", nil, false)
	if err != nil || n.RelatedResource() != nil {
		t.Fatalf("no digest: %v, %v", n.RelatedResource(), err)
	}
	n, err = SignedDocument(append(form, "<urn:r> "+cred+`digestSRI> "sha256-A" .`+"\n"), "VerifiableCredential", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := n.RelatedResource()["relatedResource"].([]interface{})
	if len(entries) != 1 || entries[0].(map[string]interface{})["digestSRI"] != "sha256-A" || entries[0].(map[string]interface{})["id"] != "urn:r" {
		t.Fatalf("one digest: %v", entries)
	}
	n, err = SignedDocument([]string{form[0], "<urn:a> " + cred + "relatedResource> _:r .\n", "_:r " + cred + `digestSRI> "sha256-A" .` + "\n"}, "VerifiableCredential", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	entries, _ = n.RelatedResource()["relatedResource"].([]interface{})
	if len(entries) != 1 || len(entries[0].(map[string]interface{})) != 1 {
		t.Fatalf("a resource with no id: %v, want its digest alone", entries)
	}
}
