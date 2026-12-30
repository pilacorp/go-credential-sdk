package diproof

import (
	"errors"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

// A document can sign other nodes of its type. The document is the one that reaches the
// others and that none of them reaches, and by its id the one of two that reach each other.
func TestSignedDocument(t *testing.T) {
	const (
		isVC  = "<http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://www.w3.org/2018/credentials#VerifiableCredential> .\n"
		names = " <urn:names> "
	)
	two := []string{"<urn:a> " + isVC, "<urn:b> " + isVC}
	pair := append(two[:2:2], "<urn:a>"+names+"<urn:b> .\n", "<urn:b>"+names+"_:x .\n", "_:x"+names+"<urn:a> .\n")
	for name, c := range map[string]struct {
		form []string
		id   interface{} // of the JSON
		want string      // "" is a refusal that names two
	}{
		"one":                           {[]string{"<urn:a> " + isVC}, "urn:x", "urn:a"},
		"one that names another":        {append(two[:2:2], "<urn:b>"+names+"_:x .\n", "_:x"+names+"<urn:a> .\n"), "urn:a", "urn:b"},
		"two that name each other":      {pair, "urn:a", "urn:a"},
		"the same, the other one":       {pair, "urn:b", "urn:b"},
		"the same, neither one":         {pair, "urn:x", ""},
		"the same, no id":               {pair, nil, ""},
		"two apart":                     {two, "urn:x", ""},
		"one names a second, not third": {append(two[:2:2], "<urn:c> "+isVC, "<urn:a>"+names+"<urn:b> .\n"), "urn:x", ""},
	} {
		n, err := SignedDocument(c.form, "VerifiableCredential", map[string]interface{}{"id": c.id})
		if c.want == "" {
			if !errors.Is(err, processor.ErrNotCompactedForm) || !strings.Contains(err.Error(), `"urn:`) || !strings.Contains(err.Error(), `or "urn:`) {
				t.Errorf("%s: %v, want a refusal that names two", name, err)
			}
		} else if err != nil || n.id != c.want {
			t.Errorf("%s: %+v, %v, want %s", name, n, err, c.want)
		}
	}
	for name, form := range map[string][]string{"no statements": nil, "none of the type": {"<urn:a>" + names + "<urn:b> .\n"}} {
		if n, err := SignedDocument(form, "VerifiableCredential", nil); n != nil || err != nil {
			t.Errorf("%s: %+v, %v, want nothing", name, n, err)
		}
	}
	if _, err := SignedDocument([]string{"no statement"}, "VerifiableCredential", nil); err == nil {
		t.Error("a form that is no N-Quads is accepted")
	}
}

// A resource counts only when the statements give it a digest.
func TestNode_RelatedResource(t *testing.T) {
	const cred = "<https://www.w3.org/2018/credentials#"
	form := []string{"<urn:a> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> " + cred + "VerifiableCredential> .\n",
		"<urn:a> " + cred + "relatedResource> <urn:r> .\n"}
	n, err := SignedDocument(form, "VerifiableCredential", nil)
	if err != nil || n.RelatedResource() != nil {
		t.Fatalf("no digest: %v, %v", n.RelatedResource(), err)
	}
	n, err = SignedDocument(append(form, "<urn:r> "+cred+`digestSRI> "sha256-A" .`+"\n"), "VerifiableCredential", nil)
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := n.RelatedResource()["relatedResource"].([]interface{})
	if len(entries) != 1 || entries[0].(map[string]interface{})["digestSRI"] != "sha256-A" || entries[0].(map[string]interface{})["id"] != "urn:r" {
		t.Fatalf("one digest: %v", entries)
	}
	n, err = SignedDocument([]string{form[0], "<urn:a> " + cred + "relatedResource> _:r .\n", "_:r " + cred + `digestSRI> "sha256-A" .` + "\n"}, "VerifiableCredential", nil)
	if err != nil {
		t.Fatal(err)
	}
	entries, _ = n.RelatedResource()["relatedResource"].([]interface{})
	if len(entries) != 1 || len(entries[0].(map[string]interface{})) != 1 {
		t.Fatalf("a resource with no id: %v, want its digest alone", entries)
	}
}
