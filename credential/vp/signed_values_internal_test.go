package vp

import (
	"errors"
	"testing"
)

// A credential the proof signs and the JSON does not carry would go unverified.
func TestSignedPresentation_CountsTheCredentials(t *testing.T) {
	const cred = "<https://www.w3.org/2018/credentials#"
	form := []string{"<urn:p> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> " + cred + "VerifiablePresentation> .\n",
		"<urn:p> " + cred + "verifiableCredential> _:c14n0 .\n", "<urn:p> " + cred + "verifiableCredential> _:c14n1 .\n"}
	one := map[string]interface{}{}
	for name, c := range map[string]struct {
		carried interface{}
		refused bool
	}{
		"both":     {[]interface{}{one, one}, false},
		"one":      {[]interface{}{one}, true},
		"one bare": {one, true},
		"none":     {nil, true},
	} {
		if _, err := signedPresentation(form, PresentationData{"verifiableCredential": c.carried}); errors.Is(err, ErrNotCompactedForm) != c.refused {
			t.Errorf("%s: %v", name, err)
		}
	}
}
