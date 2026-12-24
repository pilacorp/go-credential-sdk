package credentialstatus

import (
	"errors"
	"testing"

	"github.com/pilacorp/go-credential-sdk/jose"
)

func TestStatusListFromBody_RefusesANameUsedTwice(t *testing.T) {
	for _, body := range []string{
		`{"@context":[],"issuer":"did:example:a","issuer":"did:example:b"}`,
		`{"data":{"@context":[],"credentialSubject":{"encodedList":"uA","encodedList":"uB"}}}`,
		`{"data":{"@context":[]},"data":{"@context":[]}}`,
	} {
		if _, err := statusListFromBody([]byte(body)); !errors.Is(err, jose.ErrMalformed) {
			t.Errorf("%s: err = %v, want jose.ErrMalformed", body, err)
		}
	}
	if _, err := statusListFromBody([]byte(`{"data":{"@context":[],"issuer":"did:example:a"}}`)); err != nil {
		t.Errorf("a list with each name once: %v", err)
	}
}
