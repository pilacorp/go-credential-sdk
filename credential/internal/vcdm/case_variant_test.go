package vcdm

import (
	"errors"
	"testing"

	"github.com/pilacorp/go-credential-sdk/jose"
)

func TestRefuseCaseVariant_IsMalformed(t *testing.T) {
	if err := RefuseCaseVariant("credential", map[string]interface{}{"issuer": 1, "Issuer": 1}, "issuer"); !errors.Is(err, jose.ErrMalformed) {
		t.Errorf("err = %v, want jose.ErrMalformed", err)
	}
	if err := RefuseCaseVariant("credential", map[string]interface{}{"issuer": 1, "issuers": 1}, "issuer"); err != nil {
		t.Errorf("no variant: %v", err)
	}
}
