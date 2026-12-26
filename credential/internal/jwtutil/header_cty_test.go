package jwtutil

import (
	"errors"
	"testing"

	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
)

func TestCheckCty(t *testing.T) {
	for _, tc := range []struct {
		cty  interface{}
		want error
	}{
		{"JWT", jws.ErrUnsupportedHeader},
		{"jwt", jws.ErrUnsupportedHeader},
		{"application/jwt", jws.ErrUnsupportedHeader},
		{float64(5), jose.ErrMalformed},
		{nil, jose.ErrMalformed},
		{"vc", nil},
		{"vp", nil},
		{"application/json", nil},
	} {
		if err := CheckCty(map[string]interface{}{"cty": tc.cty}); !errors.Is(err, tc.want) {
			t.Errorf("cty %v: err = %v, want %v", tc.cty, err, tc.want)
		}
	}
	if err := CheckCty(map[string]interface{}{}); err != nil {
		t.Errorf("no cty: %v", err)
	}
}
