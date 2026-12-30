package vcdm

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContextStrings(t *testing.T) {
	const did = "https://www.w3.org/ns/did/v1"
	for name, tc := range map[string]struct {
		context any
		want    []string
	}{
		"no member":               {nil, nil},
		"a string":                {did, []string{did}},
		"an object":               {map[string]any{"a": "urn:a"}, nil},
		"an empty list":           {[]any{}, []string{}},
		"a list of strings":       {[]any{did, "urn:next"}, []string{did, "urn:next"}},
		"a list with other items": {[]any{did, map[string]any{"a": "urn:a"}, nil, 7.0, "urn:next"}, []string{did, "urn:next"}},
	} {
		assert.Equal(t, tc.want, ContextStrings(tc.context), name)
	}
}
