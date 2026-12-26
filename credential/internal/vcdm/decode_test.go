package vcdm

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/jose"
)

func TestDecodeDocument_RefusesWhatTwoReadersReadDifferently(t *testing.T) {
	for name, doc := range map[string]string{
		"a name twice":                    `{"id":"a","id":"b"}`,
		"a name twice, spelled apart":     `{"id":"a","\u0069d":"b"}`,
		"a name twice, objects":           `{"a":{"x":1},"a":{"y":2}}`,
		"a name twice in a nested object": `{"a":[1,{"b":{"id":"a","id":"b"}}]}`,
		"a name twice after an array":     `{"a":[{"c":1}],"a":1}`,
		"bytes that are not UTF-8":        "{\"id\":\"\xff\"}",
		"a member name that is not UTF-8": "{\"\xff\":1}",
		"an array":                        `[]`,
		"text after the document":         `{} {}`,
		"a document that ends too early":  `{"id":`,
		"a number no float64 can hold":    `{"n":1e999}`,
		"nothing":                         ``,
	} {
		if got, err := DecodeDocument([]byte(doc)); !errors.Is(err, jose.ErrMalformed) || got != nil {
			t.Errorf("%s: got %v, err = %v, want no document and jose.ErrMalformed", name, got, err)
		}
	}
	long := strings.Repeat("n", 10000)
	if _, err := DecodeDocument([]byte(`{"` + long + `":1,"` + long + `":2}`)); err == nil || len(err.Error()) > 200 {
		t.Errorf("a long name twice: the error has %d bytes, want it bounded", len(err.Error()))
	}
}

// encoding/json names the member it stopped at and prints the number it could
// not read, both as the sender wrote them.
func TestDecodeDocument_ErrorIsOneBoundedLine(t *testing.T) {
	for name, doc := range map[string]string{
		"a member name with control bytes": `{"C\n\u001b[31mlevel=error":{"a":1e999}}`,
		"a number of 5,000 digits":         `{"a":1` + strings.Repeat("0", 5000) + `}`,
	} {
		_, err := DecodeDocument([]byte(doc))
		var cause *json.UnmarshalTypeError
		if !errors.Is(err, jose.ErrMalformed) || !errors.As(err, &cause) {
			t.Errorf("%s: err = %v, want jose.ErrMalformed over the json error", name, err)
			continue
		}
		if text := err.Error(); len(text) > 400 || strings.ContainsAny(text, "\n\x1b") {
			t.Errorf("%s: the error is %d bytes, %.120q; want one short line", name, len(text), text)
		}
	}
}

func TestDecodeDocument_ReadsWhatEncodingJSONReads(t *testing.T) {
	for name, doc := range map[string]string{
		"a name in two objects":            `{"id":"a","b":{"id":"a"},"c":[{"id":"a"},{"id":"a"}]}`,
		"a value equal to a name":          `{"id":"id","b":["id","id"]}`,
		"names that differ in case":        `{"id":"a","ID":"b"}`,
		"nested deeper than a JOSE header": strings.Repeat(`{"a":`, 200) + `1` + strings.Repeat(`}`, 200),
	} {
		if got, err := DecodeDocument([]byte(doc)); err != nil || len(got) == 0 {
			t.Errorf("%s: got %d members, err = %v", name, len(got), err)
		}
	}
}
