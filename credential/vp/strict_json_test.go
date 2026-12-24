package vp_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// A JSON presentation two readers may read differently is refused at parse,
// wherever in it the fault is, the credentials it carries included.
func TestParseJSON_RefusesAmbiguousDocuments(t *testing.T) {
	const doc = `{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiablePresentation"],"holder":"did:example:h",` +
		`"verifiableCredential":[{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],"issuer":"did:example:a","credentialSubject":{"id":"did:example:s"IN}}]OUT}`
	fill := func(in, out string) []byte {
		return []byte(strings.Replace(strings.Replace(doc, "IN", in, 1), "OUT", out, 1))
	}
	for name, parse := range map[string]func([]byte) error{
		"ParsePresentation":     func(b []byte) error { _, err := vp.ParsePresentation(b); return err },
		"ParseJSONPresentation": func(b []byte) error { _, err := vp.ParseJSONPresentation(b); return err },
	} {
		if err := parse(fill("", "")); err != nil {
			t.Fatalf("%s: the document without the fault: %v", name, err)
		}
		for fault, raw := range map[string][]byte{
			"holder twice":               fill("", `,"holder":"did:example:b"`),
			"holder twice spelled apart": fill("", `,"\u0068older":"did:example:b"`),
			"a subject id twice":         fill(`,"id":"did:example:b"`, ""),
			"invalid UTF-8":              fill(",\"name\":\"\xff\"", ""),
		} {
			if err := parse(raw); !errors.Is(err, jose.ErrMalformed) {
				t.Errorf("%s, %s: err = %v, want jose.ErrMalformed", name, fault, err)
			}
		}
	}
	for _, input := range []string{``, `not JSON`, `[]`, `{} {}`} {
		if _, err := vp.ParseJSONPresentation([]byte(input)); !errors.Is(err, jose.ErrMalformed) || !strings.HasPrefix(err.Error(), "failed to unmarshal presentation: ") {
			t.Errorf("%s: err = %v, want jose.ErrMalformed", input, err)
		}
	}
	if _, err := vp.ParsePresentation(nil); !errors.Is(err, jose.ErrMalformed) {
		t.Errorf("ParsePresentation, empty input: err = %v, want jose.ErrMalformed", err)
	}
}

// json.RawMessage reaches the document as the caller wrote it, so a fault the
// parser refuses is refused when the presentation is built, in every format.
func TestBuild_RefusesWhatTheParserRefuses(t *testing.T) {
	resolver := vp.WithResolver(vmpkg.NewStaticResolver(vmpkg.NewDIDDocument("did:example:h", vmpkg.VerificationMethodEntry{
		ID: "did:example:h#key-1", Type: "Multikey", Controller: "did:example:h", PublicKeyMultibase: "zDnaee14rnVePYC2aVUHX6pFu9Mhr7viewwx1gPCnKkA3MXTZ",
	})))
	const v1, v2 = "https://www.w3.org/2018/credentials/v1", "https://www.w3.org/ns/credentials/v2"
	for name, b := range map[string]struct {
		context string
		build   func(vp.PresentationContents) error
	}{
		"JSON-LD":    {v2, func(c vp.PresentationContents) error { _, err := vp.NewJSONPresentation(c, resolver); return err }},
		"vp+jwt":     {v2, func(c vp.PresentationContents) error { _, err := vp.NewJOSEPresentation(c, resolver); return err }},
		"vp+cose":    {v2, func(c vp.PresentationContents) error { _, err := vp.NewCOSEPresentation(c, resolver); return err }},
		"VC 1.1 JWT": {v1, func(c vp.PresentationContents) error { _, err := vp.NewJWTPresentation(c, resolver); return err }},
	} {
		build := func(raw string) error {
			return b.build(vp.PresentationContents{
				Context:      []interface{}{b.context, map[string]interface{}{"@vocab": "https://example.org/terms#"}},
				Types:        []string{"VerifiablePresentation"},
				Holder:       "did:example:h",
				CustomFields: map[string]interface{}{"address": json.RawMessage(raw)},
			})
		}
		if err := build(`{"city":"A"}`); err != nil {
			t.Errorf("%s: a raw value without the fault: %v", name, err)
		}
		for fault, raw := range map[string]string{
			"a name twice":  `{"city":"A","city":"B"}`,
			"invalid UTF-8": "{\"city\":\"\xff\"}",
		} {
			if err := build(raw); !errors.Is(err, jose.ErrMalformed) {
				t.Errorf("%s, %s: err = %v, want jose.ErrMalformed", name, fault, err)
			}
		}
	}
}
