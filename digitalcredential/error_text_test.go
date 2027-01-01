package dc

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/sdjwt"
)

// Every call that takes a claim path, or meets one in a credential, names it in
// its error. Path and names can come from another party and the text goes to
// logs, so the text is one line of a bounded length.
func TestErrorTextsBoundThePath(t *testing.T) {
	// 64 elements, each at most 32 bytes that quoting writes as four, and room
	// for the sentence around them.
	const most = 64*(4*32+len(`"",...`)) + 512
	key := testKey(t)
	for input, name := range map[string]string{
		"long name":   strings.Repeat("n", 200_000),
		"line breaks": strings.Repeat("\n", 20_000),
		"no UTF-8":    strings.Repeat("\xff", 200_000),
	} {
		// The reader of claims refuses a name that is not UTF-8.
		claim := strings.ToValidUTF8(name, "é")
		claimed := testRequest(t)
		claimed.Claims[claim] = "v"
		cred, err := Issue(t.Context(), claimed, key)
		if err != nil {
			t.Fatal(err)
		}
		reveal := func(p ...any) func() error {
			return func() error {
				_, err := cred.Present(t.Context(), PresentRequest{Reveal: []sdjwt.Path{p}})
				return err
			}
		}
		disclose := func(p ...any) func() error {
			return func() error {
				req := testRequest(t)
				req.Disclose = []sdjwt.Path{p}
				return req.Validate()
			}
		}
		typed, _ := fig29(t)
		validateIssuance := func(p ...any) func() error {
			return func() error { return typed.TypeMetadata.ValidateIssuance(typed.Claims, []sdjwt.Path{p}) }
		}
		many := slices.Repeat([]any{name}, 1000)
		for call, run := range map[string]func() error{
			"Present, absent":                          reveal(name + "x"),
			"Present, many elements":                   reveal(many...),
			"Present, key into a string":               reveal(claim, "x"),
			"Present, null into a string":              reveal(claim, nil),
			"Present, index into a string":             reveal(claim, 0),
			"Validate, absent":                         disclose(name),
			"Validate, never concealed":                disclose("cnf", name),
			"Validate, never concealed, many elements": disclose(append([]any{"cnf"}, many...)...),
			"Validate, TypeMetadata": func() error {
				req, _ := fig29(t)
				req.Disclose = append(req.Disclose, sdjwt.Path{name})
				return req.Validate()
			},
			"ValidateIssuance, absent":        validateIssuance(name),
			"ValidateIssuance, many elements": validateIssuance(many...),
			"ValidateIssuance, no index":      validateIssuance("degrees", 0, 7, name),
			"ValidateIssuance, wrong type":    validateIssuance("name", 1.5, name),
		} {
			err := run()
			if !errors.Is(err, jose.ErrInvalidArgument) {
				t.Errorf("%s, %s: %.200v, want jose.ErrInvalidArgument", input, call, err)
				continue
			}
			if text := err.Error(); len(text) > most || strings.Contains(text, "\n") {
				t.Errorf("%s, %s: text of %d bytes: %.200q", input, call, len(text), text)
			}
		}
	}
}
