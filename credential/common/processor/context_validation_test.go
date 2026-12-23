package processor

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/pilacorp/go-credential-sdk/credential/internal/legacyctx"
)

func TestValidateContext(t *testing.T) {
	const (
		v2       = "https://www.w3.org/ns/credentials/v2"
		examples = "https://www.w3.org/ns/credentials/examples/v2"
		other    = "https://issuer.example/contexts/v1"
	)
	inline := map[string]interface{}{"award": "https://issuer.example/award"}
	for _, tc := range []struct {
		name     string
		ctx      interface{}
		approved []interface{}
		ok       bool
	}{
		{"bundled contexts", []interface{}{v2, examples}, nil, true},
		{"one bundled context as a string", v2, nil, true},
		{"an inline context", []interface{}{v2, inline}, nil, false},
		{"a URL the SDK does not bundle", []interface{}{v2, other}, nil, false},
		{"approved as it is", []interface{}{v2, inline}, []interface{}{[]interface{}{v2, inline}}, true},
		{"approved as []string", []interface{}{v2, other}, []interface{}{[]string{v2, other}}, true},
		{"approved among others", []interface{}{v2, other}, []interface{}{[]string{v2}, []string{v2, other}}, true},
		{"approved in another order", []interface{}{other, v2}, []interface{}{[]string{v2, other}}, false},
		{"an approved context with a term added", []interface{}{v2, map[string]interface{}{
			"award": "https://issuer.example/award", "level": "https://issuer.example/grade"}},
			[]interface{}{[]interface{}{v2, inline}}, false},
		{"an approved context with one more entry", []interface{}{v2, other, examples}, []interface{}{[]string{v2, other}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateContext(tc.ctx, tc.approved)
			if tc.ok && err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
			if !tc.ok && !errors.Is(err, ErrUnknownContext) {
				t.Fatalf("err = %v, want ErrUnknownContext", err)
			}
		})
	}
}

// The error names the first entry the SDK does not bundle, cut short so that a
// large inline context does not fill the log, with the characters a log viewer
// would act on escaped.
func TestValidateContext_ErrorNamesTheEntry(t *testing.T) {
	big := map[string]interface{}{"term": "\u202e" + strings.Repeat("é", 500)}
	err := ValidateContext([]interface{}{"https://www.w3.org/ns/credentials/v2", big}, nil)
	if !errors.Is(err, ErrUnknownContext) {
		t.Fatalf("err = %v", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "entry 1 (") || !strings.Contains(msg, "...)") || len(msg) > 1024 {
		t.Fatalf("error text: %s", msg)
	}
	if !utf8.ValidString(msg) || strings.ContainsRune(msg, '\u202e') {
		t.Fatalf("error text not escaped: %q", msg)
	}
}

func TestValidateContext_NoContext(t *testing.T) {
	for _, ctx := range []interface{}{nil, []interface{}{}} {
		if err := ValidateContext(ctx, nil); !errors.Is(err, ErrUnknownContext) {
			t.Fatalf("%v: err = %v, want ErrUnknownContext", ctx, err)
		}
	}
}

// The .jsonld spellings v1.15.1 bundled are bundled only once
// LegacyContextSpellings is on; no other limit field turns them on.
func TestValidateContext_LegacyContextSpellings(t *testing.T) {
	for _, url := range []string{
		"https://www.w3.org/ns/credentials/v2.jsonld",
		"https://www.w3.org/ns/credentials/examples/v2.jsonld",
	} {
		ctx := []interface{}{url}
		if err := ValidateContext(ctx, nil); !errors.Is(err, ErrUnknownContext) {
			t.Errorf("%s without limits: err = %v, want ErrUnknownContext", url, err)
		}
		if err := ValidateContext(ctx, nil, JSONLDLimits{MaxValues: 10, MaxScopedContextUses: 10}); !errors.Is(err, ErrUnknownContext) {
			t.Errorf("%s with limits but no spellings: err = %v, want ErrUnknownContext", url, err)
		}
		if err := ValidateContext(ctx, nil, JSONLDLimits{}.LegacyContextSpellings(legacyctx.New())); err != nil {
			t.Errorf("%s with the spellings: %v", url, err)
		}
	}
	// Only the two spellings; another .jsonld URL stays unknown.
	other := []interface{}{"https://www.w3.org/ns/credentials/undefined-terms/v2.jsonld"}
	if err := ValidateContext(other, nil, JSONLDLimits{}.LegacyContextSpellings(legacyctx.New())); !errors.Is(err, ErrUnknownContext) {
		t.Errorf("undefined-terms/v2.jsonld: err = %v, want ErrUnknownContext", err)
	}
}

// The loader serves the old spellings from the bundled copy only when the
// limits turn them on; otherwise it goes to the network.
func TestCanonicalizeDocument_LegacyContextSpellingsOffline(t *testing.T) {
	SetDocumentLoaderHTTPClient(&http.Client{Transport: refuseTransport{}})
	t.Cleanup(func() { SetDocumentLoaderHTTPClient(nil) })
	doc := func(ctx string) map[string]interface{} {
		return map[string]interface{}{
			"@context":          []interface{}{ctx},
			"type":              []interface{}{"VerifiableCredential"},
			"issuer":            "did:example:issuer",
			"credentialSubject": map[string]interface{}{"id": "did:example:subj"},
		}
	}
	want, err := CanonicalizeDocumentLossless(doc("https://www.w3.org/ns/credentials/v2"))
	if err != nil {
		t.Fatal(err)
	}
	spelled := doc("https://www.w3.org/ns/credentials/v2.jsonld")
	got, err := CanonicalizeDocumentLossless(spelled, JSONLDLimits{}.LegacyContextSpellings(legacyctx.New()))
	if err != nil {
		t.Fatalf("with the spellings: %v", err)
	}
	if string(got) != string(want) {
		t.Errorf("with the spellings: got %q, want the form of credentials/v2 %q", got, want)
	}
	if _, err := CanonicalizeDocumentLossless(spelled); err == nil {
		t.Error("without the spellings: canonicalized with no network, want the URL fetched and refused")
	}
}

type refuseTransport struct{}

func (refuseTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("network access is forbidden: %s", r.URL)
}

// A token not made by legacyctx.New, such as the zero one generic code can
// make without naming its type, turns nothing on.
func TestLegacyContextSpellings_ZeroTokenTurnsNothingOn(t *testing.T) {
	callZero := func(f func(legacyctx.Token) JSONLDLimits) JSONLDLimits {
		var zero legacyctx.Token
		return f(zero)
	}
	l := callZero(JSONLDLimits{}.LegacyContextSpellings)
	if err := ValidateContext([]interface{}{"https://www.w3.org/ns/credentials/v2.jsonld"}, nil, l); !errors.Is(err, ErrUnknownContext) {
		t.Fatalf("zero token: err = %v, want ErrUnknownContext", err)
	}
}

// An empty @context is ErrEmptyContext, still an ErrUnknownContext: no
// approved value turns it into a context.
func TestValidateContext_EmptyIsErrEmptyContext(t *testing.T) {
	for _, ctx := range []interface{}{nil, []interface{}{}} {
		err := ValidateContext(ctx, []interface{}{ctx})
		if !errors.Is(err, ErrEmptyContext) || !errors.Is(err, ErrUnknownContext) {
			t.Fatalf("%v: err = %v, want ErrEmptyContext wrapping ErrUnknownContext", ctx, err)
		}
		if err.Error() != "document names a context the verifier has not approved: the @context is empty or missing" {
			t.Fatalf("%v: error text: %s", ctx, err)
		}
	}
}

// A number, boolean or array is never a @context entry (JSON-LD 1.1 §9.16):
// unapproved, it is refused wherever it stands and the error names it;
// approved, it passes as before (inside a @json value it is data).
func TestValidateContext_InvalidEntry(t *testing.T) {
	const (
		v2    = "https://www.w3.org/ns/credentials/v2"
		other = "https://example.org/ctx"
	)
	inline := map[string]interface{}{"ex": "https://example.org/"}
	for _, tc := range []struct {
		name string
		ctx  []interface{}
		kind string
		at   int
	}{
		{"number after a bundled context", []interface{}{v2, 42.0}, "a number", 1},
		{"boolean after a bundled context", []interface{}{v2, true}, "a boolean", 1},
		{"array after a bundled context", []interface{}{v2, []interface{}{v2}}, "an array", 1},
		{"number after an unbundled URL", []interface{}{other, 42.0}, "a number", 1},
		{"boolean after an inline context", []interface{}{inline, true}, "a boolean", 1},
		{"number first", []interface{}{42.0, v2}, "a number", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, approved := range [][]interface{}{nil, {[]interface{}{v2}}} {
				err := ValidateContext(tc.ctx, approved)
				if !errors.Is(err, ErrInvalidContextEntry) || !errors.Is(err, ErrUnknownContext) || errors.Is(err, ErrEmptyContext) {
					t.Fatalf("approved %v: err = %v, want ErrInvalidContextEntry", approved != nil, err)
				}
				want := fmt.Sprintf("document names a context the verifier has not approved: the @context holds an entry that is not a context: @context entry %d is %s; an entry is a URL, an object or null", tc.at, tc.kind)
				if err.Error() != want {
					t.Fatalf("error text:\n got %s\nwant %s", err, want)
				}
			}
			if err := ValidateContext(tc.ctx, []interface{}{tc.ctx}); err != nil {
				t.Fatalf("approved: err = %v, want nil", err)
			}
		})
	}
}

// A null entry is a valid one: approved, it passes as today.
func TestValidateContext_NullEntryApprovedPasses(t *testing.T) {
	ctx := []interface{}{nil, "https://www.w3.org/ns/credentials/v2"}
	if err := ValidateContext(ctx, []interface{}{ctx}); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if err := ValidateContext(ctx, nil); errors.Is(err, ErrInvalidContextEntry) || !errors.Is(err, ErrUnknownContext) {
		t.Fatalf("err = %v, want ErrUnknownContext only", err)
	}
}

// A @context passed as []string, as a Go caller may build it, is compared
// as the JSON it encodes, as before; it is not taken for an array entry.
func TestValidateContext_StringSliceIsNotAnArrayEntry(t *testing.T) {
	ctx := []string{"https://www.w3.org/ns/credentials/v2", "https://example.org/ctx"}
	if err := ValidateContext(ctx, []interface{}{ctx}); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}

// The unknown-entry refusal names no section: the hint of each caller says
// what to do, and the godoc cites the standard.
func TestValidateContext_UnknownEntryTextHasNoSection(t *testing.T) {
	err := ValidateContext([]interface{}{"https://www.w3.org/ns/credentials/v2", "https://example.org/ctx"}, nil)
	if !errors.Is(err, ErrUnknownContext) || strings.Contains(err.Error(), "§") {
		t.Fatalf("err = %v", err)
	}
}

// A @context built in Go is judged as the JSON it encodes to: a []string of
// bundled URLs passes like the decoded list, and an empty one is
// ErrEmptyContext, approved or not.
func TestValidateContext_GoTypedContextIsReadAsJSON(t *testing.T) {
	v2 := "https://www.w3.org/ns/credentials/v2"
	if err := ValidateContext([]string{v2}, nil); err != nil {
		t.Fatalf("[]string{v2}: err = %v, want nil", err)
	}
	for _, approved := range [][]interface{}{nil, {[]interface{}{}}, {[]string{}}} {
		if err := ValidateContext([]string{}, approved); !errors.Is(err, ErrEmptyContext) {
			t.Fatalf("[]string{} approved %v: err = %v, want ErrEmptyContext", approved, err)
		}
	}
	typed := []interface{}{v2, map[string]interface{}{"ex": []string{"a", "b"}, "n": 3}}
	decoded := []interface{}{v2, map[string]interface{}{"ex": []interface{}{"a", "b"}, "n": float64(3)}}
	if err := ValidateContext(typed, []interface{}{decoded}); err != nil {
		t.Fatalf("typed inline context approved as decoded JSON: err = %v, want nil", err)
	}
}
