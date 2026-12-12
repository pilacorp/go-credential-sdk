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
