package didsource

import (
	"reflect"
	"testing"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

func TestSource(t *testing.T) {
	static := verificationmethod.NewStaticResolver()
	http := func(url string) verificationmethod.ResolverProvider { return verificationmethod.NewHTTPResolver(url) }
	type opt = func(*Source)
	url := func(u string) opt { return func(s *Source) { s.UseURL(u) } }
	resolver := func(r verificationmethod.ResolverProvider) opt { return func(s *Source) { s.UseResolver(r) } }
	fallback := func(s *Source) { s.UseFallback(http("https://carrier.example")) }

	for name, tc := range map[string]struct {
		opts []opt
		want verificationmethod.ResolverProvider
	}{
		"nothing":                          {nil, http("https://default.example")},
		"nil resolver":                     {[]opt{resolver(nil)}, http("https://default.example")},
		"URL then resolver":                {[]opt{url("https://a.example"), resolver(static)}, static},
		"resolver then URL":                {[]opt{resolver(static), url("https://a.example")}, http("https://a.example")},
		"URL then nil and empty":           {[]opt{url("https://a.example"), resolver(nil), url("")}, http("https://a.example")},
		"resolver then nil and empty":      {[]opt{resolver(static), resolver(nil), url("")}, static},
		"empty then URL":                   {[]opt{url(""), url("https://a.example")}, http("https://a.example")},
		"empty URL":                        {[]opt{url("")}, http("")},
		"empty URL then nil":               {[]opt{url(""), resolver(nil)}, http("")},
		"fallback":                         {[]opt{fallback}, http("https://carrier.example")},
		"fallback and nil":                 {[]opt{resolver(nil), fallback}, http("https://carrier.example")},
		"fallback does not replace a URL":  {[]opt{url("https://a.example"), fallback}, http("https://a.example")},
		"fallback does not hide empty URL": {[]opt{url(""), fallback}, http("")},
	} {
		var s Source
		for _, o := range tc.opts {
			o(&s)
		}
		if got := s.Resolver("https://default.example"); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
}
