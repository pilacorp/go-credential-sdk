package vc

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// listCredential returns a credential with subject among the claims, under
// terms for lists and @json.
func listCredential(t *testing.T, issuer, subject string) (*ECDSASDCredential, *JSONCredential, any) {
	t.Helper()
	raw := []byte(`{"@context":["https://www.w3.org/ns/credentials/v2",{
		"steps":{"@id":"https://issuer.example/v#steps","@container":"@list"},
		"part":"https://issuer.example/v#part",
		"raw":{"@id":"https://issuer.example/v#raw","@type":"@json"},
		"long":{"@id":"https://issuer.example/v#` + strings.Repeat("n", 900) + `","@container":"@list"}}],
		"type":["VerifiableCredential"],"issuer":"` + issuer + `",
		"credentialSubject":{"id":"did:example:s",` + subject + `}}`)
	sd, err := ParseECDSASDCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := ParseJSONCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return sd, plain, doc["@context"]
}

// A credential with an ordered list cannot be signed with ecdsa-sd-2023. The
// error names the member and a cryptosuite that signs the same credential.
func TestECDSASD_OrderedListIsRefusedByName(t *testing.T) {
	const issuer = "did:example:issuer-list"
	prov, opts := p256TestIssuer(t, issuer)
	for name, tc := range map[string]struct{ subject, member string }{
		"strings":               {`"steps":["a","b"]`, `"https://issuer.example/v#steps"`},
		"empty":                 {`"steps":[]`, `"https://issuer.example/v#steps"`},
		"nodes":                 {`"steps":[{"part":"x"},{"part":"y"}]`, `"https://issuer.example/v#steps"`},
		"nested":                {`"steps":[["a"],["b"]]`, `"https://issuer.example/v#steps"`},
		"in another node":       {`"part":{"steps":["a"]}`, `"https://issuer.example/v#steps"`},
		"written as @list":      {`"part":{"@list":["a"]}`, `"https://issuer.example/v#part"`},
		"beside @list in @json": {`"raw":{"@list":["a"]},"steps":["a"]`, `"https://issuer.example/v#steps"`},
		"after a plain value":   {`"part":["x",{"@list":["a"]}]`, `"https://issuer.example/v#part"`},
		"a long name":           {`"long":["a"]`, `"https://issuer.example/v#nnn`},
	} {
		t.Run(name, func(t *testing.T) {
			sd, plain, _ := listCredential(t, issuer, tc.subject)
			err := sd.AddProofByProvider(prov, []string{"issuer"}, opts...)
			if err == nil {
				t.Fatal("signed")
			}
			for _, want := range []string{tc.member, "@list", "the issuer can sign with ecdsa-rdfc-2019"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("err = %.400q, want it to name %s", err, want)
				}
			}
			if strings.Contains(err.Error(), strings.Repeat("n", 300)) {
				t.Error("the error repeats a long name whole")
			}
			if err := plain.AddProofByProvider(prov, opts...); err != nil {
				t.Errorf("ecdsa-rdfc-2019: %v", err)
			}
		})
	}
}

// The way the godoc of AddProofByProvider gives to keep an order: an array in an
// object, under a term of type @json with no @container, is signed, derived and
// verified as written.
func TestECDSASD_ArrayInAJSONObjectKeepsItsOrder(t *testing.T) {
	const issuer = "did:example:issuer-list"
	prov, opts := p256TestIssuer(t, issuer)
	for _, value := range []string{
		`{"items":["b","a"]}`, `{"items":["a"]}`, `{"items":[]}`, `{"items":[["a"],["b"]]}`, `{"items":[{"n":1}]}`,
	} {
		t.Run(value, func(t *testing.T) {
			sd, _, contexts := listCredential(t, issuer, `"raw":`+value)
			if err := sd.AddProofByProvider(prov, []string{"issuer"}, opts...); err != nil {
				t.Fatal(err)
			}
			derived, err := sd.Derive([]string{"credentialSubject.raw"})
			if err != nil {
				t.Fatal(err)
			}
			if err := derived.Verify(append(opts[:len(opts):len(opts)], WithKnownContexts(contexts))...); err != nil {
				t.Fatal(err)
			}
			var want any
			if err := json.Unmarshal([]byte(value), &want); err != nil {
				t.Fatal(err)
			}
			if got := derived.ExtractField("credentialSubject.raw"); !reflect.DeepEqual(got, want) {
				t.Errorf("raw = %v, want %v", got, want)
			}
		})
	}
}
