package didkeys_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/didkeys"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/issuerkey"
)

// The readers of this module read a DID document whatever its @context holds, as
// didresolver does: its TestDocumentContext has these forms too.
func TestDocumentContext_ReadAsDidresolverDoes(t *testing.T) {
	const did, kid = "did:example:ctx", "did:example:ctx#k1"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := verificationmethod.NewP256VM(did, "k1", &priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	built := verificationmethod.NewDIDDocument(did, vm)
	signing := vc.WithResolver(verificationmethod.NewStaticResolver(built))
	cred, err := vc.NewJSONCredential(vc.CredentialContents{
		Context: []any{"https://www.w3.org/ns/credentials/v2"}, ID: "urn:example:1", Issuer: did,
		Types: []string{"VerifiableCredential"}, Subject: []vc.Subject{{ID: "did:example:holder"}},
		ValidFrom: time.Now().Add(-time.Hour), ValidUntil: time.Now().Add(time.Hour),
	}, signing)
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(provider, signing, vc.WithVerificationMethodKey("k1")); err != nil {
		t.Fatal(err)
	}
	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	credential, err := json.Marshal(serialized)
	if err != nil {
		t.Fatal(err)
	}
	members, err := json.Marshal(built)
	if err != nil {
		t.Fatal(err)
	}
	// A document built with no Context is written with null.
	rest, ok := strings.CutPrefix(string(members), `{"@context":null,`)
	if !ok {
		t.Fatalf("document written %s", members)
	}

	for _, tc := range []struct {
		name, context string   // context is the member's JSON, "" for no member
		strings       []string // what DIDDocument.Context holds
	}{
		{"no member", ``, nil},
		{"null", `null`, nil},
		{"a string", `"https://www.w3.org/ns/did/v1"`, []string{"https://www.w3.org/ns/did/v1"}},
		{"an object", `{"@vocab":"https://example.com/#"}`, nil},
		{"a list holding an object", `["https://www.w3.org/ns/did/v1",{"@vocab":"https://example.com/#"},"https://www.w3.org/ns/cid/v1"]`,
			[]string{"https://www.w3.org/ns/did/v1", "https://www.w3.org/ns/cid/v1"}},
		{"null in a list", `["https://www.w3.org/ns/did/v1",null]`, []string{"https://www.w3.org/ns/did/v1"}},
		{"an empty list", `[]`, nil},
		{"the order published before", `["https://w3id.org/security/v1","https://www.w3.org/ns/did/v1"]`,
			[]string{"https://w3id.org/security/v1", "https://www.w3.org/ns/did/v1"}},
		{"a number", `7`, nil},
		{"a boolean", `true`, nil},
		{"a list holding a number", `["https://www.w3.org/ns/did/v1",7]`, []string{"https://www.w3.org/ns/did/v1"}},
		{"a list in a list", `[["https://www.w3.org/ns/did/v1"]]`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte("{" + rest)
			if tc.context != "" {
				body = []byte(`{"@context":` + tc.context + `,` + rest)
			}
			host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
			defer host.Close()
			resolver := verificationmethod.NewHTTPResolver(host.URL, verificationmethod.WithHTTPClient(host.Client()))
			oneKey := func(r issuerkey.Resolver, err error) error {
				if err != nil {
					return err
				}
				keys, err := r.Keys(t.Context(), did)
				if err == nil && (len(keys) != 1 || keys[0].KID != kid || !priv.PublicKey.Equal(keys[0].Public)) {
					err = fmt.Errorf("keys %v, want the one of the document", keys)
				}
				return err
			}
			for _, reader := range []struct {
				name string
				read func() error
			}{
				{"didkeys", func() error { return oneKey(didkeys.NewResolver(resolver)) }},
				{"HTTPResolver", func() error {
					doc, err := resolver.ResolveDocument(t.Context(), did)
					if err == nil && !slices.Equal(doc.Context, tc.strings) {
						err = fmt.Errorf("Context %q, want %q", doc.Context, tc.strings)
					}
					return err
				}},
				{"credential", func() error {
					_, err := vc.ParseCredential(credential, vc.WithResolver(resolver), vc.WithVerifyProof())
					return err
				}},
			} {
				if err := reader.read(); err != nil {
					t.Errorf("%s: %v", reader.name, err)
				}
			}
		})
	}
}

// What DIDDocument writes back for each @context it reads. A list of strings is
// written as it came, in its order, which the hash of a published document covers.
func TestDocumentContext_WrittenBack(t *testing.T) {
	for read, want := range map[string]string{
		`["https://w3id.org/security/v1","https://www.w3.org/ns/did/v1"]`: `["https://w3id.org/security/v1","https://www.w3.org/ns/did/v1"]`,
		`[]`:                             `[]`,
		`null`:                           `null`,
		`"https://www.w3.org/ns/did/v1"`: `["https://www.w3.org/ns/did/v1"]`,
		`{"a":"urn:a"}`:                  `null`,
		`["https://www.w3.org/ns/did/v1",{"a":"urn:a"}]`:   `["https://www.w3.org/ns/did/v1"]`,
		`["https://www.w3.org/ns/did/v1",null,"urn:next"]`: `["https://www.w3.org/ns/did/v1","urn:next"]`,
		`["https://www.w3.org/ns/did/v1",7]`:               `["https://www.w3.org/ns/did/v1"]`,
		`[["https://www.w3.org/ns/did/v1"]]`:               `[]`,
		`7`:                                                `null`,
	} {
		var doc verificationmethod.DIDDocument
		if err := json.Unmarshal([]byte(`{"@context":`+read+`,"id":"did:example:ctx"}`), &doc); err != nil {
			t.Errorf("%s: %v", read, err)
			continue
		}
		written, err := json.Marshal(doc)
		if err != nil {
			t.Errorf("%s: %v", read, err)
			continue
		}
		var members map[string]json.RawMessage
		if err := json.Unmarshal(written, &members); err != nil {
			t.Fatal(err)
		}
		if got := string(members["@context"]); got != want {
			t.Errorf("read %s, wrote %s, want %s", read, got, want)
		}
	}
}
