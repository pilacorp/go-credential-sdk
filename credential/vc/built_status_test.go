package vc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	credentialstatus "github.com/pilacorp/go-credential-sdk/credential/common/credential-status"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/jose"
)

const builderDID = "did:example:builder"

// builtCredential builds and signs a JSON credential whose DID document it
// adds to keys, and never parses it.
func builtCredential(t *testing.T, keys *verificationmethod.StaticResolver, contents CredentialContents) *JSONCredential {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys.Add(verificationmethod.NewDIDDocument(builderDID, mustP256VM(t, builderDID, "key-1", &priv.PublicKey)))
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	contents.Context = []interface{}{"https://www.w3.org/ns/credentials/v2"}
	contents.Types = []string{"VerifiableCredential"}
	contents.Issuer = builderDID
	contents.ValidFrom = time.Now().Add(-time.Hour)
	if contents.Subject == nil {
		contents.Subject = []Subject{{ID: "did:example:s"}}
	}
	c, err := NewJSONCredential(contents)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AddProofByProvider(prov, WithResolver(keys)); err != nil {
		t.Fatal(err)
	}
	return c
}

func statusAt(url string, indexes ...string) []Status {
	var out []Status
	for _, i := range indexes {
		out = append(out, Status{Type: "BitstringStatusListEntry", StatusPurpose: "revocation", StatusListIndex: i, StatusListCredential: url})
	}
	return out
}

// An issuer can check the status of the credential it has just built, as a
// verifier can once it is parsed.
func TestBuiltCredential_StatusCheck(t *testing.T) {
	url, resolver, _ := serveSignedStatusList(t, 9)
	keys := resolver.(*verificationmethod.StaticResolver)
	for _, tc := range []struct {
		name    string
		indexes []string
		want    error
	}{
		{"one entry, bit clear", []string{"3"}, nil},
		{"one entry, bit set", []string{"9"}, credentialstatus.ErrStatusSet},
		{"two entries, bits clear", []string{"3", "4"}, nil},
		{"two entries, second bit set", []string{"3", "9"}, credentialstatus.ErrStatusSet},
	} {
		c := builtCredential(t, keys, CredentialContents{CredentialStatus: statusAt(url, tc.indexes...)})
		err := c.Verify(WithResolver(keys), WithCheckRevocation(), WithStatusListIssuers(builderDID, entriesIssuer))
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

// A list that cannot be read is not a status: ErrStatusSet stays out.
func TestStatusCheck_ListWithANameUsedTwice(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"@context":["https://www.w3.org/ns/credentials/v2"],"issuer":"did:example:a","issuer":"did:example:b"}`))
	}))
	defer server.Close()
	credentialstatus.SetDefaultHTTPClient(server.Client())
	defer credentialstatus.SetDefaultHTTPClient(nil)

	keys := verificationmethod.NewStaticResolver()
	c := builtCredential(t, keys, CredentialContents{CredentialStatus: statusAt(server.URL, "3")})
	err := c.Verify(WithResolver(keys), WithCheckRevocation())
	if !errors.Is(err, credentialstatus.ErrStatusRetrieval) || !errors.Is(err, jose.ErrMalformed) || errors.Is(err, credentialstatus.ErrStatusSet) {
		t.Errorf("err = %v, want ErrStatusRetrieval and jose.ErrMalformed, not ErrStatusSet", err)
	}
}

// The members the SDK builds have the types they have after parsing, so
// ExtractField and every reader of the document sees the same value.
func TestBuiltCredential_MembersHaveParsedTypes(t *testing.T) {
	c, err := NewJSONCredential(CredentialContents{
		Context:          []interface{}{"https://www.w3.org/ns/credentials/v2"},
		Types:            []string{"VerifiableCredential"},
		Issuer:           builderDID,
		Subject:          []Subject{{ID: "did:example:s", CustomFields: map[string]interface{}{"name": "Alice"}}},
		CredentialStatus: statusAt("https://status.example/1", "3", "4"),
		Schemas:          []Schema{{ID: "https://schema.example/1", Type: "JsonSchema"}},
		TermsOfUse:       []TermsOfUse{{Type: "IssuerPolicy", ID: "https://policy.example/1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := c.ExtractField("credentialSubject.name"); got != "Alice" {
		t.Errorf("credentialSubject.name = %v, want Alice", got)
	}
	raw, err := c.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	for _, member := range []string{"credentialSubject", "credentialStatus", "credentialSchema", "termsOfUse"} {
		if got := c.ExtractField(member); !reflect.DeepEqual(got, parsed[member]) {
			t.Errorf("%s = %#v, parsed it is %#v", member, got, parsed[member])
		}
	}
}

// The JSON of a caller's custom field is the caller's: a nil map stays null,
// the value v1.15.1 signed for it, not an empty object.
func TestBuiltCredential_CustomFieldsKeepTheirJSON(t *testing.T) {
	keys := verificationmethod.NewStaticResolver()
	c := builtCredential(t, keys, CredentialContents{
		Subject: []Subject{{ID: "did:example:s", CustomFields: map[string]interface{}{"name": map[string]interface{}(nil)}}},
	})
	raw, err := c.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"credentialSubject":{"id":"did:example:s","name":null}`) {
		t.Errorf("contents = %s, want name null", raw)
	}
}
