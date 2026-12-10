package jwtbind

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

func object(t *testing.T, raw string) map[string]interface{} {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	return m
}

// VC Data Model 1.1 §6.3.1, "JWT Decoding": the vc or vp claim, with each
// registered claim setting the member it stands for. Each expected document is
// written out from that section. A date set from a claim is shown as RFC 3339.
func TestDecode(t *testing.T) {
	cases := []struct {
		name              string
		container, claims string
		presentation      bool
		want              string // the document; empty: refused
		member, claim     string // what the refusal names
	}{
		{name: "every member from its claim",
			container: `{"credentialSubject":{"degree":"BSc"}}`,
			claims:    `{"iss":"did:example:i","jti":"urn:uuid:a","sub":"did:example:s","nbf":1767225600,"exp":1798761600}`,
			want: `{"issuer":"did:example:i","id":"urn:uuid:a","credentialSubject":{"id":"did:example:s","degree":"BSc"},
				"issuanceDate":"2026-01-01T00:00:00Z","expirationDate":"2027-01-01T00:00:00Z"}`},
		// JSON-LD 1.1 reads a null value as an absent one.
		{name: "a null member is an absent one",
			container: `{"issuer":null,"id":null,"credentialSubject":{"id":null,"degree":"BSc"},"issuanceDate":null,"expirationDate":null}`,
			claims:    `{"iss":"did:example:i","jti":"urn:uuid:a","sub":"did:example:s","nbf":1767225600,"exp":1798761600}`,
			want: `{"issuer":"did:example:i","id":"urn:uuid:a","credentialSubject":{"id":"did:example:s","degree":"BSc"},
				"issuanceDate":"2026-01-01T00:00:00Z","expirationDate":"2027-01-01T00:00:00Z"}`},
		{name: "a null credentialSubject", container: `{"credentialSubject":null}`, claims: `{"sub":"did:example:s"}`, want: `{"credentialSubject":{"id":"did:example:s"}}`},
		{name: "a null member with no claim stays", container: `{"id":null}`, claims: `{}`, want: `{"id":null}`},
		{name: "no claims", container: `{"issuer":"did:example:i"}`, claims: `{}`, want: `{"issuer":"did:example:i"}`},
		{name: "sub with no credentialSubject", container: `{}`, claims: `{"sub":"did:example:s"}`, want: `{"credentialSubject":{"id":"did:example:s"}}`},
		{name: "sub is the first of several subjects", container: `{"credentialSubject":[{"a":1},{"id":"did:example:2"}]}`,
			claims: `{"sub":"did:example:1"}`, want: `{"credentialSubject":[{"id":"did:example:1","a":1},{"id":"did:example:2"}]}`},
		{name: "a subject of another shape is left as it is", container: `{"credentialSubject":"x"}`, claims: `{"sub":"did:example:1"}`, want: `{"credentialSubject":"x"}`},
		{name: "an empty subject list is left as it is", container: `{"credentialSubject":[]}`, claims: `{"sub":"did:example:1"}`, want: `{"credentialSubject":[]}`},
		{name: "a claim that is no NumericDate is copied", container: `{}`, claims: `{"nbf":"soon"}`, want: `{"issuanceDate":"soon"}`},
		// 253402300800 is 10000-01-01T00:00:00Z, one second past the last
		// instant a four-digit year writes.
		{name: "exp past the year 9999", container: `{}`, claims: `{"exp":253402300800}`, want: `{"expirationDate":"10000-01-01T00:00:00Z"}`},
		// validFrom and validUntil are no members of 1.1.
		{name: "validFrom is not compared", container: `{"validFrom":"2020-01-01T00:00:00Z"}`, claims: `{"nbf":1767225600}`,
			want: `{"validFrom":"2020-01-01T00:00:00Z","issuanceDate":"2026-01-01T00:00:00Z"}`},

		{name: "both there and agreeing",
			container: `{"issuer":{"id":"did:example:i","name":"I"},"id":"urn:uuid:a","credentialSubject":{"id":"did:example:s"},"issuanceDate":"2026-01-01T07:00:00+07:00"}`,
			claims:    `{"iss":"did:example:i","jti":"urn:uuid:a","sub":"did:example:s","nbf":1767225600}`,
			want:      `{"issuer":{"id":"did:example:i","name":"I"},"id":"urn:uuid:a","credentialSubject":{"id":"did:example:s"},"issuanceDate":"2026-01-01T07:00:00+07:00"}`},
		{name: "a year the SDK does not read is left to the data model check",
			container: `{"expirationDate":"10000-01-01T00:00:00Z"}`, claims: `{"exp":253402300800}`, want: `{"expirationDate":"10000-01-01T00:00:00Z"}`},

		{name: "issuer differs", container: `{"issuer":"did:example:other"}`, claims: `{"iss":"did:example:i"}`, member: "issuer", claim: "iss"},
		{name: "id differs", container: `{"id":"not a uri"}`, claims: `{"jti":"urn:uuid:a"}`, member: "id", claim: "jti"},
		{name: "subject id differs", container: `{"credentialSubject":{"id":"garbage"}}`, claims: `{"sub":"did:example:s"}`, member: "credentialSubject.id", claim: "sub"},
		{name: "first subject id differs", container: `{"credentialSubject":[{"id":"did:example:1"},{"id":"did:example:2"}]}`, claims: `{"sub":"did:example:2"}`, member: "credentialSubject.id", claim: "sub"},
		{name: "issuanceDate differs", container: `{"issuanceDate":"2025-12-31T23:59:59Z"}`, claims: `{"nbf":1767225600}`, member: "issuanceDate", claim: "nbf"},
		{name: "issuanceDate that is no date", container: `{"issuanceDate":"garbage"}`, claims: `{"nbf":1767225600}`, member: "issuanceDate", claim: "nbf"},
		{name: "expirationDate differs", container: `{"expirationDate":"2000-01-01T00:00:00Z"}`, claims: `{"exp":1798761600}`, member: "expirationDate", claim: "exp"},

		{name: "a presentation", presentation: true, container: `{"type":"VerifiablePresentation"}`,
			claims: `{"iss":"did:example:h","jti":"urn:uuid:p","sub":"did:example:h","exp":1798761600}`,
			want:   `{"type":"VerifiablePresentation","holder":"did:example:h","id":"urn:uuid:p"}`},
		{name: "holder differs", presentation: true, container: `{"holder":"did:example:other"}`, claims: `{"iss":"did:example:h"}`, member: "holder", claim: "iss"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			container, claims := object(t, tc.container), object(t, tc.claims)
			got, err := Decode(container, claims, tc.presentation)
			if !reflect.DeepEqual(container, object(t, tc.container)) || !reflect.DeepEqual(claims, object(t, tc.claims)) {
				t.Errorf("the arguments changed: %v, %v", container, claims)
			}
			if tc.want == "" {
				if !errors.Is(err, vcdm.ErrNonConformingDocument) || !strings.HasPrefix(err.Error(), tc.member+" is ") || !strings.Contains(err.Error(), "the JWT's "+tc.claim+" claim") {
					t.Fatalf("err = %v, want ErrNonConformingDocument naming %s and %s", err, tc.member, tc.claim)
				}
				return
			}
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			for k, v := range got {
				if date, isTime := v.(time.Time); isTime {
					got[k] = date.Format(time.RFC3339)
				}
			}
			if want := object(t, tc.want); !reflect.DeepEqual(got, want) {
				t.Fatalf("got  %v\nwant %v", got, want)
			}
		})
	}
}

// A NumericDate has no last year, so a credential whose exp lies past 9999
// conforms, although no date string the SDK reads holds that year.
func TestDecode_ExpPastTheYear9999Conforms(t *testing.T) {
	doc, err := Decode(object(t, `{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiableCredential"],"credentialSubject":{"id":"did:example:s"}}`),
		object(t, `{"iss":"did:example:i","nbf":1767225600,"exp":253402300800}`), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := vcdm.CheckCredential(doc, vcdm.Options{}); err != nil {
		t.Fatalf("CheckCredential: %v", err)
	}
}
