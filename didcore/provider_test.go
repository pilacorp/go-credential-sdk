package didcore

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// A method that is not conforming makes the document not decode (CID 1.0
// §1.3, §3.3): a revoked or expires value that is not an XML Schema
// dateTimeStamp (CID 1.0 §2.2), null included, or a controller that is not a
// string. A well-formed document decodes and keeps its times through a JSON
// round trip.
func TestVerificationMethodEntry_NonConformingMethodFailsTheDocument(t *testing.T) {
	for name, vm := range map[string]string{
		"date without time": `{"id":"did:example:abc#k1","controller":"did:example:abc","expires":"2027-01-01"}`,
		"zone past +14:00":  `{"id":"did:example:abc#k1","controller":"did:example:abc","expires":"2027-01-01T00:00:00+14:30"}`,
		"null revoked":      `{"id":"did:example:abc#k1","controller":"did:example:abc","revoked":null}`,
		"numeric revoked":   `{"id":"did:example:abc#k1","controller":"did:example:abc","revoked":12345}`,
		"array controller":  `{"id":"did:example:abc#k1","controller":["did:example:abc"]}`,
	} {
		var doc DIDDocument
		if err := json.Unmarshal([]byte(`{"id":"did:example:abc","verificationMethod":[`+vm+`]}`), &doc); err == nil {
			t.Fatalf("%s: the document decoded", name)
		}
	}
	var doc DIDDocument
	if err := json.Unmarshal([]byte(`{"id":"did:example:abc","verificationMethod":[
		{"id":"did:example:abc#k1","type":"Multikey","controller":"did:example:abc","expires":"2030-01-01T00:00:00+07:00","revoked":"2029-01-01T00:00:00.123Z"}]}`), &doc); err != nil {
		t.Fatalf("well-formed: %v", err)
	}
	b, _ := json.Marshal(doc)
	var again DIDDocument
	if err := json.Unmarshal(b, &again); err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if !again.VerificationMethod[0].Expires.Equal(*doc.VerificationMethod[0].Expires) || !again.VerificationMethod[0].Revoked.Equal(*doc.VerificationMethod[0].Revoked) {
		t.Fatal("the times changed through a round trip")
	}
}

// A JWK read and written back keeps its other members, which jose reads, and
// the mark of any private member (CID 1.0 §2.2.3), never its value.
func TestJWK_RoundTripKeepsMembersAndThePrivateMark(t *testing.T) {
	for name, tc := range map[string]struct {
		members     string
		wantPrivate bool
	}{
		"alg, key_ops and use": {`"alg":"ES256K","key_ops":["verify"],"use":"enc"`, false},
		"d":                    {`"d":"c2VjcmV0"`, true},
		"RSA p":                {`"p":"c2VjcmV0"`, true},
		"oct k":                {`"k":"c2VjcmV0"`, true},
		"null d":               {`"d":null`, true},
		"upper-case D":         {`"D":"AA"`, false},
	} {
		t.Run(name, func(t *testing.T) {
			var vm VerificationMethodEntry
			in := `{"id":"did:example:abc#k1","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"AA","y":"AA",` + tc.members + `}}`
			if err := json.Unmarshal([]byte(in), &vm); err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(vm)
			if err != nil {
				t.Fatal(err)
			}
			var again VerificationMethodEntry
			if err := json.Unmarshal(b, &again); err != nil {
				t.Fatal(err)
			}
			if (tc.wantPrivate && strings.Contains(string(b), "c2VjcmV0")) || again.PublicKeyJwk.hasPrivate != tc.wantPrivate {
				t.Fatalf("written %s; private mark = %v, want %v", b, again.PublicKeyJwk.hasPrivate, tc.wantPrivate)
			}
			if !tc.wantPrivate && !strings.Contains(string(b), tc.members) {
				t.Fatalf("written %s; want the members %s kept", b, tc.members)
			}
		})
	}
}

// jsonNames lists the members of an embedded struct, or pointer to one, as
// encoding/json reads them.
func TestJSONNames_Embedded(t *testing.T) {
	type inner struct {
		A string `json:"a"`
	}
	type outer struct {
		*inner
		B string `json:"b"`
	}
	if got := jsonNames(reflect.TypeOf(outer{})); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("names = %v, want [a b]", got)
	}
}

// CID 1.0 §2.2: no proof verifies "at or after the time of expiration".
func TestExpiredAt_Boundary(t *testing.T) {
	exp := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	vm := VerificationMethodEntry{Expires: &exp}
	if vm.ExpiredAt(exp.Add(-time.Nanosecond)) || !vm.ExpiredAt(exp) {
		t.Fatal("a method is expired at exactly its expires instant and not before")
	}
}
