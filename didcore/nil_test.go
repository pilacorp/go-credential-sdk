package didcore_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/didcore"
)

// What a nil receiver does, pinned: a nil document has no relationships and a
// nil resolver ignores Add; every call whose godoc says its value must not be
// nil panics, and encoding/json writes a nil pointer as null before it looks
// for MarshalJSON.

func TestNilDocumentHasNoRelationships(t *testing.T) {
	var doc *didcore.DIDDocument
	for _, name := range []string{"authentication", "assertionMethod"} {
		if got := doc.Relationship(name); got != nil {
			t.Errorf("nil document Relationship(%q) = %v, want nil", name, got)
		}
	}
}

func TestNilResolverIgnoresAdd(t *testing.T) {
	var resolver *didcore.StaticResolver
	resolver.Add(&didcore.DIDDocument{ID: "did:example:1"})
}

func TestNilCallsDocumentedToPanic(t *testing.T) {
	var (
		vm  *didcore.VerificationMethodEntry
		jwk *didcore.JWK
		doc *didcore.DIDDocument
	)
	mustPanic(t, "ExpiredAt on a nil method", func() { vm.ExpiredAt(time.Time{}) })
	mustPanic(t, "JWK.MarshalJSON on a nil pointer", func() { _, _ = jwk.MarshalJSON() })
	mustPanic(t, "DIDDocument.MarshalJSON on a nil pointer", func() { _, _ = doc.MarshalJSON() })
	mustPanic(t, "NewRSAVM with a nil key", func() { didcore.NewRSAVM("did:example:1", "key-1", nil) })
}

// encoding/json writes null for a nil pointer before it looks for MarshalJSON.
func TestJSONWritesNilPointerAsNull(t *testing.T) {
	for name, v := range map[string]any{"JWK": (*didcore.JWK)(nil), "DIDDocument": (*didcore.DIDDocument)(nil)} {
		got, err := json.Marshal(v)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if string(got) != "null" {
			t.Errorf("%s: json.Marshal = %s, want null", name, got)
		}
	}
}

func mustPanic(t *testing.T, name string, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Errorf("%s: did not panic", name)
		}
	}()
	f()
}
