package didmemo

import (
	"context"
	"errors"
	"testing"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

type counting struct {
	asked map[string]int
	fail  bool
}

func (c *counting) ResolveDocument(_ context.Context, did string) (*verificationmethod.DIDDocument, error) {
	c.asked[did]++
	if c.fail {
		return nil, errors.New("down")
	}
	return &verificationmethod.DIDDocument{ID: did}, nil
}

// One answer per DID, asked once; DIDs are compared exactly, as resolvers do.
func TestATableAsksOncePerDID(t *testing.T) {
	inner := &counting{asked: map[string]int{}}
	r := New(inner)

	for _, did := range []string{"did:x:a", "did:x:a", "did:x:A", "did:x:a"} {
		doc, err := r.ResolveDocument(context.Background(), did)
		if err != nil || doc.ID != did {
			t.Fatalf("%s: %v, %v", did, doc, err)
		}
	}
	if inner.asked["did:x:a"] != 1 || inner.asked["did:x:A"] != 1 {
		t.Fatalf("asked %v", inner.asked)
	}
}

// A failure is not kept: the next call asks again.
func TestATableDoesNotKeepAFailure(t *testing.T) {
	inner := &counting{asked: map[string]int{}, fail: true}
	r := New(inner)

	for range 2 {
		if _, err := r.ResolveDocument(context.Background(), "did:x:a"); err == nil {
			t.Fatal("no error")
		}
	}
	if inner.asked["did:x:a"] != 2 {
		t.Fatalf("asked %v", inner.asked)
	}
}

func TestWrappingNoResolverIsNoResolver(t *testing.T) {
	if New(nil) != nil {
		t.Fatal("New(nil) is not nil")
	}
}

// A proof set verified inside a presentation keeps the presentation's Table,
// so what one credential learns (documents, the key that verified a signature
// naming no kid) serves the next; a plain resolver gets a Table of its own.
func TestNewKeepsTheTableItIsGiven(t *testing.T) {
	inner := &counting{asked: map[string]int{}}
	shared := &Table{}
	shared.RememberKey("did:x:a", "assertionMethod", "#key-2")

	r := New(shared.Wrap(inner))
	if Of(r) != shared || Of(r).Key("did:x:a", "assertionMethod") != "#key-2" {
		t.Fatalf("New dropped the Table it was given")
	}
	if fresh := Of(New(inner)); fresh == nil || fresh == shared || fresh.Key("did:x:a", "assertionMethod") != "" {
		t.Fatalf("New(plain resolver) = %p, want a new empty Table", fresh)
	}
	if Of(inner) != nil || Of(nil) != nil {
		t.Fatalf("Of of a resolver that is not a Table's is not nil")
	}
}
