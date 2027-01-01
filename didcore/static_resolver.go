package didcore

import (
	"context"
	"fmt"
	"sync"

	"github.com/pilacorp/go-credential-sdk/didcore/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// StaticResolver is an in-memory ResolverProvider backed by a fixed set of DID
// documents. It does no I/O, so it is ideal for tests and offline use — for
// example to verify credentials signed with key types the production DID
// resolver does not yet publish (RSA, P-256). Safe for concurrent use: Add
// may run alongside ResolveDocument.
type StaticResolver struct {
	mu   sync.RWMutex
	docs map[string]*DIDDocument
}

// NewStaticResolver builds a StaticResolver from the given documents, keyed by
// each document's ID.
func NewStaticResolver(docs ...*DIDDocument) *StaticResolver {
	r := &StaticResolver{docs: make(map[string]*DIDDocument, len(docs))}
	for _, d := range docs {
		r.Add(d)
	}
	return r
}

// Add registers (or replaces) a DID document, keyed by its ID. A nil resolver
// and a document without an ID are ignored.
func (r *StaticResolver) Add(doc *DIDDocument) {
	if r == nil || doc == nil || doc.ID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.docs[doc.ID] = doc
}

// ResolveDocument returns the registered document for did, or an error
// wrapping ErrDIDNotFound if none: the set is fixed, so a DID missing from it
// does not exist for this resolver, as a 404 says for HTTPResolver.
func (r *StaticResolver) ResolveDocument(_ context.Context, did string) (*DIDDocument, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: the DID resolver is nil", jose.ErrInvalidArgument)
	}
	r.mu.RLock()
	doc, ok := r.docs[did]
	r.mu.RUnlock()
	if ok {
		return doc, nil
	}
	return nil, fmt.Errorf("static resolver: unknown did %q: %w", errtext.Clip(did), ErrDIDNotFound)
}
