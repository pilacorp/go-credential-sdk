package verificationmethod

import (
	"context"
	"sync"
)

// Memoize returns a resolver that asks r once per DID and answers every later
// request for that DID from the first answer, error included. It is for one
// verification: a presentation of N credentials from one issuer resolved that
// issuer N times, a network request each with an HTTP resolver (review of
// go-credential-sdk#220, F2). Do not keep it across verifications, or a
// rotated or revoked key stays in use. Memoize(nil) is nil.
func Memoize(r ResolverProvider) ResolverProvider {
	if r == nil {
		return nil
	}

	return &memoResolver{next: r, answers: map[string]memoAnswer{}}
}

type memoAnswer struct {
	doc *DIDDocument
	err error
}

type memoResolver struct {
	next    ResolverProvider
	mu      sync.Mutex
	answers map[string]memoAnswer
}

func (m *memoResolver) ResolveDocument(ctx context.Context, did string) (*DIDDocument, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if a, ok := m.answers[did]; ok {
		return a.doc, a.err
	}

	doc, err := m.next.ResolveDocument(ctx, did)
	m.answers[did] = memoAnswer{doc: doc, err: err}

	return doc, err
}
