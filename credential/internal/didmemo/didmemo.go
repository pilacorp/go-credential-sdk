// Package didmemo keeps what one verification has learned, so that it reads each DID document once. A resolver is
// usually a network call and a document can be far larger than a signature, while one verification may name the same
// DID many times: proofs signed by keys of one DID, or credentials from one issuer in a presentation.
package didmemo

import (
	"context"
	"sync"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/internal/docindex"
)

// Table holds the documents resolved during one verification, by DID, each with its index (docindex), and what a caller
// learned from them. Only successes are kept: a failure ends the verification it belongs to. Do not keep a Table
// across verifications, or a rotated or revoked key stays in use, and do not share one between two rules for a
// revoked key (WithAcceptKey): signerkey judges a key once.
type Table struct {
	mu   sync.Mutex
	docs map[string]*verificationmethod.DIDDocument
	kept map[any]any
}

// Kept returns what Keep was last given under name, or nil.
func (t *Table) Kept(name any) any {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.kept[name]
}

// Keep keeps value under name, whose type is one of the caller's own. A nil Table keeps nothing.
func (t *Table) Keep(name, value any) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.kept == nil {
		t.kept = map[any]any{}
	}
	t.kept[name] = value
}

// Of returns the Table r answers from, or nil when r is not a resolver Wrap or
// New returned.
func Of(r verificationmethod.ResolverProvider) *Table {
	if m, ok := r.(*resolver); ok {
		return m.table
	}
	return nil
}

// Wrap returns a resolver that answers from t, asking inner for a DID t does
// not hold yet. Wrap(nil) is nil, so "no resolver" stays visible to the caller.
func (t *Table) Wrap(inner verificationmethod.ResolverProvider) verificationmethod.ResolverProvider {
	if inner == nil {
		return nil
	}

	return &resolver{table: t, inner: inner}
}

// New wraps inner in a fresh Table, unless inner already answers from one: a
// proof set verified inside a presentation then shares the presentation's.
func New(inner verificationmethod.ResolverProvider) verificationmethod.ResolverProvider {
	if Of(inner) != nil {
		return inner
	}
	return (&Table{}).Wrap(inner)
}

type resolver struct {
	table *Table
	inner verificationmethod.ResolverProvider
}

func (r *resolver) ResolveDocument(ctx context.Context, did string) (*verificationmethod.DIDDocument, error) {
	t := r.table

	t.mu.Lock()
	defer t.mu.Unlock()

	if doc, ok := t.docs[did]; ok {
		return doc, nil
	}

	doc, err := r.inner.ResolveDocument(ctx, did)
	if err != nil {
		return nil, err
	}

	if t.docs == nil {
		t.docs = make(map[string]*verificationmethod.DIDDocument)
	}
	doc = docindex.Read(doc).(*verificationmethod.DIDDocument)
	t.docs[did] = doc
	return doc, nil
}

// CredentialOption is set by package vc to build a vc.CredentialOpt (returned
// as any: this package cannot name vc's types) that wraps, in t, whatever
// resolver the credential options end with — the caller's vc.WithResolver
// included. Package vp gives every credential of one presentation the same
// Table through it, without a public option. fallback is asked when the options
// give no resolver and no URL, not even an empty one: the default of the presentation, which the
// credential must not take for one the caller named.
var CredentialOption func(t *Table, fallback verificationmethod.ResolverProvider) any
