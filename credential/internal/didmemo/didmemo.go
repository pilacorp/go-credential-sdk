// Package didmemo resolves each DID once per verification. A resolver is
// usually a network call, and one verification may name the same DID many
// times: proofs signed by keys of one DID, or credentials from one issuer in
// a presentation. It also keeps which key of a DID verified a signature that
// names none, so the next such signature of that DID tries it first.
package didmemo

import (
	"context"
	"sync"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

// Table holds the documents resolved during one verification, by DID. Only
// successes are kept: a failure ends the verification it belongs to. Do not
// keep a Table across verifications, or a rotated or revoked key stays in use.
type Table struct {
	mu   sync.Mutex
	docs map[string]*verificationmethod.DIDDocument
	// keys maps a DID and a proof purpose to the id of the method that last
	// verified a signature of that DID naming no key.
	keys map[[2]string]string
}

// Of returns the Table r answers from, or nil when r is not a resolver Wrap or
// New returned.
func Of(r verificationmethod.ResolverProvider) *Table {
	if m, ok := r.(*resolver); ok {
		return m.table
	}
	return nil
}

// Key returns the id of the method that last verified a signature of did under
// purpose that named no key, or "" when none has. A nil Table holds none.
func (t *Table) Key(did, purpose string) string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.keys[[2]string{did, purpose}]
}

// RememberKey records id as the method that verified a signature of did under
// purpose that named no key. A nil Table records nothing.
func (t *Table) RememberKey(did, purpose, id string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.keys == nil {
		t.keys = make(map[[2]string]string)
	}
	t.keys[[2]string{did, purpose}] = id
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
