// Package didmemo resolves each DID once per verification. A resolver is
// usually a network call, and one verification may name the same DID many
// times: proofs signed by keys of one DID, or credentials from one issuer in
// a presentation.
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
}

// Wrap returns a resolver that answers from t, asking inner for a DID t does
// not hold yet. Wrap(nil) is nil, so "no resolver" stays visible to the caller.
func (t *Table) Wrap(inner verificationmethod.ResolverProvider) verificationmethod.ResolverProvider {
	if inner == nil {
		return nil
	}

	return &resolver{table: t, inner: inner}
}

// New wraps inner in a fresh Table.
func New(inner verificationmethod.ResolverProvider) verificationmethod.ResolverProvider {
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
// Table through it, without a public option.
var CredentialOption func(t *Table) any
