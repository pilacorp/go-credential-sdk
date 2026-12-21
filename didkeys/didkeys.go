// Package didkeys turns the root module's verificationmethod.ResolverProvider
// into the digitalcredential module's issuerkey.Resolver, so a service that
// already resolves DID documents, such as one with a gRPC resolver, gets the
// keys that verify digital credentials without writing an adapter.
//
// It holds no key rule of its own. The document the provider returns is
// handed to didresolver, which reads it as W3C DID Resolution and CID 1.0
// say: the document id must equal the DID, a deactivated DID has no key, and
// a key verifies when it is under assertionMethod, belongs to the document,
// holds material module jose can verify with, and is accepted by
// Config.AcceptKey (didresolver.DefaultAcceptKey by default). The rule has
// one copy, versioned with the digitalcredential module.
//
// The provider decodes the document as a verificationmethod.DIDDocument
// first, so didkeys reads what that type holds. A method embedded in
// assertionMethod or authentication is held and written back as an object,
// so didresolver reads it as written. A @context given as a single string or
// holding a map is not read, though DID Core allows it; through HTTPResolver
// it gives ErrNoUsableKey. didresolver reads it. Give didresolver.Config.URL
// or a didresolver.DIDResolver directly to read such a document.
package didkeys

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/issuerkey"
)

// KeyFilter reports whether a key didresolver returned is kept. It can only
// narrow the set.
type KeyFilter func(pub crypto.PublicKey) bool

// Config configures NewResolverWithConfig.
type Config struct {
	// Provider resolves DID documents. Required.
	Provider verificationmethod.ResolverProvider
	// AcceptKey decides which keys of the document verify tokens; nil uses
	// didresolver.DefaultAcceptKey. See didresolver.Config.AcceptKey.
	AcceptKey didresolver.AcceptKeyFunc
	// KeyFilter, when non-nil, drops the keys for which it returns false.
	KeyFilter KeyFilter
}

type resolver struct {
	keys      *didresolver.Resolver
	keyFilter KeyFilter
}

var _ issuerkey.Resolver = (*resolver)(nil)

// NewResolver returns an issuerkey.Resolver backed by provider, with
// didresolver.DefaultAcceptKey.
func NewResolver(provider verificationmethod.ResolverProvider) (issuerkey.Resolver, error) {
	return NewResolverWithConfig(Config{Provider: provider})
}

// NewResolverWithConfig returns an issuerkey.Resolver for cfg.
func NewResolverWithConfig(cfg Config) (issuerkey.Resolver, error) {
	if cfg.Provider == nil {
		return nil, errors.New("didkeys: provider is nil")
	}
	keys, err := didresolver.New(didresolver.Config{
		Resolver:  providerResolver{cfg.Provider},
		AcceptKey: cfg.AcceptKey,
	})
	if err != nil {
		return nil, err
	}
	return &resolver{keys: keys, keyFilter: cfg.KeyFilter}, nil
}

// Keys returns the keys of didresolver.Resolver.Keys, narrowed by
// Config.KeyFilter. Its outcomes are those of didresolver:
//   - an error wrapping issuerkey.ErrIssuerNotSupported for an iss that is
//     not a conformant DID, or that the provider says its resolver refuses
//     (verificationmethod.ErrDIDNotSupported);
//   - an error wrapping issuerkey.ErrNoUsableKey when the DID does not exist
//     or is deactivated (verificationmethod.ErrDIDNotFound from the provider,
//     or the document says so), or the document is not valid;
//   - any other error when the document could not be found out.
//
// A provider error wrapping a verificationmethod sentinel keeps that sentinel
// in the chain, without the provider's text, which can quote the document.
func (r *resolver) Keys(ctx context.Context, iss string) ([]issuerkey.PublicKey, error) {
	keys, err := r.keys.Keys(ctx, iss)
	if err != nil || r.keyFilter == nil {
		return keys, err
	}
	kept := keys[:0:0]
	for _, k := range keys {
		if r.keyFilter(k.Public) {
			kept = append(kept, k)
		}
	}
	return kept, nil
}

// providerResolver is a didresolver.DIDResolver over a ResolverProvider: it
// hands didresolver the document the provider decoded, as JSON.
type providerResolver struct {
	provider verificationmethod.ResolverProvider
}

func (p providerResolver) Resolve(ctx context.Context, did string) ([]byte, error) {
	doc, err := p.provider.ResolveDocument(ctx, did)
	switch {
	// Each wraps the provider's sentinel, not its error, whose text can quote
	// bytes of the document.
	case errors.Is(err, verificationmethod.ErrDIDNotFound):
		return nil, fmt.Errorf("%w: didkeys: %w", issuerkey.ErrNoUsableKey, verificationmethod.ErrDIDNotFound)
	case errors.Is(err, verificationmethod.ErrDIDNotSupported):
		return nil, fmt.Errorf("%w: didkeys: %w", issuerkey.ErrIssuerNotSupported, verificationmethod.ErrDIDNotSupported)
	case errors.Is(err, verificationmethod.ErrInvalidDocument):
		return nil, fmt.Errorf("%w: didkeys: %w", issuerkey.ErrNoUsableKey, verificationmethod.ErrInvalidDocument)
	case err != nil:
		return nil, fmt.Errorf("didkeys: resolve DID: %w", err)
	case doc == nil:
		return nil, fmt.Errorf("%w: didkeys: the provider returned no document", issuerkey.ErrNoUsableKey)
	}
	return marshalUnescaped(withArrays(doc))
}

// withArrays gives the lists didresolver reads as arrays an empty array in
// place of null, so a document with no methods reads as one with no keys,
// not as a malformed document.
func withArrays(doc *verificationmethod.DIDDocument) *verificationmethod.DIDDocument {
	out := *doc
	if out.VerificationMethod == nil {
		out.VerificationMethod = []verificationmethod.VerificationMethodEntry{}
	}
	if out.AssertionMethod == nil {
		out.AssertionMethod = []string{}
	}
	if out.Authentication == nil {
		out.Authentication = []string{}
	}
	return &out
}

// marshalUnescaped is json.Marshal without HTML escaping, which writes each
// <, > and & of the document as six bytes, so didresolver gets the document
// at the size the provider's JSON gives it.
func marshalUnescaped(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
