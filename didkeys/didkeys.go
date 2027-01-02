// Package didkeys turns the root module's verificationmethod.ResolverProvider
// into the digitalcredential module's issuerkey.Resolver, so a service that
// already resolves DID documents, such as one with a gRPC resolver, gets the
// keys that verify digital credentials without writing an adapter.
//
// It holds no key rule of its own. The document the provider returns is
// handed to didresolver, which reads it as W3C DID Resolution and CID 1.0
// say: the document id must equal the DID, a deactivated DID has no key, and
// a key verifies when it is under assertionMethod, belongs to the document,
// holds material module jose can verify with and, in a publicKeyJwk, whose
// use, alg and key_ops, if present, allow it, and is accepted by
// Config.AcceptKey, by default until its revoked or expires time. The rule has
// one copy, versioned with the digitalcredential module, but for a key that
// another entry of its id ends, revoked or listed as expired: verificationmethod.DIDDocument.RequireUsableToVerify.
//
// The provider decodes the document as a verificationmethod.DIDDocument
// first, so didkeys reads what that type holds. A method embedded in
// assertionMethod or authentication is held and written back as an object,
// so didresolver reads it as written. Of @context only the strings are
// written back; no reader takes meaning from the rest.
package didkeys

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"strings"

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
	// AcceptKey decides which keys of the document verify tokens; nil accepts no
	// key at or after its revoked or expires time
	// (didresolver.DefaultAcceptKey). To accept some reasons, set it to what
	// didresolver.AcceptRevokedKeys returns. It is asked about each other entry of
	// the key's id that is revoked by now too, and about the one in
	// verificationMethod when that is expired by now, and must accept them all.
	AcceptKey didresolver.AcceptKeyFunc
	// KeyFilter, when non-nil, drops the keys for which it returns false.
	KeyFilter KeyFilter
}

type resolver struct{ cfg Config }

var _ issuerkey.Resolver = (*resolver)(nil)

// NewResolver returns an issuerkey.Resolver backed by provider, with the
// default of Config.AcceptKey.
func NewResolver(provider verificationmethod.ResolverProvider) (issuerkey.Resolver, error) {
	return NewResolverWithConfig(Config{Provider: provider})
}

// NewResolverWithConfig returns an issuerkey.Resolver for cfg.
func NewResolverWithConfig(cfg Config) (issuerkey.Resolver, error) {
	if cfg.Provider == nil {
		return nil, errors.New("didkeys: provider is nil")
	}
	return &resolver{cfg}, nil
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
	doc := &providerResolver{cfg: r.cfg}
	reader, err := didresolver.New(didresolver.Config{Resolver: doc, AcceptKey: func(k didresolver.KeyInfo) bool { return doc.accept(k) }})
	if err != nil {
		return nil, err
	}
	keys, err := reader.Keys(ctx, iss)
	if err != nil || r.cfg.KeyFilter == nil {
		return keys, err
	}
	kept := keys[:0:0]
	for _, k := range keys {
		if r.cfg.KeyFilter(k.Public) {
			kept = append(kept, k)
		}
	}
	return kept, nil
}

// providerResolver is a didresolver.DIDResolver over a ResolverProvider: it
// hands didresolver the document the provider decoded, as JSON, for one Keys call.
type providerResolver struct {
	cfg Config
	// accept, set by Resolve, asks the document, since the digitalcredential module
	// may be one that reads a single entry of an id.
	accept didresolver.AcceptKeyFunc
}

func (p *providerResolver) Resolve(ctx context.Context, did string) ([]byte, error) {
	doc, err := p.cfg.Provider.ResolveDocument(ctx, did)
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
	// A key "did#x" is judged by the entries of its own id, so a long verificationMethod is read once.
	listed := map[string][]verificationmethod.VerificationMethodEntry{}
	for _, vm := range doc.VerificationMethod {
		fragment := strings.TrimPrefix(vm.ID, doc.ID)
		listed[fragment] = append(listed[fragment], vm)
	}
	judged := map[string]bool{} // didresolver asks about the entry it reads first, then it can ask about others of the id
	p.accept = func(k didresolver.KeyInfo) bool {
		if _, done := judged[k.ID]; !done {
			one := *doc
			if fragment, ok := strings.CutPrefix(k.ID, doc.ID); ok && strings.HasPrefix(fragment, "#") {
				one.VerificationMethod = listed[fragment]
			}
			judged[k.ID] = one.RequireUsableToVerify("assertionMethod", k.ID, p.cfg.AcceptKey) == nil
		}
		return judged[k.ID]
	}
	return doc.MarshalJSON()
}
