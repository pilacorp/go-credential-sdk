package didcore

import "context"

// ResolverProvider resolves a DID Document by DID.
//
// Implementations should only concern themselves with fetching/parsing a DID
// document. Higher-level operations (VM selection, key extraction, purpose
// checks) are provided as helper functions in this package.
//
// ctx is required so callers can propagate cancellation and deadlines to
// the underlying I/O (HTTP, gRPC, etc.). Implementations that do no I/O
// (e.g. an in-memory test resolver) may ignore it.
//
// An implementation reports a deactivated DID with an error that wraps
// ErrDIDNotFound, as HTTPResolver does, or with the document and deactivated
// true in its DIDDocumentMetadata, which RequireDocumentOf refuses the same way.
// One that does neither has the DID treated as active.
type ResolverProvider interface {
	ResolveDocument(ctx context.Context, did string) (*DIDDocument, error)
}
