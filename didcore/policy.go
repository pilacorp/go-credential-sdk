package didcore

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/pilacorp/go-credential-sdk/jose"
)

// DIDResolver performs DID resolution (DID Resolution §4) over a transport of
// the caller's. It may be called from several goroutines at once and should
// return when ctx is done.
type DIDResolver interface {
	// Resolve returns the JSON of the DID Resolution Result of did (DID Resolution §7), or
	// of its DID document alone. did is a conformant DID taken from a token
	// whose signature is not verified yet. Its errors are those of
	// issuerkey.Resolver: wrap ErrIssuerNotSupported for a DID this resolver
	// does not cover, ErrNoUsableKey for one that does not exist or is
	// deactivated, and return any other error, its cause wrapped with %w,
	// when the document could not be found out. Returning or wrapping a
	// *ResolutionError is mapped to those sentinels through AnswerError by
	// the caller that owns them, as digitalcredential's didresolver does.
	Resolve(ctx context.Context, did string) ([]byte, error)
}

// Config configures New. Exactly one of URL and Resolver is set.
type Config struct {
	// URL is the DID resolver HTTP(S) endpoint of §9.1, such as
	// https://resolver.example/1.0/identifiers: the DID is appended to it. It
	// is https with a host, and no userinfo, query or fragment.
	URL string
	// Resolver resolves DIDs over a transport of the caller's, such as gRPC
	// or a plain-http service inside the deployment. It is trusted code.
	Resolver DIDResolver
	// HTTPClient, used only with URL, sends the requests; nil uses a client
	// that refuses addresses that are not globally reachable, so a resolver
	// inside the deployment's own network needs a client of the deployment.
	HTTPClient *http.Client
	// AcceptKey decides which keys of the document verify tokens, over both the
	// revoked and the expires of each, in place of DefaultAcceptKey; nil uses
	// DefaultAcceptKey. AcceptRevokedKeys returns one that keeps keys retired for
	// a named reason. It is called once for each method of assertionMethod that
	// belongs to this document and holds a key this SDK reads. A document with a
	// method whose revoked or expires is not a dateTimeStamp has no key, so no
	// call is made; a method whose time is the zero time is dropped without a
	// call. It is trusted code, called from several goroutines at once.
	AcceptKey AcceptKeyFunc
}

// KeyInfo is what a DID document says about a verification method, as given
// to an AcceptKeyFunc.
type KeyInfo struct {
	// ID is the absolute URL of the verification method, the KID of its key.
	ID string
	// Revoked and Expires are the times the document gives, zero when it
	// gives none.
	Revoked, Expires time.Time
	// RevocationReason is the revocationReason the document gives, such as
	// "superseded" or "keyCompromise" (RFC 5280 §5.3.1), "" when it gives
	// none. W3C CID defines no such property.
	RevocationReason string
	// At is the time Keys judges the method by.
	At time.Time
}

// AcceptKeyFunc reports whether a key of a DID document may verify tokens.
type AcceptKeyFunc func(KeyInfo) bool

// reasonKeyCompromise is the revocationReason of a key that leaked or may have.
const reasonKeyCompromise = "keyCompromise"

// DefaultAcceptKey is the rule of W3C CID §2.2: a key verifies until its
// revoked or expires time, and nothing at or after it, whatever
// revocationReason the document gives. A key is judged by k.At alone. Keys does
// not see when a token was signed and compares no iat, which an issuer may
// conceal and the key's holder may write; without a reliable time of signing,
// CID §5.5.1 leaves only the present moment. So a token signed before its key
// was revoked fails too.
//
// A caller that still trusts keys retired for a stated reason, such as the
// "superseded" a didv2 rotation writes, sets Config.AcceptKey to what
// AcceptRevokedKeys returns.
func DefaultAcceptKey(k KeyInfo) bool {
	if !k.Expires.IsZero() && !k.At.Before(k.Expires) {
		return false
	}
	return k.Revoked.IsZero() || k.At.Before(k.Revoked)
}

// AcceptRevokedKeys returns DefaultAcceptKey with an exception, for
// Config.AcceptKey: a key revoked for one of reasons verifies until its
// expires, and for good when it has none. CID §2.2 expects no proof to verify
// from the revoked time on; §5.5, guidance and not normative, leaves accepting
// one to the verifier. Such a key also verifies what is signed after it was
// revoked: name only reasons that say the issuer retired the key and still
// holds it.
//
// Reasons are compared as written. A list that is empty, or that holds
// keyCompromise or the empty string, is refused with jose.ErrInvalidArgument:
// a key that leaked, or whose reason is not known, is never accepted.
func AcceptRevokedKeys(reasons ...string) (AcceptKeyFunc, error) {
	if len(reasons) == 0 {
		return nil, fmt.Errorf("%w: didresolver.AcceptRevokedKeys needs at least one reason; to accept no revoked key use DefaultAcceptKey", jose.ErrInvalidArgument)
	}
	for _, r := range reasons {
		if r == "" || r == reasonKeyCompromise {
			return nil, fmt.Errorf("%w: didresolver.AcceptRevokedKeys does not accept the reason %q: such a key may be in other hands", jose.ErrInvalidArgument, r)
		}
	}
	accepted := slices.Clone(reasons)
	return func(k KeyInfo) bool {
		if slices.Contains(accepted, k.RevocationReason) {
			k.Revoked = time.Time{}
		}
		return DefaultAcceptKey(k)
	}, nil
}

// Resolver returns the signing keys the DID document of an issuer lists.
// Construct it with New. It is safe for concurrent use.
