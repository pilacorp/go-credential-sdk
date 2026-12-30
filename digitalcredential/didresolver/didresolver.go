// Package didresolver resolves the keys of an issuer whose iss is a DID, by
// W3C DID Resolution v1.0 (Candidate Recommendation Draft, 28 November 2026).
// draft-ietf-oauth-sd-jwt-vc-19 §2.5 leaves key discovery beyond its own two
// mechanisms to "separate specifications or ecosystem regulations", and a
// Resolver is one such mechanism: an issuerkey.Resolver for the Verifier of
// package dc and for a statuslist.Checker. An https issuer, §4 of that draft,
// is read by package issuermeta; issuerkey.Multi joins the two.
//
// New takes the URL of a DID resolver, reached by the HTTP(S) binding of DID
// Resolution §9.1, or a DIDResolver for any other transport. Either way the
// document is read by the same rules: its id equal to the DID (DID Resolution
// §4), not deactivated (DID Resolution §4.3), and only the verification
// methods its assertionMethod lists (W3C Controlled Identifiers v1.0, CID,
// §2.3.2), each belonging to this document (CID §3.3) and accepted by
// DefaultAcceptKey or Config.AcceptKey. A document with a method whose members
// are not in the form CID §2.2 sets is not used at all (CID §1.3, §3.3).
//
// Every Keys makes one Resolve: nothing is cached, so a revocation is seen on
// the next call. A deployment that wants a cache puts it in a DIDResolver of
// its own or in Config.HTTPClient.
package didresolver

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/digitalcredential/issuerkey"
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
	// when the document could not be found out.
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
	// call is made (in keyAgreement and the capability relationships, a revoked one
	// has only its own id refused); a method whose time is the zero time is dropped without a
	// call. It is called again for each other entry of that id, under any
	// relationship, that is revoked by now, and for the one in verificationMethod that is
	// expired by now, unless equal; the key is kept when it accepts them all: a
	// revoked time ends the key in any entry, an expires in the entry read first, in
	// verificationMethod, which defines the key, and in each revoked entry. CID 1.0 does not
	// say which of two entries that disagree holds; this rule is the SDK's own.
	// It is trusted code, called from several goroutines at once.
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
type Resolver struct {
	did    DIDResolver
	now    func() time.Time
	accept AcceptKeyFunc
}

var _ issuerkey.Resolver = (*Resolver)(nil)

// New returns a Resolver for cfg. Neither or both of URL and Resolver, or a
// URL that is not https with a host and without userinfo, query or fragment,
// is jose.ErrInvalidArgument.
func New(cfg Config) (*Resolver, error) {
	if (cfg.URL == "") == (cfg.Resolver == nil) {
		return nil, fmt.Errorf("%w: didresolver: set exactly one of Config.URL and Config.Resolver", jose.ErrInvalidArgument)
	}
	did := cfg.Resolver
	if cfg.URL != "" {
		h, err := newHTTPResolver(cfg.URL, cfg.HTTPClient)
		if err != nil {
			return nil, err
		}
		did = h
	}
	accept := cfg.AcceptKey
	if accept == nil {
		accept = DefaultAcceptKey
	}
	return &Resolver{did: did, now: time.Now, accept: accept}, nil
}

// Keys returns the keys the DID document of iss lists under assertionMethod,
// each with the absolute URL of its verification method as KID. Its outcomes
// are those of issuerkey.Resolver:
//   - the keys, possibly none. A verification method is skipped when it does
//     not belong to this document, is not accepted by Config.AcceptKey
//     (DefaultAcceptKey: expired or revoked), or holds no single key this SDK
//     reads. The key is read from its material property, whatever the method's
//     type: publicKeyMultibase holding a P-256 Multikey, publicKeyJwk holding
//     a P-256 or secp256k1 public JWK whose use, alg and key_ops, if present,
//     allow verifying with it (jwk.ToVerificationKey), or publicKeyHex, read
//     only when the type is EcdsaSecp256k1VerificationKey2019, since hex names
//     no curve;
//   - an error wrapping issuerkey.ErrIssuerNotSupported: before any request,
//     iss is not a conformant DID (DID Core 1.0 §3.1); or the DID resolver
//     refuses the DID or its method: status 400 or 501, or an error type in
//     the result that §9.1 gives one of those (INVALID_DID, INVALID_DID_URL,
//     INVALID_OPTIONS, METHOD_NOT_SUPPORTED, FEATURE_NOT_SUPPORTED);
//   - an error wrapping issuerkey.ErrNoUsableKey: the DID does not exist or
//     is deactivated (status 404 or 410, NOT_FOUND in the result, or
//     deactivated in its metadata, DID Resolution §4.3, §4.4), or its resolution result or document is
//     not valid (ReadResolution, CheckDocument);
//   - any other error: the document could not be found out, wrapping the
//     cause; an error type in the result other than those above is one, such
//     as INTERNAL_ERROR. With Config.URL that is a StatusError,
//     ErrRedirectNotAllowed, ErrRedirectTargetNotAllowed, ErrTooManyRedirects,
//     ErrContentTypeNotAccepted, ErrBodyTooLarge, ErrAddressBlocked, or an
//     error of the client, such as context.Canceled.
//
// Error texts quote no iss and nothing of the document.
func (r *Resolver) Keys(ctx context.Context, iss string) ([]issuerkey.PublicKey, error) {
	if r == nil || r.did == nil {
		return nil, fmt.Errorf("%w: didresolver: Resolver not made by New", jose.ErrInvalidArgument)
	}
	if ctx == nil {
		return nil, fmt.Errorf("%w: didresolver: nil context", jose.ErrInvalidArgument)
	}
	if iss == "" {
		return nil, fmt.Errorf("%w: didresolver: credential has no iss", issuerkey.ErrIssuerNotSupported)
	}
	if !strings.HasPrefix(iss, "did:") {
		return nil, fmt.Errorf("%w: didresolver: iss is not a DID; use issuermeta for an https iss", issuerkey.ErrIssuerNotSupported)
	}
	if !conformantDID(iss) {
		return nil, fmt.Errorf("%w: didresolver: iss is not a valid DID", issuerkey.ErrIssuerNotSupported)
	}
	body, err := r.did.Resolve(ctx, iss)
	if err != nil {
		return nil, err
	}
	doc, err := parseResolution(body, iss)
	if err != nil {
		return nil, err
	}
	return assertionKeys(doc, iss, r.now(), r.accept)
}

// conformantDID reports whether s matches the did rule of DID Core 1.0 §3.1.
// The rule leaves no "/", "?" or "#", so a DID stays one path segment of a
// request URL, and it is why Keys checks before any request (DID Resolution §4.4 step 1).
func conformantDID(s string) bool {
	method, id, ok := strings.Cut(strings.TrimPrefix(s, "did:"), ":")
	if !ok || method == "" || id == "" || id[len(id)-1] == ':' {
		return false
	}
	for i := 0; i < len(method); i++ {
		if c := method[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case isAlnum(c), c == '.', c == '-', c == '_', c == ':':
		case c == '%' && i+2 < len(id) && isHex(id[i+1]) && isHex(id[i+2]):
			i += 2
		default:
			return false
		}
	}
	return true
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// fault is the error of a resolution result or document that must not be
// used; the arguments are text of this package, never the document's.
func fault(format string, a ...any) error {
	return fmt.Errorf("%w: didresolver: "+format, append([]any{issuerkey.ErrNoUsableKey}, a...)...)
}
