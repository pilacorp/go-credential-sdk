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
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/didcore"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/issuerkey"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// The rules of a DID document and the key policy live in module didcore, which
// the root module reads too, so each has one copy. These names keep the
// meaning and the godoc they have there.
type (
	// DIDResolver performs DID resolution (DID Resolution §4) over a transport
	// of the caller's.
	DIDResolver = didcore.DIDResolver
	// Config configures New.
	Config = didcore.Config
	// KeyInfo is what an AcceptKeyFunc is told about a verification method.
	KeyInfo = didcore.KeyInfo
	// AcceptKeyFunc reports whether a verification method's key is accepted.
	AcceptKeyFunc = didcore.AcceptKeyFunc
)

// faults are the sentinels this module's contract names, so an error of
// didcore reads exactly as it did when this code lived here: a refused DID is
// issuerkey.ErrIssuerNotSupported, a missing, deactivated or malformed document
// issuerkey.ErrNoUsableKey.
var faults = didcore.Faults{
	Refused:  issuerkey.ErrIssuerNotSupported,
	Unusable: issuerkey.ErrNoUsableKey,
}

// DefaultAcceptKey accepts a key until its revoked or expires time. A wrapper,
// not a variable: a variable would let any package in the binary replace the
// key policy at run time.
func DefaultAcceptKey(k KeyInfo) bool { return didcore.DefaultAcceptKey(k) }

// AcceptRevokedKeys returns DefaultAcceptKey with an exception for the
// revocation reasons named.
func AcceptRevokedKeys(reasons ...string) (AcceptKeyFunc, error) {
	return didcore.AcceptRevokedKeys(reasons...)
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
		h, err := didcore.NewHTTPResolver(cfg.URL, cfg.HTTPClient)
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
func (r *Resolver) Keys(ctx context.Context, iss string) ([]didcore.PublicKey, error) {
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
		var re *didcore.ResolutionError
		if errors.As(err, &re) && re != nil {
			return nil, didcore.AnswerError(faults, re.Answer, re.Said)
		}
		return nil, err
	}
	doc, err := didcore.ParseResolution(faults, body, iss)
	if err != nil {
		return nil, err
	}
	keys, err := didcore.AssertionKeys(faults, doc, iss, r.now(), r.accept)
	if err != nil {
		return nil, err
	}
	return keys, nil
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
