// Checking the status of a Referenced Token against its Status List Token in
// JWT format: draft-ietf-oauth-status-list-21 §8 (§8.1 request, §8.2
// response, §8.3 validation) and §5.1.

package statuslist

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/pilacorp/go-credential-sdk/digitalcredential/internal/jsonint"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/internal/regclaims"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/internal/safehttp"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/internal/uri"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/issuerkey"
	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
	"github.com/pilacorp/go-credential-sdk/jose/jwt"
)

// Fixed limits of the Checker; every value is SDK policy. Draft 21 leaves
// freshness and caching to the Relying Party (§8.3 step 4b, §13.7), asks for
// bounds on ttl without a number (§11.5), and leaves restrictions on the uri
// to it (§6.2). The fetch limits follow draft-ietf-oauth-sd-jwt-vc-19 §3,
// whose scope does not cover status lists, as SDK policy.
const (
	mediaTypeJWT     = "application/" + typStatusList // §8.1, §8.2; RFC 7515 §4.1.9
	fetchTimeout     = 5 * time.Second                // as sd-jwt-vc-19 §3: time-bound
	maxRedirects     = 3                              // as sd-jwt-vc-19 §3; draft 21 §8.2, §11.4
	defaultClockSkew = time.Minute                    // RFC 7519 §4.1.4, §4.1.5: small leeway; Config.ClockSkew
	maxCacheLifetime = 24 * time.Hour                 // upper bound on ttl (§11.5)
	maxCacheBytes    = 32 << 20                       // estimated heap of the cached entries
	// maxTokenBytes caps the token read, in compact form (draft 21 sets no
	// limit, §13.4). With lst base64url-encoded inside the base64url
	// payload, it holds only about 576 KiB of list bytes that do not
	// compress.
	maxTokenBytes = 1 << 20
	// decodeSlots bounds concurrent Decode calls: an lst of a few KiB can
	// inflate to 16 MiB, and each Decode allocates several times that.
	decodeSlots = 4
)

// Ref is the status_list member of a Referenced Token's status claim (draft
// 21 §6.2).
type Ref struct {
	// URI is uri, the URI of the Status List Token, equal to its sub (§5.1);
	// it must be a URI conforming to RFC 3986 (§6.2), with a host when it
	// is http or https (RFC 9110 §4.2.1, §4.2.2).
	URI string
	// Index is idx, the entry of the Referenced Token; it must not be
	// negative.
	Index int
}

// Validate checks r against draft 21 §6.2, wrapping jose.ErrInvalidArgument:
// uri is a URI (RFC 3986), with a host when it is http or https (RFC 9110
// §4.2.1, §4.2.2), and idx is not negative. An issuer writing r into
// a Referenced Token checks it here; Checker.Status applies it too, and then
// its own https rule (see Config.InsecureHTTP).
func (r Ref) Validate() error {
	// §6.2: uri is a URI conforming to RFC 3986, as RFC 7519 §2 requires of
	// a StringOrURI holding ":".
	if err := uri.Check(r.URI); err != nil {
		return fmt.Errorf("%w: statuslist: Ref.URI %v", jose.ErrInvalidArgument, err)
	}
	// §6.2: idx is a non-negative integer.
	if r.Index < 0 {
		return fmt.Errorf("%w: statuslist: Ref.Index %d is negative", jose.ErrInvalidArgument, r.Index)
	}
	return nil
}

// Config configures a Checker. NewChecker copies it and never reads it
// again.
type Config struct {
	// Issuers returns the keys that verify a Status List Token, looked up by
	// the iss of the Referenced Token; required. It must be the resolver the
	// Referenced Token itself is verified with, or a wrapper returning a
	// subset of its keys, which the Checker cannot check: the SDK accepts a
	// list only under a key of the credential's issuer, the same-key or
	// same-resolution options of draft 21 §11.3. A Status Issuer that is
	// another party (§13.5) needs a StatusChecker of the caller's own.
	Issuers issuerkey.Resolver
	// HTTPClient fetches the Status List Tokens; nil uses the default client,
	// which refuses addresses that are not globally reachable. A deployment
	// behind an egress proxy, or with status lists on an internal host,
	// passes its own. It is trusted code: the URL rules and the limits of the
	// Checker still judge the URLs requested and the response returned, but
	// the address check exists only in the default transport, and the
	// 5-second timeout holds only if its transport honours the request
	// context. Its CheckRedirect runs before the Checker's redirect checks,
	// so it can refuse redirects the Checker would follow.
	HTTPClient *http.Client
	// InsecureHTTP makes the Checker fetch http status list uris and follow
	// redirects to http, as well as https; false, https only, which draft 21
	// §6.2 leaves to the Relying Party. Over http an on-path attacker can
	// serve an older signed list, so a revoked credential reads valid until
	// the earlier of that list's exp and, when MaxAge is set, its iat plus
	// MaxAge, each plus ClockSkew; without end when it has no exp and MaxAge
	// is zero. The attacker also sees which lists are fetched. Meant for
	// local development or a trusted network.
	InsecureHTTP bool
	// ClockSkew is the leeway on the Status List Token's exp and nbf (RFC
	// 7519 §4.1.4, §4.1.5) and on an iat later than now; zero is 1 minute,
	// negative makes NewChecker fail. Raise it to accept a Status Issuer
	// whose clock runs ahead; exp, nbf and the MaxAge check get the same
	// leeway, and RFC 7519 §4.1.4 calls a few minutes usual. It applies to
	// the Status List Token only: dc.WithClockSkew does not reach the
	// Checker, so set both to change the skew for both.
	ClockSkew time.Duration
	// MaxAge is how old a Status List Token may be, by its iat, for the
	// Checker to use it: the local freshness policy of draft 21 §8.3 step 4b.
	// A token issued more than MaxAge plus the clock skew ago makes Status
	// fail with ErrTooOld, and a cached list leaves the cache at that age.
	// Zero sets no limit; negative makes NewChecker fail. Draft 21 §5.1
	// makes exp RECOMMENDED, not required: with MaxAge zero a token without
	// exp is accepted at any age, so a server answering at the uri, or at a
	// redirect target, with an older token of that issuer for that uri makes
	// Status return the status that older token holds, or ErrIndexOutOfBounds
	// for an index past the end of that older list (§13.4 lets a list grow).
	MaxAge time.Duration
	// AllowedAlgs are the algorithms accepted for the Status List Token (RFC
	// 8725 §3.1); nil or empty means ES256 and ES256K, as jws.Verify. Another
	// entry makes NewChecker fail. It applies to the Status List Token only:
	// dc.WithAllowedAlgs does not reach the Checker, so set both to restrict
	// alg for both.
	AllowedAlgs []string
}

// Checker reads the status of Referenced Tokens from their Status List
// Tokens in JWT format. Construct it with NewChecker and share one instance:
// the decode bound, the cache and the default client's connections belong to
// the instance. It is safe for concurrent use.
//
// Its limits are fixed: the fetch of a token ends within 5 seconds, follows at
// most 3 redirects, to any origin, and reads at most 1 MiB; a list inflates
// to at most 16 MiB. It caches verified lists for the token's ttl, at most
// 24 hours and never past exp or the max age; a token without ttl is not
// cached. The cache counts
// 32 MiB, estimated from the lists and keys it holds, not total heap. When
// live entries fill it, a new list is not cached until one expires; no live
// entry is evicted. Any issuer the resolver accepts can fill it with lists of
// its own, one per uri, which costs other issuers a fetch on every call until
// entries expire, never a wrong status.
//
// Draft 21 §8.2: clients SHOULD follow redirects. A target must be an https URL
// with a host and no userinfo (http too with Config.InsecureHTTP), and its
// origin is not judged: the token must verify under a key of iss and its sub
// must equal ref.URI, so whichever server answers can return only a token
// that issuer signed for that uri, an older one included (see Config.MaxAge).
//
// At most 4 lists are decoded at once, in arrival order. Each cache miss holds
// up to about 1 MiB of token data until its decode runs, and the issuer's
// token sets how long each decode takes, so one issuer's lists can delay
// other issuers' cache misses; cache hits are not delayed. There is no
// single-flight: concurrent misses on one iss and uri each fetch the token and
// call the resolver. Bound waiting with ctx deadlines, and bound your own
// concurrency.
//
// The default client refuses addresses that are not globally reachable, but
// hosts reachable only inside the deployment's own network are known to no
// registry: the deployment's egress policy must block them
// (draft-ietf-oauth-sd-jwt-vc-19 §7.1).
type Checker struct {
	issuers      issuerkey.Resolver
	client       *http.Client
	insecureHTTP bool
	skew         time.Duration
	maxAge       time.Duration // 0: no limit
	algs         []string      // nil: ES256 and ES256K
	now          func() time.Time
	slots        chan struct{}

	mu    sync.Mutex
	cache map[cacheKey]cacheEntry
	used  int // bytes of the cached entries, as estimated by store
	// purgeAt is no later than the earliest expiry in cache, zero when
	// unknown: before it, a full cache holds no expired entry to drop.
	purgeAt time.Time
}

// supportedAlgs are the algs jws implements, the only ones AllowedAlgs may
// name.
var supportedAlgs = []string{"ES256", "ES256K"}

// NewChecker returns a Checker configured by cfg. A nil cfg.Issuers or a
// negative cfg.ClockSkew or cfg.MaxAge is jose.ErrInvalidArgument; an entry of
// cfg.AllowedAlgs other than ES256 and ES256K wraps both
// jose.ErrInvalidArgument and jose.ErrUnsupportedAlg.
func NewChecker(cfg Config) (*Checker, error) {
	if cfg.Issuers == nil {
		return nil, fmt.Errorf("%w: statuslist: Config.Issuers is required", jose.ErrInvalidArgument)
	}
	if cfg.ClockSkew < 0 {
		return nil, fmt.Errorf("%w: statuslist: Config.ClockSkew %v is negative", jose.ErrInvalidArgument, cfg.ClockSkew)
	}
	if cfg.MaxAge < 0 {
		return nil, fmt.Errorf("%w: statuslist: Config.MaxAge %v is negative", jose.ErrInvalidArgument, cfg.MaxAge)
	}
	for _, alg := range cfg.AllowedAlgs {
		if !slices.Contains(supportedAlgs, alg) {
			return nil, fmt.Errorf("%w: statuslist: Config.AllowedAlgs: %w: %q, this SDK verifies only ES256 and ES256K", jose.ErrInvalidArgument, jose.ErrUnsupportedAlg, alg)
		}
	}
	c := &Checker{
		issuers:      cfg.Issuers,
		client:       cfg.HTTPClient,
		insecureHTTP: cfg.InsecureHTTP,
		skew:         cfg.ClockSkew,
		maxAge:       cfg.MaxAge,
		algs:         slices.Clone(cfg.AllowedAlgs),
		now:          time.Now,
		slots:        make(chan struct{}, decodeSlots),
		cache:        map[cacheKey]cacheEntry{},
	}
	if c.skew == 0 {
		c.skew = defaultClockSkew
	}
	if c.client == nil {
		c.client = safehttp.NewClient()
	}
	return c, nil
}

// Status returns the status value of entry ref.Index in the Status List
// Token at ref.URI, which must be signed by a key of the issuer iss (see
// NewChecker). The value is returned raw, including application-specific ones (§7.1); what it
// means for the token is the caller's decision (§8.3 step 7). The caller
// validates the Referenced Token first (§8.3: its processing rules precede
// any status evaluation).
//
// A Checker not made by NewChecker, a nil ctx, a ref breaking the rules of
// Ref, or a key from the resolver the SDK does not verify with (also
// jose.ErrUnsupportedKey) or that is broken (also jws.ErrBadKey) are
// jose.ErrInvalidArgument. Any error means no statement about the
// status can be made (§8.3), and is never a status: a uri the Checker does
// not fetch (ErrURINotSupported), a failed fetch (StatusError and the other
// causes in errors.go), a token whose alg is not in Config.AllowedAlgs
// (jws.ErrAlgNotAllowed, before a key is asked for), a token that is malformed
// (jose.ErrMalformed, an iat absent, an aud or jti RFC 7519 does not allow, an
// iss equal to the iss argument that holds ":" and is not a URI, or a ttl that
// is not a positive number included), whose typ is
// not statuslist+jwt (ErrTokenType), not signed by a key of iss
// (issuerkey.Select), with a sub other than ref.URI (ErrSubjectMismatch), an
// iss claim other than iss (ErrIssuerMismatch), an iat in the future
// (ErrIssuedInFuture) or older than Config.MaxAge (ErrTooOld), or failing
// another check of §5.1 or §8.3, an lst Decode refuses, or an index outside
// the list, which wraps
// ErrIndexOutOfBounds: the Referenced Token MUST be rejected
// (draft-ietf-oauth-status-list-21 §8.3 step 6), and the caller made no
// mistake. That error comes only from the token fetched during the call:
// an issuer may grow a list (§13.4), so an index outside a cached list,
// one another call cached meanwhile included, is read from a fresh fetch,
// and a cache hit then costs a fetch. When that fetch fails, Status returns
// its error, not ErrIndexOutOfBounds. Errors of the resolver, jose/jws and
// jose/jwt are wrapped unchanged. No error text holds the userinfo, path or
// query of the uri or of a redirect target, which may carry a secret:
// safehttp writes its own text for its checks and passes every net/http error
// through an allowlist. A network error names the host, or ip:port, of the hop
// that failed, and through a proxy of a Config.HTTPClient can quote
// certificate names. errors.Is still reaches the cause, such as
// context.Canceled; the net/http cause, if printed, may hold the full URL
// (see safehttp.Get).
func (c *Checker) Status(ctx context.Context, ref Ref, iss string) (uint8, error) {
	if c == nil || c.issuers == nil {
		return 0, fmt.Errorf("%w: statuslist: Checker not made by NewChecker", jose.ErrInvalidArgument)
	}
	if ctx == nil {
		return 0, fmt.Errorf("%w: statuslist: nil context", jose.ErrInvalidArgument)
	}
	if err := ref.Validate(); err != nil {
		return 0, err
	}
	// The SDK's verifier default, which §6.2 leaves to the Relying Party.
	// Not jose.ErrInvalidArgument: the uri comes from the credential, and the
	// caller made no mistake. The uri stays out of the error: it may carry a
	// password in its userinfo (RFC 3986 §7.5) or a token in its query.
	// The rule of the fetch itself, applied before it in both modes.
	if u, err := url.Parse(ref.URI); err != nil || !(safehttp.Limits{AllowHTTP: c.insecureHTTP}).Allows(u) {
		if c.insecureHTTP {
			return 0, fmt.Errorf("%w: the Checker fetches only https or http URLs with a host and no userinfo", ErrURINotSupported)
		}
		return 0, fmt.Errorf("%w: the Checker fetches only https URLs with a host and no userinfo (Config.InsecureHTTP allows http)", ErrURINotSupported)
	}
	// Keyed by iss too: keyed by uri alone, a list verified with one issuer's
	// key would answer for another issuer's token pointing to the same uri.
	key := cacheKey{iss: iss, uri: ref.URI}
	l, _ := c.cached(key)
	fromCache := l != nil
	if l == nil {
		var err error
		if l, err = c.load(ctx, key, ref.Index); err != nil {
			return 0, err
		}
	}
	// §13.4 lets an issuer grow a list, so a cached copy may predate the
	// entry. The SDK reads an index outside it from a fresh fetch; §8.3 step
	// 4d and §13.7 would let it answer from the copy until ttl.
	if ref.Index >= l.entries() && fromCache {
		var err error
		if l, err = c.load(ctx, key, ref.Index); err != nil {
			return 0, err
		}
	}
	// Not jose.ErrInvalidArgument, which Get would wrap: the index comes from
	// the Referenced Token, not from a caller mistake.
	if n := l.entries(); ref.Index >= n {
		return 0, fmt.Errorf("%w: index %d is outside the list of %d entries", ErrIndexOutOfBounds, ref.Index, n)
	}
	return l.Get(ref.Index)
}

// load fetches, verifies and decodes the Status List Token of key and caches
// the list before any index is read. A list another call cached meanwhile is
// returned instead only when it holds entry idx and its token is not older
// than the one this call fetched; otherwise this call decodes its own token,
// so an index outside the list returned is outside the list this call
// fetched, and a newer list is never dropped for an older one.
func (c *Checker) load(ctx context.Context, key cacheKey, idx int) (*List, error) {
	fetched := c.now()
	// §8.1, §8.2; redirects bounded (§11.4) to maxRedirects. §8.2 puts the
	// content-type MUST on the Status Provider, and typ (§5.1; RFC 8725
	// §3.11) carries the type, so the Content-Type is not judged.
	body, _, err := safehttp.Get(ctx, c.client, key.uri, []string{mediaTypeJWT},
		safehttp.Limits{Timeout: fetchTimeout, MaxRedirects: maxRedirects, MaxBytes: maxTokenBytes, AllowHTTP: c.insecureHTTP, AnyContentType: true})
	if err != nil {
		return nil, fmt.Errorf("statuslist: %w", err)
	}
	// §8.2: the body is the token in JWS Compact Serialization, nothing more;
	// jws refuses whitespace around it (RFC 7515 §7.1).
	token := string(body)
	header, err := jws.UnverifiedHeader(token)
	if err != nil {
		return nil, fmt.Errorf("statuslist: token: %w", err)
	}
	// §5.1: typ MUST be statuslist+jwt (RFC 8725 §3.11). Refusing on the
	// unverified header accepts nothing and spares the resolver call.
	if !header.TypIs(typStatusList) {
		return nil, ErrTokenType
	}
	// RFC 8725 §3.1. jws.Verify checks it again; asked here too, a token it would
	// refuse costs no request for a key.
	if err := jws.CheckAlg(header, c.algs); err != nil {
		return nil, fmt.Errorf("statuslist: token: %w", err)
	}
	keys, err := c.issuers.Keys(ctx, key.iss)
	if err != nil {
		return nil, fmt.Errorf("statuslist: issuer keys: %w", err)
	}
	pub, err := issuerkey.Select(keys, header)
	if err != nil {
		return nil, fmt.Errorf("statuslist: %w", err)
	}
	// §5.1 rule 2 and §8.3 step 3a: the signature is checked before any
	// claim is read.
	_, payload, err := jws.Verify(token, pub, c.algs)
	if err != nil {
		// pub came from Config.Issuers, so a key jws cannot use is the
		// verifier's wiring, as on the credential path.
		if errors.Is(err, jose.ErrUnsupportedKey) || errors.Is(err, jws.ErrBadKey) {
			return nil, fmt.Errorf("%w: statuslist: Config.Issuers returned a key that cannot verify: %w", jose.ErrInvalidArgument, err)
		}
		return nil, fmt.Errorf("statuslist: token: %w", err)
	}
	claims, err := jose.DecodeJSONObject(payload)
	if err != nil {
		return nil, fmt.Errorf("statuslist: token claims: %w", err)
	}
	tc, err := checkClaims(claims, key.iss, key.uri, c.now(), c.skew)
	if err != nil {
		return nil, err
	}
	if err := c.checkAge(tc.iat, c.now()); err != nil {
		return nil, err
	}

	// Decode is the costly step; the slot bounds how many run at once. A
	// caller that fetched or waited may find the list cached by another
	// meanwhile, and uses it only if its token is not older than its own: the
	// cache keeps the newer iat (store), and so does this shortcut.
	select {
	case c.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("statuslist: %w", ctx.Err())
	}
	if l, iat := c.cached(key); l != nil && idx < l.entries() && !iat.Before(tc.iat) {
		<-c.slots
		return l, nil
	}
	l, err := c.decode(tc)
	if err != nil {
		return nil, err
	}
	// The wait for a slot may have taken the token past exp or the max age:
	// the same rules again, so an expired or stale list is never answered.
	now := c.now()
	if err := jwt.CheckExpNbf(claims, now, c.skew); err != nil {
		return nil, fmt.Errorf("statuslist: token: %w", err)
	}
	if err := c.checkAge(tc.iat, now); err != nil {
		return nil, err
	}

	// §8.3 step 4d and §13.7: cached for ttl from the fetch, at most 24
	// hours (§11.5), never past exp nor past the max age. No ttl, no cache:
	// stricter than §13.7, which allows caching until exp, because without
	// ttl the issuer states no refresh interval, and caching until exp or for
	// 24 hours would hide revocations that long; checking more often is
	// always allowed.
	if tc.ttl > 0 {
		expires := fetched.Add(tc.ttl)
		if tc.hasExp && tc.exp.Before(expires) {
			expires = tc.exp
		}
		if aged := tc.iat.Add(c.maxAge).Add(c.skew); c.maxAge > 0 && aged.Before(expires) {
			expires = aged
		}
		c.store(key, l, tc.iat, expires)
	}
	return l, nil
}

// decode decodes the list of tc in the slot load holds and frees that slot
// on every path: a slot lost to a panic would leave every later cache miss
// waiting until its ctx ends.
func (c *Checker) decode(tc listClaims) (*List, error) {
	defer func() { <-c.slots }()
	return Decode(tc.lst, tc.bits) // §8.3 step 5
}

// checkAge applies Config.MaxAge to a token issued at iat (§8.3 step 4b).
func (c *Checker) checkAge(iat, now time.Time) error {
	// Shifting now, not the claim, keeps a far-off date from overflowing.
	if c.maxAge > 0 && iat.Before(now.Add(-c.maxAge).Add(-c.skew)) {
		return fmt.Errorf("%w: iat %s, max age %v", ErrTooOld, iat.UTC(), c.maxAge)
	}
	return nil
}

// listClaims are the claims of a verified Status List Token the Checker uses.
type listClaims struct {
	lst    string
	bits   int
	iat    time.Time
	ttl    time.Duration // 0: not cached
	exp    time.Time
	hasExp bool
}

// checkClaims applies §5.1 and §8.3 step 4 to the claims of a verified token
// fetched from uri and verified with a key of iss.
func checkClaims(claims map[string]any, iss, uri string, now time.Time, skew time.Duration) (listClaims, error) {
	var tc listClaims
	// §5.1 and §8.3 step 4a: sub equals the uri of the Referenced Token,
	// compared without transformation (RFC 7519 §7.3).
	if sub, _ := claims["sub"].(string); sub != uri {
		return tc, ErrSubjectMismatch
	}
	// RFC 8725 §3.8: a present iss must own the key that verified the token.
	// The Checker verifies only with keys of iss (see NewChecker), so iss, a
	// string (RFC 7519 §4.1.1), must equal it unchanged (RFC 7519 §7.3).
	if v, ok := claims["iss"]; ok {
		if s, isString := v.(string); !isString || s != iss {
			return tc, ErrIssuerMismatch
		}
	}
	// RFC 7519 §2, §4.1.3, §4.1.7: aud and jti as defined there, and an iss that
	// holds ":" a URI, else refused before the time is judged, an SDK policy §5.1
	// rule 4 leaves to the Relying Party.
	if err := regclaims.Check(claims); err != nil {
		return tc, fmt.Errorf("%w: statuslist: token %v", jose.ErrMalformed, err)
	}
	// §5.1: iat is REQUIRED (§8.3 step 3b). One later than now + skew is
	// refused, an SDK policy §5.1 rule 4 leaves to the Relying Party:
	// Config.MaxAge counts age from iat and the cache keeps the list with the
	// later iat (cache.go), so a future iat would escape both.
	iat, ok, err := jwt.DateClaim(claims, "iat")
	if err != nil {
		return tc, fmt.Errorf("statuslist: token: %w", err)
	}
	if !ok {
		return tc, fmt.Errorf("%w: statuslist: token has no iat", jose.ErrMalformed)
	}
	if iat.After(now.Add(skew)) {
		return tc, ErrIssuedInFuture
	}
	tc.iat = iat
	// §5.1 rule 3 and §8.3 step 4c: exp, and nbf, per RFC 7519 §4.1.4, §4.1.5.
	if err := jwt.CheckExpNbf(claims, now, skew); err != nil {
		return tc, fmt.Errorf("statuslist: token: %w", err)
	}
	if tc.exp, tc.hasExp, err = jwt.DateClaim(claims, "exp"); err != nil {
		return tc, fmt.Errorf("statuslist: token: %w", err)
	}
	// RFC 7519 §4.1.3: a JWT with aud MUST be rejected by a principal that
	// does not identify itself with a value in it, and the Checker has no
	// identity to match, so any aud fails.
	if err := jwt.CheckAud(claims, ""); err != nil {
		return tc, fmt.Errorf("statuslist: token: %w", err)
	}
	// §5.1: ttl, when present, is a positive number of seconds, a fraction
	// allowed; values over 24 hours, the SDK's bound (§11.5 gives no
	// number), are cut there.
	if v, ok := claims["ttl"]; ok {
		n, _ := v.(json.Number) // any other type reads as "" and fails to parse
		f, err := strconv.ParseFloat(string(n), 64)
		if err != nil || !(f > 0) {
			return tc, fmt.Errorf("%w: statuslist: token ttl is not a positive number", jose.ErrMalformed)
		}
		tc.ttl = maxCacheLifetime
		if f < maxCacheLifetime.Seconds() {
			tc.ttl = time.Duration(f * float64(time.Second))
		}
	}
	// §5.1 and §4.2: status_list holds bits, a JSON integer read by its
	// value, so 1.0 is 1 (Decode checks it is 1, 2, 4 or 8), and lst, a
	// string.
	sl, ok := claims["status_list"].(map[string]any)
	if !ok {
		return tc, fmt.Errorf("%w: statuslist: token status_list is not an object", jose.ErrMalformed)
	}
	n, _ := sl["bits"].(json.Number)
	if tc.bits, err = jsonint.NonNegative(string(n)); err != nil {
		return tc, fmt.Errorf("%w: statuslist: token status_list bits is not 1, 2, 4 or 8", jose.ErrMalformed)
	}
	if tc.lst, ok = sl["lst"].(string); !ok {
		return tc, fmt.Errorf("%w: statuslist: token status_list lst is not a string", jose.ErrMalformed)
	}
	return tc, nil
}
