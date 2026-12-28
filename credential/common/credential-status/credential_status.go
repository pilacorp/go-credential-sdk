package credentialstatus

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/compactform"
	"github.com/pilacorp/go-credential-sdk/credential/internal/contextgate"
	"github.com/pilacorp/go-credential-sdk/credential/internal/ctxhint"
	"github.com/pilacorp/go-credential-sdk/credential/internal/diproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
	"github.com/pilacorp/go-credential-sdk/credential/internal/proofset"
	"github.com/pilacorp/go-credential-sdk/credential/internal/relatedresource"
	"github.com/pilacorp/go-credential-sdk/credential/internal/safehttp"
	"github.com/pilacorp/go-credential-sdk/credential/internal/signerkey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/jose"
)

const (
	// maxResponseBodySize is the maximum HTTP response body size when fetching
	// a status list credential (16 MiB). This limits the compressed payload
	// before any decompression.
	maxResponseBodySize int64 = 16 << 20

	// maxDecompressedSize is the upper bound on a decompressed bitstring
	// (16 MiB). This guards against decompression bombs while staying well
	// above the W3C 16 KB minimum.
	maxDecompressedSize int64 = 16 << 20
)

// defaultHTTPClient refuses connections to non-public addresses (loopback,
// RFC 1918, link-local, etc.).
// Tests that need to reach httptest servers on 127.0.0.1 must pass
// WithHTTPClient to supply a client without the restriction.
var defaultHTTPClient atomic.Pointer[http.Client]

func init() { defaultHTTPClient.Store(newDefaultHTTPClient()) }

// newDefaultHTTPClient bounds the whole request, body read included, at 10
// seconds: the public-only transport bounds only the dial and the handshake.
func newDefaultHTTPClient() *http.Client {
	c := safehttp.NewPublicOnlyClient()
	c.Timeout = 10 * time.Second
	return c
}

type Client struct {
	client *http.Client
	// verify is nil until an option for VerifyStatusList is applied. It is a
	// pointer because a struct that holds funcs and slices cannot be compared
	// with ==, as a released Client can; clients with such options are equal
	// only when one is a copy of the other. An option replaces the pointer and
	// does not write through it, so one applied to a copy of a Client does not
	// reach the original.
	verify *verifySettings
	// err is a nil option NewClient was given; every method returns it.
	err error
}

// verifySettings is what the options for VerifyStatusList set.
type verifySettings struct {
	resolver         verificationmethod.ResolverProvider
	acceptLegacyList bool
	maxProofs        int
	acceptKey        didresolver.AcceptKeyFunc
	audience         string
	// acceptedLists is what WithAcceptedListIssuers named, last call first.
	acceptedLists *acceptedLists
	knownContexts []interface{}
	contextLoader processor.ContextLoaderFunc
	jsonldLimits  processor.JSONLDLimits
	bodyCheck     func(url string, body []byte) error
}

// acceptedLists is one call of WithAcceptedListIssuers and those before it. A
// node is not written after it is made, so clients share it, and a call costs
// the same however many came before: vc Verify makes one per credential issuer
// it was given, each time.
type acceptedLists struct {
	credentialIssuer string
	listIssuers      []string
	previous         *acceptedLists
}

// names reports whether a call named listIssuer for credentialIssuer. Neither
// is empty.
func (a *acceptedLists) names(credentialIssuer, listIssuer string) bool {
	for ; a != nil; a = a.previous {
		if a.credentialIssuer == credentialIssuer && slices.Contains(a.listIssuers, listIssuer) {
			return true
		}
	}
	return false
}

// settings returns a copy of what the options set: the zero value without any.
func (c *Client) settings() verifySettings {
	if c.verify == nil {
		return verifySettings{}
	}
	return *c.verify
}

// verifyOption returns the option that applies change to the settings.
func verifyOption(change func(*verifySettings)) Option {
	return func(c *Client) {
		s := c.settings()
		change(&s)
		c.verify = &s
	}
}

type Option func(*Client)

// WithHTTPClient sets the HTTP client lists are fetched with. Set its Timeout:
// a server that never answers holds a client without one. nil keeps the default.
func WithHTTPClient(client *http.Client) Option {
	return func(c *Client) {
		if client == nil {
			return
		}

		c.client = client
	}
}

// WithResolver sets the DID resolver used to verify the status list
// credential's proof. A non-nil resolver is required for
// VerifyAndCheckStatus; passing nil (or omitting the option) causes
// VerifyAndCheckStatus to return an error. The deprecated
// FetchAndCheckRevocation path does not require a resolver.
func WithResolver(resolver verificationmethod.ResolverProvider) Option {
	return verifyOption(func(s *verifySettings) { s.resolver = resolver })
}

// SetDefaultHTTPClient replaces the package-level HTTP client used by
// NewClient when no WithHTTPClient option is passed. It exists so that tests
// running httptest servers on 127.0.0.1 can bypass the SSRF-safe dialer,
// as a deployment behind an egress proxy does.
// Passing nil restores the SSRF-safe default.
func SetDefaultHTTPClient(c *http.Client) {
	if c == nil {
		c = newDefaultHTTPClient()
	}
	defaultHTTPClient.Store(c)
}

// WithLegacyStatusList lets VerifyStatusList and VerifyAndCheckStatus read
// lists in the older form, as vc.WithLegacyStatusList says: no multibase prefix,
// least significant bit first.
func WithLegacyStatusList() Option {
	return verifyOption(func(s *verifySettings) { s.acceptLegacyList = true })
}

// WithKnownContexts approves @context values beyond the contexts the SDK
// bundles for a status list whose proof is over its RDF, as
// vc.WithKnownContexts does for a credential (VC Data Integrity 1.0 §4.6);
// vc Verify passes its own approved values here. Without it a list must
// name, anywhere in it, only contexts that are bundled or that the loader of
// WithContextLoader answers; any other is refused before the issuer's DID is
// resolved. Repeated calls add values.
func WithKnownContexts(contexts ...interface{}) Option {
	return verifyOption(func(s *verifySettings) { s.knownContexts = slices.Concat(s.knownContexts, contexts) })
}

// WithContextLoader gives the client the @context documents of a status list
// that the SDK does not bundle, and approves them, as vc.WithContextLoader does
// for a credential, whose godoc says what a loader must hold to. vc Verify
// passes the credential's loader here.
func WithContextLoader(load processor.ContextLoaderFunc) Option {
	return verifyOption(func(s *verifySettings) { s.contextLoader = load })
}

// WithBodyCheck makes VerifyStatusList and VerifyAndCheckStatus call check with
// the response body of each status list they fetch, before it is parsed, and
// refuse the list when it returns an error. vc Verify holds the body to the
// digest a credential's relatedResource states for the list's URL there (VC
// Data Model 2.0 §5.3). Nil, the default, checks nothing.
func WithBodyCheck(check func(url string, body []byte) error) Option {
	return verifyOption(func(s *verifySettings) { s.bodyCheck = check })
}

// WithMaxProofs makes VerifyStatusList refuse a status list credential that
// carries more than n proofs, with an error wrapping jsonmap.ErrTooManyProofs,
// before any DID is resolved. n <= 0 leaves the proof set unbounded, which is
// the default.
func WithMaxProofs(n int) Option {
	return verifyOption(func(s *verifySettings) { s.maxProofs = n })
}

// WithAcceptKey sets the rule for the revoked and the expires of the key that
// signed a status list, as vc.WithAcceptKey does for a credential; vc Verify
// passes its own rule here. nil is the default: neither.
func WithAcceptKey(accept didresolver.AcceptKeyFunc) Option {
	return verifyOption(func(s *verifySettings) { s.acceptKey = accept })
}

// WithJSONLDLimits bounds the JSON-LD work a fetched status list can cause, as
// vc.WithJSONLDLimits does for a credential; vc Verify passes its own limits
// here. The number of values and the length of their paths are checked before
// any context is loaded or DID resolved. A list over a limit is refused with an
// error wrapping ErrStatusVerification and processor.ErrTooManyValues,
// processor.ErrPathsTooLong or processor.ErrTooManyScopedContextUses. No limit
// is set by default.
func WithJSONLDLimits(limits processor.JSONLDLimits) Option {
	return verifyOption(func(s *verifySettings) { s.jsonldLimits = limits })
}

// WithExpectedAudience names this verifier to VerifyStatusList. A status list
// whose JwtProof2020 JWT carries aud is accepted only when that aud lists
// audience (RFC 7519 §4.1.3); without this option no aud can name the reader,
// so any aud is refused. A list without aud is not affected.
func WithExpectedAudience(audience string) Option {
	return verifyOption(func(s *verifySettings) { s.audience = audience })
}

// WithAcceptedListIssuers makes VerifyStatusList accept, for credentials
// issued by credentialIssuer, a status list issued by one of listIssuers as
// well as one issued by credentialIssuer itself. Bitstring Status List v1.0
// §2.2 lets the two issuers differ ("MAY be different") and leaves which list
// issuers to trust to the verifier. The trust is per credential issuer, so a
// list authority named for one issuer vouches for no other issuer's
// credentials. With no option only the credential's issuer is trusted. An
// empty credentialIssuer or list issuer is ignored.
func WithAcceptedListIssuers(credentialIssuer string, listIssuers ...string) Option {
	// Cloned: the caller may write to the slice it passed.
	listIssuers = slices.Clone(listIssuers)
	return verifyOption(func(s *verifySettings) {
		s.acceptedLists = &acceptedLists{credentialIssuer, listIssuers, s.acceptedLists}
	})
}

// NewPublicOnlyHTTPClient returns a client like the package default: it
// refuses connections to non-public addresses (loopback, RFC 1918,
// link-local, ...) and bounds each request at 10 seconds. A caller that wants
// a caching or proxying client wraps its Transport and keeps the address rule.
func NewPublicOnlyHTTPClient() *http.Client { return newDefaultHTTPClient() }

// NewClient returns a client that reads status lists. A nil option makes every
// call on it fail with jose.ErrInvalidArgument.
func NewClient(options ...Option) *Client {
	client := &Client{
		client: defaultHTTPClient.Load(),
	}
	if client.err = optrules.RefuseNil(options); client.err != nil {
		return client
	}

	for _, option := range options {
		option(client)
	}

	return client
}

// usable refuses a client that no call can be made on.
func (c *Client) usable() error {
	if c == nil || c.client == nil {
		return errNilClient
	}
	if c.err != nil {
		return fmt.Errorf("status list client: %w", c.err)
	}
	return nil
}

// FetchAndCheckRevocation fetches the status list credential from the given
// statusListCredential URL and checks whether the credential at the given
// position is revoked.
//
// Deprecated: use Client.VerifyAndCheckStatus which also verifies the status
// list credential's proof, issuer and validity period.
func FetchAndCheckRevocation(statusListCredentialURL string, position int) (bool, error) {
	client := NewClient()
	resp, err := client.FetchStatusListCredential(statusListCredentialURL)
	if err != nil {
		return false, err
	}

	return IsRevoked(position, resp.Data.CredentialSubject)
}

// FetchStatusListCredential fetches and parses the status list credential
// located at the given statusListCredential URL.
func (c *Client) FetchStatusListCredential(statusListCredentialURL string) (*StatusListCredentialResponse, error) {
	if err := c.usable(); err != nil {
		return nil, err
	}
	if statusListCredentialURL == "" {
		return nil, withKind(ErrMalformedValue, fmt.Errorf("statusListCredential URL is empty"))
	}

	body, err := c.fetchStatusListBody(statusListCredentialURL)
	if err != nil {
		return nil, withKind(ErrStatusRetrieval, err)
	}

	// @context is read apart from the type, which has no UnmarshalJSON: a struct
	// that embeds it would take that method over and lose its own fields.
	type dataWithContext struct {
		StatusListCredential
		Context any `json:"@context"`
	}
	type statusListResponse struct {
		Data dataWithContext `json:"data"`
	}
	var result statusListResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, withKind(ErrStatusRetrieval, fmt.Errorf("failed to unmarshal status list credential JSON: %w", clippedError{err}))
	}
	credential := result.Data.StatusListCredential
	var ok bool
	if credential.Context, ok = vcdm.ContextStrings(result.Data.Context); !ok {
		return nil, withKind(ErrStatusRetrieval, errors.New("failed to unmarshal status list credential JSON: @context is not a string, an object, null or an array of those"))
	}

	return &StatusListCredentialResponse{Data: credential}, nil
}

// fetchStatusListBody fetches the status list credential body from the given
// URL. The HTTP response body is capped at maxResponseBodySize.
func (c *Client) fetchStatusListBody(url string) ([]byte, error) {
	deadline := safehttp.Deadline(c.client)
	resp, err := c.client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("failed to call status list credential endpoint: %w", clippedError{err})
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status list credential API returned non-200 status: %s", errtext.Line(resp.Status))
	}
	body, err := safehttp.ReadBody(context.Background(), deadline, resp.Body, maxResponseBodySize)
	if err != nil {
		return nil, fmt.Errorf("failed to read status list credential response body: %w", clippedError{err})
	}
	if int64(len(body)) > maxResponseBodySize {
		return nil, fmt.Errorf("%w: status list response exceeds %d bytes", ErrStatusListTooLarge, maxResponseBodySize)
	}
	return body, nil
}

// clippedError prints its error on one bounded line and unwraps to it, so a
// long URL, scheme or host from the credential, which *url.Error and its causes
// print in full, or a number or member name of the list, which encoding/json
// quotes, stays short and cannot start a line of a log, while errors.As still
// finds *url.Error and the net.Error under it.
type clippedError struct{ err error }

func (e clippedError) Error() string {
	var ue *neturl.Error
	if errors.As(e.err, &ue) {
		return fmt.Sprintf("%s %q: %s", ue.Op, errtext.Clip(ue.URL), errtext.Line(ue.Err.Error()))
	}
	return errtext.Line(e.err.Error())
}
func (e clippedError) Unwrap() error { return e.err }

// VerifyAndCheckStatus fetches the status list credential, checks its types,
// statusPurpose, issuer and validity period, verifies its proof, and then
// reads the bit at position. entryPurpose is the statusPurpose from the VC entry's
// credentialStatus; issuerDID is the issuer of the credential being checked.
// Only revocation and suspension are read; any other entryPurpose is refused
// before the fetch. vc.Verify skips refresh and message entries itself.
//
// A resolver must be set via WithResolver; calling this method without one
// returns an error. The deprecated FetchAndCheckRevocation path does not
// require a resolver.
//
// The status list credential response may be served as the credential itself
// (has @context) or wrapped as {"data": <credential>}.
//
// The HTTP response body is capped at 16 MiB; decompressed bitstrings are
// capped at 16 MiB.
func (c *Client) VerifyAndCheckStatus(statusListCredentialURL string, position int, entryPurpose, issuerDID string) error {
	list, err := c.VerifyStatusList(statusListCredentialURL, entryPurpose, issuerDID)
	if err != nil {
		return err
	}
	return list.Check(position)
}

// StatusList is a status list credential that VerifyStatusList fetched and
// checked for one statusPurpose. IsSet reads its bits without fetching or
// verifying it again, so a credential with several entries on one list
// costs one fetch and one proof check. ForPurpose reuses it for another
// purpose the list also serves.
type StatusList struct {
	purpose  string
	purposes purposeSet // what the list's statusPurpose holds
	bits     []byte
	msbFirst bool // the W3C form; the legacy form is LSB-first
}

// ForPurpose returns the list for another statusPurpose it serves, without
// fetching or verifying it again. Bitstring Status List v1.0 §2.2 lets a
// list's statusPurpose be one or more strings, and §3.2 step 5 accepts an
// entry whose purpose is one of them (example: Appendix A.4).
func (l *StatusList) ForPurpose(purpose string) (*StatusList, error) {
	if l == nil {
		return nil, errNilStatusList
	}
	if err := checkSupportedPurpose(purpose); err != nil {
		return nil, err
	}
	if !l.purposes.serves(purpose) {
		return nil, withKind(ErrStatusVerification, l.purposes.mismatch(purpose))
	}
	out := *l
	out.purpose = purpose
	return &out, nil
}

// purposeSet records a list's statusPurpose in constant space: whether it
// serves each purpose this reader reads, the first few values for error text,
// and how many there are. A list can carry millions of purposes, and every
// entry on it asks whether it serves one.
type purposeSet struct {
	revocation, suspension bool
	shown                  []string // the first purposesShown values, clipped
	total                  int
}

const purposesShown = 4

func (p *purposeSet) add(purpose string) {
	switch purpose {
	case "revocation":
		p.revocation = true
	case "suspension":
		p.suspension = true
	}
	if len(p.shown) < purposesShown {
		p.shown = append(p.shown, errtext.Clip(purpose))
	}
	p.total++
}

func (p purposeSet) serves(purpose string) bool {
	switch purpose {
	case "revocation":
		return p.revocation
	case "suspension":
		return p.suspension
	}
	return false
}

// mismatch reports a list that does not serve the entry's purpose, in text
// bounded whatever the list holds.
func (p purposeSet) mismatch(entryPurpose string) error {
	more := ""
	if p.total > len(p.shown) {
		more = fmt.Sprintf(" and %d more", p.total-len(p.shown))
	}
	return fmt.Errorf("statusPurpose mismatch: status list serves %q%s, credential entry has %q", p.shown, more, errtext.Clip(entryPurpose))
}

// checkSupportedPurpose refuses a statusPurpose this reader does not check.
func checkSupportedPurpose(purpose string) error {
	switch purpose {
	case "revocation", "suspension":
		return nil
	}
	return fmt.Errorf("%w: statusPurpose %q is not supported: only revocation and suspension are", ErrUnsupported, errtext.Clip(purpose))
}

// VerifyStatusList does every step of VerifyAndCheckStatus except reading a
// bit: it fetches the status list credential, checks its types, statusPurpose
// against entryPurpose, issuer against issuerDID and validity period, verifies
// its proof, holds its relatedResource to VC Data Model 2.0 §5.3 and the
// contexts it uses to the digests stated there, and decodes its bitstring.
func (c *Client) VerifyStatusList(statusListCredentialURL, entryPurpose, issuerDID string) (*StatusList, error) {
	if err := c.usable(); err != nil {
		return nil, err
	}
	s := c.settings()
	if s.resolver == nil {
		return nil, fmt.Errorf("resolver is required for VerifyAndCheckStatus: use WithResolver when creating the client")
	}

	// Refuse unsupported purposes before fetching.
	if err := checkSupportedPurpose(entryPurpose); err != nil {
		return nil, err
	}

	if statusListCredentialURL == "" {
		return nil, withKind(ErrMalformedValue, fmt.Errorf("statusListCredential URL is empty"))
	}

	body, err := c.fetchStatusListBody(statusListCredentialURL)
	if err != nil {
		return nil, withKind(ErrStatusRetrieval, err)
	}

	if s.bodyCheck != nil {
		if err := s.bodyCheck(statusListCredentialURL, body); err != nil {
			return nil, withKind(ErrStatusVerification, fmt.Errorf("status list credential: %w", err))
		}
	}

	// Accept the credential served as is, or wrapped as {"data": <credential>}.
	vcMap, err := statusListFromBody(body)
	if err != nil {
		return nil, withKind(ErrStatusRetrieval, err)
	}
	if err := processor.CheckJSONLDLimits(vcMap, s.jsonldLimits); err != nil {
		return nil, withKind(ErrStatusVerification, fmt.Errorf("status list credential: %w", err))
	}
	// Count the proofs before any of them is parsed: an oversized set is
	// refused at the cost of the body decode alone.
	if err := vcMap.CheckProofCount(s.maxProofs); err != nil {
		return nil, withKind(ErrStatusVerification, fmt.Errorf("status list credential proof verification failed: %w", err))
	}

	// Read status fields from the map whose proof is verified below, not from a
	// separate struct decode that could read case-variant sibling keys the proof
	// did not cover. The field checks run first because they cost nothing,
	// while the proof check canonicalizes the list and resolves a DID: a list
	// refused by a field check costs no DID resolution, and only the
	// credential's issuer or a DID trusted for it is ever resolved (see the
	// error kinds in errors.go).
	sl, err := c.checkListFields(vcMap, entryPurpose, issuerDID)
	if err != nil {
		return nil, err
	}
	// One value for the four steps, so each reads the same contexts.
	jsonld := processor.JSONLDOptions{JSONLDLimits: s.jsonldLimits, ContextLoader: s.contextLoader}.Pinned()
	if err := c.checkListContext(vcMap, jsonld); err != nil {
		return nil, withKind(ErrStatusVerification, err)
	}
	if err := c.verifyListProofs(vcMap, jsonld); err != nil {
		return nil, err
	}
	if err := c.checkListForm(vcMap, jsonld); err != nil {
		return nil, withKind(ErrStatusVerification, err)
	}
	if err := checkListResources(vcMap, jsonld); err != nil {
		return nil, withKind(ErrStatusVerification, fmt.Errorf("status list credential's own relatedResource: %w", err))
	}

	bits, msbFirst, err := decodeBitstring(sl.subject.EncodedList)
	if err != nil {
		return nil, err
	}
	return &StatusList{purpose: entryPurpose, purposes: sl.purposes, bits: bits, msbFirst: msbFirst}, nil
}

// checkListResources holds a list to the digests it states for the contexts
// used to verify it: it is a credential, so they bind this reader (VC Data Model
// 2.0 §5.3). Whoever serves the list can write it in any way that gives the same
// RDF and keep the proof. So the 2.0 context, which alone defines the member,
// counts wherever it stands, and an entry that is a bare URL is refused: its
// digest can stand at another mention of that URL. checkListForm has refused the
// member itself at another mention of the list.
func checkListResources(list jsonmap.JSONMap, jsonld processor.JSONLDOptions) error {
	if !vcdm.HasType(list["@context"], vcdm.ContextV2) {
		return nil
	}
	if err := vcdm.CheckRelatedResources(list); err != nil {
		return listFault(err)
	}
	return relatedresource.Of(list).CheckContexts(jsonld)
}

// checkListFields reads the list's status fields and runs every check on
// them that needs no proof, returning the view and the first failure.
func (c *Client) checkListFields(vcMap jsonmap.JSONMap, entryPurpose, issuerDID string) (statusListView, error) {
	s := c.settings()
	sl, err := readStatusList(vcMap, entryPurpose)
	if err != nil {
		return sl, withKind(ErrMalformedValue, err)
	}
	// §3.2 step 5: the list must serve the entry's purpose.
	if sl.subject.StatusPurpose != entryPurpose {
		return sl, withKind(ErrStatusVerification, sl.purposes.mismatch(entryPurpose))
	}
	if sl.subject.EncodedList == "" {
		return sl, withKind(ErrMalformedValue, fmt.Errorf("encodedList is empty"))
	}
	// The list's issuer must be one this verifier trusts for the credential:
	// its issuer, or one WithAcceptedListIssuers names. §2.2 lets the two
	// differ and leaves the trust to the verifier.
	if err := vcdm.RefusePartyVariant("status list credential", vcMap, "issuer"); err != nil {
		return sl, withKind(ErrStatusVerification, err)
	}
	if sl.issuerDID == "" {
		return sl, withKind(ErrMalformedValue, fmt.Errorf("status list credential has no issuer"))
	}
	if issuerDID == "" {
		return sl, withKind(ErrStatusVerification, fmt.Errorf("the credential has no issuer DID to match the status list issuer against"))
	}
	if sl.issuerDID != issuerDID && !s.acceptedLists.names(issuerDID, sl.issuerDID) {
		return sl, withKind(ErrStatusVerification, fmt.Errorf("status list credential issuer %q is not the credential issuer %q; if you trust it for the lists of that credential issuer, name it with vc.WithStatusListIssuers (credentialstatus.WithAcceptedListIssuers when calling credentialstatus directly)", errtext.Clip(sl.issuerDID), errtext.Clip(issuerDID)))
	}
	// Every proof must be signed by the list's issuer: a proof by another DID
	// verifies only that DID's statement. Checked here, before any DID is
	// resolved; a failure is a §3.2 step 4 STATUS_VERIFICATION_ERROR.
	proofs, err := vcMap.Proofs()
	if err != nil {
		return sl, withKind(ErrStatusVerification, fmt.Errorf("failed to parse status list credential proofs: %w", err))
	}
	for i, p := range proofs {
		// Extra has every member dto.Proof does not know by its exact name.
		if err := diproof.RefuseSignerVariants(p.Type, p.Extra); err != nil {
			return sl, withKind(ErrStatusVerification, fmt.Errorf("status list credential proof %d: %w", i, err))
		}
		proofDID, err := listProofSigner(p)
		if err != nil {
			return sl, withKind(ErrStatusVerification, fmt.Errorf("status list credential proof %d: %w", i, err))
		}
		if proofDID != sl.issuerDID {
			return sl, withKind(ErrStatusVerification, fmt.Errorf("status list credential proof %d signed by %q, but issuer is %q", i, errtext.Clip(proofDID), errtext.Clip(sl.issuerDID)))
		}
	}
	// Validity period, allowing for clock drift between the list's issuer,
	// which stamps validFrom when it serves the list, and this verifier: with
	// no leeway a verifier a second behind refused a fresh list.
	if err := vcdm.CheckValidity("status list credential", vcMap, statusListClockSkew); err != nil {
		return sl, withKind(ErrStatusVerification, listFault(err))
	}
	// A Data Integrity proof's expires, with the same drift.
	if err := diproof.CheckExpires(proofs, statusListClockSkew); err != nil {
		return sl, withKind(ErrStatusVerification, listFault(err))
	}
	// A JwtProof2020 JWT's exp and nbf, with the same drift, and its aud,
	// which must list this reader when present (RFC 7519 §4.1.3,
	// WithExpectedAudience).
	if err := jwtproof.CheckClaims(proofs, statusListClockSkew, s.audience); err != nil {
		return sl, withKind(ErrStatusVerification, err)
	}
	// Refuse legacy lists unless the caller opted in.
	if !strings.HasPrefix(sl.subject.EncodedList, "u") && !s.acceptLegacyList {
		return sl, withKind(ErrMalformedValue, fmt.Errorf("status list encodedList is not multibase base64url; if the list has no multibase prefix and counts from the least significant bit, pass WithLegacyStatusList to read it"))
	}
	return sl, nil
}

// listFault returns the error of a check of the list or of its proof without
// the vcdm sentinels, which speak of the credential the caller handed in: a year
// it does not support keeps only its text, a breach of the data model its text
// and jose.ErrMalformed. Any other error is returned as it is.
func listFault(err error) error {
	switch {
	case errors.Is(err, vcdm.ErrNonConformingDocument):
		return fmt.Errorf("%s%w", strings.TrimSuffix(err.Error(), jose.ErrMalformed.Error()), jose.ErrMalformed)
	case errors.Is(err, vcdm.ErrUnsupportedYear):
		return errors.New(err.Error())
	}
	return err
}

// verifyListProofs verifies every proof of the list (§3.2 step 4); a failure
// is a STATUS_VERIFICATION_ERROR.
func (c *Client) verifyListProofs(vcMap jsonmap.JSONMap, jsonld processor.JSONLDOptions) error {
	// The purpose vc.Verify expects of a credential's proof; Data Integrity
	// 1.0 §4.4 refuses a proof that names another purpose.
	s := c.settings()
	ok, err := vcMap.VerifyProof(s.resolver, "", jsonmap.WithExpectedProofPurpose("assertionMethod"), jsonmap.WithDocumentKind(jsonmap.Credential), jsonmap.WithMaxProofs(s.maxProofs), jsonmap.WithAcceptKey(s.acceptKey), jsonmap.WithJSONLDOptions(jsonld))
	if err != nil {
		return withKind(ErrStatusVerification, fmt.Errorf("status list credential proof verification failed: %w", listFault(err)))
	}
	if !ok {
		return withKind(ErrStatusVerification, fmt.Errorf("status list credential proof is invalid"))
	}
	return nil
}

// listForm lists the properties checkListFields, readStatusList and
// checkListResources take from a list by name.
var listForm = compactform.Rules{
	Single:         []string{"issuer", "validFrom", "validUntil", "issuanceDate", "expirationDate"},
	Nodes:          []string{"issuer", "credentialSubject"},
	Members:        []string{"relatedResource"},
	NamedVCDMTerms: true,
	// v2 defines neither, and a list without one has no limit on that side.
	Defaulted: map[string][]string{"": {vcdm.IssuanceDate, vcdm.ExpirationDate}},
}

// checkListContext refuses a list that names, anywhere in it, a @context
// neither bundled, nor answered by the loader, nor approved with
// WithKnownContexts (VC Data Integrity 1.0 §4.6), before its issuer's DID is
// resolved: until the proof is checked, whoever serves the list wrote it. vc and vp Verify run
// the same check.
func (c *Client) checkListContext(vcMap jsonmap.JSONMap, jsonld processor.JSONLDOptions) error {
	err := contextgate.Check(&vcMap, c.settings().knownContexts, nil, jsonld)
	if ctxhint.Approvable(err) {
		return fmt.Errorf("status list credential: %w; if you trust what it defines, pass the list's @context as signed to vc.WithKnownContexts (credentialstatus.WithKnownContexts when calling credentialstatus directly)", err)
	}
	if err != nil {
		return fmt.Errorf("status list credential: %w", err)
	}
	return nil
}

// checkListForm refuses a list whose JSON does not say what its proof signs,
// for a property in listForm. The proof covers the list's RDF, and whoever
// serves the list can write that RDF another way, so they could keep the
// signed encodedList under another name and put one of their own in its place
// (VC Data Integrity 1.0 §2.4.1). vc and vp Verify hold a document to the same
// rule. checkListContext has approved the @context the names are read by.
//
// Its error keeps ErrNotCompactedForm, as checkListContext's keeps
// ErrUnknownContext: they name a fault of the document that failed, and the
// remedy for a list is the one for a credential. The vcdm sentinels, which speak
// of the credential the caller handed in, are not passed on (readStatusList,
// listFault). The kinds in errors.go say which document failed.
func (c *Client) checkListForm(vcMap jsonmap.JSONMap, jsonld processor.JSONLDOptions) error {
	canonical, err := proofset.SignsCanonicalForm(&vcMap)
	if err != nil || !canonical {
		return err
	}
	body, err := vcMap.ToMap()
	if err != nil {
		return fmt.Errorf("status list credential: %w", err)
	}
	delete(body, "proof")
	if err := compactform.Check(body, listForm, jsonld); err != nil {
		return fmt.Errorf("status list credential: %w", err)
	}
	return nil
}

// statusListFromBody accepts the status list credential served as is, or
// wrapped as {"data": <credential>}.
func statusListFromBody(body []byte) (jsonmap.JSONMap, error) {
	m, err := vcdm.DecodeDocument(body)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal status list credential response: %w", clippedError{err})
	}
	if _, isCredential := m["@context"]; isCredential {
		return jsonmap.JSONMap(m), nil
	}
	inner, ok := m["data"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf(`status list response must be a credential or {"data": <credential>}`)
	}
	return jsonmap.JSONMap(inner), nil
}

// statusListView holds the fields the status check reads, taken by exact key
// from the same map whose proof is verified.
type statusListView struct {
	issuerDID string
	subject   StatusListCredentialSubject
	purposes  purposeSet
}

// readStatusList reads the status list fields from the map whose proof is
// verified after these fields are checked.
// It checks the credential type, credentialSubject.type, and reads the
// statusPurpose as a string or array per Bitstring Status List v1.0 §2.2.
//
// A list typed StatusList2021Credential is refused, also when the caller accepts
// legacy lists: the 2023-01-02 report of StatusList2021 states no bit order, the
// 2023-04-27 draft puts index 0 at the leftmost bit, and v1.15.1 took it for the
// least significant bit of the first byte, so a guess could pass a revoked
// credential.
func readStatusList(m jsonmap.JSONMap, entryPurpose string) (statusListView, error) {
	var sl statusListView

	// A status list is a credential, so its type names one (VC Data Model 1.1
	// §4.3, 2.0 §4.5), and BitstringStatusListCredential beside it (§2.1).
	// Not vcdm.RequireCredentialType: its sentinel speaks of the credential the
	// caller handed in, and this document came from the status host.
	if isCredential, _, err := vcdm.TypeKind(m["type"]); err != nil || !isCredential {
		return sl, fmt.Errorf("status list credential type must include VerifiableCredential and not VerifiablePresentation, got %s: %w", errtext.Value(m["type"]), jose.ErrMalformed)
	}
	if !vcdm.HasType(m["type"], "BitstringStatusListCredential") {
		return sl, fmt.Errorf("status list credential type must include BitstringStatusListCredential, got %s: %w", errtext.Value(m["type"]), jose.ErrMalformed)
	}

	sl.issuerDID, _ = jsonmap.DIDFromField(m["issuer"])

	subject, ok := m["credentialSubject"].(map[string]interface{})
	if !ok {
		return sl, fmt.Errorf("status list credential has no credentialSubject object")
	}

	// Check credentialSubject.type (§2.2: MUST be BitstringStatusList).
	if !vcdm.HasType(subject["type"], "BitstringStatusList") {
		return sl, fmt.Errorf("status list credentialSubject.type must include BitstringStatusList")
	}

	sl.subject.EncodedList, _ = subject["encodedList"].(string)
	sl.subject.Type = "BitstringStatusList"

	// §2.2: statusPurpose MUST be one or more strings. Accept string or array.
	switch p := subject["statusPurpose"].(type) {
	case string:
		sl.subject.StatusPurpose = p
		sl.purposes.add(p)
	case []interface{}:
		if len(p) == 0 {
			return sl, fmt.Errorf("status list credentialSubject.statusPurpose must be one or more strings")
		}
		for _, v := range p {
			s, ok := v.(string)
			if !ok {
				return sl, fmt.Errorf("status list credentialSubject.statusPurpose must be one or more strings")
			}
			sl.purposes.add(s)
			if s == entryPurpose {
				sl.subject.StatusPurpose = entryPurpose
			}
		}
	default:
		return sl, fmt.Errorf("status list credentialSubject.statusPurpose must be one or more strings")
	}

	return sl, nil
}

// statusListClockSkew is the leeway on the status list credential's validity
// period. A service may set validFrom to its own clock, in whole seconds,
// each time it serves the list.
const statusListClockSkew = time.Minute

// CheckBitStatus checks whether the bit at position in the encoded bitstring
// is set. It detects the encoding from the encodedList value:
//
//   - W3C Bitstring Status List: encodedList starts with the multibase prefix
//     "u" (base64url-no-pad). After stripping the prefix, the value is
//     base64url-decoded, then gunzipped. Index 0 is the most significant bit of
//     byte 0 (MSB-first). The uncompressed bitstring must be at least 16 KB
//     (16384 bytes / 131072 bits).
//
//   - Legacy: encodedList has no multibase prefix. It is a raw
//     base64url-no-pad encoding of gzipped bytes. Index 0 is the least
//     significant bit of byte 0 (LSB-first). No minimum size is enforced.
//
// Detection rule: gzip output encoded as base64url always starts with "H4sI"
// (the gzip magic bytes 0x1f 0x8b), so a legacy list never starts with "u".
// A "u" prefix therefore unambiguously marks the W3C multibase form.
//
// entryPurpose is the statusPurpose from the VC's credentialStatus entry.
// If subject.StatusPurpose does not match entryPurpose, an error is returned.
func CheckBitStatus(position int, subject StatusListCredentialSubject, entryPurpose string) (bool, error) {
	if subject.StatusPurpose != entryPurpose {
		var listPurpose purposeSet
		listPurpose.add(subject.StatusPurpose)
		return false, withKind(ErrStatusVerification, listPurpose.mismatch(entryPurpose))
	}
	bits, msbFirst, err := decodeBitstring(subject.EncodedList)
	if err != nil {
		return false, err
	}
	return (&StatusList{bits: bits, msbFirst: msbFirst}).IsSet(position)
}

// decodeBitstring decodes an encodedList in the form its prefix names (see
// CheckBitStatus) and reports whether its bits are read MSB-first.
func decodeBitstring(encoded string) ([]byte, bool, error) {
	if encoded == "" {
		return nil, false, withKind(ErrMalformedValue, fmt.Errorf("encodedList is empty"))
	}
	if strings.HasPrefix(encoded, "u") {
		// W3C Bitstring Status List: strip the multibase 'u' prefix.
		bits, err := decompressFromBase64URLWithLimit(encoded[1:], maxDecompressedSize)
		if err != nil {
			return nil, false, withKind(ErrMalformedValue, fmt.Errorf("failed to decode encodedList: %w", err))
		}
		// §2.2: the uncompressed bitstring MUST be at least 16 KB.
		if len(bits) < 16384 {
			return nil, false, withKind(ErrStatusListLength, fmt.Errorf("bitstring status list must be at least 16 KB (131072 bits), got %d bytes (%d bits)", len(bits), len(bits)*8))
		}
		return bits, true, nil
	}
	// Legacy form: base64url-no-pad of gzip data, LSB-first, no minimum size.
	bits, err := decompressFromBase64URLWithLimit(encoded, maxDecompressedSize)
	if err != nil {
		return nil, false, withKind(ErrMalformedValue, fmt.Errorf("failed to decode legacy encodedList: %w", err))
	}
	return bits, false, nil
}

// Check returns an error wrapping ErrStatusSet when the bit at position is
// set, naming the list's statusPurpose, or an error when position is out of
// range.
func (l *StatusList) Check(position int) error {
	isSet, err := l.IsSet(position)
	if err != nil {
		return err
	}
	if isSet {
		return fmt.Errorf("%w for purpose %q", ErrStatusSet, l.purpose)
	}
	return nil
}

// IsSet reports whether the bit at position is set.
func (l *StatusList) IsSet(position int) (bool, error) {
	if l == nil {
		return false, errNilStatusList
	}
	maxPosition := len(l.bits)*8 - 1
	if position < 0 || position > maxPosition {
		return false, withKind(ErrRange, fmt.Errorf("position %d is out of range for bitstring of %d bits (max position: %d)", position, len(l.bits)*8, maxPosition))
	}
	byteIndex := position / 8
	bitIndex := position % 8
	if l.msbFirst {
		// MSB-first: index 0 is the most significant bit of byte 0.
		bitIndex = 7 - bitIndex
	}
	return (l.bits[byteIndex]>>uint(bitIndex))&1 == 1, nil
}

// IsRevoked checks whether a credential is revoked based on the encoded list
// and a given status position (index in the bitstring).
//
// Deprecated: use CheckBitStatus which handles both W3C and legacy encodings
// and compares the entry's statusPurpose. IsRevoked hard-codes the purpose to
// "revocation" and returns a statusPurpose mismatch error for any other purpose.
func IsRevoked(position int, subject StatusListCredentialSubject) (bool, error) {
	return CheckBitStatus(position, subject, "revocation")
}

// listProofSigner is the DID a proof of the list says signed it, read where
// VerifyProof reads it: a JwtProof2020 proof names it in its signed JWT (iss,
// else vc.issuer; signerkey.SignerOf) and may carry no verificationMethod, as
// did-jwt-vc writes it; every other suite names it in verificationMethod.
func listProofSigner(p dto.Proof) (string, error) {
	if p.Type != jwtproof.ProofType {
		return verificationmethod.DIDFromVerificationMethodURL(p.VerificationMethod)
	}
	jwtStr, _ := p.Extra["jwt"].(string)
	tok, err := jwtproof.Parse(jwtStr)
	if err != nil {
		return "", err
	}
	return signerkey.SignerOf(jwtproof.ProofType, tok.Claims, tok.Claims, signerkey.AssertionMethod)
}

// decompressFromBase64URLWithLimit decodes a base64url-no-pad string, then
// gunzips it, capping the decompressed output at limit bytes to guard against
// decompression bombs.
func decompressFromBase64URLWithLimit(data string, limit int64) ([]byte, error) {
	compressed, err := base64.RawURLEncoding.DecodeString(data)
	if err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	defer func() { _ = gz.Close() }()
	lr := io.LimitReader(gz, limit+1) // +1 to detect overflow
	out, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > limit {
		return nil, fmt.Errorf("%w: decompressed bitstring exceeds %d bytes", ErrStatusListTooLarge, limit)
	}
	return out, nil
}
