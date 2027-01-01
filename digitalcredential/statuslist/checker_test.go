package statuslist

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/pilacorp/go-credential-sdk/didcore"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/issuerkey"
	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
	"github.com/pilacorp/go-credential-sdk/jose/jwt"
)

// draft21Now is a time inside the validity of the draft 21 §5.1 example
// token (iat 1686920170, exp 2291720170).
var draft21Now = time.Unix(1686920170, 0).Add(time.Hour)

// keySet resolves each issuer to its published keys.
type keySet map[string][]didcore.PublicKey

func (s keySet) Keys(_ context.Context, iss string) ([]didcore.PublicKey, error) {
	return s[iss], nil
}

// noResolver fails the test when it is asked.
type noResolver struct{ t *testing.T }

func (r noResolver) Keys(context.Context, string) ([]didcore.PublicKey, error) {
	r.t.Error("the resolver was asked for a key")
	return nil, nil
}

// listServer serves tokens[path] as application/statuslist+jwt. Its client
// reaches it for any host name, so the URIs of the draft (example.com, which
// the httptest certificate names) can be used as they are.
type listServer struct {
	tokens map[string]string
	types  map[string]string // Content-Type by path; application/statuslist+jwt when absent
	hits   atomic.Int32
	srv    *httptest.Server
}

func newListServer(t *testing.T, tokens map[string]string) *listServer {
	t.Helper()
	s := &listServer{tokens: tokens}
	s.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		ct, ok := s.types[r.URL.Path]
		if !ok {
			ct = "application/statuslist+jwt"
		}
		w.Header().Set("Content-Type", ct)
		w.Write([]byte(s.tokens[r.URL.Path]))
	}))
	t.Cleanup(s.srv.Close)
	return s
}

// checker returns a Checker of cfg that reaches s through its client.
func (s *listServer) checker(t *testing.T, cfg Config) *Checker {
	t.Helper()
	client := s.srv.Client()
	addr := s.srv.Listener.Addr().String()
	client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	cfg.HTTPClient = client
	c, err := NewChecker(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return draft21Now }
	return c
}

func signClaims(t *testing.T, signer jws.Signer, pub *ecdsa.PublicKey, header jws.Header, claims map[string]any) string {
	t.Helper()
	payload, err := jose.EncodeJSON(claims)
	if err != nil {
		t.Fatal(err)
	}
	token, err := jws.Sign(context.Background(), signer, pub, header, payload)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// The bits=2 Status List of draft-ietf-oauth-status-list-21 §4.1/§4.2, signed
// by IssueToken with the claims of the §5.1 example: Status returns each
// value as the draft lists it, 2 and 3 included (§7: the raw value).
func TestCheckerDraft21Section42Example(t *testing.T) {
	signer, pub := newP256Signer(t)
	l, err := FromBytes([]byte{0xc9, 0x44, 0xf9}, 2)
	if err != nil {
		t.Fatal(err)
	}
	const uri = "https://example.com/statuslists/1"
	token, err := l.IssueToken(context.Background(), TokenClaims{
		Sub:      uri,
		IssuedAt: time.Unix(1686920170, 0),
		Expiry:   time.Unix(2291720170, 0),
		TTL:      43200 * time.Second,
	}, issuerkey.SigningKey{Signer: signer, Public: pub, KID: "12"})
	if err != nil {
		t.Fatal(err)
	}
	s := newListServer(t, map[string]string{"/statuslists/1": token})
	c := s.checker(t, Config{Issuers: keySet{"https://example.com": {{KID: "12", Public: pub}}}})
	for i, want := range []uint8{1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3} {
		got, err := c.Status(context.Background(), Ref{URI: uri, Index: i}, "https://example.com")
		if err != nil || got != want {
			t.Errorf("Status(%d) = %d, %v; want %d", i, got, err, want)
		}
	}
}

// Each token below fails a check of draft 21 §5.1 or §8.3, RFC 8725 §3.8,
// or the SDK's 16 MiB inflate cap, and must give an error, never a status
// value.
func TestCheckerRejects(t *testing.T) {
	signerA, pubA := newP256Signer(t)
	signerB, pubB := newP256Signer(t)
	issuers := keySet{"https://a.example": {{KID: "a", Public: pubA}}}
	header := jws.Header{"typ": "statuslist+jwt", "kid": "a"}
	claims := func(sub string, mutate func(map[string]any)) map[string]any {
		m := map[string]any{
			"sub":         sub,
			"iat":         draft21Now.Add(-time.Hour).Unix(),
			"status_list": map[string]any{"bits": 1, "lst": "eNrbuRgAAhcBXQ"}, // §4.2, 16 entries
		}
		if mutate != nil {
			mutate(m)
		}
		return m
	}
	signRaw := func(payload string) string {
		token, err := jws.Sign(context.Background(), signerA, pubA, header, []byte(payload))
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	const base = "https://example.com/statuslists/"
	tests := []struct {
		name  string
		token string
		index int
		oob   bool // ErrIndexOutOfBounds, and only these rows
	}{
		{"lst inflates past 16 MiB", signClaims(t, signerA, pubA, header, claims(base+"0", func(m map[string]any) {
			lst := base64.RawURLEncoding.EncodeToString(deflate(t, make([]byte, 16<<20+1)))
			m["status_list"] = map[string]any{"bits": 1, "lst": lst}
		})), 0, false},
		{"index outside the list", signClaims(t, signerA, pubA, header, claims(base+"1", nil)), 16, true},
		{"sub is not the uri", signClaims(t, signerA, pubA, header, claims(base+"other", nil)), 0, false},
		// kid "a" names issuer A's key, but issuer B signed.
		{"signed by another issuer's key", signClaims(t, signerB, pubB, header, claims(base+"3", nil)), 0, false},
		// RFC 7519 §4.1.4: an old list replayed after its exp.
		{"expired", signClaims(t, signerA, pubA, header, claims(base+"4", func(m map[string]any) {
			m["exp"] = draft21Now.Add(-2 * time.Minute).Unix()
		})), 0, false},
		// RFC 8725 §3.11: another JWT of the issuer must not pass as a list.
		{"typ is not statuslist+jwt", signClaims(t, signerA, pubA, jws.Header{"typ": "JWT", "kid": "a"}, claims(base+"5", nil)), 0, false},
		// RFC 8725 §3.8: signed with issuer A's key, but iss names issuer B.
		{"iss naming another issuer", signClaims(t, signerA, pubA, header, claims(base+"6", func(m map[string]any) {
			m["iss"] = "https://b.example"
		})), 0, false},
		// RFC 7519 §4.1.3: the Checker is named in no aud, so any aud fails.
		{"aud present", signClaims(t, signerA, pubA, header, claims(base+"7", func(m map[string]any) {
			m["aud"] = []any{"https://verifier.example"}
		})), 0, false},
		// §4.1 step 2 sets no minimum size: a list with no entries holds no index.
		{"lst holds no entries", signClaims(t, signerA, pubA, header, claims(base+"8", func(m map[string]any) {
			m["status_list"] = map[string]any{"bits": 1, "lst": base64.RawURLEncoding.EncodeToString(deflate(t, nil))}
		})), 0, true},
		// §8.2: the body is a JWS Compact Serialization.
		{"not a JWS", "not-a-jws", 0, false},
		{"kid naming no key of the issuer", signClaims(t, signerA, pubA, jws.Header{"typ": "statuslist+jwt", "kid": "z"}, claims(base+"10", nil)), 0, false},
		// RFC 7519 §4: a JWT with duplicate claim names is rejected.
		{"duplicate claim", signRaw(`{"sub":"` + base + `11","iat":` + strconv.FormatInt(draft21Now.Add(-time.Hour).Unix(), 10) +
			`,"iat":1,"status_list":{"bits":1,"lst":"eNrbuRgAAhcBXQ"}}`), 0, false},
		// §5.1: iat is REQUIRED, a NumericDate.
		{"no iat", signClaims(t, signerA, pubA, header, claims(base+"12", func(m map[string]any) { delete(m, "iat") })), 0, false},
		{"iat a string", signClaims(t, signerA, pubA, header, claims(base+"13", func(m map[string]any) { m["iat"] = "yesterday" })), 0, false},
		// A future iat would keep its list in the cache over newer ones.
		{"iat after now and the skew", signClaims(t, signerA, pubA, header, claims(base+"14", func(m map[string]any) {
			m["iat"] = draft21Now.Add(2 * time.Minute).Unix()
		})), 0, false},
		// §5.1: ttl is a positive number.
		{"ttl 0", signClaims(t, signerA, pubA, header, claims(base+"15", func(m map[string]any) { m["ttl"] = 0 })), 0, false},
		// §4.2: status_list is an object of bits, 1, 2, 4 or 8, and lst, the
		// base64url of a ZLIB stream.
		{"status_list a string", signClaims(t, signerA, pubA, header, claims(base+"16", func(m map[string]any) {
			m["status_list"] = "eNrbuRgAAhcBXQ"
		})), 0, false},
		{"bits a string", signClaims(t, signerA, pubA, header, claims(base+"17", func(m map[string]any) {
			m["status_list"] = map[string]any{"bits": "1", "lst": "eNrbuRgAAhcBXQ"}
		})), 0, false},
		{"bits 3", signClaims(t, signerA, pubA, header, claims(base+"18", func(m map[string]any) {
			m["status_list"] = map[string]any{"bits": 3, "lst": "eNrbuRgAAhcBXQ"}
		})), 0, false},
		{"lst a number", signClaims(t, signerA, pubA, header, claims(base+"19", func(m map[string]any) {
			m["status_list"] = map[string]any{"bits": 1, "lst": 1}
		})), 0, false},
		{"lst not base64url", signClaims(t, signerA, pubA, header, claims(base+"20", func(m map[string]any) {
			m["status_list"] = map[string]any{"bits": 1, "lst": "eNr+"}
		})), 0, false},
		{"lst not ZLIB", signClaims(t, signerA, pubA, header, claims(base+"21", func(m map[string]any) {
			m["status_list"] = map[string]any{"bits": 1, "lst": base64.RawURLEncoding.EncodeToString([]byte{0, 0})}
		})), 0, false},
		// RFC 7519 §4.1.1, §4.1.3, §4.1.7: the types of the registered claims,
		// before the time and the audience are judged.
		{"iss a number", signClaims(t, signerA, pubA, header, claims(base+"22", func(m map[string]any) { m["iss"] = 7 })), 0, false},
		{"jti a number, expired", signClaims(t, signerA, pubA, header, claims(base+"23", func(m map[string]any) {
			m["jti"], m["exp"] = 7, draft21Now.Add(-2*time.Minute).Unix()
		})), 0, false},
		{"aud not a URI", signClaims(t, signerA, pubA, header, claims(base+"24", func(m map[string]any) { m["aud"] = "a:b c" })), 0, false},
	}
	// The rows whose failure has its own sentinel; each must wrap it.
	sentinels := map[string]error{
		"sub is not the uri":         ErrSubjectMismatch,
		"typ is not statuslist+jwt":  ErrTokenType,
		"iss naming another issuer":  ErrIssuerMismatch,
		"no iat":                     jose.ErrMalformed,
		"iat after now and the skew": ErrIssuedInFuture,
		"ttl 0":                      jose.ErrMalformed,
		"aud present":                jwt.ErrAudience,
		"iss a number":               ErrIssuerMismatch,
		"jti a number, expired":      jose.ErrMalformed,
		"aud not a URI":              jose.ErrMalformed,
	}
	tokens := map[string]string{}
	for i, tt := range tests {
		tokens["/statuslists/"+strconv.Itoa(i)] = tt.token
	}
	s := newListServer(t, tokens)
	c := s.checker(t, Config{Issuers: issuers})
	for i, tt := range tests {
		ref := Ref{URI: base + strconv.Itoa(i), Index: tt.index}
		// None is a caller mistake: an index outside the list included
		// (draft 21 §8.3 step 6).
		got, err := c.Status(context.Background(), ref, "https://a.example")
		if err == nil || got != 0 || errors.Is(err, jose.ErrInvalidArgument) {
			t.Errorf("%s: Status = %d, %v; want an error that is not jose.ErrInvalidArgument", tt.name, got, err)
		}
		// Only §8.3 step 6 is a MUST reject; a caller tells it apart.
		if errors.Is(err, ErrIndexOutOfBounds) != tt.oob {
			t.Errorf("%s: errors.Is(%v, ErrIndexOutOfBounds) = %v, want %v", tt.name, err, !tt.oob, tt.oob)
		}
		if want, ok := sentinels[tt.name]; ok && !errors.Is(err, want) {
			t.Errorf("%s: Status error %v, want one wrapping %v", tt.name, err, want)
		}
	}
}

// One uri, two issuers: a list verified with issuer A's key and cached must
// not answer for issuer B (the SDK's key rule, see NewChecker), and B's
// failure must not disturb A's entry.
func TestCheckerCacheIsolatesIssuers(t *testing.T) {
	signerA, pubA := newP256Signer(t)
	_, pubB := newP256Signer(t)
	const uri = "https://example.com/statuslists/1"
	token := signClaims(t, signerA, pubA, jws.Header{"typ": "statuslist+jwt", "kid": "k"}, map[string]any{
		"sub":         uri,
		"iat":         draft21Now.Add(-time.Hour).Unix(),
		"ttl":         3600,
		"status_list": map[string]any{"bits": 1, "lst": "eNrbuRgAAhcBXQ"}, // §4.2: entry 0 is 1
	})
	s := newListServer(t, map[string]string{"/statuslists/1": token})
	c := s.checker(t, Config{Issuers: keySet{
		"https://a.example": {{KID: "k", Public: pubA}},
		"https://b.example": {{KID: "k", Public: pubB}},
	}})
	ref := Ref{URI: uri, Index: 0}
	if got, err := c.Status(context.Background(), ref, "https://a.example"); err != nil || got != 1 {
		t.Fatalf("issuer A: Status = %d, %v; want 1", got, err)
	}
	if got, err := c.Status(context.Background(), ref, "https://b.example"); err == nil {
		t.Errorf("issuer B: Status = %d, nil; want an error", got)
	}
	if got, err := c.Status(context.Background(), ref, "https://a.example"); err != nil || got != 1 {
		t.Errorf("issuer A again: Status = %d, %v; want 1", got, err)
	}
}

// A cached list answers only until its lifetime ends, ttl from the fetch
// (draft 21 §13.7) but at most 24 hours (§11.5) and never past exp (§5.1:
// exp ends the token's validity); a stale list must not keep answering after
// a revocation.
func TestCheckerCacheLifetime(t *testing.T) {
	signer, pub := newP256Signer(t)
	const uri = "https://example.com/statuslists/1"
	tests := []struct {
		name string
		ttl  int64         // seconds
		exp  time.Duration // from draft21Now; 0: no exp
		last time.Duration // the cache still answers here
	}{
		{"ttl", 60, 0, 59 * time.Second},
		{"exp before ttl ends", 60, 30 * time.Second, 29 * time.Second},
		{"ttl past 24 hours", 365 * 24 * 3600, 0, 24*time.Hour - time.Second},
	}
	for _, tt := range tests {
		claims := map[string]any{
			"sub":         uri,
			"iat":         draft21Now.Add(-time.Hour).Unix(),
			"ttl":         tt.ttl,
			"status_list": map[string]any{"bits": 1, "lst": "eNrbuRgAAhcBXQ"},
		}
		if tt.exp != 0 {
			claims["exp"] = draft21Now.Add(tt.exp).Unix()
		}
		token := signClaims(t, signer, pub, jws.Header{"typ": "statuslist+jwt", "kid": "k"}, claims)
		s := newListServer(t, map[string]string{"/statuslists/1": token})
		c := s.checker(t, Config{Issuers: keySet{"https://a.example": {{KID: "k", Public: pub}}}})
		now := draft21Now
		c.now = func() time.Time { return now }
		for _, at := range []time.Duration{0, tt.last, tt.last + 2*time.Second} {
			now = draft21Now.Add(at)
			if _, err := c.Status(context.Background(), Ref{URI: uri}, "https://a.example"); err != nil {
				t.Fatalf("%s: Status at +%v: %v", tt.name, at, err)
			}
		}
		if n := s.hits.Load(); n != 2 {
			t.Errorf("%s: server got %d requests, want 2 (cached until +%v, fetched again after)", tt.name, n, tt.last)
		}
	}
}

// Config.MaxAge is the Relying Party's freshness policy (draft 21 §8.3 step 4b):
// a list cached for its ttl leaves the cache once older than the max age plus
// the skew, and the token fetched again, still as old, is refused.
func TestCheckerMaxAge(t *testing.T) {
	signer, pub := newP256Signer(t)
	const uri = "https://example.com/statuslists/1"
	token := signClaims(t, signer, pub, jws.Header{"typ": "statuslist+jwt", "kid": "k"}, map[string]any{
		"sub":         uri,
		"iat":         draft21Now.Add(-time.Hour).Unix(),
		"ttl":         3600,
		"status_list": map[string]any{"bits": 1, "lst": "eNrbuRgAAhcBXQ"},
	})
	s := newListServer(t, map[string]string{"/statuslists/1": token})
	c := s.checker(t, Config{Issuers: keySet{"https://a.example": {{KID: "k", Public: pub}}}, MaxAge: 90 * time.Minute})
	now := draft21Now
	c.now = func() time.Time { return now }
	for _, at := range []time.Duration{0, 30 * time.Minute} { // aged 60 and 90 minutes
		now = draft21Now.Add(at)
		if _, err := c.Status(context.Background(), Ref{URI: uri}, "https://a.example"); err != nil {
			t.Fatalf("Status at +%v: %v", at, err)
		}
	}
	now = draft21Now.Add(32 * time.Minute) // aged 92 minutes, past 90 plus the 1-minute skew
	if _, err := c.Status(context.Background(), Ref{URI: uri}, "https://a.example"); !errors.Is(err, ErrTooOld) {
		t.Fatalf("Status of a list older than Config.MaxAge = %v, want ErrTooOld", err)
	}
	if n := s.hits.Load(); n != 2 {
		t.Errorf("server got %d requests, want 2 (cached, then fetched again at the max age)", n)
	}
}

// An issuer may grow a list (draft 21 §13.4). An index past a cached copy
// is checked against the token fetched again, and only an index past that
// one is ErrIndexOutOfBounds.
func TestCheckerRefetchesGrownList(t *testing.T) {
	signer, pub := newP256Signer(t)
	const uri, iss = "https://example.com/statuslists/g", "https://a.example"
	sign := func(entries int, iat time.Time) string {
		l, err := New(entries, 1)
		if err != nil {
			t.Fatal(err)
		}
		if entries > 12 {
			if err := l.Set(12, 1); err != nil {
				t.Fatal(err)
			}
		}
		token, err := l.IssueToken(context.Background(), TokenClaims{Sub: uri, IssuedAt: iat, TTL: time.Hour}, issuerkey.SigningKey{Signer: signer, Public: pub, KID: "k"})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	s := newListServer(t, map[string]string{"/statuslists/g": sign(8, draft21Now.Add(-time.Hour))})
	c := s.checker(t, Config{Issuers: keySet{iss: {{KID: "k", Public: pub}}}})
	ctx := context.Background()
	if _, err := c.Status(ctx, Ref{URI: uri, Index: 3}, iss); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Status(ctx, Ref{URI: uri, Index: 12}, iss); !errors.Is(err, ErrIndexOutOfBounds) {
		t.Fatalf("idx 12 of 8 entries, fetched again: err = %v, want ErrIndexOutOfBounds", err)
	}
	if n := s.hits.Load(); n != 2 {
		t.Fatalf("server got %d requests, want 2 (the index past the cached list fetches again)", n)
	}
	s.tokens["/statuslists/g"] = sign(16, draft21Now.Add(-time.Minute))
	if v, err := c.Status(ctx, Ref{URI: uri, Index: 12}, iss); err != nil || v != 1 {
		t.Fatalf("idx 12 after the list grew to 16: Status = %d, %v; want 1", v, err)
	}
	// The grown list replaced the cached one.
	if v, err := c.Status(ctx, Ref{URI: uri, Index: 12}, iss); err != nil || v != 1 || s.hits.Load() != 3 {
		t.Fatalf("idx 12 again: Status = %d, %v after %d requests; want 1 from the cache after 3", v, err, s.hits.Load())
	}
}

// The cache holds at most maxCacheBytes of lists. Once full it caches no new
// list while every entry is live, and drops expired entries to make room.
func TestCheckerCacheBudget(t *testing.T) {
	c, err := NewChecker(Config{Issuers: keySet{}})
	if err != nil {
		t.Fatal(err)
	}
	now := draft21Now
	c.now = func() time.Time { return now }
	const iss = "https://a.example"
	store := func(n int, expires time.Time) bool {
		l, err := New(1<<23, 1) // 1 MiB
		if err != nil {
			t.Fatal(err)
		}
		key := cacheKey{iss: iss, uri: "https://a.example/l/" + strconv.Itoa(n)}
		c.store(key, l, now, expires)
		got, _ := c.cached(key)
		return got != nil
	}
	// 32 lists of 1 MiB and their keys exceed 32 MiB: the 32nd is refused.
	for n := range 31 {
		if !store(n, draft21Now.Add(time.Hour)) {
			t.Fatalf("list %d of 1 MiB not cached", n)
		}
	}
	if store(31, draft21Now.Add(2*time.Hour)) {
		t.Fatal("cached a 32nd list of 1 MiB, past the 32 MiB budget")
	}
	now = draft21Now.Add(time.Hour)
	if !store(32, draft21Now.Add(2*time.Hour)) {
		t.Fatal("the cached lists expired, but a new list was not cached")
	}
}

// Two fetches of one list can finish out of order. A cached list must not
// be replaced by one from an older token (draft 21 §5.1: iat is when the
// token was issued), or a revocation already seen would be undone.
func TestCheckerKeepsNewerList(t *testing.T) {
	c, err := NewChecker(Config{Issuers: keySet{}})
	if err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return draft21Now }
	revoked, err := FromBytes([]byte{0x01}, 1)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := FromBytes([]byte{0x00}, 1)
	if err != nil {
		t.Fatal(err)
	}
	key := cacheKey{iss: "https://a.example", uri: "https://example.com/statuslists/1"}
	expires := draft21Now.Add(time.Minute)
	c.store(key, revoked, draft21Now.Add(-time.Second), expires)
	c.store(key, valid, draft21Now.Add(-time.Hour), expires)
	l, _ := c.cached(key)
	if got, err := l.Get(0); err != nil || got != 1 {
		t.Errorf("cached entry 0 = %d, %v; want 1 from the newer token", got, err)
	}
}

// A call whose fetch is slow must not answer from an older list another
// call cached meanwhile, nor leave it cached: B fetches the newer token, in
// which entry 0 is revoked, while A fetches and caches an older one.
func TestCheckerKeepsNewerListFetchedMeanwhile(t *testing.T) {
	signer, pub := newP256Signer(t)
	const iss = "https://a.example"
	const uri = "https://example.com/statuslists/1"
	token := func(iat time.Time, entry0 byte) string {
		l, err := FromBytes([]byte{entry0}, 1)
		if err != nil {
			t.Fatal(err)
		}
		lst, err := l.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return signClaims(t, signer, pub, jws.Header{"typ": "statuslist+jwt", "kid": "k"}, map[string]any{
			"sub": uri, "iat": iat.Unix(), "ttl": 3600,
			"status_list": map[string]any{"bits": 1, "lst": lst},
		})
	}
	older, newer := token(draft21Now.Add(-time.Hour), 0x00), token(draft21Now.Add(-time.Minute), 0x01)
	var hits atomic.Int32
	bArrived, release := make(chan struct{}), make(chan struct{})
	s := &listServer{srv: httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/statuslist+jwt")
		if hits.Add(1) == 1 {
			close(bArrived)
			<-release
			w.Write([]byte(newer))
			return
		}
		w.Write([]byte(older))
	}))}
	t.Cleanup(s.srv.Close)
	c := s.checker(t, Config{Issuers: keySet{iss: {{KID: "k", Public: pub}}}})
	ref := Ref{URI: uri, Index: 0}
	type result struct {
		v   uint8
		err error
	}
	b := make(chan result, 1)
	go func() {
		v, err := c.Status(context.Background(), ref, iss)
		b <- result{v, err}
	}()
	<-bArrived
	if v, err := c.Status(context.Background(), ref, iss); err != nil || v != 0 {
		t.Fatalf("A: Status = %d, %v; want 0 from the older list", v, err)
	}
	close(release)
	if got := <-b; got.err != nil || got.v != 1 {
		t.Errorf("B: Status = %d, %v; want 1 from the newer list it fetched", got.v, got.err)
	}
	if v, err := c.Status(context.Background(), ref, iss); err != nil || v != 1 {
		t.Errorf("later: Status = %d, %v; want 1, the newer list cached", v, err)
	}
}

// A token valid when its claims were checked may expire while its list
// waits for a decode slot; it must then be refused (RFC 7519 §4.1.4), not
// answered once. The clock jumps past exp + skew once a slot is held.
func TestCheckerRefusesTokenExpiredWhileDecoding(t *testing.T) {
	signer, pub := newP256Signer(t)
	const uri = "https://example.com/statuslists/1"
	token := signClaims(t, signer, pub, jws.Header{"typ": "statuslist+jwt", "kid": "k"}, map[string]any{
		"sub":         uri,
		"iat":         draft21Now.Add(-time.Hour).Unix(),
		"exp":         draft21Now.Add(-defaultClockSkew + time.Second).Unix(),
		"status_list": map[string]any{"bits": 1, "lst": "eNrbuRgAAhcBXQ"},
	})
	s := newListServer(t, map[string]string{"/statuslists/1": token})
	c := s.checker(t, Config{Issuers: keySet{"https://a.example": {{KID: "k", Public: pub}}}})
	late := false
	c.now = func() time.Time {
		late = late || len(c.slots) > 0
		if late {
			return draft21Now.Add(time.Minute)
		}
		return draft21Now
	}
	if got, err := c.Status(context.Background(), Ref{URI: uri}, "https://a.example"); err == nil {
		t.Errorf("Status = %d, nil; want an error for a token expired before its decode ended", got)
	}
}

// The default client refuses a status list uri resolving to a private
// address (draft-ietf-oauth-sd-jwt-vc-19 §7.1): the httptest server listens
// on 127.0.0.1 and must get no request.
func TestCheckerRefusesPrivateAddress(t *testing.T) {
	s := newListServer(t, map[string]string{})
	c, err := NewChecker(Config{Issuers: keySet{}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Status(context.Background(), Ref{URI: s.srv.URL + "/statuslists/1"}, "https://a.example")
	if !errors.Is(err, ErrAddressBlocked) {
		t.Fatalf("Status = %v, want ErrAddressBlocked", err)
	}
	if n := s.hits.Load(); n != 0 {
		t.Fatalf("server got %d requests, want 0", n)
	}
}

// draft-ietf-oauth-status-list-21 §6.2 leaves the scheme of uri to the
// Relying Party. By default the Checker fetches https only, on the uri and on
// every redirect, and an http uri is not jose.ErrInvalidArgument: it comes
// from the credential. Config.InsecureHTTP fetches http, redirects included.
func TestCheckerHTTP(t *testing.T) {
	signer, pub := newP256Signer(t)
	l, err := New(16, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Set(3, 1); err != nil {
		t.Fatal(err)
	}
	var token string
	var plainHits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainHits.Add(1)
		if r.URL.Path == "/statuslists/1" {
			http.Redirect(w, r, "/lists/1", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/statuslist+jwt")
		w.Write([]byte(token))
	}))
	t.Cleanup(plain.Close)
	uri := plain.URL + "/statuslists/1"
	if token, err = l.IssueToken(context.Background(), TokenClaims{Sub: uri, IssuedAt: time.Unix(1686920170, 0)}, issuerkey.SigningKey{Signer: signer, Public: pub}); err != nil {
		t.Fatal(err)
	}
	issuers := keySet{"https://a.example": {{Public: pub}}}
	ref := Ref{URI: uri, Index: 3}

	c, err := NewChecker(Config{Issuers: issuers, HTTPClient: plain.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.Status(context.Background(), ref, "https://a.example"); !errors.Is(err, ErrURINotSupported) || errors.Is(err, jose.ErrInvalidArgument) {
		t.Errorf("default, http uri: Status = %d, %v; want ErrURINotSupported, not jose.ErrInvalidArgument", got, err)
	}
	if n := plainHits.Load(); n != 0 {
		t.Errorf("default, http uri: server got %d requests, want 0", n)
	}
	// The refusal leaves the uri out: a credential's uri may carry a password
	// in its userinfo (RFC 3986 §7.5) or a token in its query.
	for _, uri := range []string{"http://alice:SYNTHETIC_PASSWORD@status.example/list", "http://status.example/list?token=SYNTHETIC_QUERY_SECRET"} {
		_, err := c.Status(context.Background(), Ref{URI: uri}, "https://a.example")
		if err == nil || errors.Is(err, jose.ErrInvalidArgument) || strings.Contains(err.Error(), "SYNTHETIC") {
			t.Errorf("default, %s: Status error %v; want one other than jose.ErrInvalidArgument, without the uri", uri, err)
		}
	}

	downgrade := httptest.NewTLSServer(http.RedirectHandler(uri, http.StatusFound))
	t.Cleanup(downgrade.Close)
	if c, err = NewChecker(Config{Issuers: issuers, HTTPClient: downgrade.Client()}); err != nil {
		t.Fatal(err)
	}
	if got, err := c.Status(context.Background(), Ref{URI: downgrade.URL + "/statuslists/1"}, "https://a.example"); !errors.Is(err, ErrRedirectTargetNotAllowed) {
		t.Errorf("default, redirect to http: Status = %d, %v; want ErrRedirectTargetNotAllowed", got, err)
	}
	if n := plainHits.Load(); n != 0 {
		t.Errorf("default, redirect to http: http server got %d requests, want 0", n)
	}

	if c, err = NewChecker(Config{Issuers: issuers, HTTPClient: plain.Client(), InsecureHTTP: true}); err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return draft21Now }
	// The rule of the fetch holds before it in this mode too.
	for _, uri := range []string{"urn:example:list", "http://user@" + strings.TrimPrefix(plain.URL, "http://") + "/statuslists/1"} {
		if _, err := c.Status(context.Background(), Ref{URI: uri}, "https://a.example"); !errors.Is(err, ErrURINotSupported) {
			t.Errorf("InsecureHTTP, %s: Status error %v, want ErrURINotSupported", uri, err)
		}
	}
	if got, err := c.Status(context.Background(), ref, "https://a.example"); err != nil || got != 1 {
		t.Errorf("InsecureHTTP: Status = %d, %v; want 1", got, err)
	}
	if n := plainHits.Load(); n != 2 {
		t.Errorf("InsecureHTTP: server got %d requests, want 2 (a redirect, then the token)", n)
	}
}

// TC-31: Config.AllowedAlgs bounds the alg of the Status List Token, which
// must also match the key (RFC 8725 §3.1); an alg the SDK does not verify is
// refused when the Checker is made.
func TestCheckerAllowedAlgs(t *testing.T) {
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jws.PrivateKeySigner(priv.ToECDSA())
	if err != nil {
		t.Fatal(err)
	}
	pub := &priv.ToECDSA().PublicKey
	const uri = "https://example.com/statuslists/1"
	token := signClaims(t, signer, pub, jws.Header{"typ": "statuslist+jwt", "kid": "k"}, map[string]any{
		"sub":         uri,
		"iat":         draft21Now.Add(-time.Hour).Unix(),
		"status_list": map[string]any{"bits": 1, "lst": "eNrbuRgAAhcBXQ"},
	})
	s := newListServer(t, map[string]string{"/statuslists/1": token})
	c := s.checker(t, Config{Issuers: keySet{"https://a.example": {{KID: "k", Public: pub}}}, AllowedAlgs: []string{"ES256"}})
	if got, err := c.Status(context.Background(), Ref{URI: uri}, "https://a.example"); !errors.Is(err, jws.ErrAlgNotAllowed) {
		t.Errorf("ES256K token, AllowedAlgs ES256: Status = %d, %v; want jws.ErrAlgNotAllowed", got, err)
	}
	// The alg is refused on the header: the resolver, which may cost a request,
	// is not asked.
	_, rest, _ := strings.Cut(token, ".")
	for _, alg := range []string{"none", "RS256", "ES256K"} {
		s.tokens["/statuslists/1"] = jose.EncodeSegment([]byte(`{"alg":"`+alg+`","typ":"statuslist+jwt"}`)) + "." + rest
		c := s.checker(t, Config{Issuers: noResolver{t}, AllowedAlgs: []string{"ES256"}})
		if got, err := c.Status(context.Background(), Ref{URI: uri}, "https://a.example"); !errors.Is(err, jws.ErrAlgNotAllowed) {
			t.Errorf("alg %s: Status = %d, %v; want jws.ErrAlgNotAllowed", alg, got, err)
		}
	}
	// typ says what the token is, so it is judged before alg.
	s.tokens["/statuslists/1"] = jose.EncodeSegment([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + rest
	if got, err := s.checker(t, Config{Issuers: noResolver{t}}).Status(context.Background(), Ref{URI: uri}, "https://a.example"); !errors.Is(err, ErrTokenType) {
		t.Errorf("typ JWT and alg none: Status = %d, %v; want ErrTokenType", got, err)
	}
	_, err = NewChecker(Config{Issuers: keySet{}, AllowedAlgs: []string{"RS256"}})
	if !errors.Is(err, jose.ErrInvalidArgument) || !errors.Is(err, jose.ErrUnsupportedAlg) {
		t.Errorf("AllowedAlgs RS256: NewChecker = %v, want jose.ErrInvalidArgument and jose.ErrUnsupportedAlg", err)
	}
}

// A Config.Issuers key jws cannot verify with is the verifier's wiring, not
// the list's fault: jose.ErrInvalidArgument, still matching the key's class.
func TestCheckerKeyItCannotVerifyWith(t *testing.T) {
	signer, pub := newP256Signer(t)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const uri = "https://example.com/statuslists/1"
	token := signClaims(t, signer, pub, jws.Header{"typ": "statuslist+jwt", "kid": "k"}, map[string]any{
		"sub":         uri,
		"iat":         draft21Now.Add(-time.Hour).Unix(),
		"status_list": map[string]any{"bits": 1, "lst": "eNrbuRgAAhcBXQ"},
	})
	s := newListServer(t, map[string]string{"/statuslists/1": token})
	for _, tt := range []struct {
		name string
		key  *ecdsa.PublicKey
		want error
	}{
		{"P-384", &p384.PublicKey, jose.ErrUnsupportedKey},
		{"off P-256", &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}, jws.ErrBadKey},
	} {
		c := s.checker(t, Config{Issuers: keySet{"https://a.example": {{KID: "k", Public: tt.key}}}})
		got, err := c.Status(context.Background(), Ref{URI: uri}, "https://a.example")
		if !errors.Is(err, jose.ErrInvalidArgument) || !errors.Is(err, tt.want) {
			t.Errorf("%s key: Status = %d, %v; want jose.ErrInvalidArgument and %v", tt.name, got, err, tt.want)
		}
	}
}

func newP256Signer(t *testing.T) (jws.Signer, *ecdsa.PublicKey) {
	t.Helper()
	key := newSigningKey(t, "")
	return key.Signer, key.Public.(*ecdsa.PublicKey)
}

// A failed fetch wraps the cause statuslist exports for it (draft 21 §8.2:
// a 2xx status and application/statuslist+jwt; §11.4: bounded redirects),
// and the body cap holds.
func TestCheckerFetchCauses(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/missing":
			http.NotFound(w, r)
		case "/large":
			w.Header().Set("Content-Type", "application/statuslist+jwt")
			w.Write(bytes.Repeat([]byte("a"), maxTokenBytes+1))
		default: // /loop/n redirects to /loop/n+1
			n, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/loop/"))
			http.Redirect(w, r, "/loop/"+strconv.Itoa(n+1), http.StatusFound)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := NewChecker(Config{Issuers: keySet{}, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]error{
		"/large":  ErrBodyTooLarge,
		"/loop/0": ErrTooManyRedirects,
	} {
		if _, err := c.Status(context.Background(), Ref{URI: srv.URL + path}, "https://a.example"); !errors.Is(err, want) {
			t.Errorf("%s: Status error %v, want one wrapping %v", path, err, want)
		}
	}
	var se *StatusError
	if _, err := c.Status(context.Background(), Ref{URI: srv.URL + "/missing"}, "https://a.example"); !errors.As(err, &se) || se.Code != http.StatusNotFound {
		t.Errorf("/missing: Status error %v, want a StatusError with Code 404", err)
	}
}

// §8.2 puts the content-type MUST on the Status Provider, and typ carries the
// type (RFC 8725 §3.11): a token served as another type is used, and a body
// that is not a token fails as one.
func TestCheckerAnyContentType(t *testing.T) {
	signer, pub := newP256Signer(t)
	const uri = "https://example.com/statuslists/1"
	token := signClaims(t, signer, pub, jws.Header{"typ": "statuslist+jwt", "kid": "a"}, map[string]any{
		"sub": uri, "iat": draft21Now.Add(-time.Hour).Unix(),
		"status_list": map[string]any{"bits": 1, "lst": "eNrbuRgAAhcBXQ"},
	})
	s := newListServer(t, map[string]string{"/statuslists/1": token, "/statuslists/html": "<html></html>"})
	s.types = map[string]string{"/statuslists/1": "application/json", "/statuslists/html": "text/html"}
	c := s.checker(t, Config{Issuers: keySet{"https://a.example": {{KID: "a", Public: pub}}}})
	if _, err := c.Status(context.Background(), Ref{URI: uri}, "https://a.example"); err != nil {
		t.Errorf("token served as application/json: %v", err)
	}
	if _, err := c.Status(context.Background(), Ref{URI: "https://example.com/statuslists/html"}, "https://a.example"); !errors.Is(err, jose.ErrMalformed) {
		t.Errorf("HTML page: Status error %v, want one wrapping jose.ErrMalformed", err)
	}
}

// Config.ClockSkew is the leeway on a future iat: a Status Issuer whose clock
// runs 5 minutes ahead is refused by default and accepted with 10 minutes.
func TestCheckerClockSkewOnIat(t *testing.T) {
	signer, pub := newP256Signer(t)
	const uri = "https://example.com/statuslists/1"
	token := signClaims(t, signer, pub, jws.Header{"typ": "statuslist+jwt", "kid": "a"}, map[string]any{
		"sub": uri, "iat": draft21Now.Add(5 * time.Minute).Unix(),
		"status_list": map[string]any{"bits": 1, "lst": "eNrbuRgAAhcBXQ"},
	})
	s := newListServer(t, map[string]string{"/statuslists/1": token})
	issuers := keySet{"https://a.example": {{KID: "a", Public: pub}}}
	if _, err := s.checker(t, Config{Issuers: issuers}).Status(context.Background(), Ref{URI: uri}, "https://a.example"); !errors.Is(err, ErrIssuedInFuture) {
		t.Errorf("default skew: Status error %v, want one wrapping ErrIssuedInFuture", err)
	}
	if _, err := s.checker(t, Config{Issuers: issuers, ClockSkew: 10 * time.Minute}).Status(context.Background(), Ref{URI: uri}, "https://a.example"); err != nil {
		t.Errorf("ClockSkew 10m: %v", err)
	}
}
