package jwtutil

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jwt"
)

func TestSetIssuedAt(t *testing.T) {
	signedAt := time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC)

	p := map[string]interface{}{"validFrom": "2020-01-01T00:00:00Z", "validUntil": "2030-01-01T00:00:00Z"}
	SetIssuedAt(p, signedAt)

	if p["iat"] != signedAt.Unix() {
		t.Fatalf("iat = %v, want the signing time %v", p["iat"], signedAt.Unix())
	}
	// exp and nbf describe the signature, not the credential. Deriving them
	// from the validity period would state one fact in the other's field, and
	// vc-jose-cose calls nbf on a signature NOT RECOMMENDED outright.
	if _, ok := p["exp"]; ok {
		t.Fatalf("exp written from validUntil: %v", p["exp"])
	}
	if _, ok := p["nbf"]; ok {
		t.Fatalf("nbf written from validFrom: %v", p["nbf"])
	}
}

func TestCheckTimeClaims(t *testing.T) {
	now := time.Now()

	cases := []struct {
		name    string
		payload map[string]interface{}
		leeway  time.Duration
		wantErr string
	}{
		{
			name:    "inside the window",
			payload: map[string]interface{}{"nbf": float64(now.Add(-time.Hour).Unix()), "exp": float64(now.Add(time.Hour).Unix())},
		},
		{
			name:    "no claims at all",
			payload: map[string]interface{}{},
		},
		{
			name:    "expired",
			payload: map[string]interface{}{"exp": float64(now.Add(-time.Second).Unix())},
			wantErr: "jwt: expired",
		},
		{
			name:    "not yet valid",
			payload: map[string]interface{}{"nbf": float64(now.Add(time.Hour).Unix())},
			wantErr: "jwt: not yet valid",
		},
		{
			name:    "exp exactly now is already expired",
			payload: map[string]interface{}{"exp": float64(now.Unix())},
			wantErr: "jwt: expired",
		},
		{
			name:    "nbf ahead of the verifier clock, within leeway",
			payload: map[string]interface{}{"nbf": float64(now.Add(5 * time.Second).Unix())},
			leeway:  10 * time.Second,
		},
		{
			name:    "nbf ahead of the verifier clock, beyond leeway",
			payload: map[string]interface{}{"nbf": float64(now.Add(15 * time.Second).Unix())},
			leeway:  10 * time.Second,
			wantErr: "jwt: not yet valid",
		},
		{
			name:    "exp just passed, within leeway",
			payload: map[string]interface{}{"exp": float64(now.Add(-5 * time.Second).Unix())},
			leeway:  10 * time.Second,
		},
		{
			name:    "exp passed, beyond leeway",
			payload: map[string]interface{}{"exp": float64(now.Add(-15 * time.Second).Unix())},
			leeway:  10 * time.Second,
			wantErr: "jwt: expired",
		},
		{
			name:    "exp exactly at the edge of leeway is expired",
			payload: map[string]interface{}{"exp": float64(now.Add(-10 * time.Second).Unix())},
			leeway:  10 * time.Second,
			wantErr: "jwt: expired",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckTimeClaims(tc.payload, tc.leeway)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}

// An nbf too far ahead for time.Time is refused, not wrapped into the past
// and accepted (RFC 7519 §4.1.5).
func TestCheckTimeClaimsRefusesFarFutureNbf(t *testing.T) {
	for _, nbf := range []interface{}{json.Number("9223371974719179008"), 9223372000000000000.0} {
		if err := CheckTimeClaims(map[string]interface{}{"nbf": nbf}, 0); err == nil {
			t.Fatalf("CheckTimeClaims accepted nbf %v", nbf)
		}
	}
}

// A NumericDate gives the same seconds, or the same refusal, on every CPU and
// for every decoded form. A fraction is allowed (RFC 7519 §2) and dropped to
// the second it falls in, as jose/jwt reads exp and nbf; zero and negative
// values are dates (RFC 7519 §2 counts seconds from 1970, either way).
func TestNumericClaim(t *testing.T) {
	cases := []struct {
		name    string
		value   interface{}
		want    int64
		wantErr bool
	}{
		{name: "float64", value: float64(1700000000), want: 1700000000},
		{name: "float64 with a fraction", value: 1700000000.5, want: 1700000000},
		{name: "zero is 1970-01-01", value: float64(0), want: 0},
		{name: "negative float64", value: float64(-1), want: -1},
		{name: "negative fraction falls in the second before", value: -1.5, want: -2},
		{name: "json.Number negative fraction", value: json.Number("-1.5"), want: -2},
		{name: "int64 at the first second time.Time computes", value: int64(-9223372028741760000), want: -9223372028741760000},
		// Read as a float64, as jose/jwt reads every NumericDate: near ±2^63
		// float64 values are 1024 apart.
		{name: "int64 a float64 step before the first second time.Time computes", value: int64(-9223372028741761024), wantErr: true},
		{name: "float64 below the first second time.Time computes", value: -9.3e18, wantErr: true},
		{name: "json.Number with a fraction", value: json.Number("1700000000.5"), want: 1700000000},
		{name: "json.Number above 2^53 is read as the nearest float64", value: json.Number("9007199254740993"), want: 9007199254740992},
		{name: "int64 at the last float64 below the last second time.Time holds", value: int64(9223371974719177728), want: 9223371974719177728},
		{name: "int64 at the last second time.Time holds rounds to the bound and is refused", value: int64(9223371974719179007), wantErr: true},
		{name: "int64 past the last second time.Time holds", value: int64(9223371974719179008), wantErr: true},
		{name: "json.Number past the last second time.Time holds", value: json.Number("9223371974719179008"), wantErr: true},
		{name: "float64 below the last second time.Time holds", value: 9.2e18, want: 9200000000000000000},
		{name: "float64 past the last second time.Time holds", value: 9223372000000000000.0, wantErr: true},
		{name: "float64 of 2^63", value: 9223372036854775808.0, wantErr: true},
		{name: "float64 above int64", value: 1e19, wantErr: true},
		{name: "json.Number above int64", value: json.Number("1e19"), wantErr: true},
		{name: "json.Number of 2^63", value: json.Number("9223372036854775808"), wantErr: true},
		{name: "NaN", value: math.NaN(), wantErr: true},
		{name: "+Inf", value: math.Inf(1), wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok, err := NumericClaim(map[string]interface{}{"exp": tc.value}, "exp")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("NumericClaim(%v) = %d, %v, want an error", tc.value, got, ok)
				}
				return
			}
			if err != nil || !ok || got != tc.want {
				t.Fatalf("NumericClaim(%v) = %d, %v, %v, want %d", tc.value, got, ok, err, tc.want)
			}
		})
	}
}

// FloatNumbersExact keeps an integer literal float64 cannot hold (past
// ±2^53, 2^53 = 9007199254740992), converts the rest, and refuses what no
// float64 holds, as FloatNumbers does.
func TestFloatNumbersExact(t *testing.T) {
	for lit, kept := range map[string]bool{
		"9007199254740992":    false,
		"9007199254740993":    true,
		"-9007199254740992":   false,
		"-9007199254740993":   true,
		"9223372036854775808": true,
		"9007199254740993.0":  false,
		"1e3":                 false,
		"-0":                  false,
	} {
		got, err := FloatNumbersExact(json.Number(lit))
		if err != nil {
			t.Fatalf("%s: %v", lit, err)
		}
		if _, isNumber := got.(json.Number); isNumber != kept {
			t.Errorf("%s: got %T, kept = %v", lit, got, kept)
		}
	}
	if _, err := FloatNumbersExact(json.Number("1" + strings.Repeat("0", 400))); err == nil {
		t.Error("a 401-digit integer was kept; want it refused like FloatNumbers does")
	}
}

// A number no float64 holds is malformed input when read, and a caller
// mistake when building, so callers can classify it with errors.Is.
func TestFloatNumbers_RangeErrorSentinel(t *testing.T) {
	if _, err := FloatNumbers(json.Number("1e400")); !errors.Is(err, jose.ErrMalformed) {
		t.Errorf("read: %v, want jose.ErrMalformed", err)
	}
	if _, err := FloatNumbersExact(json.Number("1e400")); !errors.Is(err, jose.ErrInvalidArgument) {
		t.Errorf("build: %v, want jose.ErrInvalidArgument", err)
	}
}

// A number no float64 holds is named by a bounded prefix only: the text does
// not grow with the literal an attacker sends.
func TestNumberErrorTextBounded(t *testing.T) {
	_, err := DecodeJSONObject([]byte(`{"n":1` + strings.Repeat("0", 1<<20) + `}`))
	if !errors.Is(err, jose.ErrMalformed) || len(err.Error()) > 200 {
		t.Fatalf("err (%d bytes) = %.200v, want a bounded malformed error", len(err.Error()), err)
	}
}

func TestKindClaims(t *testing.T) {
	cases := []struct {
		name    string
		claims  map[string]interface{}
		vc, vp  bool
		wantErr bool
	}{
		{"vc", map[string]interface{}{"vc": map[string]interface{}{}}, true, false, false},
		{"vp", map[string]interface{}{"vp": map[string]interface{}{}}, false, true, false},
		{"neither", map[string]interface{}{"iss": "did:example:a"}, false, false, false},
		{"both", map[string]interface{}{"vc": map[string]interface{}{}, "vp": map[string]interface{}{}}, false, false, true},
		{"both, one null", map[string]interface{}{"vc": nil, "vp": map[string]interface{}{}}, false, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			vc, vp, err := KindClaims(c.claims)
			if (err != nil) != c.wantErr || vc != c.vc || vp != c.vp {
				t.Fatalf("KindClaims = %v, %v, %v; want %v, %v, error %v", vc, vp, err, c.vc, c.vp, c.wantErr)
			}
		})
	}
}

// RFC 7519 §2: a NumericDate may carry a fraction, and §4.1.4/§4.1.5 compare
// the current time with it as written. A null exp, nbf or iat is not a
// NumericDate, so it is refused, not read as absent.
func TestCheckTimeClaimsAt_FractionAndNull(t *testing.T) {
	now := time.Unix(1000, 200_000_000) // 1000.2
	for _, c := range []struct {
		name    string
		payload map[string]interface{}
		wantErr string
	}{
		{"nbf 1000.5 is in the future", map[string]interface{}{"nbf": 1000.5}, "jwt: not yet valid"},
		{"nbf equal to now is valid", map[string]interface{}{"nbf": 1000.2}, ""},
		{"exp 1000.5 is still ahead", map[string]interface{}{"exp": 1000.5}, ""},
		{"exp equal to now is expired", map[string]interface{}{"exp": 1000.2}, "jwt: expired"},
		{"null exp", map[string]interface{}{"exp": nil}, "exp"},
		{"null nbf", map[string]interface{}{"nbf": nil}, "nbf"},
		{"string exp", map[string]interface{}{"exp": "2000"}, "exp"},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := checkTimeClaimsAt(c.payload, now, 0)
			if c.wantErr == "" && err != nil {
				t.Fatalf("err = %v", err)
			}
			if c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
				t.Fatalf("err = %v, want one naming %q", err, c.wantErr)
			}
		})
	}
	// The refusals carry jose's sentinels, so a caller tells expiry apart.
	if err := checkTimeClaimsAt(map[string]interface{}{"exp": 1000.2}, now, 0); !errors.Is(err, jwt.ErrExpired) {
		t.Fatalf("err = %v, want one wrapping jwt.ErrExpired", err)
	}
	if err := checkTimeClaimsAt(map[string]interface{}{"nbf": 1000.5}, now, 0); !errors.Is(err, jwt.ErrNotYetValid) {
		t.Fatalf("err = %v, want one wrapping jwt.ErrNotYetValid", err)
	}
	if _, _, err := NumericClaim(map[string]interface{}{"iat": nil}, "iat"); err == nil {
		t.Fatal("null iat read as absent")
	}
}

// RFC 7519 §4.1.2 and §4.1.7 make sub and jti strings; VCDM 1.1 §6.3.1 makes
// vc and vp JSON objects. A present claim of another type is malformed; an
// absent one is left to the reader.
func TestCheckClaimTypes_SubJtiVcVp(t *testing.T) {
	if err := CheckClaimTypes(map[string]interface{}{"sub": "did:example:s", "jti": "urn:uuid:1", "vp": map[string]interface{}{}}); err != nil {
		t.Fatalf("well-typed claims: %v", err)
	}
	if err := CheckClaimTypes(map[string]interface{}{}); err != nil {
		t.Fatalf("no claims: %v", err)
	}
	for _, claims := range []map[string]interface{}{
		{"vc": map[string]interface{}{"issuer": "did:example:i"}},
		{"vc": map[string]interface{}{"issuer": map[string]interface{}{"id": "did:example:i", "name": "Acme"}}},
		{"vp": map[string]interface{}{"holder": map[string]interface{}{"id": "did:example:h"}}},
		// Only the member that names the signer is held to the rule.
		{"vp": map[string]interface{}{"issuer": 5.0}},
	} {
		if err := CheckClaimTypes(claims); err != nil {
			t.Errorf("%v: %v", claims, err)
		}
	}
	for _, claims := range []map[string]interface{}{
		{"sub": nil}, {"sub": 5.0}, {"jti": []interface{}{"a"}},
		{"vc": "x"}, {"vp": nil}, {"vp": []interface{}{}},
		{"vc": map[string]interface{}{"issuer": 5.0}},
		{"vc": map[string]interface{}{"issuer": ""}},
		{"vc": map[string]interface{}{"issuer": nil}},
		{"vc": map[string]interface{}{"issuer": map[string]interface{}{"name": "Acme"}}},
		{"vc": map[string]interface{}{"issuer": map[string]interface{}{"id": ""}}},
		{"vp": map[string]interface{}{"holder": []interface{}{"did:example:h"}}},
		{"vp": map[string]interface{}{"holder": map[string]interface{}{"id": 5.0}}},
	} {
		if err := CheckClaimTypes(claims); !errors.Is(err, jose.ErrMalformed) {
			t.Errorf("%v: err = %v, want jose.ErrMalformed", claims, err)
		}
	}
}

// A claim of the wrong type is shown as the JSON the token carries.
func TestMalformedClaimShowsTheJSONValue(t *testing.T) {
	_, err := Iss(map[string]interface{}{"iss": map[string]interface{}{"id": "did:example:a"}})
	_, err2 := Party("issuer", map[string]interface{}{"id": 5.0})
	err3 := CheckClaimTypes(map[string]interface{}{"sub": []interface{}{"did:example:a"}})
	for _, c := range []struct {
		err  error
		want string
	}{{err, `got {"id":"did:example:a"}:`}, {err2, `got {"id":5}:`}, {err3, `got ["did:example:a"]:`}} {
		if c.err == nil || !strings.Contains(c.err.Error(), c.want) {
			t.Errorf("err = %v, want it to show %q", c.err, c.want)
		}
	}
}

// A value that is not a NumericDate (RFC 7519 §2) is refused, not read as a
// date.
func TestNumericDate_RefusesWhatIsNotANumber(t *testing.T) {
	for _, raw := range []interface{}{"0", nil, true, []interface{}{0.0}} {
		if sec, err := NumericDate(raw); !errors.Is(err, jose.ErrMalformed) {
			t.Errorf("NumericDate(%#v) = %d, %v, want jose.ErrMalformed", raw, sec, err)
		}
	}
}

// A refusal of a reader whose option is WithExpectedAudience names the aud
// the token carries, what it was compared with, and the option.
func TestCheckExpectedAudience_NamesWhatWasCompared(t *testing.T) {
	claims := map[string]interface{}{"aud": []interface{}{"https://a.example", "https://b.example"}}
	err := CheckExpectedAudience(claims, "https://c.example")
	want := `aud ["https://a.example" "https://b.example"] does not list "https://c.example", the verifier WithExpectedAudience names`
	if !errors.Is(err, jwt.ErrAudience) || !strings.Contains(err.Error(), want) {
		t.Errorf("mismatch: err = %v, want ErrAudience with %q", err, want)
	}
	err = CheckExpectedAudience(map[string]interface{}{"aud": "https://a.example"}, "")
	want = `aud "https://a.example" names a verifier, and WithExpectedAudience names none`
	if !errors.Is(err, jwt.ErrAudience) || !strings.Contains(err.Error(), want) {
		t.Errorf("no audience: err = %v, want ErrAudience with %q", err, want)
	}
	if err := CheckExpectedAudience(map[string]interface{}{"aud": 7.0}, "x"); !errors.Is(err, jose.ErrMalformed) {
		t.Errorf("aud 7: err = %v, want jose.ErrMalformed", err)
	}
	if err := CheckExpectedAudience(map[string]interface{}{}, "x"); err != nil {
		t.Errorf("no aud: err = %v, want accepted", err)
	}
}

// The aud an error message carries is bounded however large the claim is, and
// the work to build it stops at that bound: a holder can sign an aud array of
// any length and send it to a verifier that names no domain.
func TestAudText_Bounded(t *testing.T) {
	big := make([]interface{}, 100000)
	for i := range big {
		big[i] = "https://verifier.example/" + strings.Repeat("x", 40)
	}
	claims := map[string]interface{}{"aud": big}
	if got := AudText(claims); len(got) > errtext.MaxValue+len("...") || !strings.HasPrefix(got, `["https://verifier.example/`) {
		t.Fatalf("AudText = %q (%d bytes), want a quoted prefix of at most %d bytes", got, len(got), errtext.MaxValue+3)
	}
	if allocs := testing.AllocsPerRun(5, func() { AudText(claims) }); allocs > 50 {
		t.Fatalf("AudText made %.0f allocations for a 100000-entry aud, want it to stop at the bound", allocs)
	}
	// Quoting writes a control character as a 4-byte escape, so the bound
	// holds only when the text is clipped after quoting.
	ctl := strings.Repeat("\x01", 2000)
	for _, aud := range []interface{}{ctl, []interface{}{ctl}} {
		if got := AudText(map[string]interface{}{"aud": aud}); len(got) > errtext.MaxValue+len("...") {
			t.Fatalf("AudText of a %T of control characters = %d bytes, want at most %d", aud, len(got), errtext.MaxValue+3)
		}
	}
	if got := AudText(map[string]interface{}{"aud": []interface{}{"a", "b"}}); got != `["a" "b"]` {
		t.Fatalf("AudText = %s, want [\"a\" \"b\"]", got)
	}
	if got := AudText(map[string]interface{}{}); got != "(absent)" {
		t.Fatalf("AudText = %s, want (absent)", got)
	}
}

// The registered claims (RFC 7519 §4.1, RFC 7800 cnf, OpenID Connect nonce) leave; the document and the caller's map stay.
func TestWithoutRegisteredClaims(t *testing.T) {
	payload := map[string]interface{}{
		"@context": "https://www.w3.org/ns/credentials/v2", "issuer": "did:example:issuer", "_sd_alg": "sha-256",
		"iss": "did:example:issuer", "sub": "did:example:subject", "aud": "verifier", "exp": 2.0, "nbf": 1.0,
		"iat": 1.0, "jti": "urn:uuid:a", "cnf": map[string]interface{}{}, "nonce": "n",
	}
	got := WithoutRegisteredClaims(payload)
	if len(got) != 3 || got["@context"] == nil || got["issuer"] == nil || got["_sd_alg"] == nil {
		t.Errorf("document = %v, want @context, issuer and _sd_alg only", got)
	}
	if len(payload) != 12 {
		t.Errorf("the caller's payload changed: %v", payload)
	}
}
