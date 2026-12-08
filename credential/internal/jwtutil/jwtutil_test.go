package jwtutil

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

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
		{name: "int64 before the first second time.Time computes", value: int64(-9223372028741760001), wantErr: true},
		{name: "float64 below the first second time.Time computes", value: -9.3e18, wantErr: true},
		{name: "json.Number with a fraction", value: json.Number("1700000000.5"), want: 1700000000},
		{name: "json.Number above 2^53", value: json.Number("9007199254740993"), want: 9007199254740993},
		{name: "int64 at the last second time.Time holds", value: int64(9223371974719179007), want: 9223371974719179007},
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
