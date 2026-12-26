package diproof

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/jose/jwt"
)

// VC Data Integrity 1.0 §2.1: created and expires, when present, are an XML
// Schema dateTimeStamp. time.RFC3339 gets this wrong in both directions: it
// accepts a comma fraction and offsets past +14:00, and refuses T24:00:00Z.
func TestCheckDates(t *testing.T) {
	for _, tc := range []struct {
		value interface{}
		ok    bool
	}{
		{"2026-01-01T00:00:00Z", true},
		{"2026-01-01T00:00:00+09:00", true},
		{"2026-01-01T00:00:00-05:30", true},
		{"2026-01-01T00:00:00.123Z", true},
		{"2026-01-01T00:00:00.123456789Z", true},
		{"2026-01-01T24:00:00Z", true},      // end of day is valid
		{"2026-01-01T24:00:00.0Z", true},    // end of day with zero fraction
		{"2026-01-01T00:00:00+14:00", true}, // max offset
		{"2026-01-01T00:00:00-00:00", true}, // negative zero offset

		{"2026-01-01T00:00:00,5Z", false},    // comma fraction: not dateTimeStamp
		{"2026-01-01T00:00:00+14:01", false}, // offset past +14:00
		{"2026-01-01T00:00:00+23:59", false}, // RFC3339 accepts; dateTimeStamp refuses
		{"2026-01-01T00:00:00", false},       // missing time zone
		{"yesterday", false},
		{"", false},
		{nil, false},
		{42, false},
		{"2026-01-01", false},           // date only
		{"2026-01-01T24:00:01Z", false}, // past end of day
		{"2026-01-01T24:01:00Z", false}, // past end of day
		{"2026-01-01T25:00:00Z", false}, // hour 25
		{"2026-01-01T00:60:00Z", false}, // minute 60
		{"2026-01-01T00:00:60Z", false}, // second 60
	} {
		for _, name := range []string{"created", "expires"} {
			err := CheckDates("DataIntegrityProof", map[string]interface{}{name: tc.value})
			if tc.ok && err != nil {
				t.Errorf("%s %v: %v", name, tc.value, err)
			}
			// The error names the field once.
			if want := "proof." + name; !tc.ok && (err == nil || strings.Count(err.Error(), want) != 1) {
				t.Errorf("%s %v: err = %v, want a refusal naming %s once", name, tc.value, err, want)
			}
		}
	}
	if err := CheckDates("DataIntegrityProof", map[string]interface{}{"type": "DataIntegrityProof"}); err != nil {
		t.Errorf("a proof that states no date: %v", err)
	}
	if err := CheckDates("JwtProof2020", map[string]interface{}{"created": ""}); err != nil {
		t.Errorf("created on a JwtProof2020 proof was read: %v", err)
	}
}

// T24:00:00Z is 00:00:00 on the next day, and a proof is expired at its
// expires, not only after it. One expired proof refuses the set.
func TestCheckExpires(t *testing.T) {
	now := time.Now().UTC()
	stamp := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339Nano) }
	di := func(expires string) dto.Proof { return dto.Proof{Type: "DataIntegrityProof", Expires: expires} }
	for _, tc := range []struct {
		name    string
		proofs  []dto.Proof
		leeway  time.Duration
		expired bool
	}{
		{"no expires", []dto.Proof{di("")}, 0, false},
		{"ahead", []dto.Proof{di(stamp(time.Hour))}, 0, false},
		{"at this moment", []dto.Proof{di(stamp(0))}, 0, true},
		{"past", []dto.Proof{di("2020-07-11T19:14:04Z")}, 0, true},
		{"past, within the leeway", []dto.Proof{di(stamp(-30 * time.Second))}, time.Minute, false},
		{"past the leeway", []dto.Proof{di(stamp(-2 * time.Minute))}, time.Minute, true},
		{"end of yesterday", []dto.Proof{di(now.AddDate(0, 0, -1).Format("2006-01-02") + "T24:00:00Z")}, 0, true},
		{"end of today", []dto.Proof{di(now.Format("2006-01-02") + "T24:00:00Z")}, 0, false},
		{"one of a set", []dto.Proof{di(stamp(time.Hour)), di(stamp(-time.Hour))}, 0, true},
		{"on a JwtProof2020 proof", []dto.Proof{{Type: "JwtProof2020", Expires: "2020-07-11T19:14:04Z"}}, 0, false},
	} {
		if err := CheckExpires(tc.proofs, tc.leeway); errors.Is(err, jwt.ErrExpired) != tc.expired || !tc.expired && err != nil {
			t.Errorf("%s: err = %v, want expired %v", tc.name, err, tc.expired)
		}
	}
	if err := CheckExpires([]dto.Proof{di("tomorrow")}, 0); err == nil || !strings.Contains(err.Error(), "invalid proof.expires") {
		t.Errorf("an unreadable expires: err = %v", err)
	}
}

// A "" stays in Extra when a proof is read from a document, a null does not, and
// WithoutEmptyMembers drops from a copy what a typed field would have lost.
func TestFromDocument_EmptyMembers(t *testing.T) {
	p := FromDocument(map[string]interface{}{"type": "DataIntegrityProof", "x": "", "domain": "", "challenge": "", "id": "", "jws": "", "nonce": nil, "expires": 7.0})
	kept := map[string]interface{}{"x": "", "challenge": "", "id": "", "jws": "", "expires": 7.0}
	if p.Type != "DataIntegrityProof" || !reflect.DeepEqual(p.Extra, kept) {
		t.Fatalf("Type = %q, Extra = %v, want %v", p.Type, p.Extra, kept)
	}
	without, had := WithoutEmptyMembers(p)
	if want := map[string]interface{}{"x": "", "expires": 7.0}; !had || !reflect.DeepEqual(without.Extra, want) {
		t.Errorf("had = %v, Extra = %v, want %v", had, without.Extra, want)
	}
	if !reflect.DeepEqual(without.Domain, dto.StringOrStrings{""}) {
		t.Errorf("Domain = %q", without.Domain)
	}
	if !reflect.DeepEqual(p.Extra, kept) {
		t.Errorf("the proof it was called on now has Extra %v", p.Extra)
	}
	if _, had := WithoutEmptyMembers(without); had {
		t.Error("a proof without such a member is reported as one that had it")
	}
}
