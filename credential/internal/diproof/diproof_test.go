package diproof

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/jose/jwt"
)

// VC Data Integrity 1.0 §2.1: created and expires, when present, are an XML
// Schema dateTimeStamp, and a processor may consume one without a time zone, as
// CheckDates does for created alone. time.RFC3339 gets the form wrong in both
// directions: it accepts a comma fraction and offsets past +14:00, and refuses
// T24:00:00Z. The SDK holds every type but JwtProof2020 to one form.
func TestCheckDates(t *testing.T) {
	types := []string{"DataIntegrityProof", "JsonWebSignature2020", "EcdsaSecp256k1Signature2019"}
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
		for _, proofType := range types {
			for _, name := range []string{"created", "expires"} {
				err := CheckDates(proofType, map[string]interface{}{name: tc.value})
				if tc.ok && err != nil {
					t.Errorf("%s, %s %v: %v", proofType, name, tc.value, err)
				}
				// The error names the field once.
				if want := "proof." + name; !tc.ok && (err == nil || strings.Count(err.Error(), want) != 1) {
					t.Errorf("%s, %s %v: err = %v, want a refusal naming %s once", proofType, name, tc.value, err, want)
				}
			}
		}
	}
	for _, noZone := range []string{"2026-01-01T00:00:00", "2026-01-01T00:00:00.5", "2026-01-01T24:00:00"} {
		for _, proofType := range types {
			if err := CheckDates(proofType, map[string]interface{}{"created": noZone}); err != nil {
				t.Errorf("%s, created %s: %v", proofType, noZone, err)
			}
			// Whoever writes a date states its zone: the MAY of §2.1 is for a reader.
			for name, err := range map[string]error{
				"expires":          CheckDates(proofType, map[string]interface{}{"expires": noZone}),
				"created, to sign": CheckDatesToSign(proofType, map[string]interface{}{"created": noZone}),
				"expires, to sign": CheckDatesToSign(proofType, map[string]interface{}{"expires": noZone}),
			} {
				if err == nil || !strings.Contains(err.Error(), "time zone") {
					t.Errorf("%s, %s %s: err = %v, want a refusal that asks for the time zone", proofType, name, noZone, err)
				}
			}
		}
	}
	// XML Schema 1.1 Part 2 §5.4: a year a processor does not support "must not be
	// treated as invalid".
	for _, year := range []string{"10000-01-01T00:00:00Z", "-0001-01-01T00:00:00Z"} {
		for _, name := range []string{"created", "expires"} {
			err := CheckDates("DataIntegrityProof", map[string]interface{}{name: year})
			if err == nil || !strings.HasPrefix(err.Error(), "unsupported proof."+name) || strings.Contains(err.Error(), "invalid") || !errors.Is(err, vcdm.ErrUnsupportedYear) {
				t.Errorf("%s %s: err = %v, want it called unsupported, not invalid", name, year, err)
			}
		}
	}
	if err := CheckDates("DataIntegrityProof", map[string]interface{}{"type": "DataIntegrityProof"}); err != nil {
		t.Errorf("a proof that states no date: %v", err)
	}
	for name, check := range map[string]func(string, map[string]interface{}) error{"read": CheckDates, "sign": CheckDatesToSign} {
		if err := check("JwtProof2020", map[string]interface{}{"created": "", "expires": "tomorrow"}); err != nil {
			t.Errorf("%s: the dates of a JwtProof2020 proof were looked at: %v", name, err)
		}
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
	for _, unread := range []string{"tomorrow", "2999-01-01T00:00:00"} { // the second has no time zone
		if err := CheckExpires([]dto.Proof{di(unread)}, 0); err == nil || !strings.Contains(err.Error(), "invalid proof.expires") {
			t.Errorf("expires %s: err = %v, want it refused", unread, err)
		}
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
