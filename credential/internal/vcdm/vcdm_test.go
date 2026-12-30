package vcdm

import (
	"strings"
	"testing"
	"time"
)

func TestCheckValidity(t *testing.T) {
	now := time.Now()
	at := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }

	cases := []struct {
		name       string
		validFrom  string
		validUntil string
		leeway     time.Duration
		wantErr    string
	}{
		{name: "no window"},
		{name: "inside the window", validFrom: at(-time.Hour), validUntil: at(time.Hour)},
		{name: "not valid yet", validFrom: at(5 * time.Second), wantErr: "credential is not valid yet"},
		{name: "expired", validUntil: at(-5 * time.Second), wantErr: "credential is expired"},
		{name: "validFrom ahead, within leeway", validFrom: at(5 * time.Second), leeway: 10 * time.Second},
		{name: "validFrom ahead, beyond leeway", validFrom: at(15 * time.Second), leeway: 10 * time.Second, wantErr: "credential is not valid yet"},
		{name: "validUntil passed, within leeway", validUntil: at(-5 * time.Second), leeway: 10 * time.Second},
		{name: "validUntil passed, beyond leeway", validUntil: at(-15 * time.Second), leeway: 10 * time.Second, wantErr: "credential is expired"},
		{name: "unparsable validFrom", validFrom: "yesterday", wantErr: "failed to parse validFrom"},
		{name: "unparsable validUntil", validUntil: "tomorrow", wantErr: "failed to parse validUntil"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := map[string]interface{}{}
			if tc.validFrom != "" {
				doc[ValidFrom] = tc.validFrom
			}
			if tc.validUntil != "" {
				doc[ValidUntil] = tc.validUntil
			}
			err := CheckValidity("credential", doc, tc.leeway)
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

// Vectors from the lexical space of XML Schema 1.1 Part 2 dateTime (§3.3.7.2)
// and dateTimeStamp (§3.4.28).
func TestParseDateTime(t *testing.T) {
	utc := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	cases := []struct {
		in        string
		stamp     bool // ParseDateTimeStamp accepts it
		dateTime  bool // ParseDateTime accepts it
		wantInUTC string
	}{
		{"2020-01-01T00:00:00Z", true, true, "2020-01-01T00:00:00Z"},
		{"2020-01-01T07:00:00+07:00", true, true, "2020-01-01T00:00:00Z"},
		{"2020-01-01T00:00:00.25Z", true, true, "2020-01-01T00:00:00.25Z"},
		{"2019-12-31T24:00:00Z", true, true, "2020-01-01T00:00:00Z"},
		{"2020-01-01T00:00:00", false, true, "2020-01-01T00:00:00Z"},
		{"2020-01-01T00:00:00,5Z", false, false, ""},
		{"2020-01-01t00:00:00Z", false, false, ""},
		{"2020-01-01T25:00:00Z", false, false, ""},
		{"2020-13-01T00:00:00Z", false, false, ""},
		{"2020-01-01", false, false, ""},
		{"2020-01-01T00:00:00+15:00", false, false, ""},
		{"2020-02-30T00:00:00Z", false, false, ""},
		{"12020-01-01T00:00:00Z", false, false, ""},
	}
	for _, c := range cases {
		got, err := ParseDateTimeStamp(c.in)
		if (err == nil) != c.stamp {
			t.Errorf("ParseDateTimeStamp(%q) err = %v, want accepted = %v", c.in, err, c.stamp)
		} else if err == nil && !got.Equal(utc(c.wantInUTC)) {
			t.Errorf("ParseDateTimeStamp(%q) = %v, want %s", c.in, got, c.wantInUTC)
		}
		got, err = ParseDateTime(c.in)
		if (err == nil) != c.dateTime {
			t.Errorf("ParseDateTime(%q) err = %v, want accepted = %v", c.in, err, c.dateTime)
		} else if err == nil && !got.Equal(utc(c.wantInUTC)) {
			t.Errorf("ParseDateTime(%q) = %v, want %s", c.in, got, c.wantInUTC)
		}
	}
}

// A value the pattern takes but the calendar does not have is refused with
// the wanted form, not Go's layout, and without the value.
func TestParseDateTime_ErrorText(t *testing.T) {
	for _, in := range []string{"2020-02-30T00:00:00Z", "123456789012345678901234567890-01-01T00:00:00Z", "2020-01-01"} {
		_, err := ParseDateTimeStamp(in)
		if err == nil || !strings.HasPrefix(err.Error(), "want a ") || strings.Contains(err.Error(), in) {
			t.Errorf("%q: err = %v, want a 'want a ...' text without the value", in, err)
		}
	}
}

// VC Data Model 2.0 §5.8: a validFrom or validUntil serialized without an
// offset MUST be interpreted as UTC.
func TestCheckValidity_ZonelessReadAsUTC(t *testing.T) {
	if err := CheckValidity("credential", map[string]interface{}{ValidUntil: "2999-01-01T00:00:00"}, 0); err != nil {
		t.Fatalf("zoneless validUntil refused: %v", err)
	}
	if err := CheckValidity("credential", map[string]interface{}{ValidUntil: "2000-01-01T00:00:00"}, 0); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("err = %v, want expired", err)
	}
}

func TestCheckValidity_DateMemberNotAString(t *testing.T) {
	for _, name := range []string{"validFrom", "validUntil", "issuanceDate", "expirationDate"} {
		err := CheckValidity("credential", map[string]interface{}{name: 1700000000.0}, 0)
		if err == nil || !strings.Contains(err.Error(), "must be a string") {
			t.Errorf("%s: err = %v, want a must-be-a-string error", name, err)
		}
	}
}

// A date member that is there must be a date-time, an empty string included.
func TestCheckValidity_EmptyDateMember(t *testing.T) {
	for _, name := range []string{ValidFrom, ValidUntil, IssuanceDate, ExpirationDate} {
		err := CheckValidity("credential", map[string]interface{}{name: ""}, 0)
		if err == nil || !strings.Contains(err.Error(), "failed to parse "+name) {
			t.Errorf("%s: err = %v, want a parse error", name, err)
		}
	}
}

// TypeKind reads every shape HasType reads: a bare string, a JSON array and a
// Go []string.
func TestTypeKind(t *testing.T) {
	cases := []struct {
		name    string
		typ     interface{}
		vc, vp  bool
		wantErr bool
	}{
		{"string credential", "VerifiableCredential", true, false, false},
		{"string presentation", "VerifiablePresentation", false, true, false},
		{"array credential", []interface{}{"VerifiableCredential", "X"}, true, false, false},
		{"Go slice credential", []string{"VerifiableCredential", "X"}, true, false, false},
		{"Go slice presentation", []string{"VerifiablePresentation"}, false, true, false},
		{"Go slice both", []string{"VerifiablePresentation", "VerifiableCredential"}, false, false, true},
		{"array both", []interface{}{"VerifiableCredential", "VerifiablePresentation"}, false, false, true},
		{"neither", []interface{}{"X"}, false, false, false},
		{"absent", nil, false, false, false},
		{"number", 1.0, false, false, false},
	}
	for _, c := range cases {
		vc, vp, err := TypeKind(c.typ)
		if (err != nil) != c.wantErr || vc != c.vc || vp != c.vp {
			t.Errorf("%s: TypeKind = (%v, %v, %v), want (%v, %v, err=%v)", c.name, vc, vp, err, c.vc, c.vp, c.wantErr)
		}
	}
}

// The instants are Unix times by the Julian day number of the proleptic Gregorian calendar.
func TestParseDateTimeStampOfAnyYear(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	host := time.Local
	time.Local = berlin // the instants are the same on a host whose clock changes
	t.Cleanup(func() { time.Local = host })
	for in, want := range map[string]int64{
		"2020-01-01T07:00:00+07:00":  1577836800,
		"2020-01-01T24:00:00Z":       1577923200,
		"9999-12-31T24:00:00.0Z":     253402300800,
		"10000-01-01T00:00:00Z":      253402300800,
		"10000-01-01T00:00:00+14:00": 253402250400,
		"10096-02-29T00:00:00Z":      256436928000,
		"12000-02-29T24:00:00-05:30": 316521408600,
		"2024-03-31T24:00:00+01:00":  1711926000, // the clock changes in Berlin that day
		"2024-10-27T24:00:00+02:00":  1730066400,
		"12024-10-27T24:00:00+02:00": 317299586400,
		"-0044-03-15T00:00:00Z":      -63549360000,
		"-0044-03-15T00:00:00+01:00": -63549363600,
		"0000-02-29T00:00:00Z":       -62162121600,
		"-0004-02-29T12:00:00Z":      -62288308800,
		"-0000-01-01T00:00:00Z":      -62167219200,
		"999999999-12-31T23:59:59Z":  31556889832780799,
		"-999999999-01-01T00:00:00Z": -31557014135596800,
	} {
		if got, err := ParseDateTimeStampOfAnyYear(in); err != nil || got.Unix() != want {
			t.Errorf("%q = %d, err = %v; want %d", in, got.Unix(), err, want)
		}
	}
	for _, in := range []string{
		"10001-02-29T00:00:00Z",
		"10100-02-29T00:00:00Z",
		"-0001-02-29T00:00:00Z",
		"2020-02-30T24:00:00Z",
		"1000000000-01-01T00:00:00Z",
		"-1000000000-01-01T00:00:00Z",
		"123456789012345678901234567890-01-01T00:00:00Z",
		"02020-01-01T00:00:00Z",
		"2020-01-01T24:00:01Z",
		"10000-01-01T00:00:00",
		"2020-01-01",
		"",
		"-",
		"+2020-01-01T00:00:00Z",
	} {
		if got, err := ParseDateTimeStampOfAnyYear(in); err == nil {
			t.Errorf("%q was read as %v", in, got)
		}
	}
}
