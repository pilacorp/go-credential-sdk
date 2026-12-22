package attribute_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/didv2/attribute"
)

// review-636 S6: Record.Validate refuses what did-registrar refuses before it
// writes a record: a kt its readers do not understand (AttributeRecord.Validate)
// and a key padded with white space (refuseAmbiguousRecord). Each is refused on
// every path that validates: Encode, DecodeRecord and the "vm" bundle.
func TestRecordValidateRefusesWhatTheRegistrarRefuses(t *testing.T) {
	const key = "0x02aa"

	for name, rec := range map[string]attribute.Record{
		"k with a leading space":    {PublicKey: " " + key},
		"k with a trailing newline": {PublicKey: key + "\n"},
		"k only white space":        {PublicKey: "\t"},
		"kt unknown":                {PublicKey: key, KeyType: "Ed25519VerificationKey2020"},
		"kt in another case":        {PublicKey: key, KeyType: "multikey"},
		"kt padded":                 {PublicKey: key, KeyType: "Multikey "},
	} {
		if _, err := rec.Encode(); err == nil {
			t.Errorf("%s: Encode accepted it", name)
		}

		if _, err := attribute.EncodeVMBundle([]attribute.VMRecord{{ID: "#key-1", Record: rec}}); err == nil {
			t.Errorf("%s: EncodeVMBundle accepted it", name)
		}
	}

	// Reading refuses a kt no reader understands, as did-registrar does.
	for _, value := range []string{
		`{"k":"0x02aa","p":[],"kt":"Ed25519VerificationKey2020"}`,
		`{"k":"","p":[]}`,
	} {
		if _, err := attribute.DecodeRecord([]byte(value)); err == nil {
			t.Errorf("DecodeRecord accepted %s", value)
		}

		if _, err := attribute.DecodeVMBundle([]byte(`[` + strings.Replace(value, "{", `{"id":"#key-1",`, 1) + `]`)); err == nil {
			t.Errorf("DecodeVMBundle accepted %s", value)
		}
	}

	// A JsonWebKey is refused by name, through Validate itself.
	jwk := attribute.Record{PublicKey: `{"crv":"P-256"}`, KeyType: attribute.KeyTypeJsonWebKey}
	if err := jwk.Validate(); !errors.Is(err, attribute.ErrJsonWebKeyNotAccepted) {
		t.Errorf("Validate JsonWebKey: %v", err)
	}

	// What the registrar accepts still passes.
	for _, kt := range []string{"", attribute.KeyTypeSecp256k1, attribute.KeyTypeMultikey} {
		rec := attribute.Record{PublicKey: key, Purposes: []string{"auth"}, KeyType: kt}
		if err := rec.Validate(); err != nil {
			t.Errorf("kt %q refused: %v", kt, err)
		}
	}

	// The error does not echo an unbounded value.
	long := attribute.Record{PublicKey: key, KeyType: strings.Repeat("x", 10000)}
	if err := long.Validate(); err == nil || len(err.Error()) > 1024 {
		t.Errorf("long kt: %v", err)
	}
}

// review-636 S7: a method with no purposes publishes "p":[], not "p":null, in a
// key/N record and in a "vm" bundle; the caller's record is not changed.
func TestAMethodWithNoPurposesPublishesAnEmptyList(t *testing.T) {
	rec := attribute.Record{PublicKey: "0x02aa"}

	value, err := rec.Encode()
	if err != nil {
		t.Fatal(err)
	}

	if string(value) != `{"k":"0x02aa","p":[]}` {
		t.Errorf("key/N value %s", value)
	}

	bundle, err := attribute.EncodeVMBundle([]attribute.VMRecord{{ID: "#key-1", Record: rec}})
	if err != nil {
		t.Fatal(err)
	}

	if string(bundle) != `[{"id":"#key-1","k":"0x02aa","p":[]}]` {
		t.Errorf("vm value %s", bundle)
	}

	if rec.Purposes != nil {
		t.Error("Encode changed the caller's record")
	}
}

// The decoders check a value about to be written, so they refuse what
// did-registrar refuses in one, also where encoding/json is lenient.
func TestDecodersRefuseWhatTheRegistrarRefuses(t *testing.T) {
	const kelvin = "\u212a" // K, which encoding/json matches to "k"

	for name, value := range map[string]string{
		"k in two cases":            `{"k":"02aa","K":"03bb","p":[]}`,
		"k twice":                   `{"k":"02aa","k":"02aa","p":[]}`,
		"k in another case":         `{"K":"02aa","p":[]}`,
		"k as a Kelvin sign":        `{"` + kelvin + `":"02aa","p":[]}`,
		"revoked in two cases":      `{"k":"02aa","p":[],"revoked":{"t":"2026-12-08T00:00:00Z","reason":"x"},"Revoked":null}`,
		"reason with a long s":      `{"k":"02aa","p":[],"revoked":{"t":"2026-12-08T00:00:00Z","reaſon":"x"}}`,
		"t in another case":         `{"k":"02aa","p":[],"revoked":{"T":"2026-12-08T00:00:00Z","reason":"x"}}`,
		"an unknown member twice":   `{"k":"02aa","p":[],"x":1,"X":2}`,
		"revoked without a time":    `{"k":"02aa","p":[],"revoked":{}}`,
		"revoked with a blank time": `{"k":"02aa","p":[],"revoked":{"t":" ","reason":"keyCompromise"}}`,
		"revoked with a null time":  `{"k":"02aa","p":[],"revoked":{"t":null,"reason":"keyCompromise"}}`,
		"revoked at another format": `{"k":"02aa","p":[],"revoked":{"t":"yesterday"}}`,
		"revoked at Go's zero time": `{"k":"02aa","p":[],"revoked":{"t":"0001-01-01T00:00:00Z"}}`,
		"revoked in year 0000":      `{"k":"02aa","p":[],"revoked":{"t":"0000-06-01T00:00:00Z"}}`,
		"revoked after 9999 in UTC": `{"k":"02aa","p":[],"revoked":{"t":"9999-12-31T23:59:59-10:00"}}`,
		"a padded key":              `{"k":" 02aa","p":[]}`,
		"no key":                    `{"p":[]}`,
		"an unknown kt":             `{"k":"02aa","p":[],"kt":"Foo"}`,
		"an unknown purpose":        `{"k":"02aa","p":["sign"]}`,
		"a k that is not a string":  `{"k":2,"p":[]}`,
		"9 levels":                  `{"k":"02aa","p":[],"x":[[[[[[[[]]]]]]]]}`,
		"a value that does not end": `{"k":"02aa","p":[]`,
		"nothing":                   ``,
		"1 MB of opening brackets":  strings.Repeat("[", 1<<20),
	} {
		if rec, err := attribute.DecodeRecord([]byte(value)); err == nil || rec != nil {
			t.Errorf("%s: DecodeRecord gave %+v, %v", name, rec, err)
		}

		bundle := "[" + strings.Replace(value, "{", `{"id":"#key-1",`, 1) + "]"
		if records, err := attribute.DecodeVMBundle([]byte(bundle)); err == nil || records != nil {
			t.Errorf("%s: DecodeVMBundle gave %+v, %v", name, records, err)
		}
	}

	const record, bundle = `{"k":"02aa","p":[]}`, `[{"id":"#key-1","k":"02aa","p":[]}]`
	if _, err := attribute.DecodeRecord([]byte(record + "{}")); err == nil {
		t.Error("DecodeRecord accepted data after the value")
	}

	for name, value := range map[string]string{
		"data after the value":   bundle + "{}",
		"no record":              `[]`,
		"an id twice":            `[{"id":"#key-1","k":"02aa","p":[]},{"id":"#KEY-1","k":"02bb","p":[]}]`,
		"an id with no fragment": `[{"id":"#","k":"02aa","p":[]}]`,
		"an id with no #":        `[{"id":"key-1","k":"02aa","p":[]}]`,
		"an id in another case":  `[{"ID":"#key-1","k":"02aa","p":[]}]`,
	} {
		if _, err := attribute.DecodeVMBundle([]byte(value)); err == nil {
			t.Errorf("%s: DecodeVMBundle accepted it", name)
		}
	}

	jwk := `{"k":"{}","p":["auth"],"kt":"JsonWebKey"}`
	if _, err := attribute.DecodeRecord([]byte(jwk)); !errors.Is(err, attribute.ErrJsonWebKeyNotAccepted) {
		t.Errorf("JsonWebKey: %v", err)
	}
}

// did-registrar ignores a member it does not know, and reads up to 8 levels.
func TestDecodersIgnoreAnUnknownMember(t *testing.T) {
	for _, value := range []string{
		`{"k":"02aa","p":["auth"],"x":1}`,
		`{"k":"02aa","p":["auth"],"x":[[[[[[[]]]]]]]}`, // 8 levels
	} {
		rec, err := attribute.DecodeRecord([]byte(value))
		if err != nil || rec.PublicKey != "02aa" || !slices.Equal(rec.Purposes, []string{"auth"}) {
			t.Errorf("%s: %+v, %v", value, rec, err)
		}
	}
}

// What a decoder accepts encodes to the same record, and back.
func TestRecordsRoundTrip(t *testing.T) {
	for _, value := range []string{
		`{"k":"02aa","p":[]}`,
		`{"k":"02aa","p":["assert","auth"],"kt":"EcdsaSecp256k1VerificationKey2019"}`,
		`{"k":"zDn","p":["auth"],"kt":"Multikey","revoked":{"t":"2026-12-08T01:02:03.5Z","reason":"keyCompromise"}}`,
	} {
		rec, err := attribute.DecodeRecord([]byte(value))
		if err != nil {
			t.Fatalf("%s: %v", value, err)
		}

		if got, err := rec.Encode(); err != nil || string(got) != value {
			t.Errorf("%s encoded as %s, %v", value, got, err)
		}

		bundle := "[" + strings.Replace(value, "{", `{"id":"#key-1",`, 1) + "]"

		records, err := attribute.DecodeVMBundle([]byte(bundle))
		if err != nil {
			t.Fatalf("%s: %v", bundle, err)
		}

		if got, err := attribute.EncodeVMBundle(records); err != nil || string(got) != bundle {
			t.Errorf("%s encoded as %s, %v", bundle, got, err)
		}
	}

	// time.Parse reads an offset of 24 hours, which time.Time refuses to write;
	// the record writes the instant in UTC.
	rec, err := attribute.DecodeRecord([]byte(`{"k":"02aa","p":[],"revoked":{"t":"2026-01-02T00:00:00+24:00","reason":""}}`))
	if err != nil {
		t.Fatal(err)
	}

	if got, err := rec.Encode(); err != nil || string(got) != `{"k":"02aa","p":[],"revoked":{"t":"2026-01-01T00:00:00Z","reason":""}}` {
		t.Errorf("+24:00 encoded as %s, %v", got, err)
	}
}

// did-registrar answers a revocation time as a protobuf Timestamp: years 0001
// to 9999 in UTC, without Go's zero time.
func TestRevocationTimeRange(t *testing.T) {
	for text, want := range map[string]string{
		"0001-01-01T00:00:00Z":         "",
		"0000-06-01T00:00:00Z":         "",
		"9999-12-31T23:59:59-10:00":    "",
		"0001-01-01T00:00:01Z":         "0001-01-01T00:00:01Z",
		"9999-12-31T23:59:59Z":         "9999-12-31T23:59:59Z",
		"+10000-01-01T09:59:59+10":     "9999-12-31T23:59:59Z",
		"2026-12-08T07:06:30+07:06:30": "2026-12-08T00:00:00Z",
	} {
		var at time.Time
		switch text { // two times RFC 3339 cannot spell
		case "+10000-01-01T09:59:59+10":
			at = time.Date(10000, 1, 1, 9, 59, 59, 0, time.FixedZone("", 10*3600))
		case "2026-12-08T07:06:30+07:06:30":
			at = time.Date(2026, 12, 8, 7, 6, 30, 0, time.FixedZone("", 7*3600+6*60+30))
		default:
			var err error
			if at, err = time.Parse(time.RFC3339, text); err != nil {
				t.Fatal(err)
			}
		}

		rec := attribute.Record{PublicKey: "02aa", Revoked: &attribute.RevokedRecord{Time: at}}

		value, err := rec.Encode()
		if (err == nil) != (want != "") || (rec.Validate() == nil) != (want != "") {
			t.Errorf("%s: Encode %v, Validate %v", text, err, rec.Validate())
		}

		if err == nil && string(value) != `{"k":"02aa","p":[],"revoked":{"t":"`+want+`","reason":""}}` {
			t.Errorf("%s: %s", text, value)
		}

		if _, err := attribute.EncodeVMBundle([]attribute.VMRecord{{ID: "#key-1", Record: rec}}); (err == nil) != (want != "") {
			t.Errorf("%s: EncodeVMBundle %v", text, err)
		}

		if !rec.Revoked.Time.Equal(at) || rec.Revoked.Time.Location() != at.Location() {
			t.Errorf("%s: Encode changed the caller's record", text)
		}
	}
}

// One long value of the input is cut and escaped in an error.
func TestErrorsBoundTheInput(t *testing.T) {
	long := strings.Repeat("a\n", 1<<19)
	quoted, err := json.Marshal(long)
	if err != nil {
		t.Fatal(err)
	}

	number := strings.Repeat("9", 1<<20)
	doc := fixedDocument()
	withMetadata := fixedDocument()
	withMetadata.DocumentMetadata = map[string]any{"n": json.Number(number)}
	notANumber := fixedDocument()
	notANumber.DocumentMetadata = map[string]any{"n": json.Number(long)}
	longID := fixedDocument()
	longID.VerificationMethod[1].Id = long

	decode := func(value string) error {
		_, err := attribute.DecodeRecord([]byte(value))

		return err
	}
	attr := func(_ string, _ []byte, err error) error { return err }

	for name, err := range map[string]error{
		"purpose":     decode(`{"k":"02aa","p":[` + string(quoted) + `]}`),
		"kt":          decode(`{"k":"02aa","p":[],"kt":` + string(quoted) + `}`),
		"k":           decode(`{"k":` + string(quoted) + `,"p":[]}`),
		"member name": decode(`{` + string(quoted) + `:1,` + string(quoted) + `:1}`),
		"t":           decode(`{"k":"02aa","p":[],"revoked":{"t":` + string(quoted) + `}}`),
		"number":      decode(`{"k":` + number + `,"p":[]}`),
		"id":          (attribute.VMRecord{ID: long}).Validate(),
		"kid":         attr(attribute.KeyAttribute(doc, long)),
		"method id":   attr(attribute.BundleAttribute(longID)),
		"NameFor":     func() error { _, err := attribute.NameFor(long); return err }(),
		"name":        func() error { _, err := attribute.NameToBytes32(long); return err }(),
		"metadata that does not encode": func() error {
			_, err := attribute.RevokeVerificationMethod(notANumber, "#key-2", "superseded", time.Time{})

			return err
		}(),
		"metadata": func() error {
			_, err := attribute.RevokeVerificationMethod(withMetadata, "#key-2", "superseded", time.Time{})

			return err
		}(),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if text := err.Error(); len(text) >= 1024 || strings.Contains(text, "\n") {
			t.Errorf("%s: an error of %d bytes: %.200q", name, len(text), text)
		}
	}
}

// A revoked block that cannot be read is answered with what to write, not with
// the Go type it did not fit.
func TestRevokedErrorsSayWhatToWrite(t *testing.T) {
	for value, want := range map[string]string{
		`"x"`:       `decode attribute record: revoked must be an object whose "t" and "reason" are strings`,
		`{"t":1}`:   `decode attribute record: revoked must be an object whose "t" and "reason" are strings`,
		`{"t":"x"}`: `decode attribute record: revoked.t "x" is not a time such as 2026-01-31T00:00:00Z`,
	} {
		_, err := attribute.DecodeRecord([]byte(`{"k":"02aa","p":[],"revoked":` + value + `}`))
		if err == nil || err.Error() != want {
			t.Errorf("%s: %v", value, err)
		}
	}
}

// Review of #230 (N2): on write, an unknown kt is answered with the kinds that
// can be written; JsonWebKey is not one of them yet.
func TestWriteRefusalDoesNotOfferJsonWebKey(t *testing.T) {
	err := (&attribute.Record{PublicKey: "0x02aa", KeyType: "Ed25519VerificationKey2020"}).Validate()
	if err == nil || strings.Contains(err.Error(), attribute.KeyTypeJsonWebKey) {
		t.Errorf("write refusal: %v", err)
	}
}
