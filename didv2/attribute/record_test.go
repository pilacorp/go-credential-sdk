package attribute_test

import (
	"errors"
	"strings"
	"testing"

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
	if err := long.Validate(); err == nil || len(err.Error()) > 300 {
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

// Review of #230 (F5): the decoders read records already on chain, so they
// accept what a chain reader accepts, not only what this SDK writes: a
// JsonWebKey record (did-registrar writes them once #348 is deployed) and a
// padded key (refused only on write). Encoding the same record is refused.
func TestDecodingAcceptsWhatTheChainCarries(t *testing.T) {
	jwk := `{"k":"{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"x\",\"y\":\"y\"}","p":["auth"],"kt":"JsonWebKey"}`
	padded := `{"k":" 0x02aa","p":[]}`

	for _, value := range []string{jwk, padded} {
		rec, err := attribute.DecodeRecord([]byte(value))
		if err != nil {
			t.Errorf("DecodeRecord %s: %v", value, err)

			continue
		}

		if _, err := rec.Encode(); err == nil {
			t.Errorf("Encode accepted %s", value)
		}

		bundle := `[` + strings.Replace(value, "{", `{"id":"#key-3",`, 1) + `]`
		if _, err := attribute.DecodeVMBundle([]byte(bundle)); err != nil {
			t.Errorf("DecodeVMBundle %s: %v", bundle, err)
		}
	}

	rec, err := attribute.DecodeRecord([]byte(jwk))
	if err == nil {
		if _, err := rec.Encode(); !errors.Is(err, attribute.ErrJsonWebKeyNotAccepted) {
			t.Errorf("Encode JsonWebKey: %v", err)
		}
	}
}
