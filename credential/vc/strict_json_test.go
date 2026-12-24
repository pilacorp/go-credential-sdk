package vc_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// A JSON credential two readers may read differently is refused at parse, by
// each entry that reads one.
func TestParseJSON_RefusesAmbiguousDocuments(t *testing.T) {
	parsers := map[string]func([]byte) error{
		"ParseCredential":        func(b []byte) error { _, err := vc.ParseCredential(b); return err },
		"ParseJSONCredential":    func(b []byte) error { _, err := vc.ParseJSONCredential(b); return err },
		"ParseECDSASDCredential": func(b []byte) error { _, err := vc.ParseECDSASDCredential(b); return err },
	}
	const doc = `{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],"issuer":"did:example:a","credentialSubject":{"id":"did:example:s"MORE}}`
	for name, parse := range parsers {
		if err := parse([]byte(strings.Replace(doc, "MORE", "", 1))); err != nil {
			t.Fatalf("%s: the document without the fault: %v", name, err)
		}
		for fault, more := range map[string]string{
			"a name twice":               `,"id":"did:example:b"`,
			"a name twice spelled apart": `,"\u0069d":"did:example:b"`,
			"invalid UTF-8":              ",\"name\":\"\xff\"",
		} {
			if err := parse([]byte(strings.Replace(doc, "MORE", more, 1))); !errors.Is(err, jose.ErrMalformed) {
				t.Errorf("%s, %s: err = %v, want jose.ErrMalformed", name, fault, err)
			}
		}
	}
	for _, input := range []string{``, `not JSON`, `[]`, `{} {}`} {
		if _, err := vc.ParseJSONCredential([]byte(input)); !errors.Is(err, jose.ErrMalformed) || !strings.HasPrefix(err.Error(), "failed to unmarshal credential: ") {
			t.Errorf("%s: err = %v, want jose.ErrMalformed", input, err)
		}
	}
	if _, err := vc.ParseCredential(nil); !errors.Is(err, jose.ErrMalformed) {
		t.Errorf("ParseCredential, empty input: err = %v, want jose.ErrMalformed", err)
	}
	envelope := `{"@context":"https://www.w3.org/ns/credentials/v2","type":"EnvelopedVerifiableCredential","id":"data:application/vc+jwt,a.b.c","id":"data:application/vc+jwt,d.e.f"}`
	if _, err := vc.ParseCredential([]byte(envelope)); !errors.Is(err, jose.ErrMalformed) || !strings.Contains(err.Error(), "appears twice") {
		t.Errorf("an envelope with two ids: err = %v, want the repeated name refused", err)
	}
}

// json.RawMessage reaches the document as the caller wrote it, so a fault the
// parser refuses is refused when the credential is built, in every format.
func TestBuild_RefusesWhatTheParserRefuses(t *testing.T) {
	resolver := vc.WithResolver(vmpkg.NewStaticResolver(vmpkg.NewDIDDocument("did:example:a", vmpkg.VerificationMethodEntry{
		ID: "did:example:a#key-1", Type: "Multikey", Controller: "did:example:a", PublicKeyMultibase: "zDnaee14rnVePYC2aVUHX6pFu9Mhr7viewwx1gPCnKkA3MXTZ",
	})))
	builders := map[string]struct {
		context string
		build   func(vc.CredentialContents) error
	}{
		"JSON-LD":       {"https://www.w3.org/ns/credentials/v2", func(c vc.CredentialContents) error { _, err := vc.NewJSONCredential(c, resolver); return err }},
		"ecdsa-sd-2023": {"https://www.w3.org/ns/credentials/v2", func(c vc.CredentialContents) error { _, err := vc.NewECDSASDCredential(c, resolver); return err }},
		"vc+jwt":        {"https://www.w3.org/ns/credentials/v2", func(c vc.CredentialContents) error { _, err := vc.NewJOSECredential(c, resolver); return err }},
		"vc+cose":       {"https://www.w3.org/ns/credentials/v2", func(c vc.CredentialContents) error { _, err := vc.NewCOSECredential(c, resolver); return err }},
		"VC 1.1 JWT":    {"https://www.w3.org/2018/credentials/v1", func(c vc.CredentialContents) error { _, err := vc.NewJWTCredential(c, resolver); return err }},
	}
	for name, b := range builders {
		build := func(name string) error {
			contents := vc.CredentialContents{
				Context: []interface{}{b.context, map[string]interface{}{"@vocab": "https://example.org/terms#"}},
				Types:   []string{"VerifiableCredential"},
				Issuer:  "did:example:a",
				Subject: []vc.Subject{{ID: "did:example:s", CustomFields: map[string]interface{}{"address": json.RawMessage(name)}}},
			}
			if strings.HasSuffix(b.context, "/v1") {
				contents.ValidFrom = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			}
			return b.build(contents)
		}
		if err := build(`{"city":"A"}`); err != nil {
			t.Errorf("%s: a raw value without the fault: %v", name, err)
		}
		for fault, raw := range map[string]string{
			"a name twice":  `{"city":"A","city":"B"}`,
			"invalid UTF-8": "{\"city\":\"\xff\"}",
		} {
			if err := build(raw); !errors.Is(err, jose.ErrMalformed) {
				t.Errorf("%s, %s: err = %v, want jose.ErrMalformed", name, fault, err)
			}
		}
	}
}

// A nested map stays the caller's after the build, so signing checks it again.
func TestSign_RefusesWhatTheParserRefuses(t *testing.T) {
	did, priv, resolver := joseSetup(t)
	withResolver, provider := vc.WithResolver(resolver), kbIssuerProvider(t, priv)
	contents := func(address map[string]interface{}) vc.CredentialContents {
		return vc.CredentialContents{
			Context: []interface{}{"https://www.w3.org/ns/credentials/v2", map[string]interface{}{"@vocab": "https://example.org/terms#"}},
			Types:   []string{"VerifiableCredential"},
			Issuer:  did,
			Subject: []vc.Subject{{ID: "did:example:s", CustomFields: map[string]interface{}{"address": address}}},
		}
	}
	type credential interface{ GetContents() ([]byte, error) }
	for name, build := range map[string]func(address map[string]interface{}) (credential, func() error, error){
		"JSON-LD, AddProofByProvider": func(address map[string]interface{}) (credential, func() error, error) {
			c, err := vc.NewJSONCredential(contents(address))
			return c, func() error { return c.AddProofByProvider(provider, withResolver) }, err
		},
		"JSON-LD, AddCustomProof": func(address map[string]interface{}) (credential, func() error, error) {
			c, err := vc.NewJSONCredential(contents(address))
			return c, func() error {
				return c.AddCustomProof(&dto.Proof{Type: "DataIntegrityProof", Cryptosuite: "ecdsa-rdfc-2019", ProofPurpose: "assertionMethod",
					VerificationMethod: did + "#key-1", Created: "2026-01-01T00:00:00Z", ProofValue: "z1"}, withResolver)
			}, err
		},
		"ecdsa-sd-2023, AddProofByProvider": func(address map[string]interface{}) (credential, func() error, error) {
			c, err := vc.NewECDSASDCredential(contents(address))
			return c, func() error { return c.AddProofByProvider(provider, []string{"/issuer"}, withResolver) }, err
		},
	} {
		for raw, refused := range map[string]bool{`{"city":"A"}`: false, `{"city":"A","city":"B"}`: true} {
			address := map[string]interface{}{"city": "A"}
			c, sign, err := build(address)
			if err != nil {
				t.Fatal(err)
			}
			address["raw"] = json.RawMessage(raw)
			if err := sign(); errors.Is(err, jose.ErrMalformed) != refused || (err != nil) != refused {
				t.Errorf("%s, %s: err = %v, want refused = %v", name, raw, err, refused)
			}
			if got, err := c.GetContents(); err != nil || strings.Contains(string(got), `"proof"`) == refused {
				t.Errorf("%s, %s: contents = %s, %v, want a proof = %v", name, raw, got, err, !refused)
			}
		}
	}
}

// v1.15.1 built and signed this credential, 70 objects deep; the hash is its
// Hash(). A nesting limit would leave a stored hash that can no longer be
// computed.
func TestParseJSON_DeepCredentialOfV1_15_1(t *testing.T) {
	const (
		did  = "did:example:zz"
		hash = "98b709489023da76471a672fcfe1915de581552b1f74ca9e3d4747a5bfeecdb0"
	)
	raw := `{"@context":["https://www.w3.org/ns/credentials/v2","https://www.w3.org/ns/credentials/examples/v2"],` +
		`"id":"urn:uuid:11111111-1111-4111-8111-111111111111","type":"VerifiableCredential","issuer":"did:example:zz","validFrom":"2026-12-24T20:57:19+07:00",` +
		`"credentialSubject":{"id":"did:example:s","knows":` + strings.Repeat(`{"knows":`, 70) + `"x"` + strings.Repeat(`,"name":"n"}`, 70) + `},` +
		`"proof":{"created":"2026-12-24T14:57:19Z","cryptosuite":"ecdsa-rdfc-2019","proofPurpose":"assertionMethod","type":"DataIntegrityProof","verificationMethod":"did:example:zz#key-1",` +
		`"proofValue":"z5e1Zt8vJizYhrjdPvYDaRvs3LgmDSod6N8wvE3TzNVB9tgVVG4T7UcAEoabttjbAkFSS153Y5eZqRAvRCJ9dYr7w"}}`
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vmpkg.VerificationMethodEntry{
		ID: did + "#key-1", Type: "Multikey", Controller: did, PublicKeyMultibase: "zDnaee14rnVePYC2aVUHX6pFu9Mhr7viewwx1gPCnKkA3MXTZ",
	}))
	c, err := vc.ParseCredential([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Verify(vc.WithResolver(resolver)); err != nil {
		t.Errorf("Verify: %v", err)
	}
	if got, err := c.Hash(); err != nil || got != hash {
		t.Errorf("Hash = %s, %v, want %s", got, err, hash)
	}
	if got, err := vc.LegacyHash(c); err != nil || got != hash {
		t.Errorf("LegacyHash = %s, %v, want %s", got, err, hash)
	}
}
