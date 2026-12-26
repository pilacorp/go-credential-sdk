package vc_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// legacyHexUntypedResolver resolves the issuer of legacyHexUntypedVC.
func legacyHexUntypedResolver() vmpkg.ResolverProvider {
	const did = "did:example:legacy-untyped"
	return vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vmpkg.NewSecp256k1VM(did, "key-1",
		"044e3b81af9c2234cad09d679ce6035ed1392347ce64ce405f5dcd36228a25de6e47fd35c4215d1edf53e6f83de344615ce719bdb0fd878f6ed76f06dd277956de")))
}

// withMembers returns legacyHexUntypedVC with members replaced; nil deletes.
func withMembers(t *testing.T, members map[string]interface{}) []byte {
	t.Helper()
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(legacyHexUntypedVC), &doc); err != nil {
		t.Fatal(err)
	}
	for k, v := range members {
		if doc[k] = v; v == nil {
			delete(doc, k)
		}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A parse that verifies nothing reads a credential whose type lacks
// VerifiableCredential, so its hash can be computed. Verify holds it to the
// type (VC Data Model 1.1 §4.3, 2.0 §4.5), and lifts that under
// WithLegacyDocuments only where nothing the holder adds can use it.
func TestParse_ReadsAnUntypedCredentialAndVerifyRefusesIt(t *testing.T) {
	s := newAudSigner(t, "did:example:parse-type")
	jwtWithType := func(typ interface{}) []byte {
		payload := vc11Payload(s.did)
		payload["vc"].(map[string]interface{})["type"] = typ
		return []byte(s.jws(t, "JWT", payload))
	}
	var hex map[string]interface{}
	if err := json.Unmarshal([]byte(legacyHexUntypedVC), &hex); err != nil {
		t.Fatal(err)
	}
	multibase := map[string]interface{}{
		"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019", "proofPurpose": "assertionMethod",
		"created": "2026-04-16T16:46:26Z", "verificationMethod": "did:example:legacy-untyped#key-1",
		"proofValue": "z3FXQjecWufY46yg5abdVZsXqLhxhueuSoZgNSARiKBk9czhSePTFehP8c3PGfb6a22gkfUKods5D2UAUL5n2Brbx",
	}
	const wantType = "must include VerifiableCredential"
	for _, tc := range []struct {
		name string
		raw  []byte
		// legacy is the refusal under WithLegacyDocuments; "" verifies.
		legacy string
	}{
		{"JSON-LD, hex proof", []byte(legacyHexUntypedVC), ""},
		{"JSON-LD, multibase proof", withMembers(t, map[string]interface{}{"proof": multibase}), wantType},
		{"JSON-LD, a hex proof beside a multibase one", withMembers(t, map[string]interface{}{"proof": []interface{}{hex["proof"], multibase}}), wantType},
		{"JSON-LD, no proof", withMembers(t, map[string]interface{}{"proof": nil}), wantType},
		{"VC 1.1 JWT", jwtWithType([]string{"EmployeeCredential"}), ""},
		{"VC 1.1 JWT, no type", jwtWithType(nil), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolver := vc.WithResolver(legacyHexUntypedResolver())
			if strings.HasPrefix(tc.name, "VC 1.1 JWT") {
				resolver = vc.WithResolver(s.resolver)
			}
			cred, err := vc.ParseCredential(tc.raw)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			for route, err := range map[string]error{
				"Verify": cred.Verify(resolver),
				"parse with WithVerifyProof": func() error {
					_, err := vc.ParseCredential(tc.raw, vc.WithVerifyProof(), resolver)
					return err
				}(),
			} {
				if !errors.Is(err, vc.ErrNonConformingDocument) || !strings.Contains(err.Error(), "type") {
					t.Errorf("%s: err = %v, want ErrNonConformingDocument naming the type", route, err)
				}
			}
			err = cred.Verify(resolver, vc.WithLegacyDocuments())
			if tc.legacy == "" && err != nil || tc.legacy != "" && (!errors.Is(err, vc.ErrNonConformingDocument) || !strings.Contains(err.Error(), tc.legacy)) {
				t.Errorf("Verify under WithLegacyDocuments: err = %v, want %q", err, tc.legacy)
			}
		})
	}
}

// Checks that verify nothing decide on what they read alone, not on the type.
func TestParse_ExpiryAndSchemaAloneDoNotReadTheType(t *testing.T) {
	schema := vc.WithSchemaLoader(func(string) ([]byte, error) {
		return []byte(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["issuer"]}`), nil
	})
	raw := withMembers(t, map[string]interface{}{
		"credentialSchema": map[string]interface{}{"id": "https://schemas.invalid/1", "type": "JsonSchema"}})
	for name, opt := range map[string]vc.CredentialOpt{
		"expiry": vc.WithCheckExpiration(), "schema": vc.WithSchemaValidation(),
	} {
		if _, err := vc.ParseCredential(raw, opt, schema); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	expired := withMembers(t, map[string]interface{}{"validUntil": "2026-04-17T00:00:00Z"})
	if _, err := vc.ParseCredential(expired, vc.WithCheckExpiration()); err == nil {
		t.Error("an expired untyped credential passed WithCheckExpiration")
	}
}

// ParseJSONCredential gives no credential beside the error of a document it
// refuses: one without a member every credential carries, or a presentation.
func TestParseJSONCredential_ReturnsNilForADocumentItRefuses(t *testing.T) {
	for name, members := range map[string]map[string]interface{}{
		"no @context":          {"@context": nil},
		"no type":              {"type": nil},
		"an empty object type": {"type": map[string]interface{}{}},
		"no issuer":            {"issuer": nil},
		"no credentialSubject": {"credentialSubject": nil},
		"a presentation":       {"type": "VerifiablePresentation"},
		"both kinds":           {"type": []string{"VerifiableCredential", "VerifiablePresentation"}},
	} {
		for option, opts := range map[string][]vc.CredentialOpt{"no option": nil, "WithLegacyDocuments": {vc.WithLegacyDocuments()}} {
			cred, err := vc.ParseJSONCredential(withMembers(t, members), opts...)
			if !errors.Is(err, vc.ErrNonConformingDocument) || cred != nil {
				t.Errorf("%s, %s: cred = %v, err = %v; want nil and ErrNonConformingDocument", name, option, cred, err)
			}
		}
	}
}

// untypedDoc is a credential typed without VerifiableCredential whose every
// term is defined all the same, so only its type can be the reason to refuse it.
func untypedDoc(t *testing.T, did string) []byte {
	t.Helper()
	return dataModelDoc(t, did, []string{contextV2, "https://www.w3.org/ns/credentials/examples/v2"},
		map[string]interface{}{"type": "EmployeeCredential"})
}

// Parsing an untyped credential does not make it one the SDK signs.
func TestParse_AnUntypedCredentialIsNotSigned(t *testing.T) {
	s := newAudSigner(t, "did:example:parse-type-sign")
	raw := untypedDoc(t, s.did)
	opts := []vc.CredentialOpt{vc.WithResolver(s.resolver), vc.WithVerificationMethodKey("key-1")}
	plain, err := vc.ParseJSONCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := vc.ParseECDSASDCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"JSONCredential":    plain.AddProofByProvider(s.prov, opts...),
		"ECDSASDCredential": sd.AddProofByProvider(s.prov, nil, opts...),
	} {
		if !errors.Is(err, vc.ErrNonConformingDocument) || !strings.Contains(err.Error(), "must include VerifiableCredential") {
			t.Errorf("%s: err = %v, want the type refused", name, err)
		}
	}
}

// Verify refuses what an untyped ecdsa-sd base derives to, under
// WithLegacyDocuments too, so Derive tells the holder.
func TestDerive_RefusesAnUntypedBase(t *testing.T) {
	s := newAudSigner(t, "did:example:parse-type-derive-untyped")
	var doc jsonmap.JSONMap
	if err := json.Unmarshal(untypedDoc(t, s.did), &doc); err != nil {
		t.Fatal(err)
	}
	if err := doc.AddECDSASDBaseProof(s.prov, s.kid, "assertionMethod", []string{"/issuer"}); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	base, err := vc.ParseECDSASDCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	derived, err := base.Derive([]string{"/credentialSubject"})
	if derived != nil || !errors.Is(err, vc.ErrNonConformingDocument) || !strings.Contains(err.Error(), "must include VerifiableCredential") {
		t.Fatalf("derived = %v, err = %v, want nil and the type refused", derived, err)
	}
}

// Derive returns a credential no parse has read, so Verify itself has to miss
// the members it hides, under WithLegacyDocuments too. The base has a status
// without a type, as an older release could sign; Derive leaves such a base's
// result to the verifier.
func TestVerify_LegacyDocumentsRefusesADerivedCredentialWithoutAMember(t *testing.T) {
	s := newAudSigner(t, "did:example:parse-type-derive")
	for member, mandatory := range map[string][]string{"issuer": {"/credentialSubject"}, "credentialSubject": {"/issuer"}} {
		t.Run(member, func(t *testing.T) {
			var doc jsonmap.JSONMap
			if err := json.Unmarshal(dataModelDoc(t, s.did, []string{contextV2}, map[string]interface{}{
				"credentialSubject": map[string]interface{}{"id": "did:example:subject", "name": "a name"},
				"credentialStatus":  map[string]interface{}{"id": "https://status.example/1"},
			}), &doc); err != nil {
				t.Fatal(err)
			}
			if err := doc.AddECDSASDBaseProof(s.prov, s.kid, "assertionMethod", mandatory); err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			base, err := vc.ParseECDSASDCredential(raw)
			if err != nil {
				t.Fatal(err)
			}
			derived, err := base.Derive(nil)
			if err != nil {
				t.Fatal(err)
			}
			err = derived.Verify(vc.WithResolver(s.resolver), vc.WithLegacyDocuments())
			if !errors.Is(err, vc.ErrNonConformingDocument) || !strings.Contains(err.Error(), "missing "+member) {
				t.Fatalf("err = %v, want ErrNonConformingDocument for the missing %s", err, member)
			}
		})
	}
}

// A holder who checks the credentials it presents accepts an untyped one only
// by naming the option.
func TestVP_SigningOverAnUntypedCredentialNeedsLegacyDocuments(t *testing.T) {
	// examples/v2 defines the subject's name also under a type that lacks
	// VerifiableCredential: a presentation is signed only over defined terms.
	contexts := []interface{}{contextV2, "https://www.w3.org/ns/credentials/examples/v2"}
	const issuer = "did:example:parse-type-issuer"
	raw, resolver := signedHexVC(t, issuer, map[string]interface{}{
		"@context": contexts, "id": "urn:uuid:9a1d6f0e-0000-4000-8000-000000000002", "type": []interface{}{"EmployeeCredential"},
		"issuer": issuer, "validFrom": "2025-01-01T00:00:00Z",
		"credentialSubject": map[string]interface{}{"id": "did:example:subject", "name": "Test Holder"},
	})
	cred, err := vc.ParseCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	holder := newAudSigner(t, "did:example:parse-type-holder")
	sign := func(opts ...vc.CredentialOpt) error {
		pres, err := vp.NewJSONPresentation(vp.PresentationContents{
			Context: contexts, Types: []string{"VerifiablePresentation"}, Holder: holder.did,
			VerifiableCredentials: []vc.Credential{cred},
		})
		if err != nil {
			t.Fatal(err)
		}
		return pres.AddProofByProvider(holder.prov, vp.WithResolver(holder.resolver), vp.WithVerificationMethodKey("key-1"),
			vp.WithVCValidation(append(opts, vc.WithResolver(resolver))...))
	}
	if err := sign(); !errors.Is(err, vc.ErrNonConformingDocument) || !strings.Contains(err.Error(), "must include VerifiableCredential") {
		t.Errorf("without the option: err = %v, want the credential's type refused", err)
	}
	if err := sign(vc.WithLegacyDocuments()); err != nil {
		t.Errorf("with vc.WithLegacyDocuments: %v", err)
	}
}

// Accepted on purpose: the form a hex proof signs does not hold
// how a name is spelled, so a hex presentation with its type and holder written
// as full IRIs, a subject and another DID's issuer added, verifies as a
// credential with the holder's key. Refusing it would also refuse old
// credentials that embed a presentation. The issuer check stops it when the
// issuer added is not the holder's own DID, unless the caller waives that too.
func TestVerify_LegacyDocumentsAcceptsARetypedHexPresentation(t *testing.T) {
	const holder = "did:example:retyped-holder"
	raw, resolver := signedHex(t, holder, "authentication", map[string]interface{}{
		"@context": []interface{}{contextV2}, "id": "urn:uuid:9a1d6f0e-0000-4000-8000-000000000003",
		"type": []interface{}{"VerifiablePresentation"}, "holder": holder,
	})
	var doc map[string]interface{}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["type"] = []interface{}{"https://www.w3.org/2018/credentials#VerifiablePresentation"}
	delete(doc, "holder")
	doc["https://www.w3.org/2018/credentials#holder"] = map[string]interface{}{"id": holder}
	doc["issuer"] = "did:example:retyped-other-issuer"
	doc["credentialSubject"] = map[string]interface{}{"id": "did:example:subject"}
	doc["proof"].(map[string]interface{})["proofPurpose"] = "assertionMethod" // unsigned in a hex proof
	retyped, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	carrying, err := json.Marshal(map[string]interface{}{
		"@context": []interface{}{contextV2}, "type": []interface{}{"VerifiablePresentation"},
		"holder": holder, "verifiableCredential": []interface{}{doc},
	})
	if err != nil {
		t.Fatal(err)
	}

	resolve := vc.WithResolver(resolver)
	alone := func(opts ...vc.CredentialOpt) error {
		_, err := vc.ParseCredential(retyped, append(opts, vc.WithVerifyProof(), resolve)...)
		return err
	}
	carried := func(opts ...vp.PresentationOpt) error {
		_, err := vp.ParsePresentation(carrying, opts...)
		return err
	}
	if err := alone(); !errors.Is(err, vc.ErrNonConformingDocument) {
		t.Errorf("alone, no option: err = %v, want ErrNonConformingDocument", err)
	}
	if err := carried(vp.WithVCValidation(resolve)); !errors.Is(err, vc.ErrNonConformingDocument) {
		t.Errorf("carried, no option: err = %v, want ErrNonConformingDocument", err)
	}
	if err := alone(vc.WithLegacyDocuments()); !errors.Is(err, vc.ErrSignerNotIssuer) {
		t.Errorf("alone, vc.WithLegacyDocuments: err = %v, want ErrSignerNotIssuer", err)
	}
	waived := vc.WithIssuerMatchNotRequired()
	if err := alone(vc.WithLegacyDocuments(), waived); err != nil {
		t.Errorf("alone, vc.WithLegacyDocuments: %v", err)
	}
	if err := carried(vp.WithLegacyDocuments(), vp.WithVCValidation(resolve, waived)); err != nil {
		t.Errorf("carried, vp.WithLegacyDocuments: %v", err)
	}
	if err := carried(vp.WithVCValidation(resolve, waived, vc.WithLegacyDocuments())); err != nil {
		t.Errorf("carried, vc.WithLegacyDocuments through WithVCValidation: %v", err)
	}
}

// Verify checks every @context before the type, so its error tells a caller who
// hashes an untyped credential whether Hash would load an unapproved context.
func TestVerify_ChecksTheContextBeforeTheType(t *testing.T) {
	s := newAudSigner(t, "did:example:context-before-type")
	untyped := func() jsonmap.JSONMap {
		var doc jsonmap.JSONMap
		raw := dataModelDoc(t, s.did, []string{contextV2, "https://www.w3.org/ns/credentials/examples/v2"},
			map[string]interface{}{"type": []string{"EmployeeCredential"}})
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	multibase, base := untyped(), untyped()
	if err := multibase.AddECDSAProof(s.prov, s.kid, "assertionMethod"); err != nil {
		t.Fatal(err)
	}
	if err := base.AddECDSASDBaseProof(s.prov, s.kid, "assertionMethod", []string{"/issuer"}); err != nil {
		t.Fatal(err)
	}
	hex, hexResolver := signedHex(t, "did:example:context-before-type-hex", "assertionMethod", untyped())
	encode := func(v interface{}) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	const unapproved = "https://unapproved.example/v1"
	for name, tc := range map[string]struct {
		raw      []byte
		resolver vmpkg.ResolverProvider
	}{
		"multibase":     {encode(multibase), s.resolver},
		"ecdsa-sd base": {encode(base), s.resolver},
		"legacy hex":    {hex, hexResolver},
	} {
		for where, edit := range map[string]func(doc map[string]interface{}){
			"": func(map[string]interface{}) {},
			"root": func(doc map[string]interface{}) {
				doc["@context"] = append(doc["@context"].([]interface{}), unapproved)
			},
			"proof": func(doc map[string]interface{}) {
				if list, ok := doc["proof"].([]interface{}); ok {
					doc["proof"] = list[0]
				}
				doc["proof"].(map[string]interface{})["@context"] = unapproved
			},
			// The gate cannot read this list, so the type error would mislead.
			"root, unreadable proof list": func(doc map[string]interface{}) {
				doc["@context"] = append(doc["@context"].([]interface{}), unapproved)
				list, ok := doc["proof"].([]interface{})
				if !ok {
					list = []interface{}{doc["proof"]}
				}
				doc["proof"] = append(list, "x")
			},
		} {
			var doc map[string]interface{}
			if err := json.Unmarshal(tc.raw, &doc); err != nil {
				t.Fatal(err)
			}
			edit(doc)
			cred, err := vc.ParseCredential(encode(doc))
			if err != nil {
				t.Fatalf("%s, %q: parse: %v", name, where, err)
			}
			want := vc.ErrUnknownContext
			if where == "" {
				want = vc.ErrNonConformingDocument
			}
			err = cred.Verify(vc.WithResolver(tc.resolver))
			if where == "root, unreadable proof list" {
				if err == nil || errors.Is(err, vc.ErrNonConformingDocument) || !strings.Contains(err.Error(), "failed to parse proof") {
					t.Errorf("%s, %s: err = %v, want the proof list refused", name, where, err)
				}
				continue
			}
			if !errors.Is(err, want) {
				t.Errorf("%s, unapproved @context at %q: err = %v, want %v", name, where, err, want)
			}
		}
	}
}

// A presentation builder does not check the credentials it carries, unless
// WithVCValidation asks for it.
func TestNewPresentation_ChecksAnUntypedCredentialOnlyWhenAsked(t *testing.T) {
	s := newAudSigner(t, "did:example:presents-untyped")
	cred, err := vc.ParseCredential([]byte(legacyHexUntypedVC))
	if err != nil {
		t.Fatal(err)
	}
	contents := func(context string) vp.PresentationContents {
		return vp.PresentationContents{
			Context: []interface{}{context}, ID: "urn:uuid:5d3f8a52-0000-4000-8000-000000000001",
			Types: []string{"VerifiablePresentation"}, Holder: s.did, VerifiableCredentials: []vc.Credential{cred},
		}
	}
	resolver := vp.WithResolver(s.resolver)
	for name, build := range map[string]func(...vp.PresentationOpt) error{
		"JSON-LD": func(opts ...vp.PresentationOpt) error {
			_, err := vp.NewJSONPresentation(contents(contextV2), opts...)
			return err
		},
		"VC 1.1 JWT": func(opts ...vp.PresentationOpt) error {
			_, err := vp.NewJWTPresentation(contents("https://www.w3.org/2018/credentials/v1"), opts...)
			return err
		},
	} {
		if err := build(resolver); err != nil {
			t.Errorf("%s: err = %v, want built", name, err)
		}
		if err := build(vp.WithVCValidation(), resolver); err == nil || !strings.Contains(err.Error(), "must include VerifiableCredential") {
			t.Errorf("%s with WithVCValidation: err = %v, want the type named", name, err)
		}
	}
}
