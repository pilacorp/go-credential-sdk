package diproof

import (
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/pilacorp/json-gold/ld"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// The contexts a document the SDK signs or verifies can name, with a proof type
// each defines. The bundled copies are the published files.
var proofContexts = map[string]struct {
	context   []interface{}
	proofType string
}{
	"credentials/v2": {[]interface{}{"https://www.w3.org/ns/credentials/v2"}, "DataIntegrityProof"},
	"credentials/v1 with data-integrity/v2": {[]interface{}{
		"https://www.w3.org/2018/credentials/v1", "https://w3id.org/security/data-integrity/v2"}, "DataIntegrityProof"},
	"credentials/v1 with jws-2020": {[]interface{}{
		"https://www.w3.org/2018/credentials/v1", "https://w3id.org/security/suites/jws-2020/v1"}, "JsonWebSignature2020"},
	"credentials/v2 with secp256k1-2019": {[]interface{}{
		"https://www.w3.org/ns/credentials/v2", "https://w3id.org/security/suites/secp256k1-2019/v1"}, "EcdsaSecp256k1Signature2019"},
	"credentials/v1": {[]interface{}{"https://www.w3.org/2018/credentials/v1"}, "EcdsaSecp256k1Signature2019"},
}

func proofConfig(context []interface{}, proofType string, members map[string]interface{}) map[string]interface{} {
	config := map[string]interface{}{
		"@context":           context,
		"created":            "2026-01-01T00:00:00Z",
		"verificationMethod": "did:example:a#key-1",
		"proofPurpose":       "assertionMethod",
	}
	if proofType != "" {
		config["type"] = proofType
	}
	if proofType == "DataIntegrityProof" {
		config["cryptosuite"] = "ecdsa-rdfc-2019"
	}
	maps.Copy(config, members)
	return config
}

// A proof that writes its members the way the standard contexts define them
// verifies whatever their values are.
func TestCanonicalConfig_AcceptsMembersAsTheContextsDefineThem(t *testing.T) {
	members := map[string]map[string]interface{}{
		"no option":                  {},
		"authentication":             {"proofPurpose": "authentication"},
		"challenge and domain":       {"challenge": "n-1", "domain": "rp.example"},
		"domain as a set":            {"domain": []interface{}{"b.example", "a.example", "b.example"}},
		"domain as an empty set":     {"domain": []interface{}{}},
		"empty challenge":            {"challenge": ""},
		"null challenge":             {"challenge": nil},
		"expires":                    {"expires": "2030-01-01T00:00:00.5+07:00"},
		"quotes and backslashes":     {"challenge": `a"b\cA\n`},
		"control characters":         {"challenge": "a\nb\tc\rd\x00e\x7f"},
		"non-ASCII":                  {"challenge": "thử thách 🔐  "},
		"looks like a blank node":    {"challenge": "_:c14n0"},
		"looks like an N-Quad":       {"challenge": "x\" .\n_:c14n0 <https://w3id.org/security#challenge> \"y"},
		"looks like a tagged string": {"challenge": `C1"@x`, "domain": `https://a.example"@b.example`, "nonce": "@x"},
		"looks like a typed string":  {"challenge": `C1"^^<urn:x:y>`, "nonce": `"^^<x>`},
		"a node of its own": {"https://example.org/about": map[string]interface{}{
			"https://example.org/note": "n", "https://w3id.org/security#domain": "not the domain of the proof"}},
		"the same node in a graph of its own": {"id": "urn:uuid:1", "https://example.org/about": map[string]interface{}{
			"@graph": []interface{}{map[string]interface{}{"@id": "urn:uuid:1", "https://w3id.org/security#domain": "said elsewhere"}}}},
		"an id":           {"id": "urn:uuid:1"},
		"verification id": {"verificationMethod": "did:web:ex%C3%A4mple.org:u#key-1"},
	}
	for name, c := range proofContexts {
		for value, m := range members {
			// A default language tags the literals; the member is still its text.
			tagged := append(append([]interface{}{}, c.context...), map[string]interface{}{"@language": "en"})
			for _, context := range [][]interface{}{c.context, tagged} {
				if _, err := CanonicalConfig(proofConfig(context, c.proofType, m), processor.JSONLDOptions{}); err != nil {
					t.Errorf("%s, %s, %v: %v", name, value, context[len(context)-1], err)
				}
			}
		}
	}
}

// The purposes of the contexts, one by one: three of them have an IRI that does
// not end in their name.
func TestCanonicalConfig_AcceptsEveryPurpose(t *testing.T) {
	v2 := proofContexts["credentials/v2"]
	for _, purpose := range []string{
		"assertionMethod", "authentication", "keyAgreement", "capabilityInvocation", "capabilityDelegation",
		"https://example.org/purpose",
	} {
		if _, err := CanonicalConfig(proofConfig(v2.context, v2.proofType, map[string]interface{}{"proofPurpose": purpose}), processor.JSONLDOptions{}); err != nil {
			t.Errorf("%s: %v", purpose, err)
		}
	}
}

// Each member is refused when the name says something else than the statement
// the signature covers.
func TestCanonicalConfig_RefusesAMemberThatIsNotWhatIsSigned(t *testing.T) {
	const sec = "https://w3id.org/security#"
	v2 := proofContexts["credentials/v2"]
	// The terms of the proof as the contexts define them, but for the ones given.
	with := func(changed map[string]interface{}) []interface{} {
		terms := map[string]interface{}{
			"DataIntegrityProof": sec + "DataIntegrityProof",
			"cryptosuite":        sec + "cryptosuite",
			"created":            "http://purl.org/dc/terms/created",
			"verificationMethod": map[string]interface{}{"@id": sec + "verificationMethod", "@type": "@id"},
			"proofPurpose":       map[string]interface{}{"@id": sec + "proofPurpose", "@type": "@vocab"},
			"assertionMethod":    sec + "assertionMethod",
		}
		maps.Copy(terms, changed)
		return append(append([]interface{}{}, proofContexts["credentials/v1"].context...), terms)
	}
	if _, err := CanonicalConfig(proofConfig(with(nil), v2.proofType, nil), processor.JSONLDOptions{}); err != nil {
		t.Fatalf("the terms as the contexts define them: %v", err)
	}
	for name, tc := range map[string]struct {
		context []interface{}
		typ     string
		members map[string]interface{}
		member  string
	}{
		"challenge not a string":    {v2.context, v2.proofType, map[string]interface{}{"challenge": 5}, "challenge"},
		"challenge an object":       {v2.context, v2.proofType, map[string]interface{}{"challenge": map[string]interface{}{"@value": "A"}}, "challenge"},
		"domain holds a number":     {v2.context, v2.proofType, map[string]interface{}{"domain": []interface{}{"a.example", 5}}, "domain"},
		"expires under @nest":       {v2.context, v2.proofType, map[string]interface{}{"@nest": map[string]interface{}{"expires": "2020-01-01T00:00:00Z"}}, "expires"},
		"expires as an IRI":         {v2.context, v2.proofType, map[string]interface{}{sec + "expiration": "2020-01-01T00:00:00Z"}, "expires"},
		"previousProof under @nest": {v2.context, v2.proofType, map[string]interface{}{"@nest": map[string]interface{}{"previousProof": "urn:uuid:0"}}, "previousProof"},
		"previousProof as an IRI":   {v2.context, v2.proofType, map[string]interface{}{sec + "previousProof": map[string]interface{}{"@id": "urn:uuid:0"}}, "previousProof"},
		"a second domain as an IRI": {v2.context, v2.proofType, map[string]interface{}{"domain": "a.example", sec + "domain": "b.example"}, "domain"},
		"nonce as an IRI":           {v2.context, v2.proofType, map[string]interface{}{sec + "nonce": "n"}, "nonce"},
		"a second cryptosuite":      {v2.context, v2.proofType, map[string]interface{}{sec + "cryptosuite": "ecdsa-sd-2023"}, "cryptosuite"},
		"the type under @type":      {v2.context, "", map[string]interface{}{"@type": "DataIntegrityProof"}, "type"},
		// credentials/v1 protects type, so this context goes without it.
		"the type as text": {with(map[string]interface{}{"type": "@index", "signed": ld.RDFType})[1:], v2.proofType,
			map[string]interface{}{"signed": sec + "DataIntegrityProof"}, "type"},
		"two proofs": {v2.context, v2.proofType, map[string]interface{}{"https://example.org/other": map[string]interface{}{
			"@type": sec + "DataIntegrityProof"}}, "type"},
		"a challenge up to its first \"@": {with(map[string]interface{}{"@language": "en", "challenge": "@index", "signed": sec + "challenge"}),
			v2.proofType, map[string]interface{}{"challenge": "C1", "signed": `C1"@x`}, "challenge"},
		"a domain up to its first \"^^<": {with(map[string]interface{}{"@language": "en", "domain": "@index", "signed": map[string]interface{}{"@id": sec + "domain", "@type": "urn:x:z"}}),
			v2.proofType, map[string]interface{}{"domain": "a.example", "signed": `a.example"^^<urn:x:y>`}, "domain"},
		"the type is another one":              {with(map[string]interface{}{"DataIntegrityProof": sec + "Other"}), v2.proofType, nil, "type"},
		"the purpose is another one":           {with(map[string]interface{}{"assertionMethod": sec + "authenticationMethod"}), v2.proofType, nil, "proofPurpose"},
		"the verification method is a literal": {with(map[string]interface{}{"verificationMethod": sec + "verificationMethod"}), v2.proofType, nil, "verificationMethod"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := CanonicalConfig(proofConfig(tc.context, tc.typ, tc.members), processor.JSONLDOptions{})
			if !errors.Is(err, processor.ErrNotCompactedForm) || !strings.Contains(err.Error(), "proof."+tc.member+" ") {
				t.Fatalf("err = %v, want ErrNotCompactedForm naming proof.%s", err, tc.member)
			}
		})
	}
}

// jwt names the signer on a JwtProof2020 proof alone; on another suite Jwt is a
// member nobody reads.
func TestRefuseSignerVariants_JwtOnlyOnJwtProof2020(t *testing.T) {
	proof := map[string]interface{}{"verificationMethod": "did:example:a#key-1", "Jwt": "x"}
	if err := RefuseSignerVariants("DataIntegrityProof", proof); err != nil {
		t.Errorf("DataIntegrityProof with a Jwt: %v", err)
	}
	if err := RefuseSignerVariants("JwtProof2020", proof); !errors.Is(err, jose.ErrMalformed) {
		t.Errorf("JwtProof2020 with a Jwt: err = %v, want jose.ErrMalformed", err)
	}
}
