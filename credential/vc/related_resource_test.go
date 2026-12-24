package vc_test

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	credentialstatus "github.com/pilacorp/go-credential-sdk/credential/common/credential-status"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/util"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// Digests of https://www.w3.org/ns/credentials/v2 as published, computed with
// openssl and Python's hashlib. The SHA-256 is also the value VC Data Model 2.0
// §5.3 prints in Example 26, and the SHA-256 multihash that of its §B.1.
const (
	v2SRI256          = "sha256-WZVc7WaX1h4D8rJVb+vlMIqxaEKEb1tYbX8fet7JJzQ="
	v2SRI384          = "sha384-l/HrjlBCNWyAX91hr6LFV2Y3heB5Tcr6IeE4/Tje8YyzYBM8IhqjHWiWpr8+ZbYU"
	v2SRI512          = "sha512-XVVFK9Lc+KKfWikEc+skKxxft31OaPGgqoe6pNuiaUhS1l7GPUisBKmdlW+fcVO5QG+E0tBMdIabAsI5odgTBQ=="
	v2Multibase256    = "uEiBZlVztZpfWHgPyslVv6-UwirFoQoRvW1htfx963sknNA"
	v2Multibase256z   = "zQmUNM6HqwZxuJ5k6cYRKAiqjUkx1qxWJe4WTqsg7ZJtEFm"
	v2Multibase384    = "uIDCX8euOUEI1bIBf3WGvosVXZjeF4HlNyvoh4Tj9ON7xjLNgEzwiGqMdaJamvz5lthQ"
	v2Multibase512    = "uE0BdVUUr0tz4op9aKQRz6yQrHF-3fU5o8aCqh7qk26JpSFLWXsY9SKwEqZ2Vb59xU7lAb4TS0Ex0hpsCwjmh2BMF"
	v2MultibaseSHA3   = "uFiAqi1zyeYm3RBhuoRFkRFdfOmtCkpS8b-QrcrJTTkxDpQ"
	v2MultibaseSHA384 = "uFTDhtjla25f3kJkZyRn6iu2ga4fjyCoftgB48ad0J80lIrfa_LNHcgh-Qs3geoyBJHA"
	// sha3-512, which the SDK does not compute.
	v2MultibaseSHA512 = "uFECcK_0p3THC-_H0zJ-Fxad-BJp4zadslwsOaWzpqP_svzC1OP9ObxVjP_WyKVhPGUmyokUCCFKDZ-YziUDdT-Uy"
	// The digest of the examples/v2 context in Example 26: well formed, and of
	// other bytes.
	wrongMultibase = "uEiBXOT-8adbvubm13Jy2uYgLCUQ2Cr_i6vRZyeWM8iedfA"
	wrongSRI       = "sha256-VzkfvGnW77m5tdyctriYCwlENgq/4ur0WcnljPInnXw="
)

func sri256(data string) string {
	sum := sha256.Sum256([]byte(data))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

func related(id string, member string, digest interface{}) map[string]interface{} {
	return map[string]interface{}{"id": id, member: digest}
}

// digestDoc is a credential under a context of the issuer's own that states
// digests for resources.
func digestDoc(resources ...interface{}) map[string]interface{} {
	doc := map[string]interface{}{
		"@context":          []interface{}{contextV2, noteURL},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            loaderDID,
		"validFrom":         "2025-01-01T00:00:00Z",
		"credentialSubject": map[string]interface{}{"id": "did:example:holder", "note": "hello"},
	}
	if len(resources) > 0 {
		doc["relatedResource"] = resources
	}
	return doc
}

// digestIssuer signs documents in every format whose @context Verify reads.
// The credentials keep a loader that answers with noteBody.
type digestIssuer struct {
	resolver vc.CredentialOpt
	load     vc.CredentialOpt
	sign     map[string]func(t *testing.T, doc map[string]interface{}) vc.Credential
}

// resolvers resolves each DID with a resolver of its own.
type resolvers map[string]vmpkg.ResolverProvider

func (r resolvers) ResolveDocument(ctx context.Context, did string) (*vmpkg.DIDDocument, error) {
	if inner := r[did]; inner != nil {
		return inner.ResolveDocument(ctx, did)
	}
	return nil, errors.New("unknown DID")
}

func newDigestIssuer(t *testing.T) digestIssuer {
	t.Helper()
	priv, keys := loaderKey(t)
	prov := kbIssuerProvider(t, priv)
	_, jwtKeys := signExpiryJWT(t, nil) // the key of the JwtProof2020 route, ES256K only
	is := digestIssuer{resolver: vc.WithResolver(resolvers{loaderDID: keys, expiryTestDID: jwtKeys}), load: vc.WithContextLoader(func(context.Context, string) ([]byte, error) {
		return []byte(noteBody), nil
	})}
	raw := func(t *testing.T, doc interface{}) []byte {
		t.Helper()
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	parse := func(t *testing.T, raw []byte) vc.Credential {
		t.Helper()
		cred, err := vc.ParseCredential(raw, is.load)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		return cred
	}
	kid := loaderDID + "#key-1"
	is.sign = map[string]func(t *testing.T, doc map[string]interface{}) vc.Credential{
		"ecdsa-rdfc-2019": func(t *testing.T, doc map[string]interface{}) vc.Credential {
			cred, err := vc.ParseJSONCredential(raw(t, doc), is.load)
			if err != nil {
				t.Fatal(err)
			}
			if err := cred.AddProofByProvider(prov, is.resolver); err != nil {
				t.Fatalf("a digest must not stop a signing call: %v", err)
			}
			return cred
		},
		"ecdsa-sd-2023": func(t *testing.T, doc map[string]interface{}) vc.Credential {
			base, err := vc.ParseECDSASDCredential(raw(t, doc), is.load)
			if err != nil {
				t.Fatal(err)
			}
			if err := base.AddProofByProvider(prov, []string{"/issuer", "/relatedResource"}, is.resolver); err != nil {
				t.Fatalf("a digest must not stop a signing call: %v", err)
			}
			reveal := []string{"/credentialSubject"}
			if doc["credentialSchema"] != nil {
				reveal = append(reveal, "/credentialSchema")
			}
			derived, err := base.Derive(reveal)
			if err != nil {
				t.Fatal(err)
			}
			return derived
		},
		"JwtProof2020": func(t *testing.T, doc map[string]interface{}) vc.Credential {
			doc["issuer"] = expiryTestDID
			token, _ := signExpiryJWT(t, map[string]interface{}{"iss": expiryTestDID, "vc": doc})
			doc["proof"] = map[string]interface{}{"type": jsonmap.JwtProof2020, "jwt": token}
			return parse(t, raw(t, doc))
		},
		"vc+jwt": func(t *testing.T, doc map[string]interface{}) vc.Credential {
			return parse(t, []byte(signJOSEByHand(t, prov, "vc+jwt", kid, doc)))
		},
		"vc+sd-jwt": func(t *testing.T, doc map[string]interface{}) vc.Credential {
			return parse(t, []byte(signJOSEByHand(t, prov, "vc+sd-jwt", kid, doc)+"~"))
		},
		"vc+cose": func(t *testing.T, doc map[string]interface{}) vc.Credential {
			return parse(t, signedCOSEPayload(t, loaderDID, priv, doc))
		},
	}
	return is
}

// VC Data Model 2.0 §5.3: a verifier MUST compute the digest of a related
// resource it uses and MUST fail when it differs. The contexts are used in
// every format; a credential whose only fault is the digest is one its issuer
// signed, so the proof does not catch it.
func TestRelatedResource_ContextDigestIsHeldInEveryFormat(t *testing.T) {
	is := newDigestIssuer(t)
	for name, sign := range is.sign {
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				name  string
				entry map[string]interface{}
				ok    bool
			}{
				{"loaded context", related(noteURL, "digestSRI", sri256(noteBody)), true},
				{"loaded context, other bytes", related(noteURL, "digestSRI", sri256(noteBody+" ")), false},
				{"bundled context", related(contextV2, "digestMultibase", v2Multibase256), true},
				{"bundled context, other bytes", related(contextV2, "digestMultibase", wrongMultibase), false},
			} {
				cred := sign(t, digestDoc(tc.entry))
				err := cred.Verify(is.resolver)
				if tc.ok && err != nil {
					t.Errorf("%s: %v", tc.name, err)
				}
				if !tc.ok && (!errors.Is(err, vc.ErrRelatedResourceMismatch) || !strings.Contains(err.Error(), tc.entry["id"].(string))) {
					t.Errorf("%s: err = %v, want ErrRelatedResourceMismatch that names it", tc.name, err)
				}
				if _, err := cred.Hash(); err != nil {
					t.Errorf("%s: Hash: %v", tc.name, err)
				}
			}
			// Releases up to v1.15.1 did not check it, and WithLegacyDocuments
			// verifies as they did.
			cred := sign(t, digestDoc(related(noteURL, "digestSRI", wrongSRI)))
			if err := cred.Verify(is.resolver, vc.WithLegacyDocuments()); err != nil {
				t.Errorf("with WithLegacyDocuments: %v", err)
			}
		})
	}
}

func TestRelatedResource_DigestForms(t *testing.T) {
	is := newDigestIssuer(t)
	const pad = "=="
	for _, tc := range []struct {
		name   string
		member string
		digest interface{}
		want   string // "" passes
	}{
		{"sha256", "digestSRI", v2SRI256, ""},
		{"sha384", "digestSRI", v2SRI384, ""},
		{"sha512", "digestSRI", v2SRI512, ""},
		{"algorithm in capitals", "digestSRI", "SHA384-" + v2SRI384[7:], ""},
		{"without padding", "digestSRI", strings.TrimRight(v2SRI256, "="), ""},
		{"with an option", "digestSRI", v2SRI384 + "?application/ld+json", ""},
		{"two expressions", "digestSRI", " " + v2SRI256 + " \t" + v2SRI384, ""},
		{"a line break between expressions", "digestSRI", v2SRI256 + "\n" + v2SRI384, "does not allow"},
		{"a line break inside a digest", "digestSRI", v2SRI256[:20] + "\r\n" + v2SRI256[20:], "does not allow"},
		{"a list", "digestSRI", []interface{}{v2SRI256, v2SRI512}, ""},
		{"one of two expressions wrong", "digestSRI", v2SRI384 + " " + wrongSRI, "do not have the sha256 digest"},
		{"one of a list wrong", "digestSRI", []interface{}{wrongSRI, v2SRI512}, "do not have the sha256 digest"},
		{"an unknown algorithm beside a match", "digestSRI", v2SRI384 + " md5-1B2M2Y8AsgTpgAmY7PhCfg==", "not sha256-, sha384- or sha512-"},
		{"Example 25, 65 characters", "digestSRI", "sha384-Ml/HrjlBCNWyAX91hr6LFV2Y3heB5Tcr6IeE4/Tje8YyzYBM8IhqjHWiWpr8+ZbYU", "malformed"},
		{"another alphabet", "digestSRI", "sha256-" + strings.NewReplacer("+", "-", "/", "_").Replace(v2SRI256[7:]), "malformed"},
		{"too much padding", "digestSRI", v2SRI256 + pad, "malformed"},
		{"no hash expression", "digestSRI", " ", "no hash expression"},
		{"no hash expression in one of a list", "digestSRI", []interface{}{v2SRI256, " "}, "no hash expression"},

		{"sha2-256, base64url", "digestMultibase", v2Multibase256, ""},
		{"sha2-256, base58", "digestMultibase", v2Multibase256z, ""},
		{"sha2-384", "digestMultibase", v2Multibase384, ""},
		{"sha2-512", "digestMultibase", v2Multibase512, ""},
		{"sha3-256", "digestMultibase", v2MultibaseSHA3, ""},
		{"sha3-384", "digestMultibase", v2MultibaseSHA384, ""},
		{"a list of multibase", "digestMultibase", []interface{}{v2Multibase256, v2MultibaseSHA384}, ""},
		{"one of the list wrong", "digestMultibase", []interface{}{v2MultibaseSHA384, wrongMultibase}, "do not have the sha256 digest"},
		{"an unknown algorithm alone", "digestMultibase", v2MultibaseSHA512, "no digest of an algorithm"},
		{"an unknown algorithm beside a match", "digestMultibase", []interface{}{v2MultibaseSHA512, v2Multibase256}, ""},
		{"another multibase", "digestMultibase", "f1220" + strings.Repeat("00", 32), "malformed"},
		{"no multihash", "digestMultibase", "uAAAA", "malformed"},
		{"a cut digest", "digestMultibase", v2Multibase256[:len(v2Multibase256)-4], "malformed"},
		{"a line break", "digestMultibase", v2Multibase256[:9] + "\n" + v2Multibase256[9:], "malformed"},
		{"a code in a longer varint", "digestMultibase", "u" + base64.RawURLEncoding.EncodeToString(append([]byte{0x92, 0x00, 0x20}, make([]byte, 32)...)), "malformed"},
		{"1 MB of base58", "digestMultibase", "z" + strings.Repeat("2", 1<<20), "malformed"},
		{"1 MB of base64url", "digestMultibase", "u" + strings.Repeat("A", 1<<20), "malformed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			err := is.sign["vc+jwt"](t, digestDoc(related(contextV2, tc.member, tc.digest))).Verify(is.resolver)
			switch {
			case tc.want == "" && err != nil:
				t.Error(err)
			case tc.want != "" && (!errors.Is(err, vc.ErrRelatedResourceMismatch) || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("err = %v, want ErrRelatedResourceMismatch that says %q", err, tc.want)
			case tc.want != "" && (len(err.Error()) > 1000 || strings.Contains(err.Error(), "\n")):
				t.Errorf("error text of %d bytes, want one short line", len(err.Error()))
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("took %s", d)
			}
		})
	}

	// One member decides when the other states only an algorithm the SDK does
	// not compute: nothing that was compared differs.
	mixed := map[string]interface{}{"id": contextV2, "digestSRI": v2SRI384, "digestMultibase": v2MultibaseSHA512}
	if err := is.sign["vc+jwt"](t, digestDoc(mixed)).Verify(is.resolver); err != nil {
		t.Errorf("a match beside an unknown algorithm: %v", err)
	}

	// Each member an entry has must match.
	for _, bad := range []map[string]interface{}{
		{"id": contextV2, "digestSRI": v2SRI384, "digestMultibase": wrongMultibase},
		{"id": contextV2, "digestSRI": wrongSRI, "digestMultibase": v2Multibase256},
	} {
		if err := is.sign["vc+jwt"](t, digestDoc(bad)).Verify(is.resolver); !errors.Is(err, vc.ErrRelatedResourceMismatch) {
			t.Errorf("%v: err = %v, want ErrRelatedResourceMismatch", bad, err)
		}
	}
}

// §5.3 binds a verifier for the resources it uses. One it does not read is not
// fetched to be checked, and one read inside another context is.
func TestRelatedResource_OnlyWhatVerifyUses(t *testing.T) {
	is := newDigestIssuer(t)
	unused := digestDoc(
		related("https://contexts.invalid/photo.png", "digestSRI", wrongSRI),
		related("https://www.w3.org/ns/credentials/examples/v2", "digestSRI", wrongSRI),
	)
	asks := noteLoader()
	asks.once(t, "Verify, a resource it does not use", func() error {
		return is.sign["ecdsa-rdfc-2019"](t, unused).Verify(is.resolver, vc.WithContextLoader(asks.load))
	})

	importing := `{"@context":{"@version":1.1,"@import":"` + noteURL + `"}}`
	l := newLoader(map[string]string{noteURL: noteBody, otherURL: importing})
	doc := digestDoc(related(noteURL, "digestSRI", wrongSRI))
	doc["@context"] = []interface{}{contextV2, otherURL}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	priv, keys := loaderKey(t)
	cred, err := vc.ParseJSONCredential(raw, vc.WithContextLoader(l.load))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(kbIssuerProvider(t, priv), vc.WithResolver(keys)); err != nil {
		t.Fatal(err)
	}
	l.take()
	if err := cred.Verify(vc.WithResolver(keys)); !errors.Is(err, vc.ErrRelatedResourceMismatch) {
		t.Errorf("an imported context: err = %v, want ErrRelatedResourceMismatch", err)
	}
}

// The entry and the use may write one URL two ways; it is one resource (URL
// Standard §4.5). Were they compared as strings, the digest would be passed
// over in silence.
func TestRelatedResource_AnotherSpellingOfTheURL(t *testing.T) {
	is := newDigestIssuer(t)
	const schemaURL = "https://contexts.invalid/schema.json"
	for _, id := range []string{"https://CONTEXTS.invalid/note/v1", "https://contexts.invalid:443/note/v1", noteURL + "#v1", noteURL + "#" + strings.Repeat("a", 9000)} {
		if err := is.sign["vc+jwt"](t, digestDoc(related(id, "digestSRI", wrongSRI))).Verify(is.resolver); !errors.Is(err, vc.ErrRelatedResourceMismatch) {
			t.Errorf("context %s: err = %v, want ErrRelatedResourceMismatch", id, err)
		}
	}
	doc := digestDoc(related("https://CONTEXTS.invalid/schema.json", "digestSRI", wrongSRI))
	doc["credentialSchema"] = map[string]interface{}{"id": schemaURL, "type": "JsonSchema"}
	cred := is.sign["vc+jwt"](t, doc)
	loadSchema := vc.WithSchemaLoader(func(string) ([]byte, error) { return []byte(`{}`), nil })
	if err := cred.Verify(is.resolver, vc.WithSchemaValidation(), loadSchema); !errors.Is(err, vc.ErrRelatedResourceMismatch) {
		t.Errorf("schema: err = %v, want ErrRelatedResourceMismatch", err)
	}
	if err := cred.Verify(is.resolver, vc.WithSchemaValidation()); !errors.Is(err, vc.ErrRelatedResourceUnchecked) {
		t.Errorf("schema without a loader: err = %v, want ErrRelatedResourceUnchecked", err)
	}
}

// The digest is judged after the proof: until the proof holds, anyone may have
// written it.
func TestRelatedResource_TheProofComesFirst(t *testing.T) {
	is := newDigestIssuer(t)
	for name, sign := range is.sign {
		if name == "JwtProof2020" {
			continue // signed with a fixed key
		}
		doc := digestDoc(related(noteURL, "digestSRI", wrongSRI))
		_, stranger := loaderKey(t)
		if err := sign(t, doc).Verify(vc.WithResolver(stranger)); err == nil || errors.Is(err, vc.ErrRelatedResourceMismatch) {
			t.Errorf("%s: err = %v, want the proof's failure", name, err)
		}
	}
}

func TestRelatedResource_Schema(t *testing.T) {
	is := newDigestIssuer(t)
	const (
		schemaURL = "https://contexts.invalid/schema.json"
		schema    = `{"type":"object","required":["issuer"]}`
	)
	loadSchema := vc.WithSchemaLoader(func(string) ([]byte, error) { return []byte(schema), nil })
	for name, sign := range is.sign {
		t.Run(name, func(t *testing.T) {
			issue := func(digest string) vc.Credential {
				doc := digestDoc(related(schemaURL, "digestSRI", digest))
				doc["credentialSchema"] = map[string]interface{}{"id": schemaURL, "type": "JsonSchema"}
				return sign(t, doc)
			}
			right, wrong := issue(sri256(schema)), issue(sri256(schema+" "))
			if err := wrong.Verify(is.resolver, vc.WithSchemaValidation(), loadSchema, vc.WithLegacyDocuments()); err != nil {
				t.Errorf("wrong digest with WithLegacyDocuments: %v", err)
			}
			if err := right.Verify(is.resolver, vc.WithSchemaValidation(), loadSchema); err != nil {
				t.Errorf("right digest: %v", err)
			}
			if err := wrong.Verify(is.resolver, vc.WithSchemaValidation(), loadSchema); !errors.Is(err, vc.ErrRelatedResourceMismatch) {
				t.Errorf("wrong digest: err = %v, want ErrRelatedResourceMismatch", err)
			}
			if err := right.Verify(is.resolver, vc.WithSchemaValidation()); !errors.Is(err, vc.ErrRelatedResourceUnchecked) || !strings.Contains(err.Error(), "WithSchemaLoader") {
				t.Errorf("no schema loader: err = %v, want ErrRelatedResourceUnchecked that names WithSchemaLoader", err)
			}
			if err := wrong.Verify(is.resolver); err != nil {
				t.Errorf("schema not used: %v", err)
			}
		})
	}
	// The digest binds a verifier, so an issuer whose schema has changed can
	// still sign, with the schema in use too.
	doc := digestDoc(related(schemaURL, "digestSRI", sri256(schema+" ")))
	doc["credentialSchema"] = map[string]interface{}{"id": schemaURL, "type": "JsonSchema"}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	asked := false
	seen := vc.WithSchemaLoader(func(string) ([]byte, error) { asked = true; return []byte(schema), nil })
	cred, err := vc.ParseJSONCredential(raw, is.load, vc.WithSchemaValidation(), seen)
	if err != nil {
		t.Fatalf("parse with a wrong schema digest: %v", err)
	}
	priv, keys := loaderKey(t)
	asked = false
	if err := cred.AddProofByProvider(kbIssuerProvider(t, priv), vc.WithResolver(keys), vc.WithSchemaValidation(), seen); err != nil || !asked {
		t.Errorf("sign with a wrong schema digest: err = %v, schema read = %v; want nil, true", err, asked)
	}
}

// VC Data Model 1.1 does not define relatedResource. A 1.1 JWT may name the 2.0
// context after its own, which does not make it a 2.0 credential.
func TestRelatedResource_NotForVC11(t *testing.T) {
	const schemaURL = "https://contexts.invalid/schema.json"
	doc := digestDoc(related(schemaURL, "digestSRI", wrongSRI))
	delete(doc, "validFrom")
	doc["@context"] = []interface{}{contextV1, contextV2}
	doc["issuer"] = expiryTestDID
	doc["issuanceDate"] = "2025-01-01T00:00:00Z"
	doc["credentialSubject"] = map[string]interface{}{"id": "did:example:holder"}
	doc["credentialSchema"] = map[string]interface{}{"id": schemaURL, "type": "JsonSchema"}
	token, keys := signExpiryJWT(t, map[string]interface{}{"iss": expiryTestDID, "nbf": 1735689600, "sub": "did:example:holder", "vc": doc})
	cred, err := vc.ParseJWTCredential(token)
	if err != nil {
		t.Fatal(err)
	}
	asked := false
	load := vc.WithSchemaLoader(func(string) ([]byte, error) { asked = true; return []byte(`{"type":"object"}`), nil })
	if err := cred.Verify(vc.WithResolver(keys), vc.WithSchemaValidation(), load); err != nil || !asked {
		t.Errorf("err = %v, schema read = %v; want nil, true", err, asked)
	}
}

// Another context may define the member with a meaning of its own, so a status
// list that does not name the 2.0 context is not held to §5.3.
func TestRelatedResource_NotForAStatusListUnderVC11(t *testing.T) {
	priv, keys := loaderKey(t)
	encoded, err := util.CompressToBase64URL(make([]byte, 16384))
	if err != nil {
		t.Fatal(err)
	}
	l := newLoader(map[string]string{otherURL: `{"@context":{"relatedResource":"https://example.org/terms#see"}}`})
	list := jsonmap.JSONMap{
		"@context":        []interface{}{contextV1, "https://www.w3.org/ns/credentials/status/v1", "https://w3id.org/security/data-integrity/v2", otherURL},
		"type":            []interface{}{"VerifiableCredential", "BitstringStatusListCredential"},
		"issuer":          loaderDID,
		"issuanceDate":    "2025-01-01T00:00:00Z",
		"relatedResource": "a leaflet",
		"credentialSubject": map[string]interface{}{
			"type": "BitstringStatusList", "statusPurpose": "revocation", "encodedList": "u" + encoded,
		},
	}
	if err := list.AddECDSAProof(kbIssuerProvider(t, priv), loaderDID+"#key-1", "assertionMethod", jsonmap.WithContextLoader(l.load)); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	l.take()
	client := credentialstatus.NewClient(credentialstatus.WithHTTPClient(srv.Client()), credentialstatus.WithResolver(keys), credentialstatus.WithContextLoader(l.load))
	if _, err := client.VerifyStatusList(srv.URL, "revocation", loaderDID); err != nil {
		t.Error(err)
	}
}

// A status list is held to its digest over the response as received, before it
// is read, and its contexts come from the credential's loader.
func TestRelatedResource_StatusList(t *testing.T) {
	priv, keys := loaderKey(t)
	prov := kbIssuerProvider(t, priv)
	resolver := vc.WithResolver(keys)
	l := noteLoader()
	encoded, err := util.CompressToBase64URL(make([]byte, 16384))
	if err != nil {
		t.Fatal(err)
	}
	list := jsonmap.JSONMap{
		"@context":  []interface{}{contextV2, noteURL},
		"type":      []interface{}{"VerifiableCredential", "BitstringStatusListCredential"},
		"issuer":    loaderDID,
		"validFrom": "2025-01-01T00:00:00Z",
		"credentialSubject": map[string]interface{}{
			"type": "BitstringStatusList", "statusPurpose": "revocation", "encodedList": "u" + encoded, "note": "list",
		},
	}
	if err := list.AddECDSAProof(prov, loaderDID+"#key-1", "assertionMethod", jsonmap.WithContextLoader(l.load)); err != nil {
		t.Fatal(err)
	}
	body, err := json.MarshalIndent(list, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	served := body
	// The same list, stating for itself a digest its context does not have.
	l.take()
	delete(list, "proof")
	list["id"] = "https://lists.invalid/1"
	list["credentialSubject"].(map[string]interface{})["id"] = list["id"]
	list["relatedResource"] = related(noteURL, "digestSRI", wrongSRI)
	list["evidence"] = map[string]interface{}{"id": noteURL}
	if err := list.AddECDSAProof(prov, loaderDID+"#key-1", "assertionMethod", jsonmap.WithContextLoader(l.load)); err != nil {
		t.Fatal(err)
	}
	selfWrong, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	// Whoever serves the list can reorder its contexts: the proof still holds.
	list["@context"] = []interface{}{noteURL, contextV2}
	reordered, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	// Or write the digest where the list names the URL again: the same RDF.
	list["relatedResource"], list["evidence"] = noteURL, list["relatedResource"]
	moved, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	// Or write the whole member where the list names itself again.
	subject := list["credentialSubject"].(map[string]interface{})
	subject["type"] = []interface{}{"BitstringStatusList", "VerifiableCredential"}
	subject["relatedResource"], list["evidence"] = list["evidence"], map[string]interface{}{"id": noteURL}
	delete(list, "relatedResource")
	movedWhole, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(served) }))
	defer srv.Close()

	issue := func(contexts []interface{}, resources ...interface{}) *vc.JSONCredential {
		doc := digestDoc(resources...)
		doc["@context"] = contexts
		doc["credentialSubject"] = map[string]interface{}{"id": "did:example:holder"}
		doc["credentialStatus"] = map[string]interface{}{
			"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "1", "statusListCredential": srv.URL,
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		cred, err := vc.ParseJSONCredential(raw, vc.WithContextLoader(l.load))
		if err != nil {
			t.Fatal(err)
		}
		if err := cred.AddProofByProvider(prov, resolver); err != nil {
			t.Fatal(err)
		}
		return cred
	}
	client := vc.WithStatusListHTTPClient(srv.Client())
	both := []interface{}{contextV2, noteURL}
	plain := issue(both)
	l.once(t, "Verify, the list and the credential under one context", func() error {
		return plain.Verify(resolver, vc.WithCheckRevocation(), client)
	})
	// A VC 1.1 JWT keeps the loader for its status list, the only JSON-LD read.
	token, err := vc.NewJWTCredential(vc.CredentialContents{
		Context: []interface{}{contextV1}, ID: "urn:uuid:loader-jwt", Types: []string{"VerifiableCredential"},
		Issuer: loaderDID, ValidFrom: time.Now().Add(-time.Hour), Subject: []vc.Subject{{ID: "did:example:holder"}},
		CredentialStatus: []vc.Status{{
			ID: srv.URL + "#1", Type: "BitstringStatusListEntry", StatusPurpose: "revocation", StatusListIndex: "1", StatusListCredential: srv.URL,
		}},
	}, vc.WithContextLoader(l.load), resolver)
	if err != nil {
		t.Fatal(err)
	}
	if err := token.AddProofByProvider(prov, resolver); err != nil {
		t.Fatal(err)
	}
	parsed, err := vc.ParseJWTCredential(string(wireBytes(t, token)), vc.WithContextLoader(l.load))
	if err != nil {
		t.Fatal(err)
	}
	for name, cred := range map[string]*vc.JWTCredential{"built": token, "parsed": parsed} {
		l.once(t, "Verify, a VC 1.1 JWT "+name+" with the loader", func() error {
			return cred.Verify(resolver, vc.WithCheckRevocation(), client)
		})
	}
	// Used without vc, the status client asks once for the list too.
	l.once(t, "VerifyStatusList", func() error {
		_, err := credentialstatus.NewClient(credentialstatus.WithHTTPClient(srv.Client()), credentialstatus.WithResolver(keys),
			credentialstatus.WithContextLoader(l.load)).VerifyStatusList(srv.URL, "revocation", loaderDID)
		return err
	})

	// The list is a credential whose contexts this Verify uses, so its own
	// relatedResource counts, through vc and without it.
	refused := map[string]func() error{
		"Verify": func() error { return plain.Verify(resolver, vc.WithCheckRevocation(), client) },
		"Verify with WithLegacyDocuments": func() error {
			return plain.Verify(resolver, vc.WithCheckRevocation(), client, vc.WithLegacyDocuments())
		},
		"VerifyStatusList": func() error {
			_, err := credentialstatus.NewClient(credentialstatus.WithHTTPClient(srv.Client()), credentialstatus.WithResolver(keys),
				credentialstatus.WithContextLoader(l.load)).VerifyStatusList(srv.URL, "revocation", loaderDID)
			return err
		},
	}
	for _, tc := range []struct {
		name string
		body []byte
		want error
	}{
		{"as signed", selfWrong, vc.ErrRelatedResourceMismatch},
		{"contexts reordered", reordered, vc.ErrRelatedResourceMismatch},
		{"digest moved", moved, jose.ErrMalformed},
		{"member moved", movedWhole, processor.ErrNotCompactedForm},
	} {
		served = tc.body
		for name, call := range refused {
			l.take()
			err := call()
			if !errors.Is(err, tc.want) || !errors.Is(err, credentialstatus.ErrStatusVerification) {
				t.Errorf("%s, a list whose own digest is wrong, %s: err = %v, want %q and ErrStatusVerification", name, tc.name, err, tc.want)
			}
			if errors.Is(err, vc.ErrNonConformingDocument) {
				t.Errorf("%s, %s: err = %v blames the credential handed in", name, tc.name, err)
			}
		}
	}
	served = body

	err = issue([]interface{}{contextV2}).Verify(resolver, vc.WithCheckRevocation(), client, vc.WithContextLoader(nil))
	if !errors.Is(err, processor.ErrNoContextLoader) || !errors.Is(err, credentialstatus.ErrStatusVerification) {
		t.Errorf("a list under an unbundled context, no loader: err = %v, want ErrNoContextLoader and ErrStatusVerification", err)
	}

	sum := sha512.Sum384(body)
	right := issue(both, related(srv.URL, "digestSRI", "sha384-"+base64.StdEncoding.EncodeToString(sum[:])))
	l.take()
	if err := right.Verify(resolver, vc.WithCheckRevocation(), client); err != nil {
		t.Errorf("right digest: %v", err)
	}
	// The list is fetched by one spelling of its URL and named by another.
	respelt := issue(both, related(strings.Replace(srv.URL, "http://", "HTTP://", 1)+"/#list", "digestSRI", wrongSRI))
	l.take()
	if err := respelt.Verify(resolver, vc.WithCheckRevocation(), client); !errors.Is(err, vc.ErrRelatedResourceMismatch) {
		t.Errorf("wrong digest under another spelling: err = %v, want ErrRelatedResourceMismatch", err)
	}
	wrong := issue(both, related(srv.URL, "digestSRI", wrongSRI))
	l.take()
	if err := wrong.Verify(resolver); err != nil {
		t.Errorf("list not used: %v", err)
	}
	// No longer JSON: the digest is still the first thing to be judged.
	served = []byte("<html>")
	l.take()
	err = wrong.Verify(resolver, vc.WithCheckRevocation(), client)
	if !errors.Is(err, vc.ErrRelatedResourceMismatch) || !errors.Is(err, credentialstatus.ErrStatusVerification) || errors.Is(err, credentialstatus.ErrStatusRetrieval) {
		t.Errorf("wrong digest: err = %v, want ErrRelatedResourceMismatch and ErrStatusVerification, not ErrStatusRetrieval", err)
	}
}
