package vp_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
	josejwt "github.com/pilacorp/go-credential-sdk/jose/jwt"
	josesdjwt "github.com/pilacorp/go-credential-sdk/jose/sdjwt"
)

func wantNonConforming(t *testing.T, err error, member string) {
	t.Helper()
	if !errors.Is(err, vp.ErrNonConformingDocument) || !errors.Is(err, jose.ErrMalformed) {
		t.Fatalf("err = %v, want ErrNonConformingDocument, which wraps jose.ErrMalformed", err)
	}
	if !strings.Contains(err.Error(), member) {
		t.Fatalf("err = %v, want it to name %s", err, member)
	}
}

// VC Data Model 2.0 §4.4: "If present, id property's value MUST be a single
// URL". Every 2.0 builder refuses the presentation before it can be signed.
func TestBuild_RefusesANonConformingPresentation(t *testing.T) {
	const did = "did:example:vp-conformance-build"
	resolver, _ := joseVPFixture(t, did)
	signed := []vp.PresentationOpt{vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience)}
	builders := map[string]func(vp.PresentationContents) error{
		"Data Integrity": func(c vp.PresentationContents) error { _, err := vp.NewJSONPresentation(c); return err },
		"vp+jwt":         func(c vp.PresentationContents) error { _, err := vp.NewJOSEPresentation(c, signed...); return err },
		"vp+cose":        func(c vp.PresentationContents) error { _, err := vp.NewCOSEPresentation(c, signed...); return err },
	}
	for name, build := range builders {
		t.Run(name, func(t *testing.T) {
			contents := joseVPContents(did)
			if err := build(contents); err != nil {
				t.Fatalf("a conforming presentation was refused: %v", err)
			}
			contents.ID = "not a url"
			wantNonConforming(t, build(contents), "id")

			// The rules read the JSON the contents are written as.
			contents = joseVPContents(did)
			contents.CustomFields = map[string]interface{}{"termsOfUse": []map[string]interface{}{{"type": "https://example.org/Terms"}}}
			if err := build(contents); err != nil {
				t.Fatalf("terms of use as a Go slice of maps were refused: %v", err)
			}
			// Verify ignores a claim no context defines; whoever writes one
			// is told. The examples context defines every term through @vocab,
			// so it is left out here.
			contents.Context = []interface{}{"https://www.w3.org/ns/credentials/v2"}
			contents.CustomFields = map[string]interface{}{"favouriteColour": "blue"}
			if err := build(contents); (name != "Data Integrity") != errors.Is(err, vp.ErrNonConformingDocument) {
				t.Fatalf("a term no context defines: err = %v", err)
			}
		})
	}
}

// presentationDoc is a 2.0 presentation whose holder breaks §4.13: a holder
// that is an object "MUST contain an id". name is a term of the base context,
// so the document is well-formed JSON-LD and only the data-model check
// refuses it.
func presentationDoc(holder interface{}, with map[string]interface{}) map[string]interface{} {
	doc := map[string]interface{}{
		"@context": []interface{}{contextV2},
		"type":     []interface{}{"VerifiablePresentation"},
		"holder":   holder,
	}
	for k, v := range with {
		doc[k] = v
	}
	return doc
}

var holderWithoutID = map[string]interface{}{"name": "Alice"}

// A JSON presentation is the one a holder may parse and then sign, so signing
// checks it again; Verify checks what an earlier release or another
// implementation signed, once the proof holds (VC Data Model 2.0 §7.1).
func TestJSONPresentation_SignAndVerifyHoldTheDocumentToTheDataModel(t *testing.T) {
	const did = "did:example:vp-conformance-json"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := vmpkg.NewP256MultikeyVM(did, "key-1", &priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	resolver := vp.WithResolver(vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm)))
	misplaced := presentationDoc(did, map[string]interface{}{"favouriteColour": "blue"})
	misplaced["@context"] = []interface{}{contextV2, "https://www.w3.org/ns/credentials/undefined-terms/v2",
		map[string]interface{}{"other": "https://example.org/#other"}}

	for name, tc := range map[string]struct {
		doc  map[string]interface{}
		want string
	}{
		"holder without an id": {presentationDoc(holderWithoutID, nil), "holder"},
		// The expansion the proof runs lets the term pass: undefined-terms/v2
		// is named, though not last (VC Data Model 2.0 §5.2).
		"undefined term and undefined-terms/v2 not last": {misplaced, "§5.2"},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(tc.doc)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := vp.ParseJSONPresentation(raw)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			wantNonConforming(t, parsed.AddProofByProvider(prov, vp.WithVerificationMethodKey("key-1"), resolver), tc.want)
			wantNonConforming(t, parsed.AddCustomProof(&dto.Proof{Type: "DataIntegrityProof", Cryptosuite: "ecdsa-rdfc-2019", ProofValue: "z1"}), tc.want)
			if parsed.ExtractField("proof") != nil {
				t.Fatal("refused, but a proof was attached")
			}

			// Signed below the vp package, as another implementation would.
			var m jsonmap.JSONMap
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			if err := m.AddECDSAProof(prov, did+"#key-1", "authentication"); err != nil {
				t.Fatalf("sign: %v", err)
			}
			signedRaw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := vp.ParseJSONPresentation(signedRaw)
			if err != nil {
				t.Fatalf("parse signed: %v", err)
			}
			approved := vp.WithKnownContexts(m["@context"])
			wantNonConforming(t, signed.Verify(resolver, approved), tc.want)
			if err := signed.Verify(resolver, approved, vp.WithLegacyDocuments()); err != nil {
				t.Fatalf("with WithLegacyDocuments: %v", err)
			}
		})
	}

	// No signer below this package gives such a document a proof either, so
	// only the attaching calls are judged.
	raw, err := json.Marshal(presentationDoc(did, map[string]interface{}{"favouriteColour": "blue"}))
	if err != nil {
		t.Fatal(err)
	}
	undefined, err := vp.ParseJSONPresentation(raw)
	if err != nil {
		t.Fatal(err)
	}
	wantNonConforming(t, undefined.AddProofByProvider(prov, vp.WithVerificationMethodKey("key-1"), resolver), "§5.2")
	wantNonConforming(t, undefined.AddCustomProof(&dto.Proof{Type: "DataIntegrityProof", Cryptosuite: "ecdsa-rdfc-2019", ProofValue: "z1"}), "§5.2")
}

// A vp+jwt and a vp+cose another implementation issued are held to VC Data
// Model 2.0 once the signature holds, in both halves: the rules read by member
// name, and VC-JOSE-COSE §5.4, "The verified document returned from
// verification MUST be a well-formed compact JSON-LD document".
func TestEnvelopedPresentation_VerifyHoldsThePayloadToTheDataModel(t *testing.T) {
	did, priv, resolver := vpJoseSetup(t)
	claims := map[string]interface{}{"aud": testVerifierAudience}
	verifying := []vp.PresentationOpt{vp.WithVerifyProof(), vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)}

	// Each route signs doc and parses it with opts.
	routes := map[string]func(t *testing.T, doc map[string]interface{}, opts ...vp.PresentationOpt) error{
		"vp+jwt": func(t *testing.T, doc map[string]interface{}, opts ...vp.PresentationOpt) error {
			header, err := json.Marshal(map[string]interface{}{"typ": "vp+jwt", "alg": "ES256", "kid": did + "#key-1"})
			if err != nil {
				t.Fatal(err)
			}
			body, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			token := resignES256VP(t, priv, header, base64.RawURLEncoding.EncodeToString(body))
			_, err = vp.ParseJOSEPresentation(token, opts...)
			return err
		},
		"vp+cose": func(t *testing.T, doc map[string]interface{}, opts ...vp.PresentationOpt) error {
			body, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: did + "#key-1", Typ: "application/vp+cose",
				Claims: &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix())}}, body, signP256COSE(priv))
			if err != nil {
				t.Fatal(err)
			}
			_, err = vp.ParseCOSEPresentation(msg, opts...)
			return err
		},
	}
	for name, parse := range routes {
		t.Run(name, func(t *testing.T) {
			verify := func(t *testing.T, doc map[string]interface{}, extra ...vp.PresentationOpt) error {
				return parse(t, doc, append(extra, verifying...)...)
			}
			if err := verify(t, presentationDoc(did, claims)); err != nil {
				t.Fatalf("a conforming presentation was refused: %v", err)
			}

			broken := presentationDoc(did, claims)
			broken["termsOfUse"] = map[string]interface{}{"id": "https://example.org/terms"}
			wantNonConforming(t, verify(t, broken), "termsOfUse")
			// A parse that verifies nothing reads the document and vouches
			// for nothing.
			if err := parse(t, broken); err != nil {
				t.Fatalf("a bare parse refused the document: %v", err)
			}
			if err := verify(t, broken, vp.WithLegacyDocuments()); err != nil {
				t.Fatalf("with WithLegacyDocuments: %v", err)
			}

			undefined := presentationDoc(did, claims)
			undefined["termsOfUse"] = map[string]interface{}{"type": "https://example.org/Terms", "favouriteColour": "blue"}
			err := verify(t, undefined)
			if err == nil || !strings.Contains(err.Error(), "not well-formed JSON-LD") {
				t.Fatalf("err = %v, want the payload refused as not well-formed JSON-LD", err)
			}
			// VC Data Model 2.0 §5.2: every term is defined by a context.
			if !errors.Is(err, vp.ErrNonConformingDocument) {
				t.Fatalf("err = %v, want ErrNonConformingDocument", err)
			}
			if err := verify(t, undefined, vp.WithLegacyDocuments()); err != nil {
				t.Fatalf("with WithLegacyDocuments: %v", err)
			}

			// §5.4: "All claims that are not understood MUST be ignored." The
			// payload of a JWT holds claims beside the document; that of a
			// vp+cose is the document.
			withClaim := presentationDoc(did, claims)
			withClaim["client_id"] = "a client"
			if err := verify(t, withClaim); (name == "vp+cose") != errors.Is(err, vp.ErrNonConformingDocument) || (name == "vp+jwt" && err != nil) {
				t.Fatalf("a claim no context defines: err = %v", err)
			}

			// §5.4 asks for the compacted form: a holder written as its IRI is
			// one nobody reading holder sees.
			asIRI := presentationDoc(did, claims)
			asIRI["https://www.w3.org/2018/credentials#holder"] = map[string]interface{}{"id": "did:example:another"}
			err = verify(t, asIRI)
			wantNonConforming(t, err, "holder")
			if !errors.Is(err, vp.ErrNotCompactedForm) {
				t.Fatalf("err = %v, want ErrNotCompactedForm", err)
			}
			if err := verify(t, asIRI, vp.WithLegacyDocuments()); err != nil {
				t.Fatalf("with WithLegacyDocuments: %v", err)
			}

			// The same for the expiry date, which no context defines for a
			// presentation: expired, but for a reader of validUntil undated.
			for how, with := range map[string]map[string]interface{}{
				"an IRI":   {"https://www.w3.org/2018/credentials#validUntil": "2020-01-01T00:00:00Z"},
				"an alias": {"until": "2020-01-01T00:00:00Z"},
				"@nest":    {"@nest": map[string]interface{}{"validUntil": "2020-01-01T00:00:00Z"}},
			} {
				hidden := presentationDoc(did, claims)
				term := map[string]interface{}{"@id": "https://www.w3.org/2018/credentials#validUntil", "@type": "http://www.w3.org/2001/XMLSchema#dateTime"}
				hidden["@context"] = []interface{}{contextV2, map[string]interface{}{"validUntil": term, "until": term}}
				for k, v := range with {
					hidden[k] = v
				}
				err := verify(t, hidden, vp.WithCheckExpiration())
				wantNonConforming(t, err, "validUntil")
				if !errors.Is(err, vp.ErrNotCompactedForm) {
					t.Fatalf("validUntil as %s: err = %v, want ErrNotCompactedForm", how, err)
				}
			}

			nested := presentationDoc(did, claims)
			nested["@nest"] = map[string]interface{}{"termsOfUse": map[string]interface{}{"id": "urn:example:policy", "type": "VerifiablePresentation"}}
			wantNonConforming(t, verify(t, nested), "termsOfUse")

			// §4.13: a credential is an object, an envelope here.
			bare := presentationDoc(did, claims)
			bare["verifiableCredential"] = []interface{}{"eyJhbGciOiJFUzI1NiJ9.e30.c2ln"}
			wantNonConforming(t, verify(t, bare), "index 0")

			// A context the SDK was given no loader for says nothing about the document.
			unloaded := presentationDoc(did, claims)
			unloaded["@context"] = []interface{}{contextV2, "https://contexts.invalid/v1"}
			err = verify(t, unloaded)
			if !errors.Is(err, processor.ErrNoContextLoader) || errors.Is(err, jose.ErrMalformed) {
				t.Fatalf("err = %v, want processor.ErrNoContextLoader and no verdict on the document", err)
			}

			// This is the only expansion of the payload, and it takes the
			// verifier's limits.
			wantJSONLDLimits(t, func(opt vp.PresentationOpt) error {
				return verify(t, presentationUsingAScopedTerm(did, claims), opt)
			})

			// nonce and aud are the token's on both; jti only in a JWT. No
			// context here defines nonce or jti.
			withNonce := presentationDoc(did, map[string]interface{}{"aud": testVerifierAudience, "nonce": "n"})
			if err := verify(t, withNonce); err != nil {
				t.Fatalf("a nonce beside the document was refused: %v", err)
			}
			withJTI := presentationDoc(did, map[string]interface{}{"aud": testVerifierAudience, "jti": "urn:uuid:a"})
			if err := verify(t, withJTI); (name == "vp+cose") != errors.Is(err, vp.ErrNonConformingDocument) || (name == "vp+jwt" && err != nil) {
				t.Fatalf("a jti in the payload: err = %v", err)
			}
		})
	}
}

// presentationUsingAScopedTerm is a conforming presentation with 30 uses of a
// term that has a context of its own.
func presentationUsingAScopedTerm(holder string, with map[string]interface{}) map[string]interface{} {
	items := make([]interface{}, 30)
	for i := range items {
		items[i] = map[string]interface{}{"q": "v"}
	}
	doc := presentationDoc(holder, with)
	doc["@context"] = []interface{}{contextV2, map[string]interface{}{"p": map[string]interface{}{
		"@id": "https://example.org/#p", "@context": map[string]interface{}{"q": "https://example.org/#q"}}}}
	doc["p"] = items
	return doc
}

// wantJSONLDLimits checks that verify stops at the caller's limits, and that
// reaching one is no verdict on the document.
func wantJSONLDLimits(t *testing.T, verify func(vp.PresentationOpt) error) {
	t.Helper()
	if err := verify(vp.WithJSONLDLimits(processor.JSONLDLimits{})); err != nil {
		t.Fatalf("no limit: %v", err)
	}
	for limit, want := range map[processor.JSONLDLimits]error{
		{MaxScopedContextUses: 20}: processor.ErrTooManyScopedContextUses,
		{MaxValues: 20}:            processor.ErrTooManyValues,
		{MaxPathBytes: 100}:        processor.ErrPathsTooLong,
	} {
		if err := verify(vp.WithJSONLDLimits(limit)); !errors.Is(err, want) || errors.Is(err, vp.ErrNonConformingDocument) {
			t.Fatalf("%+v: err = %v, want %v alone", limit, err, want)
		}
	}
}

// A JwtProof2020 signs the JWT and expands nothing, so Verify and attaching
// the proof expand a 2.0 presentation themselves, within the verifier's limits.
func TestJSONPresentation_AJwtProof2020LeavesNoTermUndefined(t *testing.T) {
	const undefinedTerms = "https://www.w3.org/ns/credentials/undefined-terms/v2"
	holder := newConfK1(t, "did:example:vp-conformance-jwtproof")
	withProof := func(t *testing.T, doc map[string]interface{}) (unsigned, signed *vp.JSONPresentation, proof *dto.Proof) {
		t.Helper()
		token := holder.sign(t, map[string]interface{}{"iss": holder.did, "vp": doc})
		parse := func() *vp.JSONPresentation {
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			p, err := vp.ParseJSONPresentation(raw)
			if err != nil {
				t.Fatal(err)
			}
			return p
		}
		unsigned = parse()
		doc["proof"] = map[string]interface{}{"type": jsonmap.JwtProof2020, "jwt": token}
		return unsigned, parse(), &dto.Proof{Type: jsonmap.JwtProof2020, Extra: map[string]interface{}{"jwt": token}}
	}
	for _, tc := range []struct {
		name     string
		contexts []interface{}
		conforms bool
	}{
		{"undefined", []interface{}{contextV2}, false},
		{"undefined-terms last", []interface{}{contextV2, undefinedTerms}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unsigned, signed, proof := withProof(t, presentationDoc(holder.did, map[string]interface{}{"@context": tc.contexts, "favouriteColour": "blue"}))
			for step, err := range map[string]error{
				"attach": unsigned.AddCustomProof(proof),
				"verify": signed.Verify(vp.WithResolver(holder.resolver)),
			} {
				if tc.conforms != (err == nil) || (err != nil && !errors.Is(err, vp.ErrNonConformingDocument)) {
					t.Errorf("%s: err = %v, want conforming %v", step, err, tc.conforms)
				}
			}
			if err := signed.Verify(vp.WithResolver(holder.resolver), vp.WithLegacyDocuments()); err != nil {
				t.Errorf("with WithLegacyDocuments: %v", err)
			}
		})
	}
	// Nothing else holds the document to its compacted form, nor what it
	// carries to §4.13: "MUST NOT be non-object values such as numbers,
	// strings, or URLs".
	carriedJWT := holder.sign(t, map[string]interface{}{"iss": holder.did, "vc": map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"}, "type": []interface{}{"VerifiableCredential"},
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"}}})
	for name, tc := range map[string]struct {
		with map[string]interface{}
		want string
		is   error
	}{
		"holder as an IRI":      {map[string]interface{}{"https://www.w3.org/2018/credentials#holder": map[string]interface{}{"id": "did:example:another"}}, "holder", vp.ErrNotCompactedForm},
		"a credential a string": {map[string]interface{}{"verifiableCredential": []interface{}{carriedJWT}}, "not an object", vp.ErrCredentialNotCarried},
		"a null credential":     {map[string]interface{}{"verifiableCredential": []interface{}{nil}}, "not an object", vp.ErrCredentialNotCarried},
	} {
		t.Run(name, func(t *testing.T) {
			_, signed, _ := withProof(t, presentationDoc(holder.did, tc.with))
			err := signed.Verify(vp.WithResolver(holder.resolver))
			wantNonConforming(t, err, tc.want)
			if !errors.Is(err, tc.is) {
				t.Fatalf("err = %v, want %v", err, tc.is)
			}
			err = signed.Verify(vp.WithResolver(holder.resolver), vp.WithLegacyDocuments())
			if name == "a null credential" { // cannot be read at all
				wantNonConforming(t, err, "null")
			} else if err != nil {
				t.Fatalf("with WithLegacyDocuments: %v", err)
			}
		})
	}
	// VC Data Model 1.1 §4.10 has no such rule.
	t.Run("a credential a string under 1.1", func(t *testing.T) {
		_, signed, _ := withProof(t, presentationDoc(holder.did, map[string]interface{}{
			"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"}, "verifiableCredential": []interface{}{carriedJWT}}))
		if err := signed.Verify(vp.WithResolver(holder.resolver)); errors.Is(err, vp.ErrCredentialNotCarried) {
			t.Fatal(err)
		}
	})
	t.Run("limits", func(t *testing.T) {
		_, signed, _ := withProof(t, presentationUsingAScopedTerm(holder.did, nil))
		wantJSONLDLimits(t, func(opt vp.PresentationOpt) error {
			return signed.Verify(vp.WithResolver(holder.resolver), opt)
		})
	})
}

// The hex proofValue of SDK v1.10.0 and earlier drops an undefined term from
// what it signs without an error, so Verify looks for one itself. The term
// is unsigned, so the presentation is refused, unless WithLegacyDocuments
// asks for what that release accepted and every proof is a hex one.
func TestJSONPresentation_ALegacyHexProofLeavesNoTermUndefined(t *testing.T) {
	const did = "did:example:vp-legacy-hex-terms"
	priv, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did,
		vmpkg.NewSecp256k1VM(did, "key-1", hex.EncodeToString(ethcrypto.CompressPubkey(&priv.PublicKey)))))
	var unchecked []interface{}
	verify := func(t *testing.T, doc map[string]interface{}, opts ...vp.PresentationOpt) error {
		t.Helper()
		// The bytes SDK v1.10.0 and earlier signed, which leave the term out.
		canonical, err := processor.CanonicalizeDocument(doc)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := processor.ComputeDigest(canonical)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := ethcrypto.Sign(digest, priv)
		if err != nil {
			t.Fatal(err)
		}
		doc["proof"] = append([]interface{}{map[string]interface{}{
			"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019", "proofPurpose": "authentication",
			"created": "2026-09-14T08:51:57Z", "verificationMethod": did + "#key-1", "proofValue": hex.EncodeToString(sig[:64]),
		}}, unchecked...)
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		_, err = vp.ParseJSONPresentation(raw, append(opts, vp.WithVerifyProof(), vp.WithResolver(resolver))...)
		return err
	}
	if err := verify(t, presentationDoc(did, nil)); err != nil {
		t.Fatalf("a conforming presentation was refused: %v", err)
	}
	undefined := map[string]interface{}{"favouriteColour": "blue"}
	unsigned := func(err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "failed to canonicalize") || !strings.Contains(err.Error(), "invalid property") {
			t.Fatalf("err = %v, want the proof step to refuse the undefined property", err)
		}
	}
	unsigned(verify(t, presentationDoc(did, undefined)))
	if err := verify(t, presentationDoc(did, undefined), vp.WithLegacyDocuments()); err != nil {
		t.Fatalf("WithLegacyDocuments: %v, want the hex proof checked over the lossy form", err)
	}
	// A proof the verifier did not ask to check vouches for nothing.
	unchecked = []interface{}{map[string]interface{}{
		"type": "JsonWebSignature2020", "proofPurpose": "authentication", "created": "2026-09-14T08:51:57Z",
		"verificationMethod": did + "#key-2", "jws": "a..b",
	}}
	unsigned(verify(t, presentationDoc(did, undefined), vp.WithProofVerificationMethod(did+"#key-1")))
	// Nor does it make the hex one an old presentation's.
	unsigned(verify(t, presentationDoc(did, undefined), vp.WithProofVerificationMethod(did+"#key-1"), vp.WithLegacyDocuments()))
}

// The option of the presentation reaches the credentials it carries: a
// verifier that accepts an old presentation accepts the old credentials in
// it. vc.WithLegacyDocuments through WithVCValidation does the same for the
// credentials alone.
func TestWithLegacyDocuments_ReachesTheCarriedCredentials(t *testing.T) {
	did, priv, resolver := vpJoseSetup(t)
	sign := func(typ string, payload map[string]interface{}) string {
		header, err := json.Marshal(map[string]interface{}{"typ": typ, "alg": "ES256", "kid": did + "#key-1"})
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return resignES256VP(t, priv, header, base64.RawURLEncoding.EncodeToString(body))
	}
	// VC Data Model 2.0 §4.9: validFrom is after validUntil.
	credential := sign("vc+jwt", map[string]interface{}{
		"@context":          []interface{}{contextV2},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            did,
		"validFrom":         "2020-01-01T00:00:00Z",
		"validUntil":        "2019-01-01T00:00:00Z",
		"credentialSubject": map[string]interface{}{"id": did},
	})
	token := sign("vp+jwt", presentationDoc(did, map[string]interface{}{
		"aud": testVerifierAudience,
		"verifiableCredential": []interface{}{map[string]interface{}{
			"@context": []interface{}{contextV2},
			"type":     "EnvelopedVerifiableCredential",
			"id":       "data:application/vc+jwt," + credential,
		}},
	}))
	pres, err := vp.ParseJOSEPresentation(token)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	// Verify is the call that checks the carried credentials by default.
	verify := func(extra ...vp.PresentationOpt) error {
		return pres.Verify(append(extra, vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience))...)
	}

	wantNonConforming(t, verify(), "validFrom")
	if err := verify(vp.WithLegacyDocuments()); err != nil {
		t.Fatalf("with vp.WithLegacyDocuments: %v", err)
	}
	if err := verify(vp.WithVCValidation(vc.WithLegacyDocuments())); err != nil {
		t.Fatalf("with vc.WithLegacyDocuments for the credentials: %v", err)
	}
}

// VC Data Model 1.1 §6.3.1, "JWT Decoding": jti stands for the presentation's
// id, so the presentation Verify judges is the decoded one. A jti that is no
// URI breaks §4.2 although the vp claim carries no id.
func TestJWTPresentation_VerifyJudgesTheDecodedPresentation(t *testing.T) {
	const did = "did:example:vp-jwt11-decoded"
	resolver, prov := joseVPFixture(t, did)
	verify := func(jti string, opts ...vp.PresentationOpt) error {
		token := signJWT11VP(t, prov, did+"#key-1", map[string]interface{}{
			"iss": did, "aud": testVerifierAudience, "jti": jti,
			"vp": map[string]interface{}{
				"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"},
				"type":     []interface{}{"VerifiablePresentation"},
			},
		})
		pres, err := vp.ParseJWTPresentation(token)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		return pres.Verify(append(opts, vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience))...)
	}

	if err := verify("urn:uuid:5f0f4a52-6f0c-4f7e-9a33-0d6a2b1c7e11"); err != nil {
		t.Fatalf("a conforming presentation was refused: %v", err)
	}
	err := verify("not a uri")
	wantNonConforming(t, err, "id")
	if !strings.Contains(err.Error(), "§6.3.1") {
		t.Fatalf("err = %v, want it to say the member was decoded from the JWT (§6.3.1)", err)
	}
	if err := verify("not a uri", vp.WithLegacyDocuments()); err != nil {
		t.Fatalf("with WithLegacyDocuments: %v", err)
	}
}

// The SDK returns the vp claim as it is, so an id in it that says other than
// jti is not waved through on the claim's word (VC Data Model 1.1 §6.3.1: jti
// represents the id). exp represents the expirationDate of a credential only:
// §4.10 gives a presentation no date, so one beside exp is the holder's own.
func TestJWTPresentation_TheMembersItsClaimsRepresent(t *testing.T) {
	const did = "did:example:vp-jwt11-disagree"
	resolver, prov := joseVPFixture(t, did)
	opts := []vp.PresentationOpt{vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)}
	signed := func(member, value string) *vp.JWTPresentation {
		pres, err := vp.ParseJWTPresentation(signJWT11VP(t, prov, did+"#key-1", map[string]interface{}{
			"iss": did, "aud": testVerifierAudience, "jti": "urn:uuid:5f0f4a52-6f0c-4f7e-9a33-0d6a2b1c7e11",
			"exp": time.Now().Add(time.Hour).Unix(),
			"vp": map[string]interface{}{
				"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"},
				"type":     []interface{}{"VerifiablePresentation"},
				member:     value,
			},
		}))
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		return pres
	}

	pres := signed("id", "not a uri")
	wantNonConforming(t, pres.Verify(opts...), "jti claim")
	if err := pres.Verify(append(opts, vp.WithLegacyDocuments())...); err != nil {
		t.Fatalf("with WithLegacyDocuments: %v", err)
	}
	// The signer is no matter of the data model: no option lets a token signed
	// by iss name another holder.
	for _, o := range [][]vp.PresentationOpt{opts, append(opts, vp.WithLegacyDocuments())} {
		if err := signed("holder", "did:example:another-holder").Verify(o...); !errors.Is(err, jose.ErrMalformed) || errors.Is(err, vp.ErrNonConformingDocument) {
			t.Fatalf("err = %v, want the signer refused, not the document", err)
		}
	}
	if err := signed("expirationDate", "2020-01-01T00:00:00Z").Verify(opts...); err != nil {
		t.Fatalf("an expirationDate of the holder's own was held to exp: %v", err)
	}
}

// A document that cannot be signed is refused before the options of the call
// run: verifying the credentials among them resolves DIDs. Here the option that
// would speak first is the expiry check.
func TestJSONPresentation_SigningJudgesTheDocumentBeforeItsOptions(t *testing.T) {
	_, priv, resolver := customProofHolder(t)
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(presentationDoc(holderWithoutID, map[string]interface{}{"expirationDate": "2020-01-01T00:00:00Z"}))
	if err != nil {
		t.Fatal(err)
	}
	pres, err := vp.ParseJSONPresentation(raw)
	if err != nil {
		t.Fatal(err)
	}
	wantNonConforming(t, pres.AddProofByProvider(prov, vp.WithResolver(resolver), vp.WithCheckExpiration()), "holder")
	wantNonConforming(t, pres.AddCustomProof(&dto.Proof{Type: "JwtProof2020"}, vp.WithCheckExpiration()), "holder")
}

// A proof signed outside the SDK is attached to a document in compacted form
// only, as one the SDK signs.
func TestAddCustomProof_RefusesAHolderAsAnIRI(t *testing.T) {
	did, _, _ := customProofHolder(t)
	raw, err := json.Marshal(presentationDoc(did, map[string]interface{}{"https://www.w3.org/2018/credentials#holder": map[string]interface{}{"id": "did:example:another"}}))
	if err != nil {
		t.Fatal(err)
	}
	pres, err := vp.ParseJSONPresentation(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := pres.AddCustomProof(&dto.Proof{Type: "JwtProof2020"}); !errors.Is(err, vp.ErrNotCompactedForm) || !strings.Contains(err.Error(), "holder") {
		t.Fatalf("err = %v, want ErrNotCompactedForm naming holder", err)
	}
}

// The type is a member every presentation carries, so a parse refuses one
// without it under the same sentinel as Verify (VC Data Model 2.0 §4.5).
// A date of a presentation under its VC Data Model IRI is one no reader by name
// sees: Verify would take an expired presentation for one without a date. Who
// receives a presentation can write it so under a proof over the RDF, and a
// JwtProof2020 must not be attached to what Verify refuses.
func TestJSONPresentation_AnEndDateUnderAnotherName(t *testing.T) {
	const holder, iri = "did:example:vp-renamed-date", "https://www.w3.org/2018/credentials#validUntil"
	prov, resolver := suiteSecpSetup(t, holder)
	term := map[string]interface{}{"@id": iri, "@type": "http://www.w3.org/2001/XMLSchema#dateTime"}
	doc := presentationDoc(holder, map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", map[string]interface{}{"validUntil": term, "until": term}}, "validUntil": "2020-01-01T00:00:00Z",
	})
	parse := func(d map[string]interface{}) *vp.JSONPresentation {
		t.Helper()
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		pres, err := vp.ParseJSONPresentation(raw)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		return pres
	}
	pres := parse(doc)
	if err := pres.AddProofByProvider(prov, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver)); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := pres.Verify(vp.WithResolver(resolver), vp.WithKnownContexts(pres.ExtractField("@context"))); err != nil {
		t.Fatalf("verify as signed: %v", err)
	}
	contents, err := pres.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	var signed map[string]interface{}
	if err := json.Unmarshal(contents, &signed); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]interface{}{
		"until": signed["validUntil"],
		iri:     map[string]interface{}{"@type": term["@type"], "@value": signed["validUntil"]},
	} {
		renamed := map[string]interface{}{name: value}
		for k, v := range signed {
			if k != "validUntil" {
				renamed[k] = v
			}
		}
		// Verify checks the form after the proof, so this error says it held.
		if err := parse(renamed).Verify(vp.WithResolver(resolver), vp.WithKnownContexts(signed["@context"]), vp.WithCheckExpiration()); !errors.Is(err, vp.ErrNotCompactedForm) {
			t.Errorf("%s: Verify = %v, want ErrNotCompactedForm", name, err)
		}
		delete(renamed, "proof")
		jwtProof := &dto.Proof{Type: jsonmap.JwtProof2020, Extra: map[string]interface{}{"jwt": "a.b.c"}}
		if err := parse(renamed).AddCustomProof(jwtProof); !errors.Is(err, vp.ErrNotCompactedForm) {
			t.Errorf("%s: AddCustomProof = %v, want ErrNotCompactedForm", name, err)
		}
	}
}

func TestParsePresentation_ATypeThatNamesNoPresentation(t *testing.T) {
	_, err := vp.ParsePresentation([]byte(`{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["Other"],"holder":"did:example:h"}`))
	wantNonConforming(t, err, "VerifiablePresentation")
}

// A vp+jwt is built on the 2.0 context (VC-JOSE-COSE §3.1.2 secures a VC Data
// Model 2.0 presentation), so a builder given the 1.1 context refuses the
// document as non-conforming, like any other MUST of the data model.
func TestNewJOSEPresentation_TheContextCheckNamesTheDocumentNonConforming(t *testing.T) {
	did, _, resolver := vpJoseSetup(t)
	_, err := vp.NewJOSEPresentation(vp.PresentationContents{
		Context: []interface{}{"https://www.w3.org/2018/credentials/v1"},
		Types:   []string{"VerifiablePresentation"},
		Holder:  did,
	}, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
	wantNonConforming(t, err, "@context")
}

// The data model is judged after everything that bounds the signature (VC Data
// Model 2.0 §7.1 leaves the order open), so the securing mechanism's refusal
// comes first: a proof past its expires binds nothing, whatever the document
// says.
func TestJSONPresentation_ProofExpiryIsCheckedBeforeTheDataModel(t *testing.T) {
	did, priv, resolver := customProofHolder(t)
	const domain = "verifier.example"
	doc := presentationDoc(holderWithoutID, nil)
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	signedUntil := func(expires time.Time) *vp.JSONPresentation {
		unsigned, err := vp.ParseJSONPresentation(raw)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		proof := &dto.Proof{
			Type:               "DataIntegrityProof",
			Cryptosuite:        "ecdsa-rdfc-2019",
			Created:            "2026-01-01T00:00:00Z",
			Expires:            expires.UTC().Format(time.RFC3339),
			VerificationMethod: did + "#key-1",
			ProofPurpose:       "authentication",
			Domain:             dto.StringOrStrings{domain},
		}
		docHash, err := unsigned.GetSigningInput()
		if err != nil {
			t.Fatal(err)
		}
		digest, err := unsigned.CreateProofSigning(docHash, proof)
		if err != nil {
			t.Fatal(err)
		}
		r, s, err := ecdsa.Sign(rand.Reader, priv, digest)
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		proof.ProofValue = vmpkg.EncodeMultibaseKey(sig)
		// Attached below the vp package: AddCustomProof refuses the document.
		proofJSON, err := json.Marshal(proof)
		if err != nil {
			t.Fatal(err)
		}
		signedDoc := presentationDoc(holderWithoutID, map[string]interface{}{"proof": json.RawMessage(proofJSON)})
		signedRaw, err := json.Marshal(signedDoc)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := vp.ParseJSONPresentation(signedRaw)
		if err != nil {
			t.Fatalf("parse signed: %v", err)
		}
		return signed
	}
	opts := []vp.PresentationOpt{vp.WithResolver(resolver), vp.WithExpectedDomain(domain)}

	wantNonConforming(t, signedUntil(time.Now().Add(time.Hour)).Verify(opts...), "holder")
	// So does a proof made for another verifier.
	err = signedUntil(time.Now().Add(time.Hour)).Verify(vp.WithResolver(resolver), vp.WithExpectedDomain("other.example"))
	if err == nil || errors.Is(err, vp.ErrNonConformingDocument) {
		t.Fatalf("err = %v, want the domain refused before the document is judged", err)
	}
	err = signedUntil(time.Now().Add(-time.Hour)).Verify(opts...)
	if !errors.Is(err, josejwt.ErrExpired) || errors.Is(err, vp.ErrNonConformingDocument) {
		t.Fatalf("err = %v, want jwt.ErrExpired, before the document is judged", err)
	}
}

// As for the proof's expiry: a verifier that asked for a key binding JWT is
// told the one it got is for another transaction before the presentation is
// judged.
func TestJOSEPresentation_KeyBindingIsCheckedBeforeTheDataModel(t *testing.T) {
	did, priv, resolver := vpJoseSetup(t)
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	holderSigner, err := jws.PrivateKeySigner(holder)
	if err != nil {
		t.Fatal(err)
	}
	header, err := json.Marshal(map[string]interface{}{"typ": "vp+sd-jwt", "alg": "ES256", "kid": did + "#key-1"})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(presentationDoc(did, map[string]interface{}{
		"id": "not a uri", "aud": testVerifierAudience, "_sd_alg": "sha-256",
		"cnf": map[string]interface{}{"jwk": testECPublicKeyToJWK(t, &holder.PublicKey)},
	}))
	if err != nil {
		t.Fatal(err)
	}
	sdJWT := resignES256VP(t, priv, header, base64.RawURLEncoding.EncodeToString(body)) + "~"
	kb, err := josesdjwt.NewKBJWT(context.Background(), holderSigner, &holder.PublicKey, josesdjwt.KBClaims{
		Audience: testVerifierAudience, Nonce: "nonce-1", IssuedAt: time.Now(), SDHash: josesdjwt.SDHash(sdJWT),
	})
	if err != nil {
		t.Fatal(err)
	}
	pres, err := vp.ParseJOSEPresentation(sdJWT + kb)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	opts := []vp.PresentationOpt{vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)}

	err = pres.Verify(append(opts, vp.WithKBJWT(testVerifierAudience, "another-nonce"))...)
	if !errors.Is(err, vp.ErrKeyBinding) || errors.Is(err, vp.ErrNonConformingDocument) {
		t.Fatalf("err = %v, want the key binding JWT refused before the document is judged", err)
	}
	wantNonConforming(t, pres.Verify(append(opts, vp.WithKBJWT(testVerifierAudience, "nonce-1"))...), "id")
}

// Both data models have verifiableCredential be "one or more" credentials when
// it is there (1.1 §4.10, 2.0 §4.13), so its refusal blames the document.
func TestParsePresentation_NoCredentialInThePropertyIsNonConforming(t *testing.T) {
	for _, v := range []interface{}{nil, []interface{}{}} {
		raw, err := json.Marshal(presentationDoc("did:example:holder", map[string]interface{}{"verifiableCredential": v}))
		if err != nil {
			t.Fatal(err)
		}
		_, err = vp.ParsePresentation(raw)
		wantNonConforming(t, err, "verifiableCredential")
	}
}

// A holder of a VC 1.1 JWT is sent to the one builder that carries it,
// whichever builder it tries, and not from one refusal to the next.
func TestBuild_AVC11JWTIsSentToTheBuilderThatCarriesIt(t *testing.T) {
	const did = "did:nda:testnet:0x8b3b1dee8e00cb95f8b2a1d1a9a7cb8fe7d490ce"
	_, jwtVC := createTestCredentials(t, did, "e5c9a597b20e13627a3850d38439b61ec9ee7aefd77c7cb6c01dc3866e1db19a")
	contents := vp.PresentationContents{
		Context: []interface{}{contextV2}, ID: "urn:uuid:8d1f1a52-6f0c-4f7e-9a33-0d6a2b1c7e11",
		Types: []string{"VerifiablePresentation"}, Holder: did, VerifiableCredentials: []vc.Credential{jwtVC},
	}
	opts := []vp.PresentationOpt{vp.WithVerificationMethodKey("key-1"), vp.WithResolver(testResolver(t))}
	const route = "NewJWTPresentation under the VC 1.1 context"
	for name, build := range map[string]func() error{
		"Data Integrity": func() error { _, err := vp.NewJSONPresentation(contents); return err },
		"vp+jwt":         func() error { _, err := vp.NewJOSEPresentation(contents, opts...); return err },
		"vp+cose":        func() error { _, err := vp.NewCOSEPresentation(contents, opts...); return err },
		"VP 1.1 JWT":     func() error { _, err := vp.NewJWTPresentation(contents, opts...); return err },
	} {
		if err := build(); err == nil || !strings.Contains(err.Error(), route) {
			t.Errorf("%s: err = %v, want it to name %q", name, err, route)
		}
	}
	contents.Context = []interface{}{"https://www.w3.org/2018/credentials/v1"}
	if _, err := vp.NewJWTPresentation(contents, opts...); err != nil {
		t.Errorf("the route the errors name was refused: %v", err)
	}
}
