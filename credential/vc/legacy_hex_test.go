package vc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"

	gcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/mr-tron/base58"

	credentialstatus "github.com/pilacorp/go-credential-sdk/credential/common/credential-status"
	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/diproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/ldproc"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// Signed by the SDK before ecdsa-rdfc-2019 moved to multibase proofValues
// (hex proofValue, secp256k1 key below). Pins the legacy verification path.
//
// This is the sound hex path, and credentials in the wild use it: type
// DataIntegrityProof, cryptosuite ecdsa-rdfc-2019, a DID URL in
// verificationMethod, and the key taken from the resolved DID document. Do not
// confuse it with the other legacy hex format — type
// EcdsaSecp256k1Signature2019 with a raw public key in verificationMethod, the
// one #89 was about. That format no longer verifies at all; see
// TestSecp256k1Suite_ProofCarryingItsOwnKeyIsRefused.
const legacyHexVC = `{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://www.w3.org/ns/credentials/examples/v2"
  ],
  "credentialSubject": {
    "age": 30,
    "id": "did:example:legacy-subject",
    "name": "Alice"
  },
  "id": "urn:uuid:7f1e2c3d-legacy-vc",
  "issuer": "did:example:legacy-issuer",
  "proof": {
    "created": "2026-09-14T08:51:57Z",
    "cryptosuite": "ecdsa-rdfc-2019",
    "proofPurpose": "assertionMethod",
    "proofValue": "b95159fb2c2a5f9a5a04f23342eafb0aa66875a0c41b07c0d4f6bff3205a401f078c75299f88d6553cfdfce08050ca566736c23a47c6b575fef656e4f1ce768200",
    "type": "DataIntegrityProof",
    "verificationMethod": "did:example:legacy-issuer#key-1"
  },
  "type": [
    "VerifiableCredential",
    "ExampleDegreeCredential"
  ],
  "validFrom": "2025-01-01T00:00:00Z"
}`

func TestVC_LegacyHexProofStillVerifies(t *testing.T) {
	const did = "did:example:legacy-issuer"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vmpkg.NewSecp256k1VM(did, "key-1",
		"04e962c45627a43f3bec0af18c6c780ddbacceb8275b5204d494bc2cc44dc96d9805e64ee5ffeb6d05ed37284636c7cf6bfbaaa0d131f950cecc43110ac5510cad")))

	cred, err := vc.ParseJSONCredential([]byte(legacyHexVC))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := cred.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("verify legacy hex credential: %v", err)
	}
}

// A hex proof signs the body only: Hash and README tell the caller that these
// edits of the proof verify and change the hash.
func TestVC_LegacyHexProofMembersAreUnsignedAndChangeHash(t *testing.T) {
	const did = "did:example:legacy-issuer"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vmpkg.NewSecp256k1VM(did, "key-1",
		"04e962c45627a43f3bec0af18c6c780ddbacceb8275b5204d494bc2cc44dc96d9805e64ee5ffeb6d05ed37284636c7cf6bfbaaa0d131f950cecc43110ac5510cad")))

	verifiedHash := func(t *testing.T, edit func(doc, proof map[string]interface{})) string {
		t.Helper()
		var doc map[string]interface{}
		if err := json.Unmarshal([]byte(legacyHexVC), &doc); err != nil {
			t.Fatal(err)
		}
		edit(doc, doc["proof"].(map[string]interface{}))
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		cred, err := vc.ParseJSONCredential(raw)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if err := cred.Verify(vc.WithResolver(resolver)); err != nil {
			t.Fatalf("verify: %v", err)
		}
		hash, err := cred.Hash()
		if err != nil {
			t.Fatalf("hash: %v", err)
		}
		return hash
	}
	signed := verifiedHash(t, func(_, _ map[string]interface{}) {})

	for name, edit := range map[string]func(doc, proof map[string]interface{}){
		"created changed": func(_, proof map[string]interface{}) { proof["created"] = "2026-09-14T08:51:58Z" },
		"nonce added":     func(_, proof map[string]interface{}) { proof["nonce"] = "x" },
		// The resolver knows the signer alone, so the key is not looked up here.
		"verificationmethod added": func(_, proof map[string]interface{}) { proof["verificationmethod"] = "did:example:other#key-1" },
		"PreviousProof added":      func(_, proof map[string]interface{}) { proof["PreviousProof"] = "urn:uuid:other" },
		"proof listed twice": func(doc, proof map[string]interface{}) {
			doc["proof"] = []interface{}{proof, proof}
		},
		"proofValue in upper case": func(_, proof map[string]interface{}) {
			proof["proofValue"] = strings.ToUpper(proof["proofValue"].(string))
		},
		"s replaced by n-s": func(_, proof map[string]interface{}) {
			sig, err := hex.DecodeString(proof["proofValue"].(string))
			if err != nil {
				t.Fatal(err)
			}
			twin := new(big.Int).Sub(gcrypto.S256().Params().N, new(big.Int).SetBytes(sig[32:64]))
			twin.FillBytes(sig[32:64])
			proof["proofValue"] = hex.EncodeToString(sig)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if verifiedHash(t, edit) == signed {
				t.Fatal("the hash did not change")
			}
		})
	}
}

// A hex proof signs the body and a JwtProof2020 its JWT, so a member added to
// the proof passes, in any letters and without WithLegacyDocuments. Added to the
// body, the same name is refused: no context defines it, nor does the JWT hold it.
func TestVerify_AnUndefinedMemberOfAProofThatSignsNone(t *testing.T) {
	const did = "did:example:unsigned-members"
	hexVC, hexResolver := signedHexVC(t, did, map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"}, "type": []interface{}{"VerifiableCredential"},
		"issuer": did, "credentialSubject": map[string]interface{}{"id": "did:example:subject"},
	})
	body := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"}, "type": []interface{}{"VerifiableCredential"},
		"issuer": expiryTestDID, "issuanceDate": "2024-01-01T00:00:00Z", "credentialSubject": map[string]interface{}{"id": "did:example:subject"},
	}
	token, jwtResolver := signExpiryJWT(t, map[string]interface{}{"iss": expiryTestDID, "vc": body})
	body["proof"] = map[string]interface{}{"type": "JwtProof2020", "jwt": token}

	for _, tc := range []struct {
		proof    string
		raw      []byte
		resolver vmpkg.ResolverProvider
	}{{"hex", hexVC, hexResolver}, {"JwtProof2020", mustJSON(t, body), jwtResolver}} {
		for _, name := range []string{"foo", "verificationmethod", "Issuer"} {
			for _, in := range []string{"proof", "body"} {
				var doc map[string]interface{}
				if err := json.Unmarshal(tc.raw, &doc); err != nil {
					t.Fatal(err)
				}
				if in == "proof" {
					doc["proof"].(map[string]interface{})[name] = "did:example:other#key-1"
				} else {
					doc[name] = "did:example:other#key-1"
				}
				_, err := vc.ParseCredential(mustJSON(t, doc), vc.WithResolver(tc.resolver), vc.WithVerifyProof())
				if accepted := err == nil; accepted != (in == "proof") {
					t.Errorf("%s, %q in the %s: err = %v", tc.proof, name, in, err)
				}
			}
		}
	}
}

// Signed by SDK v1.14.0's legacy hex path (jsonmap.LegacyHexCanonicalize of
// that release) with a test key. Its type lacks VerifiableCredential and its
// subject uses terms no context defines: the lossy canonical form dropped what
// it could not expand, so the proof covers only the rest. Issuers on v1.14.0
// and earlier signed credentials of this shape.
const legacyHexUntypedVC = `{
  "@context": ["https://www.w3.org/ns/credentials/v2"],
  "credentialSubject": {"citizenIdentify": "000000000000", "fullName": "Test Holder"},
  "id": "urn:uuid:9a1d6f0e-0000-4000-8000-000000000001",
  "issuer": "did:example:legacy-untyped",
  "proof": {
    "created": "2026-04-16T16:46:26Z",
    "cryptosuite": "ecdsa-rdfc-2019",
    "proofPurpose": "assertionMethod",
    "proofValue": "454f69d77ec71a31623d3d5172964915bc7cfa738d6fd358dfba33013f0ef93a5eaedcabd35944c39bdcde52186b10ce442ae8c4aef7460f75eadfec3de9429a01",
    "type": "DataIntegrityProof",
    "verificationMethod": "did:example:legacy-untyped#key-1"
  },
  "type": "IdentifyCredential",
  "validFrom": "2026-04-16T16:46:26Z",
  "validUntil": "2046-04-08T00:00:00Z"
}`

// WithLegacyDocuments verifies what v1.14.0 verified; without it the
// credential stays refused.
func TestVC_LegacyHexUntypedUndefinedTermsVerifyUnderLegacyDocuments(t *testing.T) {
	const did = "did:example:legacy-untyped"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vmpkg.NewSecp256k1VM(did, "key-1",
		"044e3b81af9c2234cad09d679ce6035ed1392347ce64ce405f5dcd36228a25de6e47fd35c4215d1edf53e6f83de344615ce719bdb0fd878f6ed76f06dd277956de")))
	verify := []vc.CredentialOpt{vc.WithVerifyProof(), vc.WithResolver(resolver),
		vc.WithKnownContexts([]interface{}{"https://www.w3.org/ns/credentials/v2"})}

	if _, err := vc.ParseCredential([]byte(legacyHexUntypedVC), verify...); err == nil {
		t.Fatal("verified without WithLegacyDocuments, want a refusal")
	}
	if _, err := vc.ParseCredential([]byte(legacyHexUntypedVC), append(verify, vc.WithLegacyDocuments())...); err != nil {
		t.Fatalf("WithLegacyDocuments: %v", err)
	}
}

// With no type (absent or []) the lossy canonical form of a hex credential is
// empty, and a hex proof signs no proof option, so its proof would cover
// nothing: the SHA-256 of the empty string, the same for every such credential.
// It stays refused under WithLegacyDocuments, unlike a VC 1.1 JWT, whose
// signature covers the payload.
func TestVC_LegacyHexMissingTypeRefusedUnderLegacyDocuments(t *testing.T) {
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(legacyHexUntypedVC), &m); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		typ  interface{}
	}{{"absent", nil}, {"empty string", ""}, {"empty array", []interface{}{}}} {
		t.Run(tc.name, func(t *testing.T) {
			doc := make(map[string]interface{}, len(m))
			for k, v := range m {
				doc[k] = v
			}
			delete(doc, "type")
			if tc.typ != nil {
				doc["type"] = tc.typ
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := vc.ParseCredential(raw, vc.WithLegacyDocuments()); !errors.Is(err, vc.ErrNonConformingDocument) ||
				!strings.Contains(err.Error(), "missing type") {
				t.Fatalf("err = %v, want the missing-type refusal", err)
			}
		})
	}
}

// Nothing of legacyHexUntypedVC expands under the bundled v2 context, so
// Hash() has no statement to hash: it must refuse rather than return the
// SHA-256 of nothing, which every such credential would share. LegacyHash
// gives the value SDK v1.14.0's Hash() gave and stored.
func TestVC_LegacyHexUntypedHash(t *testing.T) {
	cred, err := vc.ParseCredential([]byte(legacyHexUntypedVC))
	if err != nil {
		t.Fatal(err)
	}
	// The error names the cause and the way out.
	h, err := cred.Hash()
	if err == nil || !strings.Contains(err.Error(), "type lacks VerifiableCredential") || !strings.Contains(err.Error(), "LegacyHash") {
		t.Fatalf("Hash() = %q, %v; want an error naming the missing VerifiableCredential type and LegacyHash", h, err)
	}
	// Under a context that defines nothing, the type is not the cause, and
	// LegacyHash would give the hash of nothing: no hint.
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(legacyHexUntypedVC), &doc); err != nil {
		t.Fatal(err)
	}
	doc["@context"] = []interface{}{map[string]interface{}{}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := vc.ParseCredential(raw, vc.WithLegacyDocuments())
	if err != nil {
		t.Fatal(err)
	}
	if h, err := empty.Hash(); err == nil || !strings.Contains(err.Error(), "no N-Quads") || strings.Contains(err.Error(), "LegacyHash") {
		t.Fatalf("Hash() under an empty context = %q, %v; want the bare empty-form error", h, err)
	}
	const v1140 = "6b37f1cfe95ee36cf5fc9dea097612cbbb1a2500489ad695c0e48c000a118b7c"
	if h, err := vc.LegacyHash(cred); err != nil || h != v1140 {
		t.Fatalf("LegacyHash() = %s, %v, want %s", h, err, v1140)
	}
}

// A holder who puts a legacy hex proof of their own before the issuer's
// multibase one, or a proof nobody checks, must not get the multibase
// credential read as a legacy one: here an expired credential whose
// validUntil was moved to its IRI, which WithCheckExpiration then misses.
func TestVC_LegacyDocumentsLeavesAMultibaseCredentialStrict(t *testing.T) {
	did, priv, signRes := customProofDIDs(t)
	cred, err := vc.ParseJSONCredential(dataModelDoc(t, did, []string{contextV2}, map[string]interface{}{
		"validFrom": "2020-01-01T00:00:00Z", "validUntil": "2021-01-01T00:00:00Z"}))
	if err != nil {
		t.Fatal(err)
	}
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(prov, vc.WithVerificationMethodKey(did+"#key-1"), vc.WithResolver(signRes)); err != nil {
		t.Fatal(err)
	}
	signed, err := cred.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(signed, &doc); err != nil {
		t.Fatal(err)
	}
	issuerProof := doc["proof"]
	delete(doc, "proof")
	// The same RDF, so the issuer's proof still holds.
	doc["https://www.w3.org/2018/credentials#validUntil"] = map[string]interface{}{
		"@value": doc["validUntil"], "@type": "http://www.w3.org/2001/XMLSchema#dateTime"}
	delete(doc, "validUntil")

	const holder = "did:example:holder-hex"
	key, err := gcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := ldproc.LegacyCanonicalizeDocument(doc)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := processor.ComputeDigest(canonical)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := gcrypto.Sign(digest, key)
	if err != nil {
		t.Fatal(err)
	}
	hexProof := func(vm, value string) map[string]interface{} {
		return map[string]interface{}{"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019",
			"proofPurpose": "assertionMethod", "created": "2020-01-01T00:00:00Z", "verificationMethod": vm, "proofValue": value}
	}
	resolver := signRes.(*vmpkg.StaticResolver)
	resolver.Add(vmpkg.NewDIDDocument(holder, vmpkg.NewSecp256k1VM(holder, "key-1", hex.EncodeToString(gcrypto.FromECDSAPub(&key.PublicKey)))))
	opts := []vc.CredentialOpt{vc.WithVerifyProof(), vc.WithResolver(resolver), vc.WithCheckExpiration(),
		vc.WithKnownContexts([]interface{}{contextV2}), vc.WithLegacyDocuments()}

	for name, c := range map[string]struct {
		proofs []interface{}
		opts   []vc.CredentialOpt
	}{
		"holder's hex proof first": {[]interface{}{hexProof(holder+"#key-1", hex.EncodeToString(sig)), issuerProof}, nil},
		"unchecked proof first": {[]interface{}{hexProof("did:example:nobody#key-1", "00"), issuerProof},
			[]vc.CredentialOpt{vc.WithProofVerificationMethod(did + "#key-1")}},
	} {
		t.Run(name, func(t *testing.T) {
			doc["proof"] = c.proofs
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := vc.ParseCredential(raw, append(slices.Clone(opts), c.opts...)...); !errors.Is(err, vc.ErrNotCompactedForm) {
				t.Fatalf("err = %v, want ErrNotCompactedForm", err)
			}
		})
	}
}

// Under WithLegacyDocuments a type whose JSON names a presentation is still
// refused. Another spelling of it is not, since a hex proof does not sign how a
// name is spelled: TestVerify_LegacyDocumentsAcceptsARetypedHexPresentation.
func TestVC_LegacyDocumentsRefusesAPresentationType(t *testing.T) {
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(legacyHexUntypedVC), &doc); err != nil {
		t.Fatal(err)
	}
	doc["type"] = []interface{}{"VerifiablePresentation"}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vc.ParseCredential(raw, vc.WithLegacyDocuments()); !errors.Is(err, vc.ErrNonConformingDocument) {
		t.Fatalf("err = %v, want ErrNonConformingDocument", err)
	}
}

// The canonical form the option checks a legacy hex proof over runs the old
// processor, so the @context is held to the bundled and approved ones before
// it runs, before any DID is resolved.
func TestVC_LegacyDocumentsChecksTheContextBeforeTheProof(t *testing.T) {
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(legacyHexUntypedVC), &doc); err != nil {
		t.Fatal(err)
	}
	doc["@context"] = []interface{}{contextV2, map[string]interface{}{"fullName": "https://example.org/fullName"}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	_, err = vc.ParseCredential(raw, vc.WithVerifyProof(), vc.WithResolver(vmpkg.NewStaticResolver()), vc.WithLegacyDocuments())
	if !errors.Is(err, vc.ErrUnknownContext) {
		t.Fatalf("err = %v, want ErrUnknownContext before the DID is resolved", err)
	}
}

// A gate refusal of a nested @context tells the caller which option approves
// it, as the standard path's refusal does.
func TestVC_LegacyDocumentsGateRefusalNamesTheOption(t *testing.T) {
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(legacyHexUntypedVC), &doc); err != nil {
		t.Fatal(err)
	}
	doc["evidence"] = map[string]interface{}{"@context": map[string]interface{}{"note": "https://attacker.example/note"}, "name": "x"}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	_, err = vc.ParseCredential(raw, vc.WithVerifyProof(), vc.WithResolver(vmpkg.NewStaticResolver()), vc.WithLegacyDocuments())
	if !errors.Is(err, vc.ErrUnknownContext) || !strings.Contains(err.Error(), "vc.WithKnownContexts") {
		t.Fatalf("err = %v, want ErrUnknownContext naming vc.WithKnownContexts", err)
	}
}

// An approved value JSON cannot encode is the caller's error, not a refused
// @context: it gets no hint to approve one.
func TestVC_LegacyDocumentsGateBadApprovedValueGetsNoHint(t *testing.T) {
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(legacyHexUntypedVC), &doc); err != nil {
		t.Fatal(err)
	}
	doc["evidence"] = map[string]interface{}{"@context": "https://attacker.example/ctx", "name": "x"}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	_, err = vc.ParseCredential(raw, vc.WithVerifyProof(), vc.WithResolver(vmpkg.NewStaticResolver()), vc.WithLegacyDocuments(), vc.WithKnownContexts(func() {}))
	if err == nil || errors.Is(err, vc.ErrUnknownContext) || !strings.Contains(err.Error(), "approved context: json: unsupported type") ||
		strings.Contains(err.Error(), "if you trust what it defines") {
		t.Fatalf("err = %v, want the unsupported approved value and no hint", err)
	}
}

// A presentation carrying a legacy credential verifies it under
// vp.WithLegacyDocuments or vc.WithLegacyDocuments through WithVCValidation,
// and refuses it otherwise.
func TestVP_CarriedLegacyHexUntypedCredential(t *testing.T) {
	const did = "did:example:legacy-untyped"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vmpkg.NewSecp256k1VM(did, "key-1",
		"044e3b81af9c2234cad09d679ce6035ed1392347ce64ce405f5dcd36228a25de6e47fd35c4215d1edf53e6f83de344615ce719bdb0fd878f6ed76f06dd277956de")))
	var credential map[string]interface{}
	if err := json.Unmarshal([]byte(legacyHexUntypedVC), &credential); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]interface{}{
		"@context": []interface{}{contextV2}, "type": []interface{}{"VerifiablePresentation"},
		"verifiableCredential": []interface{}{credential},
	})
	if err != nil {
		t.Fatal(err)
	}
	carried := []vc.CredentialOpt{vc.WithResolver(resolver), vc.WithKnownContexts([]interface{}{contextV2})}

	_, err = vp.ParsePresentation(raw, vp.WithVCValidation(carried...))
	if !errors.Is(err, vc.ErrNonConformingDocument) || !strings.Contains(err.Error(), "failed to verify credential at index 0") {
		t.Fatalf("without WithLegacyDocuments: err = %v, want the credential's Verify to refuse it", err)
	}
	if _, err := vp.ParsePresentation(raw, vp.WithVCValidation(append(carried, vc.WithLegacyDocuments())...)); err != nil {
		t.Fatalf("vc.WithLegacyDocuments through WithVCValidation: %v", err)
	}
	if _, err := vp.ParsePresentation(raw, vp.WithLegacyDocuments(), vp.WithVCValidation(carried...)); err != nil {
		t.Fatalf("vp.WithLegacyDocuments: %v", err)
	}
}

// Signed by SDK v1.14.0 (EcdsaSecp256k1Signature2019, test key) over a subject
// whose claims term is @json. piprate/json-gold v0.7.0, which that release ran,
// canonicalized the array to the literal "JSON Canonicalization error Unexpected
// EOF reached"; the signature covers that literal, not the array.
const legacyJSONLiteralVC = `{"@context":["https://www.w3.org/ns/credentials/v2",{"claims":{"@id":"https://auth.example/claims","@type":"@json"}},"https://w3id.org/security/suites/secp256k1-2019/v1"],"credentialSubject":{"claims":["role","user"],"id":"did:nda:testnet:0x3333333333333333333333333333333333333333"},"id":"urn:uuid:db2a23dc-80e2-4ef8-b708-5d2ea7b5deb6","issuer":"did:nda:testnet:0x2c7536e3605d9c16a7a3d7b1898e529396a65c23","proof":{"created":"2026-12-11T08:54:49Z","jws":"eyJhbGciOiJFUzI1NksiLCJiNjQiOmZhbHNlLCJjcml0IjpbImI2NCJdfQ..GBQieXkvr3ZxowW0M1jg950VuZMEt554snVun8sq9_5BUrM519eHH0hj7oTQgRQF6p_tSZEVrhj6qQGcSxDVqA","proofPurpose":"assertionMethod","type":"EcdsaSecp256k1Signature2019","verificationMethod":"did:nda:testnet:0x2c7536e3605d9c16a7a3d7b1898e529396a65c23#key-1"},"type":"VerifiableCredential","validFrom":"2025-11-11T00:00:00Z","validUntil":"2027-11-11T00:00:00Z"}`

func TestVC_LegacyDocumentsVerifiesAProofOverTheOldCanonicalForm(t *testing.T) {
	const did = "did:nda:testnet:0x2c7536e3605d9c16a7a3d7b1898e529396a65c23"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vmpkg.NewSecp256k1VM(did, "key-1",
		"044e3b81af9c2234cad09d679ce6035ed1392347ce64ce405f5dcd36228a25de6e47fd35c4215d1edf53e6f83de344615ce719bdb0fd878f6ed76f06dd277956de")))
	var m map[string]any
	if err := json.Unmarshal([]byte(legacyJSONLiteralVC), &m); err != nil {
		t.Fatal(err)
	}
	known := vc.WithKnownContexts(m["@context"])

	if _, err := vc.ParseCredential([]byte(legacyJSONLiteralVC), vc.WithVerifyProof(), vc.WithResolver(resolver), known); err == nil {
		t.Fatal("without WithLegacyDocuments: verified, want the standard form to refuse the signature")
	}
	if _, err := vc.ParseCredential([]byte(legacyJSONLiteralVC), vc.WithVerifyProof(), vc.WithResolver(resolver), known, vc.WithLegacyDocuments()); err != nil {
		t.Fatalf("WithLegacyDocuments: %v", err)
	}
	// The inline context is not approved: no processor, old or standard, runs
	// on it.
	_, err := vc.ParseCredential([]byte(legacyJSONLiteralVC), vc.WithVerifyProof(), vc.WithResolver(resolver), vc.WithLegacyDocuments())
	if !errors.Is(err, vc.ErrUnknownContext) {
		t.Fatalf("WithLegacyDocuments, context not approved: got %v, want ErrUnknownContext", err)
	}
}

// Signed by SDK v1.15.1 (AddJWSProof): JsonWebSignature2020 over the digest
// of the document's lossy canonical form, without the proof options, under a
// @context that lacks the suite's. RS256 was that release's default.
var legacyJWS2020VCs = map[string]string{
	"ES256": `{"@context":["https://www.w3.org/ns/credentials/v2","https://www.w3.org/ns/credentials/examples/v2"],"credentialSubject":{"id":"did:example:subj","name":"Test"},"id":"urn:uuid:11111111-2222-4333-8444-555555555555","issuer":"did:example:jws-issuer","proof":{"created":"2026-12-11T15:31:14Z","jws":"eyJhbGciOiJFUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..NKf4ujRPoblUuEXGITxTNN0KgSFcbwyH4S5n60GJThA1I6zN6xH2v2WRayOQV6osckDBCPHxLm0wKgt7VOs1KA","proofPurpose":"assertionMethod","type":"JsonWebSignature2020","verificationMethod":"did:example:jws-issuer#key-1"},"type":["VerifiableCredential","ExampleDegreeCredential"],"validFrom":"2025-01-01T00:00:00Z"}`,
	"RS256": `{"@context":["https://www.w3.org/ns/credentials/v2","https://www.w3.org/ns/credentials/examples/v2"],"credentialSubject":{"id":"did:example:subj","name":"Test"},"id":"urn:uuid:11111111-2222-4333-8444-555555555555","issuer":"did:example:jws-issuer","proof":{"created":"2026-12-11T15:31:14Z","jws":"eyJhbGciOiJSUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..gWiS9LLZsOhHbfT_D9SakMOTLlDSWd_2NlOxONgW-CnQpZzZpat9bCz1ugVNN201MWYC5-pfE_2gRrmn9L979DLuS4DagVsFFJ8FfRdEuOx-tpHLDluxtYy0e5P4GDdKpjF1pKOfEIA9Rbk_1qL1gRvvrpXLMaSt7RJZoO7U1vt8a_dnAmSjP_evgzmmL-SmYfxyloPh2yDd3oQFMAWhsT_XduIHnRuN8m7MWf5ri4599Z_cVTbG8EgzPpdogqMPUVC_h8qib-bgU6T3f2Pi87CoRQy3f2ZZB_DdYHee8XLS13VaqR6SmusoXnj4ZtpsEvCFr9JBvyUgDSh8arB7ew","proofPurpose":"assertionMethod","type":"JsonWebSignature2020","verificationMethod":"did:example:jws-issuer#key-1"},"type":["VerifiableCredential","ExampleDegreeCredential"],"validFrom":"2025-01-01T00:00:00Z"}`,
	"PS256": `{"@context":["https://www.w3.org/ns/credentials/v2","https://www.w3.org/ns/credentials/examples/v2"],"credentialSubject":{"id":"did:example:subj","name":"Test"},"id":"urn:uuid:11111111-2222-4333-8444-555555555555","issuer":"did:example:jws-issuer","proof":{"created":"2026-12-11T15:31:14Z","jws":"eyJhbGciOiJQUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..CV6Ud2vmVlUNAyYF-mlikagRo3ju-P9ShMaXrxQ7Xs49xa5WTqZyoBnDPRPnWBnCZHTcDSgtaHCM-VzQy9JjaAw8EgwgpXKbcxHlPWPf_2UHyKkpGKmUtBDOTNR1owp8vycQvdzZ-jS6737xnMeSnJvuqdFzJrux-RLzZrJ4Az-T9iLeQl4fTvAhY-klJ8k_XGc0WCK5c986aKK8bbskA7HRY7lzviI0GCbnWK2vxPw6YRW1t8FaAsLM_03C6EOevJ-IVMbPpZGaL2MpTjiL9FmCSe-IyzKdi_FyMnkOOo1CKKPmAFYCjK9A0_vLd8JhqjzqkNoEKM6UBPIoah0ktQ","proofPurpose":"assertionMethod","type":"JsonWebSignature2020","verificationMethod":"did:example:jws-issuer#key-1"},"type":["VerifiableCredential","ExampleDegreeCredential"],"validFrom":"2025-01-01T00:00:00Z"}`,
	// ES256 again, over an @json array the lossy form wrote as an error text.
	"ES256 @json": `{"@context":["https://www.w3.org/ns/credentials/v2",{"claims":{"@id":"https://auth.example/claims","@type":"@json"}}],"credentialSubject":{"claims":["role","user"],"id":"did:example:subj"},"id":"urn:uuid:11111111-2222-4333-8444-666666666666","issuer":"did:example:jws-issuer","proof":{"created":"2026-12-11T15:33:30Z","jws":"eyJhbGciOiJFUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..NDTaErM_KjX0Op6zR8tSFWeEam6TWlxOwqJgFhvSwfVqddMgYkZtjtfOPf9l-U596MtViEo9SNNrGQgaIs6urA","proofPurpose":"assertionMethod","type":"JsonWebSignature2020","verificationMethod":"did:example:jws-issuer#key-1"},"type":["VerifiableCredential"],"validFrom":"2025-01-01T00:00:00Z"}`,
}

const (
	legacyJWS2020RSAN = "2fRPZqG0E4vSQX9qWT8PKqfjUjDT8AOvlxyvuZ-gy7FwuPowiiedCVsaHnXfawHWbgzSMxfDrlAuvhTZsHRBI7_w0evOXjR3BZoF1b224NB4GnY0xMXPXHmHRQF6cQB918HXTVI5sjMhNSjlAWeRJ6yzzWUXu_yvZX43eRo_XCUHUj89vD6QGcgZWWb9GVGZHeIkrkIpaMiq6urxEvuw0dIFZS3zZ1jFRzQPdDBfx20JUl8M3QDg9l23fvNLgu0PKPzVyGJdKT_bgVyaTXpkITfWF4c6ggG2ua-85uYDbuTL7UBWODBOC1awKH_YdglPsZqiOLZCPBcVEhCDxRDOJw"
	legacyJWS2020RSAE = "AQAB"
)

func TestVC_LegacyDocumentsVerifiesALegacyJWS2020Proof(t *testing.T) {
	const did = "did:example:jws-issuer"
	d, _ := new(big.Int).SetString("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721", 16)
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	p256VM, err := vmpkg.NewP256VM(did, "key-1", &priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	nb, _ := base64.RawURLEncoding.DecodeString(legacyJWS2020RSAN)
	eb, _ := base64.RawURLEncoding.DecodeString(legacyJWS2020RSAE)
	rsaVM := vmpkg.NewRSAVM(did, "key-1", &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())})

	for alg, raw := range legacyJWS2020VCs {
		vm := rsaVM
		if strings.HasPrefix(alg, "ES256") {
			vm = p256VM
		}
		resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))
		var m map[string]any
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatal(err)
		}
		known := vc.WithKnownContexts(m["@context"])
		if _, err := vc.ParseCredential([]byte(raw), vc.WithVerifyProof(), vc.WithResolver(resolver), known); err == nil {
			t.Errorf("%s without WithLegacyDocuments: verified, want refused", alg)
		}
		if _, err := vc.ParseCredential([]byte(raw), vc.WithVerifyProof(), vc.WithResolver(resolver), known, vc.WithLegacyDocuments()); err != nil {
			t.Errorf("%s with WithLegacyDocuments: %v", alg, err)
		}
		tampered := strings.Replace(raw, `"name":"Test"`, `"name":"Other"`, 1)
		if tampered == raw {
			tampered = strings.Replace(raw, `"id":"did:example:subj"`, `"id":"did:example:other"`, 1)
		}
		_, err := vc.ParseCredential([]byte(tampered), vc.WithVerifyProof(), vc.WithResolver(resolver), known, vc.WithLegacyDocuments())
		if err == nil {
			t.Errorf("%s tampered name with WithLegacyDocuments: verified, want refused", alg)
		} else if !strings.Contains(err.Error(), "checked as an older SDK made it") {
			t.Errorf("%s tampered name with WithLegacyDocuments: %v, want the legacy check's cause too", alg, err)
		}
	}
}

// signedHexVC signs doc as SDK v1.10.0 and earlier did: a DataIntegrityProof
// with a hex proofValue, a secp256k1 signature over the digest of the
// document's canonical form (equal to the lossy one for a clean document).
func signedHexVC(t *testing.T, did string, doc map[string]interface{}) ([]byte, vmpkg.ResolverProvider) {
	t.Helper()
	return signedHex(t, did, "assertionMethod", doc)
}

// signedHex is signedHexVC for the proof purpose given.
func signedHex(t *testing.T, did, purpose string, doc map[string]interface{}) ([]byte, vmpkg.ResolverProvider) {
	t.Helper()
	key, err := gcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := processor.CanonicalizeDocumentLossless(doc)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := processor.ComputeDigest(canonical)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := gcrypto.Sign(digest, key)
	if err != nil {
		t.Fatal(err)
	}
	doc["proof"] = map[string]interface{}{
		"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019", "proofPurpose": purpose,
		"created": "2025-01-01T00:00:00Z", "verificationMethod": did + "#key-1", "proofValue": hex.EncodeToString(sig),
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vmpkg.NewSecp256k1VM(did, "key-1",
		hex.EncodeToString(gcrypto.FromECDSAPub(&key.PublicKey)))))
	return raw, resolver
}

// A hex credential that verifies over the standard canonical form verifies
// under WithLegacyDocuments too: the option only adds the lossy form as a
// second check. Over ldproc.LegacyMaxValues values the lossy form refuses,
// so a first check over it would refuse what Verify accepts without the option.
func TestVC_LegacyDocumentsChecksAHexProofOverTheStandardFormFirst(t *testing.T) {
	const did = "did:example:hex-many-values"
	names := make([]interface{}, ldproc.LegacyMaxValues)
	for i := range names {
		names[i] = "v"
	}
	raw, resolver := signedHexVC(t, did, map[string]interface{}{
		"@context":          []interface{}{contextV2},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            did,
		"validFrom":         "2025-01-01T00:00:00Z",
		"credentialSubject": map[string]interface{}{"id": "did:example:s", "name": names},
	})
	verify := []vc.CredentialOpt{vc.WithVerifyProof(), vc.WithResolver(resolver)}

	if _, err := vc.ParseCredential(raw, verify...); err != nil {
		t.Fatalf("without WithLegacyDocuments: %v", err)
	}
	if _, err := vc.ParseCredential(raw, append(verify, vc.WithLegacyDocuments())...); err != nil {
		t.Fatalf("WithLegacyDocuments: %v", err)
	}
}

// WithLegacyDocuments reads a document of hex proofs from its JSON alone, as v1.14.0
// did, so one that names an object again with a value Verify refuses keeps verifying.
func TestVC_LegacyDocumentsReadsAHexDocumentFromItsJSON(t *testing.T) {
	const did = "did:example:hex-named-again"
	contexts := []interface{}{contextV2, "https://www.w3.org/ns/credentials/examples/v2"}
	again := func(id string, more map[string]interface{}) map[string]interface{} {
		more["id"] = id
		return map[string]interface{}{"id": "urn:uuid:other", "type": "Evidence", "about": more}
	}
	entry := map[string]interface{}{"id": "urn:uuid:s", "type": "BitstringStatusListEntry", "statusPurpose": "refresh", "statusListCredential": "https://status.example/1", "statusListIndex": "5"}
	raw, resolver := signedHexVC(t, did, map[string]interface{}{"@context": contexts, "id": "urn:uuid:c", "type": []interface{}{"VerifiableCredential"},
		"issuer": did, "validFrom": "2025-01-01T00:00:00Z", "credentialSubject": map[string]interface{}{"id": "did:example:s"},
		"credentialStatus": entry, "evidence": again("urn:uuid:s", map[string]interface{}{"statusPurpose": "other"})})
	verify := []vc.CredentialOpt{vc.WithVerifyProof(), vc.WithResolver(resolver), vc.WithCheckRevocation()}
	if _, err := vc.ParseCredential(raw, verify...); !errors.Is(err, credentialstatus.ErrUnsupported) {
		t.Errorf("credential without WithLegacyDocuments: %v", err)
	}
	if _, err := vc.ParseCredential(raw, append(verify, vc.WithLegacyDocuments())...); err != nil {
		t.Errorf("credential: %v", err)
	}

	const examples = "https://www.w3.org/ns/credentials/examples#"
	raw, resolver = signedHex(t, did, "authentication", map[string]interface{}{"@context": []interface{}{contextV2}, "id": "urn:uuid:p", "type": []interface{}{"VerifiablePresentation"},
		"holder": map[string]interface{}{"id": did, examples + "about": map[string]interface{}{"id": "urn:uuid:p", examples + "validUntil": "2020-01-01T00:00:00Z"}}})
	p, err := vp.ParseJSONPresentation(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(vp.WithResolver(resolver), vp.WithCheckExpiration()); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("presentation without WithLegacyDocuments: %v", err)
	}
	if err := p.Verify(vp.WithResolver(resolver), vp.WithCheckExpiration(), vp.WithLegacyDocuments()); err != nil {
		t.Errorf("presentation: %v", err)
	}
}

// Signed by SDK v1.14.0 (ecdsa-rdfc-2019, multibase proofValue, P-256 test key)
// over a subject whose claims term is @json, which that release's
// piprate/json-gold v0.7.0 canonicalized to an error text.
const legacyMultibaseJSONLiteralVC = `{"@context":["https://www.w3.org/ns/credentials/v2",{"claims":{"@id":"https://auth.example/claims","@type":"@json"}}],"credentialSubject":{"claims":["role","user"],"id":"did:example:subj"},"id":"urn:uuid:5a4e8f8e-1111-4c1d-9e1e-000000000005","issuer":"did:example:vp-holder","proof":{"created":"2026-12-12T04:55:36Z","cryptosuite":"ecdsa-rdfc-2019","proofPurpose":"assertionMethod","proofValue":"z5isPFiojiwAr18u7PHwygxcbfp8ZVQA7juVgnfxCaHnF1e5eQG1hzQWpf2NvwQ4PFFNsRqULtigkBhq7wr2DjHYj","type":"DataIntegrityProof","verificationMethod":"did:example:vp-holder#key-2"},"type":["VerifiableCredential"],"validFrom":"2025-01-01T00:00:00Z"}`

func TestVC_LegacyDocumentsVerifiesAMultibaseProofOverTheOldCanonicalForm(t *testing.T) {
	const did = "did:example:vp-holder"
	d, _ := new(big.Int).SetString("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721", 16)
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	vm, err := vmpkg.NewP256VM(did, "key-2", &priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))
	var m map[string]any
	if err := json.Unmarshal([]byte(legacyMultibaseJSONLiteralVC), &m); err != nil {
		t.Fatal(err)
	}
	verify := []vc.CredentialOpt{vc.WithVerifyProof(), vc.WithResolver(resolver), vc.WithKnownContexts(m["@context"])}

	if _, err := vc.ParseCredential([]byte(legacyMultibaseJSONLiteralVC), verify...); err == nil {
		t.Fatal("without WithLegacyDocuments: verified, want the standard form to refuse the signature")
	}
	if _, err := vc.ParseCredential([]byte(legacyMultibaseJSONLiteralVC), append(verify, vc.WithLegacyDocuments())...); err != nil {
		t.Fatalf("WithLegacyDocuments: %v", err)
	}
}

// A proof checked over the form an older SDK signed is held to the members
// check of the standard form: a member hidden under @nest is not what the
// proof signs, so moving proof.expires there cannot drop the expiry.
func TestVC_LegacyDocumentsChecksTheProofMembersOverTheOldForm(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const did = "did:example:nest-expires"
	entry, err := vmpkg.NewP256MultikeyVM(did, "key-1", &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, entry))
	body, err := json.Marshal(map[string]interface{}{
		"@context":          []interface{}{contextV2},
		"id":                "urn:uuid:22222222-2222-4222-8222-222222222222",
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            did,
		"validFrom":         "2025-01-01T00:00:00Z",
		"credentialSubject": map[string]interface{}{"id": "did:example:subj"},
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := vc.ParseJSONCredential(body)
	if err != nil {
		t.Fatal(err)
	}
	docHash, err := c.GetSigningInput()
	if err != nil {
		t.Fatal(err)
	}
	proof := &dto.Proof{Type: "DataIntegrityProof", Cryptosuite: "ecdsa-rdfc-2019",
		Created: "2020-01-01T00:00:00Z", Expires: "2021-01-01T00:00:00Z",
		VerificationMethod: did + "#key-1", ProofPurpose: "assertionMethod"}
	digest, err := c.CreateProofSigning(docHash, proof)
	if err != nil {
		t.Fatal(err)
	}
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	proof.ProofValue = "z" + base58.Encode(sig)
	if err := c.AddCustomProof(proof); err != nil {
		t.Fatal(err)
	}
	signed, err := c.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	p := m["proof"].(map[string]interface{})
	p["@nest"] = map[string]interface{}{"expires": p["expires"]}
	delete(p, "expires")
	nested, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}

	_, err = vc.ParseCredential(nested, vc.WithVerifyProof(), vc.WithResolver(resolver), vc.WithLegacyDocuments())
	if !errors.Is(err, vc.ErrNotCompactedForm) {
		t.Fatalf("WithLegacyDocuments: err = %v, want ErrNotCompactedForm", err)
	}
}

// A form with no statement in it, the digest of an empty string, commits to
// nothing: one signature over it fits every document whose form is empty.
// Verify refuses it, with or without WithLegacyDocuments, and LegacyHash gives
// no hash for it, though older releases accepted it.
func TestVC_EmptySignedFormRefused(t *testing.T) {
	key, err := gcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	const did = "did:example:empty-form"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vmpkg.NewSecp256k1VM(did, "key-1",
		hex.EncodeToString(gcrypto.FromECDSAPub(&key.PublicKey)))))
	empty := sha256.Sum256(nil)
	sig, err := gcrypto.Sign(empty[:], key)
	if err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []string{
		"https://www.w3.org/2018/credentials/v1", "https://www.w3.org/ns/credentials/v2",
		"https://www.w3.org/ns/credentials/examples/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2",
		"https://w3id.org/security/data-integrity/v2", "https://w3id.org/security/v1", "https://w3id.org/security/v2",
		"https://w3id.org/security/suites/secp256k1-2019/v1", "https://w3id.org/security/suites/jws-2020/v1",
	} {
		raw, err := json.Marshal(map[string]interface{}{
			"@context":          []interface{}{ctx},
			"type":              []interface{}{"Foo"},
			"issuer":            "did:example:anyone",
			"credentialSubject": map[string]interface{}{"id": "did:example:subj"},
			"proof": map[string]interface{}{
				"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019", "proofPurpose": "assertionMethod",
				"created": "2025-01-01T00:00:00Z", "verificationMethod": did + "#key-1", "proofValue": hex.EncodeToString(sig),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, legacy := range []bool{false, true} {
			opts := []vc.CredentialOpt{vc.WithVerifyProof(), vc.WithResolver(resolver)}
			if legacy {
				opts = append(opts, vc.WithLegacyDocuments())
			}
			_, err := vc.ParseCredential(raw, opts...)
			if err == nil {
				t.Errorf("%s, WithLegacyDocuments %v: verified a signature over the empty form", ctx, legacy)
			}
			// Without the option every context is refused on the type. With
			// it the standard form is refused in safe mode, or gives a false
			// result under examples and undefined-terms; the form an older SDK
			// made is empty under jws-2020 alone, hence ErrEmptyCanonicalForm
			// there, and elsewhere is not empty and does not match the
			// signature.
			if legacy && ctx == "https://w3id.org/security/suites/jws-2020/v1" && !errors.Is(err, vc.ErrEmptyCanonicalForm) {
				t.Errorf("%s: err = %v, want ErrEmptyCanonicalForm", ctx, err)
			}
		}
		c, err := vc.ParseCredential(raw, vc.WithLegacyDocuments())
		if err != nil {
			continue // refused before any hash, which is fine
		}
		if h, err := vc.LegacyHash(c); err == nil && h == hex.EncodeToString(empty[:]) {
			t.Errorf("%s: LegacyHash = the digest of nothing, want an error", ctx)
		}
	}
}

// The empty form is refused with an error a caller can match.
func TestVC_EmptySignedFormError(t *testing.T) {
	raw := []byte(`{"@context":["https://w3id.org/security/suites/jws-2020/v1"],"type":["Foo"],"issuer":"did:example:a","credentialSubject":{"id":"did:example:s"},"proof":{"type":"DataIntegrityProof","cryptosuite":"ecdsa-rdfc-2019","proofPurpose":"assertionMethod","created":"2025-01-01T00:00:00Z","verificationMethod":"did:example:a#key-1","proofValue":"` + strings.Repeat("11", 65) + `"}}`)
	c, err := vc.ParseCredential(raw, vc.WithLegacyDocuments())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vc.LegacyHash(c); !errors.Is(err, vc.ErrEmptyCanonicalForm) {
		t.Fatalf("LegacyHash: err = %v, want ErrEmptyCanonicalForm", err)
	}
	if _, err := c.Hash(); !errors.Is(err, vc.ErrEmptyCanonicalForm) {
		t.Fatalf("Hash: err = %v, want ErrEmptyCanonicalForm", err)
	}
}

// v1.15.1 and earlier bundled credentials/v2 and credentials/examples/v2 also
// under their .jsonld spellings, which w3.org does not serve. A credential
// that names one verifies offline under WithLegacyDocuments, over the
// standard form and over the lossy one, and is refused without it.
func TestVC_LegacyDocumentsReadsTheOldContextSpellingsOffline(t *testing.T) {
	const did = "did:example:jsonld-spelling"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := vmpkg.NewP256MultikeyVM(did, "key-1", &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	multibaseResolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, entry))
	doc := func() map[string]interface{} {
		return map[string]interface{}{
			"@context":          []interface{}{contextV2, "https://www.w3.org/ns/credentials/examples/v2"},
			"type":              []interface{}{"VerifiableCredential", "ExampleDegreeCredential"},
			"issuer":            did,
			"validFrom":         "2025-01-01T00:00:00Z",
			"credentialSubject": map[string]interface{}{"id": "did:example:subj"},
		}
	}
	// The two spellings name the same context, so a proof made under the
	// bundled URLs holds once they are renamed.
	respell := func(raw []byte) []byte {
		var m map[string]interface{}
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		m["@context"] = []interface{}{contextV2 + ".jsonld", "https://www.w3.org/ns/credentials/examples/v2.jsonld"}
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	c, err := vc.ParseJSONCredential(mustJSON(t, doc()))
	if err != nil {
		t.Fatal(err)
	}
	docHash, err := c.GetSigningInput()
	if err != nil {
		t.Fatal(err)
	}
	proof := &dto.Proof{Type: "DataIntegrityProof", Cryptosuite: "ecdsa-rdfc-2019",
		Created: "2025-01-01T00:00:00Z", VerificationMethod: did + "#key-1", ProofPurpose: "assertionMethod"}
	digest, err := c.CreateProofSigning(docHash, proof)
	if err != nil {
		t.Fatal(err)
	}
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	proof.ProofValue = "z" + base58.Encode(sig)
	if err := c.AddCustomProof(proof); err != nil {
		t.Fatal(err)
	}
	signed, err := c.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	hexRaw, hexResolver := signedHexVC(t, did, doc())

	for _, tc := range []struct {
		name     string
		raw      []byte
		resolver vmpkg.ResolverProvider
	}{
		{"multibase", respell(mustJSON(t, signed)), multibaseResolver},
		{"hex", respell(hexRaw), hexResolver},
	} {
		verify := []vc.CredentialOpt{vc.WithVerifyProof(), vc.WithResolver(tc.resolver)}
		if _, err := vc.ParseCredential(tc.raw, append(verify, vc.WithLegacyDocuments())...); err != nil {
			t.Errorf("%s, WithLegacyDocuments: %v", tc.name, err)
		}
		if _, err := vc.ParseCredential(tc.raw, verify...); err == nil {
			t.Errorf("%s, without WithLegacyDocuments: verified, want the .jsonld spellings refused", tc.name)
		}
	}
}

// Under WithLegacyDocuments a hex proof skips the compacted form check, which
// is what refuses a bundled or approved @context below the root. Each nested @context is held to
// the bundled and approved ones before any proof runs.
func TestVC_LegacyDocumentsChecksNestedContextsBeforeTheProof(t *testing.T) {
	const did = "did:example:nested-context"
	for _, nested := range []interface{}{
		"https://attacker.example/ctx",
		map[string]interface{}{"name": "https://attacker.example/name"},
		[]interface{}{contextV2, "https://attacker.example/ctx"},
	} {
		signed, resolver := signedHexVC(t, did, map[string]interface{}{
			"@context":          []interface{}{contextV2},
			"type":              []interface{}{"VerifiableCredential"},
			"issuer":            did,
			"validFrom":         "2025-01-01T00:00:00Z",
			"credentialSubject": map[string]interface{}{"id": "did:example:subj"},
		})
		var m map[string]interface{}
		if err := json.Unmarshal(signed, &m); err != nil {
			t.Fatal(err)
		}
		m["credentialSubject"].(map[string]interface{})["degree"] = map[string]interface{}{"@context": nested, "name": "x"}
		_, err := vc.ParseCredential(mustJSON(t, m), vc.WithVerifyProof(), vc.WithResolver(resolver), vc.WithLegacyDocuments())
		if !errors.Is(err, vc.ErrUnknownContext) {
			t.Errorf("nested @context %v: err = %v, want ErrUnknownContext", nested, err)
		}
	}
}

func mustJSON(t *testing.T, v interface{}) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// LegacyHash answers a nil credential of any type of this package with an
// error, as it answers a nil interface, and does not panic.
func TestVC_LegacyHashNilCredentials(t *testing.T) {
	for name, c := range map[string]vc.Credential{
		"nil":                       nil,
		"(*JSONCredential)(nil)":    (*vc.JSONCredential)(nil),
		"(*ECDSASDCredential)(nil)": (*vc.ECDSASDCredential)(nil),
		"&ECDSASDCredential{}":      &vc.ECDSASDCredential{},
		"(*JWTCredential)(nil)":     (*vc.JWTCredential)(nil),
		"(*JOSECredential)(nil)":    (*vc.JOSECredential)(nil),
		"(*COSECredential)(nil)":    (*vc.COSECredential)(nil),
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: panic %v", name, r)
				}
			}()
			if _, err := vc.LegacyHash(c); err == nil {
				t.Errorf("%s: no error", name)
			}
		}()
	}
}

// VC Data Integrity 1.0 §4.6 refuses a document when any subtree holds an
// @context, a @json value included. No processor reads one there (the value
// is a literal), but the check cannot tell, so with and without the option it
// is refused before any DID is resolved, until its value is approved.
func TestVC_LegacyDocumentsRefusesAContextInsideAJSONValue(t *testing.T) {
	const did = "did:example:json-value"
	ctx := []interface{}{contextV2, map[string]interface{}{"data": map[string]interface{}{"@id": "https://ex.example/data", "@type": "@json"}}}
	for name, value := range map[string]interface{}{
		"object":   map[string]interface{}{"@context": "https://attacker.example/ctx", "a": 1.0},
		"in array": []interface{}{map[string]interface{}{"@context": "https://attacker.example/ctx", "a": 1.0}},
	} {
		raw, resolver := signedHexVC(t, did, map[string]interface{}{
			"@context": ctx, "type": []interface{}{"VerifiableCredential"}, "issuer": did,
			"validFrom":         "2025-01-01T00:00:00Z",
			"credentialSubject": map[string]interface{}{"id": "did:example:subject", "data": value},
		})
		verify := []vc.CredentialOpt{vc.WithVerifyProof(), vc.WithKnownContexts(ctx)}
		for mode, extra := range map[string][]vc.CredentialOpt{"default": nil, "legacy": {vc.WithLegacyDocuments()}} {
			_, err := vc.ParseCredential(raw, append(append(extra, verify...), vc.WithResolver(vmpkg.NewStaticResolver()))...)
			if !errors.Is(err, vc.ErrUnknownContext) {
				t.Errorf("%s, %s: err = %v, want ErrUnknownContext before the DID is resolved", name, mode, err)
			}
			approved := append(append(extra, verify...), vc.WithResolver(resolver), vc.WithKnownContexts("https://attacker.example/ctx"))
			if _, err := vc.ParseCredential(raw, approved...); err != nil {
				t.Errorf("%s, %s, value approved: %v, want accepted", name, mode, err)
			}
		}
	}
}

// A credential a presentation carries is a subtree of the presentation, and
// its canonical form reads it, so an unknown @context anywhere in it, its
// proof's own included, is refused under vp.WithLegacyDocuments before any DID
// is resolved, whether or not the carried credentials
// are validated.
func TestVP_LegacyDocumentsRefusesAnUnknownContextInACarriedProof(t *testing.T) {
	const did = "did:example:carried-proof"
	for name, set := range map[string]func(credential map[string]interface{}){
		"proof's own @context": func(c map[string]interface{}) {
			c["proof"].(map[string]interface{})["@context"] = "https://attacker.example/ctx"
		},
		"@included in the proof": func(c map[string]interface{}) {
			c["proof"].(map[string]interface{})["@included"] = []interface{}{map[string]interface{}{"@context": "https://attacker.example/ctx", "id": "urn:x"}}
		},
		"credential root": func(c map[string]interface{}) {
			c["@context"] = []interface{}{contextV2, "https://attacker.example/ctx"}
		},
		"credential body": func(c map[string]interface{}) {
			c["credentialSubject"].(map[string]interface{})["https://ex.example/p"] = map[string]interface{}{"@context": "https://attacker.example/ctx", "@id": "urn:y"}
		},
	} {
		raw, _ := signedHexVC(t, did, map[string]interface{}{
			"@context": []interface{}{contextV2}, "type": []interface{}{"VerifiableCredential"}, "issuer": did,
			"validFrom": "2025-01-01T00:00:00Z", "credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		})
		var credential map[string]interface{}
		if err := json.Unmarshal(raw, &credential); err != nil {
			t.Fatal(err)
		}
		set(credential)
		presentation, err := json.Marshal(map[string]interface{}{
			"@context": []interface{}{contextV2}, "type": []interface{}{"VerifiablePresentation"}, "holder": "did:example:holder",
			"verifiableCredential": []interface{}{credential},
			"proof": map[string]interface{}{
				"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019", "proofPurpose": "authentication",
				"created": "2025-01-01T00:00:00Z", "verificationMethod": "did:example:holder#key-1", "proofValue": "ab",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		for validated, opts := range map[bool][]vp.PresentationOpt{
			false: {vp.WithVerifyProof(), vp.WithResolver(vmpkg.NewStaticResolver()), vp.WithLegacyDocuments()},
			true:  {vp.WithVerifyProof(), vp.WithResolver(vmpkg.NewStaticResolver()), vp.WithLegacyDocuments(), vp.WithVCValidation(vc.WithResolver(vmpkg.NewStaticResolver()))},
		} {
			_, err = vp.ParsePresentation(presentation, opts...)
			if !errors.Is(err, vc.ErrUnknownContext) {
				t.Errorf("%s, carried credentials validated %v: err = %v, want ErrUnknownContext before the DID is resolved", name, validated, err)
			}
		}
	}
}

// carriedContext is inline: only WithKnownContexts approves one.
var carriedContext = map[string]interface{}{"issuerTerm": "https://issuer-ctx.example/issuerTerm"}

// carriedHexPresentation returns a presentation with a hex proof carrying one
// hex-signed credential whose @context is [v2, carriedContext], and a resolver
// for both signers. sign changes the credential before its issuer signs it,
// proof its proof after: a hex proof does not sign its own members.
func carriedHexPresentation(t *testing.T, sign, proof func(credential map[string]interface{}), asObject bool) ([]byte, vmpkg.ResolverProvider) {
	t.Helper()
	const issuer, holder = "did:example:carried-issuer", "did:example:carried-holder"
	unsigned := map[string]interface{}{
		"@context": []interface{}{contextV2, carriedContext}, "type": []interface{}{"VerifiableCredential"}, "issuer": issuer,
		"validFrom": "2025-01-01T00:00:00Z", "credentialSubject": map[string]interface{}{"id": "did:example:subject"},
	}
	if sign != nil {
		sign(unsigned)
	}
	raw, issuerKeys := signedHexVC(t, issuer, unsigned)
	var credential map[string]interface{}
	if err := json.Unmarshal(raw, &credential); err != nil {
		t.Fatal(err)
	}
	if proof != nil {
		proof(credential)
	}
	var carried interface{} = []interface{}{credential}
	if asObject {
		carried = credential
	}
	signed, holderKeys := signedHex(t, holder, "authentication", map[string]interface{}{
		"@context": []interface{}{contextV2}, "type": []interface{}{"VerifiablePresentation"}, "holder": holder,
		"verifiableCredential": carried,
	})
	return signed, vmpkg.NewStaticResolver(append(resolvedDocs(t, issuerKeys, issuer), resolvedDocs(t, holderKeys, holder)...)...)
}

func resolvedDocs(t *testing.T, r vmpkg.ResolverProvider, did string) []*vmpkg.DIDDocument {
	t.Helper()
	d, err := r.ResolveDocument(context.Background(), did)
	if err != nil {
		t.Fatal(err)
	}
	return []*vmpkg.DIDDocument{d}
}

// A credential a presentation carries meets the contexts the caller
// approved for credentials, vc.WithKnownContexts through vp.WithVCValidation,
// under vp.WithLegacyDocuments as without it: in its root, its body and its
// proof's members, as a list or as one object.
func TestVP_LegacyDocumentsApprovesACarriedContextThroughTheCredentialList(t *testing.T) {
	approved := vc.WithKnownContexts([]interface{}{contextV2, carriedContext}, carriedContext)
	for name, tc := range map[string]struct {
		sign, proof func(map[string]interface{})
		asObject    bool
	}{
		"credential root": {},
		"one object":      {asObject: true},
		"credential body": {sign: func(c map[string]interface{}) {
			c["credentialSubject"].(map[string]interface{})["https://ex.example/p"] = map[string]interface{}{"@context": carriedContext, "@id": "urn:y"}
		}},
		"credential proof member": {proof: func(c map[string]interface{}) {
			c["proof"].(map[string]interface{})["@included"] = []interface{}{map[string]interface{}{"@context": carriedContext, "@id": "urn:x", "issuerTerm": "v"}}
		}},
	} {
		raw, resolver := carriedHexPresentation(t, tc.sign, tc.proof, tc.asObject)
		p, err := vp.ParsePresentation(raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		err = p.Verify(vp.WithResolver(resolver), vp.WithVCValidation(approved))
		if name == "credential body" {
			// Without the option a @context in the body is not in compacted
			// form; the option lifts that check for a hex credential only.
			if !errors.Is(err, processor.ErrNotCompactedForm) {
				t.Errorf("%s without the option: err = %v, want ErrNotCompactedForm", name, err)
			}
		} else if err != nil {
			t.Errorf("%s without the option: %v", name, err)
		}
		if err := p.Verify(vp.WithResolver(resolver), vp.WithVCValidation(approved), vp.WithLegacyDocuments()); err != nil {
			t.Errorf("%s with the option: %v, want accepted", name, err)
		}
		// When the carried credentials are not verified, no credential
		// option is in force: the list approves nothing.
		err = p.Verify(vp.WithResolver(resolver), vp.WithVCValidation(approved), vp.WithSkipVCValidation(), vp.WithLegacyDocuments())
		if !errors.Is(err, vc.ErrUnknownContext) {
			t.Errorf("%s, WithSkipVCValidation: err = %v, want ErrUnknownContext", name, err)
		}
	}
}

// A presentation proof an older SDK made over its old canonical form, not hex,
// is checked over that form only once every @context in the presentation is
// bundled or approved. A carried credential's context approved for credentials
// is, so such a presentation verifies; approved nowhere, the presentation is
// refused before its proof is checked.
func TestVP_LegacyDocumentsChecksAnOldFormProofCarryingAnApprovedContext(t *testing.T) {
	const issuer, holder = "did:example:old-form-issuer", "did:example:old-form-holder"
	raw, issuerKeys := signedHexVC(t, issuer, map[string]interface{}{
		"@context": []interface{}{contextV2, carriedContext}, "type": []interface{}{"VerifiableCredential"}, "issuer": issuer,
		"validFrom": "2025-01-01T00:00:00Z", "credentialSubject": map[string]interface{}{"id": "did:example:subject"},
	})
	var credential map[string]interface{}
	if err := json.Unmarshal(raw, &credential); err != nil {
		t.Fatal(err)
	}
	// An @json array: the old processor wrote it as an error text, so the
	// proof holds over the old form only.
	rootContext := []interface{}{contextV2, map[string]interface{}{"claims": map[string]interface{}{"@id": "https://auth.example/claims", "@type": "@json"}}}
	presentation := map[string]interface{}{
		"@context": rootContext, "type": []interface{}{"VerifiablePresentation"}, "holder": holder,
		"claims": []interface{}{"role", "user"}, "verifiableCredential": []interface{}{credential},
	}
	holderKey := signOldFormMultibase(t, presentation, holder+"#key-2")
	holderVM, err := vmpkg.NewP256VM(holder, "key-2", &holderKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(append(resolvedDocs(t, issuerKeys, issuer), vmpkg.NewDIDDocument(holder, holderVM))...)
	signed, err := json.Marshal(presentation)
	if err != nil {
		t.Fatal(err)
	}
	verify := []vp.PresentationOpt{vp.WithVerifyProof(), vp.WithResolver(resolver), vp.WithKnownContexts(rootContext), vp.WithLegacyDocuments()}

	approved := vc.WithKnownContexts([]interface{}{contextV2, carriedContext})
	if _, err := vp.ParsePresentation(signed, append(verify, vp.WithVCValidation(approved))...); err != nil {
		t.Errorf("carried context approved for credentials: %v, want accepted", err)
	}
	// Approved nowhere: refused before the presentation's proof is checked.
	_, err = vp.ParsePresentation(signed, append(verify, vp.WithVCValidation())...)
	if !errors.Is(err, vc.ErrUnknownContext) {
		t.Errorf("carried context approved nowhere: err = %v, want ErrUnknownContext", err)
	}
}

// signOldFormMultibase adds to doc an ecdsa-rdfc-2019 proof with a multibase
// proofValue, made as SDK v1.11.0 to v1.15.1 made it: over their canonical
// form of the document and of the proof configuration, with a P-256 key it
// returns.
func signOldFormMultibase(t *testing.T, doc map[string]interface{}, vm string) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	proof := map[string]interface{}{
		"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019", "proofPurpose": "authentication",
		"created": "2025-01-01T00:00:00Z", "verificationMethod": vm,
	}
	config := map[string]interface{}{"@context": doc["@context"]}
	for k, v := range proof {
		config[k] = v
	}
	configForm, err := diproof.LegacyCanonicalConfig(config, processor.JSONLDOptions{})
	if err != nil {
		t.Fatal(err)
	}
	docForm, err := ldproc.LegacyCanonicalize(doc)
	if err != nil {
		t.Fatal(err)
	}
	configHash, docHash := sha256.Sum256(configForm), sha256.Sum256(docForm)
	digest := sha256.Sum256(append(configHash[:], docHash[:]...))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	proof["proofValue"] = vmpkg.EncodeMultibaseKey(sig)
	doc["proof"] = proof
	return key
}

// A nested @context that approving cannot help, empty or with an entry that
// is not a context, is refused with no hint to approve it.
func TestVC_LegacyDocumentsGateRefusalWithNothingToApproveGetsNoHint(t *testing.T) {
	for _, tc := range []struct {
		ctx  interface{}
		want error
	}{
		{[]interface{}{}, vc.ErrEmptyContext},
		{[]interface{}{contextV2, 42}, vc.ErrInvalidContextEntry},
	} {
		var doc map[string]interface{}
		if err := json.Unmarshal([]byte(legacyHexUntypedVC), &doc); err != nil {
			t.Fatal(err)
		}
		doc["evidence"] = map[string]interface{}{"@context": tc.ctx, "name": "x"}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		_, err = vc.ParseCredential(raw, vc.WithVerifyProof(), vc.WithResolver(vmpkg.NewStaticResolver()), vc.WithLegacyDocuments())
		if !errors.Is(err, tc.want) || !errors.Is(err, vc.ErrUnknownContext) || strings.Contains(err.Error(), "if you trust what it defines") {
			t.Fatalf("%v: err = %v, want %v with no hint", tc.ctx, err, tc.want)
		}
	}
}

// Inside a @json value a @context key is data no JSON-LD processor reads, so
// an approved value there verifies as before, whatever its entries; not
// approved, a number entry is ErrInvalidContextEntry.
func TestVC_LegacyDocumentsApprovedContextInsideJSONValueVerifies(t *testing.T) {
	const did = "did:example:json-value"
	ctx := []interface{}{contextV2, map[string]interface{}{"data": map[string]interface{}{"@id": "https://ex.example/data", "@type": "@json"}}}
	inner := []interface{}{contextV2, 42.0}
	raw, resolver := signedHexVC(t, did, map[string]interface{}{
		"@context": ctx, "type": []interface{}{"VerifiableCredential"}, "issuer": did,
		"validFrom":         "2025-01-01T00:00:00Z",
		"credentialSubject": map[string]interface{}{"id": "did:example:subject", "data": map[string]interface{}{"@context": inner, "a": 1.0}},
	})
	if _, err := vc.ParseCredential(raw, vc.WithVerifyProof(), vc.WithResolver(resolver), vc.WithLegacyDocuments(), vc.WithKnownContexts(ctx, inner)); err != nil {
		t.Fatalf("approved: err = %v, want nil", err)
	}
	_, err := vc.ParseCredential(raw, vc.WithVerifyProof(), vc.WithResolver(resolver), vc.WithLegacyDocuments(), vc.WithKnownContexts(ctx))
	if !errors.Is(err, vc.ErrInvalidContextEntry) {
		t.Fatalf("not approved: err = %v, want ErrInvalidContextEntry", err)
	}
}

// An empty @context inside a @json value is refused, with and without the
// option, even when the verifier approves it, with no hint: the check cannot tell a @json
// value from a node, and an approved empty @context would approve a context
// reset at every node.
func TestVC_LegacyDocumentsEmptyContextInsideJSONValueIsRefused(t *testing.T) {
	const did = "did:example:json-empty"
	ctx := []interface{}{contextV2, map[string]interface{}{"data": map[string]interface{}{"@id": "https://ex.example/data", "@type": "@json"}}}
	for _, inner := range []interface{}{nil, []interface{}{}} {
		raw, resolver := signedHexVC(t, did, map[string]interface{}{
			"@context": ctx, "type": []interface{}{"VerifiableCredential"}, "issuer": did,
			"validFrom":         "2025-01-01T00:00:00Z",
			"credentialSubject": map[string]interface{}{"id": "did:example:subject", "data": map[string]interface{}{"@context": inner, "a": 1.0}},
		})
		for mode, extra := range map[string][]vc.CredentialOpt{"default": nil, "legacy": {vc.WithLegacyDocuments()}} {
			_, err := vc.ParseCredential(raw, append(extra, vc.WithVerifyProof(), vc.WithResolver(resolver), vc.WithKnownContexts(ctx, inner))...)
			if !errors.Is(err, vc.ErrEmptyContext) || strings.Contains(err.Error(), "WithKnownContexts") {
				t.Fatalf("%v approved, %s: err = %v, want ErrEmptyContext with no hint", inner, mode, err)
			}
		}
	}
}
