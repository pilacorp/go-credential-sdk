package vp_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	gcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/diproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/ldproc"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// proofKeys are the keys of one DID, one for each kind of proof below.
type proofKeys struct {
	did      string
	p256, k1 *ecdsa.PrivateKey
	document *vmpkg.DIDDocument
}

// fixture is one that signs with k.p256.
func (k proofKeys) fixture(t *testing.T) *signedFixture {
	provider, err := signer.NewP256Provider(k.p256)
	require.NoError(t, err)
	return &signedFixture{key: provider, resolver: vmpkg.NewStaticResolver(k.document), pages: pages{}}
}

func newProofKeys(t *testing.T, did string) proofKeys {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	k1, err := gcrypto.GenerateKey()
	require.NoError(t, err)
	method, err := vmpkg.NewP256VM(did, "key-1", &p256.PublicKey)
	require.NoError(t, err)
	return proofKeys{did, p256, k1, vmpkg.NewDIDDocument(did, method, vmpkg.NewSecp256k1VM(did, "k1", hex.EncodeToString(gcrypto.FromECDSAPub(&k1.PublicKey))))}
}

func (k proofKeys) options(proof, key string) node {
	return node{"type": proof, "created": "2025-01-01T00:00:00Z", "proofPurpose": "assertionMethod", "verificationMethod": k.did + "#" + key}
}

func (k proofKeys) sign(t *testing.T, parts ...[]byte) []byte {
	sum := sha256.New()
	for _, p := range parts {
		sum.Write(p)
	}
	r, s, err := ecdsa.Sign(rand.Reader, k.p256, sum.Sum(nil))
	require.NoError(t, err)
	n := elliptic.P256().Params().N
	if s.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
		s.Sub(n, s)
	}
	return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
}

// standard is an ecdsa-rdfc-2019 proof of m as this SDK makes it.
func (k proofKeys) standard(t *testing.T, m node) node {
	doc := jsonmap.JSONMap(decoded(t, encoded(t, m)))
	require.NoError(t, doc.AddECDSAProof(k.fixture(t).key, k.did+"#key-1", "assertionMethod"))
	return decoded(t, encoded(t, node(doc)))["proof"].(node)
}

// attached returns m with the proof that sign makes, and the @context it needs.
func (k proofKeys) attached(t *testing.T, m node, sign func(*jsonmap.JSONMap) error) node {
	doc := jsonmap.JSONMap(decoded(t, encoded(t, m)))
	require.NoError(t, sign(&doc))
	return decoded(t, encoded(t, node(doc)))
}

// standardJWS returns m with a JsonWebSignature2020 proof as this SDK makes it.
func (k proofKeys) standardJWS(t *testing.T, m node) node {
	return k.attached(t, m, func(doc *jsonmap.JSONMap) error {
		return doc.AddJWSProof(k.fixture(t).key, k.did+"#key-1", "assertionMethod")
	})
}

// secp256k1 returns m with an EcdsaSecp256k1Signature2019 proof.
func (k proofKeys) secp256k1(t *testing.T, m node) node {
	provider, err := signer.NewDefaultProvider(hex.EncodeToString(gcrypto.FromECDSA(k.k1)))
	require.NoError(t, err)
	return k.attached(t, m, func(doc *jsonmap.JSONMap) error {
		return doc.AddEcdsaSecp256k1Proof(provider, k.did+"#k1", "assertionMethod")
	})
}

// oldRDFC is one as v1.11.0 to v1.15.1 made it.
func (k proofKeys) oldRDFC(t *testing.T, m node) node {
	proof := plus(k.options("DataIntegrityProof", "key-1"), node{"cryptosuite": "ecdsa-rdfc-2019"})
	config, err := diproof.LegacyCanonicalConfig(plus(proof, node{"@context": m["@context"]}), processor.JSONLDOptions{})
	require.NoError(t, err)
	form, err := ldproc.LegacyCanonicalize(m)
	require.NoError(t, err)
	a, b := sha256.Sum256(config), sha256.Sum256(form)
	return plus(proof, node{"proofValue": vmpkg.EncodeMultibaseKey(k.sign(t, a[:], b[:]))})
}

// oldJWS is a JsonWebSignature2020 proof as v1.8.0 to v1.15.1 made it.
func (k proofKeys) oldJWS(t *testing.T, m node) node {
	form, err := ldproc.LegacyCanonicalizeDocument(m)
	require.NoError(t, err)
	digest, err := processor.ComputeDigest(form)
	require.NoError(t, err)
	head := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","b64":false,"crit":["b64"]}`))
	return plus(k.options("JsonWebSignature2020", "key-1"), node{"jws": head + ".." + base64.RawURLEncoding.EncodeToString(k.sign(t, []byte(head+"."), digest))})
}

// oldRS256 is oldJWS with RS256, the algorithm those versions used by default. It adds
// its key to the DID document.
func (k proofKeys) oldRS256(t *testing.T, m node) node {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	method := vmpkg.NewRSAVM(k.did, "rsa", &key.PublicKey)
	k.document.VerificationMethod = append(k.document.VerificationMethod, method)
	k.document.AssertionMethod = append(k.document.AssertionMethod, method.ID)
	form, err := ldproc.LegacyCanonicalizeDocument(m)
	require.NoError(t, err)
	digest, err := processor.ComputeDigest(form)
	require.NoError(t, err)
	head := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","b64":false,"crit":["b64"]}`))
	sum := sha256.Sum256(append([]byte(head+"."), digest...))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	require.NoError(t, err)
	return plus(k.options("JsonWebSignature2020", "rsa"), node{"jws": head + ".." + base64.RawURLEncoding.EncodeToString(signature)})
}

// jwt is the JWT of a JwtProof2020 proof, which carries m, a VC 1.1 document, as the claim name.
func (k proofKeys) jwt(t *testing.T, name string, m, claims node) node {
	head := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"JWT","alg":"ES256K","kid":"` + k.did + `#k1"}`))
	body := head + "." + base64.RawURLEncoding.EncodeToString(encoded(t, plus(claims, node{"iss": k.did, "jti": m["id"], name: m})))
	digest := sha256.Sum256([]byte(body))
	signature, err := gcrypto.Sign(digest[:], k.k1)
	require.NoError(t, err)
	return node{"jwt": body + "." + base64.RawURLEncoding.EncodeToString(signature[:64])}
}

// hex is an ecdsa-rdfc-2019 proof with a hex value, which signs no proof option.
func (k proofKeys) hex(t *testing.T, m node) node {
	form, err := processor.CanonicalizeDocumentLossless(m)
	require.NoError(t, err)
	digest, err := processor.ComputeDigest(form)
	require.NoError(t, err)
	signature, err := gcrypto.Sign(digest, k.k1)
	require.NoError(t, err)
	return plus(k.options("DataIntegrityProof", "k1"), node{"cryptosuite": "ecdsa-rdfc-2019", "proofValue": hex.EncodeToString(signature)})
}

// derived returns m with an ecdsa-sd-2023 proof that reveals all of it.
func (k proofKeys) derived(t *testing.T, m node) node {
	f := k.fixture(t)
	base, err := vc.ParseECDSASDCredential(encoded(t, m))
	require.NoError(t, err)
	require.NoError(t, base.AddProofByProvider(f.key, []string{"/issuer"}, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(f.resolver)))
	var all []string
	for name := range m {
		if name != "@context" {
			all = append(all, "/"+name)
		}
	}
	revealed, err := base.Derive(all)
	require.NoError(t, err)
	raw, err := revealed.GetContents()
	require.NoError(t, err)
	return decoded(t, raw)
}

// formContexts are those of restatedStatus, approved for the test.
var formContexts = nodes{signedV2, signedExamples, node{"claims": node{"@id": "https://term.example/#claims", "@type": "@json"}, "link": node{"@id": "https://term.example/#link", "@type": "@id"}}}

// restatedStatus is a credential of issuer whose status entry id has the given index,
// and the index again where the document names the entry a second time.
func restatedStatus(issuer, id, index, again string, more node) node {
	return plus(credentialOf(formContexts, node{"issuer": issuer, "credentialStatus": plus(entryOf(id, "revocation", signedListURL, index), node{"statusSize": 1}),
		"evidence": node{"id": "urn:uuid:e", "type": "Evidence", "about": node{"id": id, "type": "BitstringStatusListEntry", "statusListIndex": again}}}), more)
}

// The values are read from the form that the proof signs, whichever it is, and a
// statusSize stated as its default is that size in each.
func TestVerify_SignedValuesInEachForm(t *testing.T) {
	const id = "urn:uuid:status"
	// The old canonical form has another text for it, so an old proof holds over that
	// form alone.
	claims := node{"claims": nodes{"role", "user"}}
	alone := func(proof func(proofKeys, *testing.T, node) node) func(proofKeys, *testing.T, node) node {
		return func(k proofKeys, t *testing.T, m node) node { return plus(m, node{"proof": proof(k, t, m)}) }
	}
	legacy := vc.WithLegacyDocuments()
	for name, c := range map[string]struct {
		sign    func(proofKeys, *testing.T, node) node
		more    node
		options []vc.CredentialOpt
		// jsonAlone: the old form is not one this SDK reads, so nothing is held to it.
		jsonAlone bool
	}{
		"ecdsa-rdfc-2019":             {sign: alone(proofKeys.standard)},
		"ecdsa-sd-2023":               {sign: proofKeys.derived},
		"JsonWebSignature2020":        {sign: proofKeys.standardJWS},
		"EcdsaSecp256k1Signature2019": {sign: proofKeys.secp256k1},
		"hex":                         {sign: alone(proofKeys.hex)},
		"old ecdsa-rdfc-2019":         {sign: alone(proofKeys.oldRDFC), more: claims, options: []vc.CredentialOpt{legacy}},
		"old JsonWebSignature2020":    {sign: alone(proofKeys.oldJWS), options: []vc.CredentialOpt{legacy}},
		"old, RS256":                  {sign: alone(proofKeys.oldRS256), options: []vc.CredentialOpt{legacy}},
		"old, with a language tag the standard form refuses": {sign: alone(proofKeys.oldRDFC),
			more: node{"nickname": node{"@value": "x", "@language": "en_US"}}, options: []vc.CredentialOpt{legacy}},
		"old, with a space in an IRI": {sign: alone(proofKeys.oldRDFC), more: node{"link": "urn:a b"}, options: []vc.CredentialOpt{legacy}, jsonAlone: true},
	} {
		t.Run(name, func(t *testing.T) {
			k := newProofKeys(t, signedDID)
			f := k.fixture(t)
			write := func(index, again string) node { return restatedStatus(k.did, id, index, again, c.more) }
			signed := c.sign(k, t, write("5", "6"))
			known := append(c.options, vc.WithKnownContexts(signed["@context"].(nodes)))
			check := append(known, vc.WithCheckRevocation())
			f.serve(t, signedListURL, "revocation", 7)
			assert.NoError(t, f.verifyCredential(t, signed, check...))
			f.serve(t, signedListURL, "revocation", 5)
			require.ErrorContains(t, f.verifyCredential(t, signed, check...), "is set")
			if c.options != nil {
				require.Error(t, f.verifyCredential(t, signed, vc.WithKnownContexts(formContexts)), "the proof holds over the standard form too")
			}

			// The same statements, the two indexes exchanged.
			signed["credentialStatus"].(node)["statusListIndex"], signed["evidence"].(node)["about"].(node)["statusListIndex"] = "6", "5"
			require.NoError(t, f.verifyCredential(t, signed, known...))
			if c.jsonAlone {
				assert.NoError(t, f.verifyCredential(t, signed, check...))
				return
			}
			assert.ErrorContains(t, f.verifyCredential(t, signed, check...), "is set")
		})
	}
}

// An old canonical form can leave out a statement that the standard one has, here all
// those of an entry whose id is long. The standard proof beside it, first or
// last, is the one the values are read from.
func TestVerify_SignedValuesOfTheStandardFormFirst(t *testing.T) {
	const other = "did:example:other"
	id := "https://status.example/" + strings.Repeat("a", 2100)
	k, second := newProofKeys(t, signedDID), newProofKeys(t, other)
	f := k.fixture(t)
	f.resolver = vmpkg.NewStaticResolver(k.document, second.document)
	f.serve(t, signedListURL, "revocation", 5)
	own := k.standard(t, restatedStatus(k.did, id, "5", "6", nil))
	m := restatedStatus(k.did, id, "6", "5", nil)
	jws, rdfc := second.oldJWS(t, m), second.oldRDFC(t, m)
	options := []vc.CredentialOpt{vc.WithLegacyDocuments(), vc.WithKnownContexts(formContexts)}
	for name, proofs := range map[string]nodes{
		"alone": {own}, "before JWS": {own, jws}, "after JWS": {jws, own}, "before RDFC": {own, rdfc}, "after RDFC": {rdfc, own}, "after both": {jws, rdfc, own}, "between": {rdfc, own, jws},
	} {
		m["proof"] = proofs
		require.NoError(t, f.verifyCredential(t, m, options...), name)
		assert.ErrorContains(t, f.verifyCredential(t, m, append(options, vc.WithCheckRevocation())...), "is set", name)
	}
}
