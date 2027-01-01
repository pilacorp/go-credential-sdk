package vp_test

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	credentialstatus "github.com/pilacorp/go-credential-sdk/credential/common/credential-status"
	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// These tests hold Verify to the values a Data Integrity proof signs. A document
// can be written in more than one way for the same statements, so each case signs
// one, writes it another way, checks that the proof still holds, and expects the
// verdict the document had as signed.

type (
	node  = map[string]interface{}
	nodes = []interface{}
)

const (
	signedV2        = "https://www.w3.org/ns/credentials/v2"
	signedV1        = "https://www.w3.org/2018/credentials/v1"
	signedExamples  = "https://www.w3.org/ns/credentials/examples/v2"
	signedUndefined = "https://www.w3.org/ns/credentials/undefined-terms/v2"
	signedStatus    = "https://www.w3.org/ns/credentials/status/v1"

	signedDID     = "did:example:signer"
	signedPast    = "2020-01-01T00:00:00Z"
	signedListURL = "https://status.example/1"
	signedOtherID = "https://status.example/2"
	// The digest of examples/v2.
	examplesDigest = "uEiBXOT-8adbvubm13Jy2uYgLCUQ2Cr_i6vRZyeWM8iedfA"
	// Of another algorithm than the right one beside it: signing refuses two of one.
	wrongDigest = "sha384-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

type signedFixture struct {
	key      signer.SignerProvider
	resolver vmpkg.ResolverProvider
	pages    pages
}

// pages answers a GET without a network.
type pages map[string][]byte

func (p pages) RoundTrip(r *http.Request) (*http.Response, error) {
	body, ok := p[r.URL.String()]
	status := http.StatusOK
	if !ok {
		status = http.StatusNotFound
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/vc"}}, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
}

func newSignedFixture(t testing.TB) *signedFixture {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	provider, err := signer.NewP256Provider(key)
	require.NoError(t, err)
	method, err := vmpkg.NewP256VM(signedDID, "key-1", &key.PublicKey)
	require.NoError(t, err)
	return &signedFixture{key: provider, resolver: vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(signedDID, method)), pages: pages{}}
}

func decoded(t testing.TB, raw []byte) node {
	var m node
	require.NoError(t, json.Unmarshal(raw, &m))
	return m
}

func encoded(t testing.TB, m node) []byte {
	raw, err := json.Marshal(m)
	require.NoError(t, err)
	return raw
}

func (f *signedFixture) credential(t testing.TB, m node, opts ...vc.CredentialOpt) node {
	c, err := vc.ParseJSONCredential(encoded(t, m))
	require.NoError(t, err)
	require.NoError(t, c.AddProofByProvider(f.key, append(opts, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(f.resolver))...))
	raw, err := c.GetContents()
	require.NoError(t, err)
	return decoded(t, raw)
}

func (f *signedFixture) presentation(t testing.TB, m node, opts ...vp.PresentationOpt) node {
	p, err := vp.ParseJSONPresentation(encoded(t, m))
	require.NoError(t, err)
	require.NoError(t, p.AddProofByProvider(f.key, append(opts, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(f.resolver))...))
	raw, err := p.GetContents()
	require.NoError(t, err)
	return decoded(t, raw)
}

func (f *signedFixture) verifyCredential(t testing.TB, m node, opts ...vc.CredentialOpt) error {
	c, err := vc.ParseJSONCredential(encoded(t, m))
	if err != nil {
		return err
	}
	return c.Verify(append([]vc.CredentialOpt{vc.WithResolver(f.resolver), vc.WithStatusListHTTPClient(&http.Client{Transport: f.pages})}, opts...)...)
}

func (f *signedFixture) verifyPresentation(t testing.TB, m node, opts ...vp.PresentationOpt) error {
	p, err := vp.ParseJSONPresentation(encoded(t, m))
	if err != nil {
		return err
	}
	return p.Verify(append([]vp.PresentationOpt{vp.WithResolver(f.resolver)}, opts...)...)
}

func plus(m node, more node) node {
	out := maps.Clone(m)
	maps.Copy(out, more)
	return out
}

func credentialOf(contexts nodes, more node) node {
	return plus(node{"@context": contexts, "id": "urn:uuid:c1", "type": nodes{"VerifiableCredential"}, "issuer": signedDID,
		"credentialSubject": node{"id": "did:example:subject"}}, more)
}

func presentationOf(contexts nodes, more node) node {
	return plus(node{"@context": contexts, "id": "urn:uuid:p1", "type": nodes{"VerifiablePresentation"}, "holder": signedDID}, more)
}

// bitstring is a list of the minimum size with the given bits set.
func bitstring(t testing.TB, set ...int) string {
	bits := make([]byte, 16384)
	for _, i := range set {
		bits[i/8] |= 1 << (7 - i%8)
	}
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, err := w.Write(bits)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return "u" + base64.RawURLEncoding.EncodeToString(b.Bytes())
}

func statusListOf(t testing.TB, id string, purpose interface{}, set ...int) node {
	return credentialOf(nodes{signedV2}, node{"id": id, "type": nodes{"VerifiableCredential", "BitstringStatusListCredential"},
		"credentialSubject": node{"id": id + "#list", "type": "BitstringStatusList", "statusPurpose": purpose, "encodedList": bitstring(t, set...)}})
}

func (f *signedFixture) serve(t testing.TB, id string, purpose interface{}, set ...int) {
	f.pages[id] = encoded(t, f.credential(t, statusListOf(t, id, purpose, set...)))
}

func entryOf(id, purpose, listURL, index string) node {
	return node{"id": id, "type": "BitstringStatusListEntry", "statusPurpose": purpose, "statusListCredential": listURL, "statusListIndex": index}
}

// renamed gives the member name of m its full IRI and makes contexts its @context.
func renamed(m node, contexts nodes, name, iri string) {
	m["@context"] = contexts
	m[iri] = m[name]
	delete(m, name)
}

func TestVerify_PresentationDatesAreTheSignedOnes(t *testing.T) {
	const examples, undefined = "https://www.w3.org/ns/credentials/examples#", "https://www.w3.org/ns/credentials/undefined-term#"
	cases := map[string]struct {
		contexts nodes
		date     string
		restate  func(node)
		more     node
	}{
		"validUntil of examples/v2": {nodes{signedV2, signedExamples}, "validUntil", func(m node) {
			renamed(m, nodes{signedV2}, "validUntil", examples+"validUntil")
		}, nil},
		"validUntil of undefined-terms/v2": {nodes{signedV2, signedUndefined}, "validUntil", func(m node) {
			renamed(m, nodes{signedV2}, "validUntil", undefined+"validUntil")
		}, nil},
		"expirationDate of examples/v2": {nodes{signedV2, signedExamples}, "expirationDate", func(m node) {
			renamed(m, nodes{signedV2, signedUndefined}, "expirationDate", examples+"expirationDate")
		}, nil},
		"at another mention of the presentation": {nodes{signedV2, signedExamples}, "validUntil", func(m node) {
			m["@context"] = nodes{signedV2}
			m["holder"] = node{"id": signedDID, examples + "about": node{"id": m["id"], examples + "validUntil": m["validUntil"]}}
			delete(m, "validUntil")
		}, node{"holder": node{"id": signedDID, "about": node{"id": "urn:uuid:p1"}}}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newSignedFixture(t)
			m := f.presentation(t, presentationOf(c.contexts, plus(node{c.date: signedPast}, c.more)))
			require.ErrorContains(t, f.verifyPresentation(t, m, vp.WithCheckExpiration()), "expired")

			c.restate(m)
			require.NoError(t, f.verifyPresentation(t, m), "the statements must be the signed ones")
			assert.ErrorContains(t, f.verifyPresentation(t, m, vp.WithCheckExpiration()), "expired")
		})
	}
}

func TestVerify_DigestsAreTheSignedOnes(t *testing.T) {
	const schemaURL = "https://schema.example/1"
	schema := []byte(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}`)
	sum := sha256.Sum256(schema)
	right := "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
	multibase := "u" + base64.RawURLEncoding.EncodeToString(append([]byte{0x12, 0x20}, sum[:]...))
	validate := []vc.CredentialOpt{vc.WithSchemaValidation(), vc.WithSchemaLoader(func(string) ([]byte, error) { return schema, nil })}

	t.Run("schema", func(t *testing.T) {
		f := newSignedFixture(t)
		doc := credentialOf(nodes{signedV2}, node{"credentialSchema": node{"id": schemaURL, "type": "JsonSchema"},
			"relatedResource": node{"id": schemaURL, "digestMultibase": multibase, "digestSRI": right}})
		require.NoError(t, f.verifyCredential(t, f.credential(t, doc), validate...))

		doc["relatedResource"] = node{"id": schemaURL, "digestMultibase": multibase, "digestSRI": wrongDigest}
		m := f.credential(t, doc)
		require.ErrorIs(t, f.verifyCredential(t, m, validate...), vc.ErrRelatedResourceMismatch)
		delete(m["relatedResource"].(node), "digestSRI")
		m["credentialSchema"].(node)["digestSRI"] = wrongDigest
		require.NoError(t, f.verifyCredential(t, m))
		assert.ErrorIs(t, f.verifyCredential(t, m, validate...), vc.ErrRelatedResourceMismatch)
	})

	t.Run("status list", func(t *testing.T) {
		f := newSignedFixture(t)
		f.serve(t, signedListURL, "revocation")
		doc := func(sri string) node {
			sum := sha256.Sum256(f.pages[signedListURL])
			return credentialOf(nodes{signedV2}, node{"credentialStatus": entryOf("urn:uuid:status", "revocation", signedListURL, "5"),
				"relatedResource": node{"id": signedListURL, "digestSRI": sri, "digestMultibase": "u" + base64.RawURLEncoding.EncodeToString(append([]byte{0x12, 0x20}, sum[:]...))},
				"termsOfUse":      node{"id": signedListURL, "type": "BitstringStatusListCredential"}})
		}
		m := f.credential(t, doc(wrongDigest))
		require.ErrorIs(t, f.verifyCredential(t, m, vc.WithCheckRevocation()), vc.ErrRelatedResourceMismatch)
		delete(m["relatedResource"].(node), "digestSRI")
		m["termsOfUse"].(node)["digestSRI"] = wrongDigest
		require.NoError(t, f.verifyCredential(t, m))
		assert.ErrorIs(t, f.verifyCredential(t, m, vc.WithCheckRevocation()), vc.ErrRelatedResourceMismatch)
	})

	// Signing refuses the first: no file has both digests.
	old := sha256.Sum256(append(slices.Clone(schema), ' '))
	older := "sha256-" + base64.StdEncoding.EncodeToString(old[:])
	old384 := sha512.Sum384(append(slices.Clone(schema), ' '))
	for name, own := range map[string]string{"an older digest": older, "an older digest beside the right one": right + " " + older,
		"an older digest of another algorithm": "sha384-" + base64.StdEncoding.EncodeToString(old384[:]), "a digest that cannot be read": "md5-AAAA"} {
		t.Run(name+" in an embedded credential", func(t *testing.T) {
			f := newSignedFixture(t)
			m := f.signedUnchecked(t, credentialOf(nodes{signedV2}, node{"credentialSchema": node{"id": schemaURL, "type": "JsonSchema"},
				"relatedResource": node{"id": schemaURL, "digestSRI": own},
				"evidence": node{"id": "urn:uuid:e", "type": "VerifiableCredential", "issuer": signedDID, "credentialSubject": node{"id": "did:example:x"},
					"relatedResource": node{"id": schemaURL, "digestSRI": right}}}), "assertionMethod")
			require.ErrorIs(t, f.verifyCredential(t, m, validate...), vc.ErrRelatedResourceMismatch)
			m = exchanged(t, m, []string{"relatedResource"}, []string{"evidence", "relatedResource"}, "digestSRI")
			require.NoError(t, f.verifyCredential(t, m))
			assert.ErrorIs(t, f.verifyCredential(t, m, validate...), vc.ErrRelatedResourceMismatch)
		})
	}

	stating := func(m node, subject node, sri string) node {
		return plus(m, node{"relatedResource": node{"id": signedExamples, "digestMultibase": examplesDigest, "digestSRI": sri},
			"credentialSubject": plus(subject, node{"about": node{"id": signedExamples}})})
	}
	restate := func(m node) {
		delete(m["relatedResource"].(node), "digestSRI")
		m["credentialSubject"].(node)["about"] = node{"id": signedExamples, "digestSRI": wrongDigest}
	}
	t.Run("context", func(t *testing.T) {
		f := newSignedFixture(t)
		m := f.credential(t, stating(credentialOf(nodes{signedV2, signedExamples}, nil), node{"id": "did:example:subject"}, wrongDigest))
		require.ErrorIs(t, f.verifyCredential(t, m), vc.ErrRelatedResourceMismatch)
		restate(m)
		assert.ErrorIs(t, f.verifyCredential(t, m), vc.ErrRelatedResourceMismatch)
	})
	t.Run("context of a status list", func(t *testing.T) {
		f := newSignedFixture(t)
		m := f.credential(t, credentialOf(nodes{signedV2}, node{"credentialStatus": entryOf(signedListURL+"#5", "revocation", signedListURL, "5")}))
		plain := statusListOf(t, signedListURL, "revocation")
		plain["@context"] = nodes{signedV2, signedExamples}
		status := f.credential(t, stating(plain, plain["credentialSubject"].(node), wrongDigest))
		f.pages[signedListURL] = encoded(t, status)
		require.ErrorIs(t, f.verifyCredential(t, m, vc.WithCheckRevocation()), vc.ErrRelatedResourceMismatch)
		restate(status)
		f.pages[signedListURL] = encoded(t, status)
		assert.ErrorIs(t, f.verifyCredential(t, m, vc.WithCheckRevocation()), vc.ErrRelatedResourceMismatch)
	})
}

// exchanged returns m with the members names of its nodes at a and b exchanged, which
// leaves the statements as they are when the two have one id.
func exchanged(t testing.TB, m node, a, b []string, names ...string) node {
	m = decoded(t, encoded(t, m))
	at := func(path []string) node {
		n := m
		for _, p := range path {
			n = n[p].(node)
		}
		return n
	}
	x, y := at(a), at(b)
	for _, name := range names {
		was, other := x[name], y[name]
		delete(x, name)
		delete(y, name)
		if other != nil {
			x[name] = other
		}
		if was != nil {
			y[name] = was
		}
	}
	return m
}

// swapped writes the document m carries at outer, which names m back, as the
// outer object. The statements are the same.
func swapped(m node, name string) node {
	inner, root := node{}, maps.Clone(m[name].(node))
	for k, v := range m {
		if k != "@context" && k != "proof" && k != name {
			inner[k] = v
		}
	}
	inner[name] = node{"id": root["id"]}
	root[name], root["@context"], root["proof"] = inner, m["@context"], m["proof"]
	return root
}

// proofsOverStatements is one attached proof of each suite that signs statements, and of
// one the SDK does not know.
var proofsOverStatements = []dto.Proof{
	{Type: jsonmap.DataIntegrityProof, Cryptosuite: jsonmap.ECDSARDFC2019, ProofValue: "z1"},
	{Type: jsonmap.DataIntegrityProof, Cryptosuite: jsonmap.ECDSASD2023, ProofValue: "u1"},
	{Type: jsonmap.EcdsaSecp256k1Signature2019},
	{Type: jsonmap.JsonWebSignature2020},
	{Type: "Ed25519Signature2020"},
}

// signedAsIs returns m with a proof that jsonmap makes, which signs what vc and vp do
// not, and holds their refusal to the error want with the words text.
func (f *signedFixture) signedAsIs(t *testing.T, m node, purpose string, want error, text string) node {
	options := []vc.CredentialOpt{vc.WithVerificationMethodKey("key-1"), vc.WithResolver(f.resolver)}
	refused := func(err error) {
		t.Helper()
		assert.ErrorIs(t, err, want)
		assert.ErrorContains(t, err, text)
	}
	if purpose == "authentication" {
		p, err := vp.ParseJSONPresentation(encoded(t, m))
		require.NoError(t, err)
		refused(p.AddProofByProvider(f.key, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(f.resolver)))
		for _, proof := range proofsOverStatements {
			refused(p.AddCustomProof(&proof))
		}
	} else {
		c, err := vc.ParseJSONCredential(encoded(t, m))
		require.NoError(t, err)
		refused(c.AddProofByProvider(f.key, options...))
		for _, proof := range proofsOverStatements {
			refused(c.AddCustomProof(&proof))
		}
		sd, err := vc.ParseECDSASDCredential(encoded(t, m))
		require.NoError(t, err)
		refused(sd.AddProofByProvider(f.key, nil, options...))
	}
	return f.signedUnchecked(t, m, purpose)
}

// signedUnchecked returns m with a proof that jsonmap makes.
func (f *signedFixture) signedUnchecked(t *testing.T, m node, purpose string) node {
	doc := jsonmap.JSONMap(decoded(t, encoded(t, m)))
	require.NoError(t, doc.AddECDSAProof(f.key, signedDID+"#key-1", purpose))
	return decoded(t, encoded(t, node(doc)))
}

// A document that embeds another of its kind which leads back to it is refused, written
// either way, unless that one shows its own proof.
func TestRefusesTwoNodesThatCanBeTheDocument(t *testing.T) {
	both := func(t *testing.T, verify func(node) error, m node, name string) {
		t.Helper()
		assert.ErrorIs(t, verify(m), vc.ErrNotCompactedForm)
		assert.ErrorIs(t, verify(swapped(m, name)), vc.ErrNotCompactedForm)
	}
	t.Run("credential", func(t *testing.T) {
		f := newSignedFixture(t)
		back := node{"id": "urn:uuid:c1", "type": "VerifiableCredential"}
		m := f.signedAsIs(t, credentialOf(nodes{signedV2}, node{"validUntil": signedPast,
			"evidence": node{"id": "urn:uuid:c0", "type": nodes{"VerifiableCredential"}, "issuer": signedDID, "credentialSubject": node{"id": "did:example:other"}, "evidence": back}}), "assertionMethod", vc.ErrNotCompactedForm, "do not say that this")
		both(t, func(m node) error { return f.verifyCredential(t, m, vc.WithCheckExpiration()) }, m, "evidence")
	})
	t.Run("presentation", func(t *testing.T) {
		f := newSignedFixture(t)
		back := node{"id": "urn:uuid:p1"}
		m := f.signedAsIs(t, presentationOf(nodes{signedV2, signedExamples}, node{"validUntil": signedPast,
			"replaces": node{"id": "urn:uuid:p0", "type": nodes{"VerifiablePresentation"}, "holder": signedDID, "issuer": "did:example:other", "replaces": back}}), "authentication", vc.ErrNotCompactedForm, "do not say that this")
		both(t, func(m node) error { return f.verifyPresentation(t, m, vp.WithCheckExpiration()) }, m, "replaces")
	})
	t.Run("status list", func(t *testing.T) {
		f := newSignedFixture(t)
		m := f.credential(t, credentialOf(nodes{signedV2}, node{"credentialStatus": entryOf(signedListURL+"#5", "revocation", signedListURL, "5")}))
		older := statusListOf(t, signedListURL+"/old", "revocation")
		delete(older, "@context")
		older["evidence"] = node{"id": signedListURL, "type": "VerifiableCredential"}
		check := func(status node) error {
			f.pages[signedListURL] = encoded(t, status)
			return f.verifyCredential(t, m, vc.WithCheckRevocation())
		}
		proven := plus(older, node{"proof": f.credential(t, plus(older, node{"@context": signedV2}))["proof"]})
		assert.NoError(t, check(f.credential(t, plus(statusListOf(t, signedListURL, "revocation", 6), node{"evidence": proven}))), "an older one with its proof")
		status := f.signedAsIs(t, plus(statusListOf(t, signedListURL, "revocation", 5), node{"evidence": older}), "assertionMethod", vc.ErrNotCompactedForm, "do not say that this")
		both(t, check, status, "evidence")
	})
	t.Run("beside one that does not lead back", func(t *testing.T) {
		f := newSignedFixture(t)
		plain := node{"type": "VerifiableCredential", "issuer": signedDID, "credentialSubject": node{"id": "did:example:other"}}
		back := plus(plain, node{"id": "urn:uuid:c0", "evidence": node{"id": "urn:uuid:c1", "type": "VerifiableCredential"}})
		back["proof"] = f.credential(t, plus(back, node{"@context": signedV2}))["proof"]
		m := f.credential(t, credentialOf(nodes{signedV2}, node{"evidence": nodes{back, plus(plain, node{"id": "urn:uuid:c2"})}}))
		assert.NoError(t, f.verifyCredential(t, m))
	})
}

// Open Badges 3.0 lets a badge embed an endorsement of itself, whose subject is then the
// badge (§B.1.8). Its proof, which §B.1.7 asks for, tells the two apart.
func TestBadgeThatEmbedsItsEndorsement(t *testing.T) {
	const ob, other = "https://badge.example/vocab#", "did:example:endorser"
	contexts := nodes{signedV2, node{"AchievementCredential": ob + "AchievementCredential", "EndorsementCredential": ob + "EndorsementCredential",
		"EndorsementSubject": node{"@id": ob + "EndorsementSubject", "@context": node{"id": "@id", "type": "@type", "endorsementComment": ob + "endorsementComment",
			"proof": node{"@id": "https://w3id.org/security#proof", "@type": "@id", "@container": "@graph"}}},
		"endorsement": node{"@id": ob + "endorsement", "@container": "@set"}}}
	f := newSignedFixture(t)
	known := vc.WithKnownContexts(contexts)
	verify := func(m node, opts ...vc.CredentialOpt) error {
		return f.verifyCredential(t, m, append(opts, known, vc.WithCheckExpiration())...)
	}
	// badge is one that endorser endorsed, in an endorsement with its own proof or none.
	badge := func(endorser string, proof bool) node {
		e := node{"id": "urn:uuid:e1", "type": nodes{"VerifiableCredential", "EndorsementCredential"}, "issuer": endorser,
			"credentialSubject": node{"id": "urn:uuid:c1", "type": nodes{"EndorsementSubject"}, "endorsementComment": "good"}}
		if proof {
			e["proof"] = f.credential(t, plus(e, node{"@context": contexts, "issuer": signedDID}))["proof"]
		}
		return credentialOf(contexts, node{"type": nodes{"VerifiableCredential", "AchievementCredential"}, "endorsement": nodes{e}})
	}
	// turned is m with the endorsement as the outer object.
	turned := func(m node) node {
		e := maps.Clone(m["endorsement"].(nodes)[0].(node))
		inner := plus(m, node{"type": nodes{"VerifiableCredential", "AchievementCredential", "EndorsementSubject"}, "endorsementComment": "good",
			"endorsement": nodes{node{"id": e["id"], "type": "VerifiableCredential"}}})
		if e["proof"] != nil {
			inner["endorsement"].(nodes)[0].(node)["proof"] = e["proof"]
		}
		delete(inner, "@context")
		delete(inner, "proof")
		return plus(e, node{"@context": m["@context"], "proof": m["proof"], "credentialSubject": inner})
	}
	for name, m := range map[string]node{
		"another issuer":            badge(other, true),
		"the same issuer":           badge(signedDID, true),
		"the same, as an object":    plus(badge(signedDID, true), node{"issuer": node{"id": signedDID, "name": "x"}}),
		"another issuer, no proof":  badge(other, false),
		"the same issuer, no proof": badge(signedDID, false),
	} {
		t.Run(name, func(t *testing.T) {
			proof := !strings.Contains(name, "no proof")
			if proof {
				m = f.credential(t, m)
				assert.NoError(t, verify(m))
				p := f.presentation(t, presentationOf(contexts, node{"verifiableCredential": nodes{m}}))
				assert.NoError(t, f.verifyPresentation(t, p, vp.WithKnownContexts(contexts), vp.WithVCValidation(known)))
				assert.ErrorContains(t, verify(f.credential(t, plus(m, node{"proof": nil, "validUntil": signedPast}))), "expired")
			} else {
				m = f.signedAsIs(t, m, "assertionMethod", vc.ErrNotCompactedForm, "Embed every other one with its own proof")
				assert.ErrorIs(t, verify(m), vc.ErrNotCompactedForm)
				assert.ErrorIs(t, verify(m, vc.WithLegacyDocuments()), vc.ErrNotCompactedForm)
			}
			assert.ErrorIs(t, verify(turned(m), vc.WithIssuerMatchNotRequired()), vc.ErrNotCompactedForm)

			// Whoever holds a derived credential can leave the proof of the endorsement out.
			c, err := vc.ParseECDSASDCredential(encoded(t, plus(m, node{"proof": nil})))
			require.NoError(t, err)
			assert.ErrorIs(t, c.AddProofByProvider(f.key, []string{"/issuer"}, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(f.resolver)), vc.ErrNotCompactedForm)
			for _, p := range proofsOverStatements {
				parsed, err := vc.ParseJSONCredential(encoded(t, plus(m, node{"proof": nil})))
				require.NoError(t, err)
				if err = parsed.AddCustomProof(&p); proof && p.Cryptosuite != jsonmap.ECDSASD2023 {
					assert.NoError(t, err, "%+v", p)
				} else {
					assert.ErrorIs(t, err, vc.ErrNotCompactedForm, "%+v", p)
				}
			}
		})
	}
	// An endorsement that quotes the badge with an earlier proof of it.
	t.Run("a proof of the badge shown", func(t *testing.T) {
		for _, proof := range []bool{false, true} {
			m := badge(other, proof)
			m["endorsement"].(nodes)[0].(node)["credentialSubject"].(node)["proof"] = f.credential(t, badge(other, true))["proof"]
			assert.ErrorIs(t, verify(f.signedAsIs(t, m, "assertionMethod", vc.ErrNotCompactedForm, "")), vc.ErrNotCompactedForm)
		}
	})
}

// The values held to the statements are those of the document, not of one it embeds, also
// when that one leads back to it.
func TestVerify_ValuesOfTheDocumentNotOfOneItEmbeds(t *testing.T) {
	const future = "2999-01-01T00:00:00Z"
	for name, back := range map[string]node{"leads back": {"about": node{"id": "urn:uuid:outer"}}, "does not": nil} {
		for _, c := range []struct{ outer, inner, text string }{{future, signedPast, ""}, {signedPast, future, "expired"}} {
			t.Run(name+" "+c.text, func(t *testing.T) {
				f := newSignedFixture(t)
				held := func(err error) {
					t.Helper()
					if c.text == "" {
						assert.NoError(t, err)
					} else {
						assert.ErrorContains(t, err, c.text)
					}
				}
				contexts := nodes{signedV2, signedExamples}
				proven := func(inner node) node { // which tells it from the document
					by := f.credential(t, credentialOf(contexts, node{"id": "urn:uuid:by"}))["proof"]
					return plus(inner, node{"proof": by})
				}
				inner := node{"id": "urn:uuid:inner", "type": "VerifiableCredential", "issuer": signedDID, "validUntil": c.inner,
					"credentialSubject": plus(node{"id": "did:example:x"}, back)}
				held(f.verifyCredential(t, f.credential(t, credentialOf(contexts, node{"id": "urn:uuid:outer", "validUntil": c.outer, "evidence": proven(inner)})), vc.WithCheckExpiration()))

				p := presentationOf(contexts, node{"id": "urn:uuid:outer", "validUntil": c.outer, "about": proven(plus(node{"id": "urn:uuid:inner", "type": "VerifiablePresentation", "validUntil": c.inner}, back))})
				held(f.verifyPresentation(t, f.presentation(t, p), vp.WithCheckExpiration()))

				status := statusListOf(t, signedListURL, "revocation")
				status["@context"], status["validUntil"] = contexts, c.outer
				if back != nil {
					inner["credentialSubject"].(node)["about"] = node{"id": signedListURL}
				}
				f.pages[signedListURL] = encoded(t, f.credential(t, plus(status, node{"evidence": proven(inner)})))
				held(f.verifyCredential(t, f.credential(t, credentialOf(nodes{signedV2}, node{"credentialStatus": entryOf("urn:uuid:s", "revocation", signedListURL, "5")})), vc.WithCheckRevocation()))
			})
		}
	}
}

// A JwtProof2020 signs a JWT and no statement, so signing and Verify leave the statements
// unread.
func TestAddCustomProof_JWTReadsNoStatements(t *testing.T) {
	const id = "urn:uuid:status"
	k := newProofKeys(t, signedDID)
	f := k.fixture(t)
	m := credentialOf(nodes{signedV2, signedExamples}, node{"validFrom": "2025-01-01T00:00:00Z", "credentialStatus": entryOf(id, "refresh", signedListURL, "5"),
		"evidence": node{"id": "urn:uuid:e", "type": "Evidence", "about": node{"id": id, "type": "BitstringStatusListEntry", "statusPurpose": "other"}}})
	c, err := vc.ParseJSONCredential(encoded(t, m))
	require.NoError(t, err)
	require.ErrorIs(t, c.AddCustomProof(&proofsOverStatements[0]), credentialstatus.ErrUnsupported)
	require.NoError(t, c.AddCustomProof(&dto.Proof{Type: jsonmap.JwtProof2020, Extra: k.jwt(t, "vc", m, node{"sub": "did:example:subject", "nbf": 1735689600})}))
	assert.NoError(t, c.Verify(vc.WithResolver(f.resolver), vc.WithCheckRevocation()))
}

// The proof a document already has can be of a suite its contexts do not define.
func TestAddCustomProof_BesideAProofOfAnotherSuite(t *testing.T) {
	const id = "urn:uuid:status"
	m := credentialOf(nodes{signedV2}, node{"credentialStatus": entryOf(id, "revocation", signedListURL, "5"), "proof": node{"type": "OtherSuite2099", "zzz": "x"}})
	attach := func() error {
		c, err := vc.ParseJSONCredential(encoded(t, m))
		require.NoError(t, err)
		return c.AddCustomProof(&proofsOverStatements[0])
	}
	require.NoError(t, attach())
	m["evidence"] = node{"type": "Evidence", "credentialStatus": node{"id": id, "type": "BitstringStatusListEntry", "statusListIndex": "x"}}
	m["@context"] = nodes{signedV2, signedExamples}
	assert.ErrorIs(t, attach(), credentialstatus.ErrMalformedValue)
}

// What the form check refuses keeps its error, which names the member.
func TestSign_UndefinedTermKeepsItsError(t *testing.T) {
	f := newSignedFixture(t)
	c, err := vc.ParseJSONCredential(encoded(t, credentialOf(nodes{signedV1}, node{"issuanceDate": signedPast, "favouriteColour": "x"})))
	require.NoError(t, err)
	err = c.AddProofByProvider(f.key, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(f.resolver))
	assert.ErrorIs(t, err, vc.ErrNotCompactedForm)
	assert.ErrorContains(t, err, "favouriteColour")
}

// The signer is compared with the issuer or the holder the JSON names. The form check
// refuses a second one the proof signs, wherever the document writes it.
func TestVerify_OneSignedIssuerOrHolder(t *testing.T) {
	const other, vocab = "did:example:other", "https://www.w3.org/2018/credentials#"
	known := nodes{signedV2, signedExamples}
	f := newSignedFixture(t)
	for name, again := range map[string]func(id, member string) node{
		"list": func(_, member string) node { return node{member: nodes{signedDID, other}} },
		"IRI": func(_, member string) node {
			return node{vocab + member: node{"id": other}}
		},
		"another mention": func(id, member string) node { return node{"about": node{"id": id, member: other}} },
		"another mention, by IRI": func(id, member string) node {
			return node{"about": node{"id": id, vocab + member: node{"id": other}}}
		},
		"included": func(id, member string) node { return node{"@included": node{"id": id, member: other}} },
	} {
		t.Run(name, func(t *testing.T) {
			signed := func(m node, purpose string) node {
				doc := jsonmap.JSONMap(decoded(t, encoded(t, m)))
				require.NoError(t, doc.AddECDSAProof(f.key, signedDID+"#key-1", purpose))
				return decoded(t, encoded(t, node(doc)))
			}
			c := credentialOf(known, node{"id": "urn:uuid:c"})
			require.NoError(t, f.verifyCredential(t, signed(c, "assertionMethod")))
			named := func(member string) string { // @included is refused whole
				if name == "included" {
					return "@included"
				}
				return member
			}
			err := f.verifyCredential(t, signed(plus(c, again("urn:uuid:c", "issuer")), "assertionMethod"))
			assert.ErrorIs(t, err, vc.ErrNotCompactedForm)
			assert.ErrorContains(t, err, named("issuer"))

			p := presentationOf(known, node{"id": "urn:uuid:p"})
			match := []vp.PresentationOpt{vp.WithRequireHolderMatch()}
			require.NoError(t, f.verifyPresentation(t, signed(p, "authentication"), match...))
			err = f.verifyPresentation(t, signed(plus(p, again("urn:uuid:p", "holder")), "authentication"), match...)
			assert.ErrorContains(t, err, named("holder"))
			if name == "list" {
				assert.ErrorIs(t, err, vp.ErrNonConformingDocument)
				return
			}
			assert.ErrorIs(t, err, vp.ErrNotCompactedForm)
		})
	}
}

func TestVerify_StatusBitsAreTheSignedOnes(t *testing.T) {
	const id = "urn:uuid:status"
	check := vc.WithCheckRevocation()
	// credential signs one that names its status entry again, at evidence.about,
	// with the members of again.
	credential := func(t *testing.T, f *signedFixture, again node) (m, entry, mention node) {
		m = f.credential(t, credentialOf(nodes{signedV2, signedExamples}, node{"credentialStatus": entryOf(id, "revocation", signedListURL, "5"),
			"evidence": node{"id": "urn:uuid:e", "type": "Evidence", "about": plus(node{"id": id, "type": "BitstringStatusListEntry"}, again)}}))
		return m, m["credentialStatus"].(node), m["evidence"].(node)["about"].(node)
	}
	t.Run("another index", func(t *testing.T) {
		f := newSignedFixture(t)
		m, entry, mention := credential(t, f, node{"statusListIndex": "6"})
		f.serve(t, signedListURL, "revocation", 7)
		assert.NoError(t, f.verifyCredential(t, m, check))
		f.serve(t, signedListURL, "revocation", 5)
		require.ErrorContains(t, f.verifyCredential(t, m, check), "is set")
		entry["statusListIndex"], mention["statusListIndex"] = "6", "5"
		require.NoError(t, f.verifyCredential(t, m))
		assert.ErrorContains(t, f.verifyCredential(t, m, check), `entry "`+id+`", as the proof signs it, with the list "`+signedListURL+`"`)
	})
	t.Run("another list", func(t *testing.T) {
		f := newSignedFixture(t)
		m, entry, mention := credential(t, f, node{"statusListCredential": signedOtherID})
		f.serve(t, signedListURL, "revocation", 5)
		f.serve(t, signedOtherID, "revocation")
		entry["statusListCredential"], mention["statusListCredential"] = signedOtherID, signedListURL
		require.NoError(t, f.verifyCredential(t, m))
		assert.ErrorContains(t, f.verifyCredential(t, m, check), "is set")
		assert.ErrorIs(t, f.verifyCredential(t, m, check, vc.WithMaxStatusLists(1)), vc.ErrTooManyStatusLists)
	})
	t.Run("another purpose", func(t *testing.T) {
		f := newSignedFixture(t)
		m, entry, mention := credential(t, f, node{"statusPurpose": "refresh"})
		f.serve(t, signedListURL, "revocation", 5)
		entry["statusPurpose"], mention["statusPurpose"] = "refresh", "revocation"
		require.NoError(t, f.verifyCredential(t, m))
		assert.ErrorContains(t, f.verifyCredential(t, m, check), "is set")
	})
}

// A status entry has every value the proof signs for it. In each row those the entry has
// in credentialStatus make a verifier refuse the credential, and it has others where the
// document names it again. The verdict is the same with the two exchanged.
func TestVerify_AStatusEntryHasEveryValueItsProofSigns(t *testing.T) {
	const id, suspension, both, missing = "urn:uuid:status", "https://status.example/3", "https://status.example/4", "https://status.example/5"
	const purpose, list, index = "statusPurpose", "statusListCredential", "statusListIndex"
	revoked := entryOf(id, "revocation", signedListURL, "5")
	messages := nodes{}
	for i := range 4 {
		messages = append(messages, node{"status": fmt.Sprintf("0x%d", i), "message": "x"})
	}
	size := node{"statusSize": 2, "statusMessage": messages}
	for name, c := range map[string]struct {
		entry, again node
		names        []string
	}{
		"another index":                   {revoked, node{index: "6"}, []string{index}},
		"another list and index":          {revoked, node{list: signedOtherID, index: "6"}, []string{list, index}},
		"another purpose and list":        {revoked, node{purpose: "suspension", list: suspension}, []string{purpose, list}},
		"another purpose and index":       {entryOf(id, "revocation", both, "5"), node{purpose: "suspension", index: "6"}, []string{purpose, index}},
		"a purpose that is not checked":   {revoked, node{purpose: "message"}, []string{purpose}},
		"that purpose, and a size of 2":   {revoked, plus(size, node{purpose: "message"}), []string{purpose, "statusSize", "statusMessage"}},
		"a list that cannot be fetched":   {entryOf(id, "revocation", missing, "6"), node{list: signedListURL}, []string{list}},
		"a list of another purpose":       {entryOf(id, "revocation", suspension, "6"), node{list: signedListURL}, []string{list}},
		"an index that is no number":      {entryOf(id, "revocation", signedListURL, "x"), node{index: "6"}, []string{index}},
		"an index that no list has":       {entryOf(id, "revocation", signedListURL, "99999999999999999999"), node{index: "6"}, []string{index}},
		"an index past the list's end":    {entryOf(id, "revocation", signedListURL, "9999999"), node{index: "6"}, []string{index}},
		"a purpose the SDK does not know": {entryOf(id, "other", signedListURL, "6"), node{purpose: "refresh"}, []string{purpose}},
		"an entry type of the issuer's":   {plus(revoked, node{"type": "OtherEntry"}), plus(revoked, node{index: "6"}), []string{"type", purpose, list, index}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSignedFixture(t)
			f.serve(t, signedListURL, "revocation", 5)
			f.serve(t, signedOtherID, "revocation")
			f.serve(t, suspension, "suspension")
			f.serve(t, both, nodes{"revocation", "suspension"}, 5)
			m := f.signedUnchecked(t, credentialOf(nodes{signedV2, signedExamples}, node{"credentialStatus": c.entry,
				"evidence": node{"id": "urn:uuid:e", "type": "Evidence", "about": plus(node{"id": id, "type": "BitstringStatusListEntry"}, c.again)}}), "assertionMethod")
			require.Error(t, f.verifyCredential(t, m, vc.WithCheckRevocation()))
			m = exchanged(t, m, []string{"credentialStatus"}, []string{"evidence", "about"}, c.names...)
			require.NoError(t, f.verifyCredential(t, m), "the statements must be the signed ones")
			assert.Error(t, f.verifyCredential(t, m, vc.WithCheckRevocation()))
		})
	}
}

// So does one whose entry has the member twice, by names of two vocabularies.
func TestVerify_AStatusMemberByTwoNames(t *testing.T) {
	for _, vocab := range []string{"https://www.w3.org/ns/credentials/examples#", "https://www.w3.org/ns/credentials/undefined-term#"} {
		f := newSignedFixture(t)
		f.serve(t, signedListURL, "revocation", 5)
		entry := plus(entryOf("urn:uuid:status", "revocation", signedListURL, "6"), node{vocab + "statusListIndex": "5"})
		m := f.credential(t, credentialOf(nodes{signedV2}, node{"credentialStatus": entry}))
		assert.ErrorIs(t, f.verifyCredential(t, m, vc.WithCheckRevocation()), credentialstatus.ErrStatusSet, vocab)
	}
}

// The subject of a status list has every value the proof signs for it, also one that an
// older list embedded there gives it: a credential is refused with the two exchanged as well.
func TestVerify_AStatusListHasEveryValueItsProofSigns(t *testing.T) {
	for name, c := range map[string]struct {
		purpose  string
		set      []int
		older    node
		exchange string
	}{
		"other bits":      {"revocation", []int{5}, node{"statusPurpose": "revocation", "encodedList": bitstring(t)}, "encodedList"},
		"another purpose": {"suspension", nil, node{"statusPurpose": "revocation", "encodedList": bitstring(t)}, "statusPurpose"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSignedFixture(t)
			m := f.credential(t, credentialOf(nodes{signedV2}, node{"credentialStatus": entryOf("urn:uuid:status", "revocation", signedListURL, "5")}))
			older := node{"id": signedListURL + "/older", "type": nodes{"VerifiableCredential", "BitstringStatusListCredential"}, "issuer": signedDID,
				"credentialSubject": plus(node{"id": signedListURL + "#list", "type": "BitstringStatusList"}, c.older)}
			list := f.signedUnchecked(t, plus(statusListOf(t, signedListURL, c.purpose, c.set...), node{"evidence": older}), "assertionMethod")
			f.pages[signedListURL] = encoded(t, list)
			require.Error(t, f.verifyCredential(t, m, vc.WithCheckRevocation()))
			list = exchanged(t, list, []string{"credentialSubject"}, []string{"evidence", "credentialSubject"}, c.exchange)
			require.NoError(t, f.verifyCredential(t, list), "the statements must be the signed ones")
			f.pages[signedListURL] = encoded(t, list)
			assert.Error(t, f.verifyCredential(t, m, vc.WithCheckRevocation()))
		})
	}
}

// Signing refuses what Verify refuses of one object with two values, and nothing that
// Verify accepts. The rows marked late are what signing cannot know without the list or
// the bytes.
func TestSign_RefusesTheSignedValuesVerifyRefuses(t *testing.T) {
	const id, suspension, schemaURL = "urn:uuid:status", "https://status.example/3", "https://schema.example/1"
	f := newSignedFixture(t)
	f.serve(t, signedListURL, "revocation")
	f.serve(t, signedOtherID, "revocation")
	f.serve(t, suspension, "suspension")
	schema := []byte(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}`)
	digest := func(b []byte) (sha256SRI, sha384SRI, multibase string) {
		sum, long := sha256.Sum256(b), sha512.Sum384(b)
		return "sha256-" + base64.StdEncoding.EncodeToString(sum[:]), "sha384-" + base64.StdEncoding.EncodeToString(long[:]),
			"u" + base64.RawURLEncoding.EncodeToString(append([]byte{0x12, 0x20}, sum[:]...))
	}
	now256, now384, nowMultibase := digest(schema)
	old256, old384, oldMultibase := digest(append(slices.Clone(schema), ' '))
	older256, _, _ := digest(nil)

	about := func(m node) node { return node{"id": "urn:uuid:e", "type": "Evidence", "about": m} }
	status := func(entry interface{}, again node) node {
		return credentialOf(nodes{signedV2, signedExamples}, node{"credentialStatus": entry,
			"evidence": about(plus(node{"id": id, "type": "BitstringStatusListEntry"}, again))})
	}
	revoked := entryOf(id, "revocation", signedListURL, "5")
	resource := func(first, second node) node {
		at := node{"id": schemaURL}
		return credentialOf(nodes{signedV2, signedExamples}, node{"credentialSchema": node{"id": schemaURL, "type": "JsonSchema"},
			"relatedResource": plus(at, first), "evidence": node{"id": "urn:uuid:e", "type": nodes{"VerifiableCredential"}, "issuer": signedDID,
				"credentialSubject": node{"id": "did:example:x"}, "relatedResource": plus(at, second)}})
	}
	unused := func(sri interface{}, second node) node {
		const image = "https://image.example/1"
		return credentialOf(nodes{signedV2, signedExamples}, node{"relatedResource": node{"id": image, "digestSRI": sri},
			"evidence": about(plus(node{"id": image}, second))})
	}
	subject := func(purpose string, again node) node {
		m := statusListOf(t, signedListURL, purpose)
		m["@context"] = nodes{signedV2, signedExamples}
		m["evidence"] = about(plus(node{"id": signedListURL + "#list", "type": "BitstringStatusList"}, again))
		return m
	}
	const statusList = "https://w3id.org/vc/status-list#"
	list2021 := node{"StatusList2021Entry": statusList + "StatusList2021Entry", "statusPurpose": statusList + "statusPurpose",
		"statusListIndex": statusList + "statusListIndex", "statusListCredential": node{"@id": statusList + "statusListCredential", "@type": "@id"}}
	const together, mismatch = "not which belong together", "gives a sha256 digest that relatedResource does not"
	for name, c := range map[string]struct {
		doc    node
		want   error // of signing and of Verify; nil when both accept
		text   string
		verify error // of Verify, when it is another one
		late   bool  // signed, and refused by Verify
	}{
		"another index":                         {doc: status(revoked, node{"statusListIndex": "6"})},
		"another list":                          {doc: status(revoked, node{"statusListCredential": signedOtherID})},
		"purpose refresh":                       {doc: status(revoked, node{"statusPurpose": "refresh"})},
		"two lists, two indexes":                {doc: status(revoked, node{"statusListCredential": signedOtherID, "statusListIndex": "6"}), want: vc.ErrNotCompactedForm, text: together},
		"two purposes, two indexes":             {doc: status(entryOf(id, "suspension", suspension, "5"), node{"statusPurpose": "revocation", "statusListIndex": "6"}), want: vc.ErrNotCompactedForm, text: together},
		"two purposes, two lists":               {doc: status(revoked, node{"statusPurpose": "suspension", "statusListCredential": suspension}), want: vc.ErrNotCompactedForm, text: together},
		"the same, one purpose the SDK refuses": {doc: status(revoked, node{"statusPurpose": "other", "statusListIndex": "6"}), want: vc.ErrNotCompactedForm, text: together},
		"the same beside another entry": {doc: status(nodes{entryOf(id, "suspension", suspension, "5"), entryOf(id+"2", "revocation", signedListURL, "7")},
			node{"statusPurpose": "revocation", "statusListIndex": "6"}), want: vc.ErrNotCompactedForm, text: together},
		"an index that is no number":                          {doc: status(revoked, node{"statusListIndex": "abc"}), want: credentialstatus.ErrMalformedValue, text: id},
		"a purpose the SDK refuses":                           {doc: status(entryOf(id, "refresh", signedListURL, "5"), node{"statusPurpose": "other"}), want: credentialstatus.ErrUnsupported, text: id},
		"beside a checked purpose, one the SDK does not know": {doc: status(revoked, node{"statusPurpose": "other"})},
		"two purposes and two indexes, none checked":          {doc: status(entryOf(id, "refresh", signedListURL, "5"), node{"statusPurpose": "message", "statusListIndex": "6"})},
		"a size of 2": {doc: status(revoked, node{"statusSize": 2}), want: credentialstatus.ErrUnsupported, verify: vc.ErrNotCompactedForm, text: id},
		"StatusList2021, an index that is no number": {doc: credentialOf(nodes{signedV2, list2021, signedExamples}, node{
			"credentialStatus": plus(revoked, node{"type": "StatusList2021Entry"}), "evidence": about(node{"id": id, "statusListIndex": "abc"})}),
			want: credentialstatus.ErrMalformedValue, text: id},
		"an entry whose own index is no number": {doc: status(entryOf(id, "revocation", signedListURL, "abc"), nil), want: credentialstatus.ErrMalformedValue, late: true},
		"a list of another purpose":             {doc: status(revoked, node{"statusListCredential": suspension}), want: credentialstatus.ErrStatusVerification, late: true},
		"a list that cannot be fetched":         {doc: status(revoked, node{"statusListCredential": "urn:x"}), want: credentialstatus.ErrStatusRetrieval, late: true},

		"digest, the same twice":             {doc: resource(node{"digestSRI": now256}, node{"digestSRI": now256})},
		"digest, two algorithms":             {doc: resource(node{"digestSRI": now256}, node{"digestSRI": now384})},
		"digest, the same in both members":   {doc: resource(node{"digestSRI": now256}, node{"digestMultibase": nowMultibase})},
		"digest, another":                    {doc: resource(node{"digestSRI": now256}, node{"digestSRI": old256}), want: vc.ErrRelatedResourceMismatch, text: mismatch},
		"digest, another in one string":      {doc: resource(node{"digestSRI": now256}, node{"digestSRI": now384 + " " + old256}), want: vc.ErrRelatedResourceMismatch, text: mismatch},
		"digest, another in digestMultibase": {doc: resource(node{"digestSRI": now256}, node{"digestMultibase": oldMultibase}), want: vc.ErrRelatedResourceMismatch, text: mismatch},
		// The SDK does not read this file. Of one it reads, it wants every digest (Check).
		"digest, another of an unused file":        {doc: unused(now256, node{"digestSRI": old256})},
		"digest, two in one string, unused file":   {doc: unused(now256+" "+old256, nil)},
		"digest, two in one list, unused file":     {doc: unused(nodes{now256, old256}, nil)},
		"digest, two in one string":                {doc: resource(node{"digestSRI": now256 + " " + old256}, nil), want: vc.ErrRelatedResourceMismatch, late: true},
		"digest, two in one list":                  {doc: resource(node{"digestSRI": nodes{now256, old256}}, nil), want: vc.ErrRelatedResourceMismatch, late: true},
		"digest, one of two in one string":         {doc: resource(node{"digestSRI": now256 + " " + old256}, node{"digestSRI": now256}), want: vc.ErrRelatedResourceMismatch, late: true},
		"digest, two in the string of another":     {doc: resource(node{"digestSRI": now256}, node{"digestSRI": old256 + " " + now256}), want: vc.ErrRelatedResourceMismatch, late: true},
		"digest, another beside two in one string": {doc: resource(node{"digestSRI": now256 + " " + old256}, node{"digestSRI": older256}), want: vc.ErrRelatedResourceMismatch, text: mismatch},
		"digest, another of a @context": {doc: credentialOf(nodes{signedV2, signedExamples}, node{"relatedResource": node{"id": signedExamples, "digestMultibase": examplesDigest},
			"evidence": about(node{"id": signedExamples, "digestSRI": old256})}), want: vc.ErrRelatedResourceMismatch, text: mismatch},
		"digest, another of a status list": {doc: credentialOf(nodes{signedV2, signedExamples}, node{"credentialStatus": revoked,
			"relatedResource": node{"id": signedListURL, "digestSRI": now256}, "evidence": about(node{"id": signedListURL, "digestSRI": old256})}), want: vc.ErrRelatedResourceMismatch, text: mismatch},
		"digest, another among ones that cannot be read": {doc: resource(node{"digestSRI": now256}, node{"digestSRI": nodes{"bad", old256, "zzz"}}), want: vc.ErrRelatedResourceMismatch, text: mismatch},
		"digest, two in the list of another":             {doc: resource(node{"digestSRI": now384}, node{"digestSRI": nodes{now256, old256}}), want: vc.ErrRelatedResourceMismatch, late: true},
		"digest, another algorithm of older bytes":       {doc: resource(node{"digestSRI": now256}, node{"digestSRI": old384}), want: vc.ErrRelatedResourceMismatch, late: true},

		"list, the subject named again":  {doc: subject("revocation", nil)},
		"list, other bits":               {doc: subject("revocation", node{"encodedList": bitstring(t, 5)}), want: vc.ErrNotCompactedForm, text: "encodedList is not the one"},
		"list, another purpose":          {doc: subject("revocation", node{"statusPurpose": "suspension"}), want: vc.ErrNotCompactedForm, text: "statusPurpose is not the one"},
		"list, revocation added":         {doc: subject("suspension", node{"statusPurpose": "revocation"}), want: vc.ErrNotCompactedForm, text: "statusPurpose is not the one"},
		"list, a purpose no one can use": {doc: subject("revocation", node{"statusPurpose": "other"})},
	} {
		t.Run(name, func(t *testing.T) {
			var m node
			if c.want != nil && !c.late {
				m = f.signedAsIs(t, c.doc, "assertionMethod", c.want, c.text)
			} else {
				m = f.credential(t, c.doc)
			}
			options := []vc.CredentialOpt{vc.WithCheckRevocation(), vc.WithKnownContexts(c.doc["@context"])}
			if c.doc["credentialSchema"] != nil {
				options = append(options, vc.WithSchemaValidation(), vc.WithSchemaLoader(func(string) ([]byte, error) { return schema, nil }))
			}
			if c.doc["credentialSubject"].(node)["encodedList"] != nil { // Verify reads a list when a credential names it
				defer func(own []byte) { f.pages[signedListURL] = own }(f.pages[signedListURL])
				f.pages[signedListURL] = encoded(t, m)
				m = f.credential(t, credentialOf(nodes{signedV2}, node{"credentialStatus": entryOf("urn:uuid:other", c.doc["credentialSubject"].(node)["statusPurpose"].(string), signedListURL, "7")}))
			}
			if err := f.verifyCredential(t, m, options...); c.want == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, cmp.Or(c.verify, c.want))
			}
		})
	}
}

// Documents a verifier accepted before it read the signed statements too.
func TestVerify_SignedValuesOfHonestDocuments(t *testing.T) {
	checks := []vc.CredentialOpt{vc.WithCheckExpiration(), vc.WithCheckRevocation()}
	entry := entryOf(signedListURL+"#5", "revocation", signedListURL, "5")
	withStatus := node{"issuanceDate": signedPast, "validFrom": nil, "credentialStatus": entry}
	for name, contexts := range map[string]nodes{
		"1.1 with status/v1":       {signedV1, signedStatus},
		"1.1, status under @vocab": {signedV1, signedStatus, node{"@vocab": "https://vocab.example/#"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSignedFixture(t)
			f.serve(t, signedListURL, "revocation", 6)
			doc := credentialOf(contexts, withStatus)
			delete(doc, "validFrom")
			m := f.credential(t, doc)
			known := vc.WithKnownContexts(m["@context"])
			assert.NoError(t, f.verifyCredential(t, m, append(checks, known)...))
			f.serve(t, signedListURL, "revocation", 5)
			assert.ErrorContains(t, f.verifyCredential(t, m, append(checks, known)...), "is set")
		})
	}

	const term = "https://term.example/#"
	date := node{"@id": term + "until"}
	for name, contexts := range map[string]nodes{
		"type-scoped term":      {signedV2, node{"Dated": node{"@id": term + "Dated", "@context": node{"validUntil": date}}}},
		"@vocab null":           {signedV2, node{"@vocab": nil, "validUntil": date, "Dated": term + "Dated"}},
		"two approved contexts": {signedV2, node{"validUntil": date}, node{"Dated": term + "Dated"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSignedFixture(t)
			known := vp.WithKnownContexts(contexts)
			for until, expired := range map[string]bool{"2999-01-01T00:00:00Z": false, signedPast: true} {
				m := f.presentation(t, presentationOf(contexts, node{"type": nodes{"VerifiablePresentation", "Dated"}, "validUntil": until}))
				err := f.verifyPresentation(t, m, known, vp.WithCheckExpiration())
				if expired {
					assert.ErrorContains(t, err, "expired")
				} else {
					assert.NoError(t, err)
				}
			}
		})
	}
}

// nodesOf returns every JSON object in v, v included, but those of the proof.
func nodesOf(v interface{}) []node {
	var found []node
	switch v := v.(type) {
	case node:
		found = append(found, v)
		for _, k := range slices.Sorted(maps.Keys(v)) {
			if k != "proof" && k != "@context" {
				found = append(found, nodesOf(v[k])...)
			}
		}
	case nodes:
		for _, e := range v {
			found = append(found, nodesOf(e)...)
		}
	}
	return found
}

// restate writes m another way, as script says. Most ways change the statements,
// and then the proof does not hold.
func restate(m node, script []byte) {
	next := func(n int) int {
		if len(script) == 0 || n == 0 {
			return 0
		}
		b := int(script[0])
		script = script[1:]
		return b % n
	}
	vocabularies := []string{"https://www.w3.org/2018/credentials#", "https://www.w3.org/ns/credentials/status#",
		"https://www.w3.org/ns/credentials/examples#", "https://www.w3.org/ns/credentials/undefined-term#", "https://w3id.org/security#"}
	for len(script) > 0 {
		all := nodesOf(m)
		from := all[next(len(all))]
		names := slices.Sorted(maps.Keys(from))
		if len(names) == 0 {
			continue
		}
		name := names[next(len(names))]
		if name == "proof" || name == "@context" || name == "id" {
			contexts := m["@context"].(nodes)
			if i := next(len(contexts)); i > 0 {
				m["@context"] = slices.Delete(slices.Clone(contexts), i, i+1)
			}
			continue
		}
		var same []node // the other mentions of from
		for _, n := range all {
			if n["id"] != nil && n["id"] == from["id"] {
				same = append(same, n)
			}
		}
		switch next(3) {
		case 0:
			value := from[name]
			delete(from, name)
			from[vocabularies[next(len(vocabularies))]+name] = value
		case 1:
			if len(same) > 0 {
				value := from[name]
				delete(from, name)
				same[next(len(same))][name] = value
			}
		case 2:
			if len(same) > 0 {
				to := same[next(len(same))]
				if to[name] != nil {
					from[name], to[name] = to[name], from[name]
				}
			}
		}
	}
}

// However a document is written, a check that refuses it as signed refuses it.
func FuzzVerify_AnotherWritingIsNotAccepted(f *testing.F) {
	const id = "urn:uuid:status"
	fixture := newSignedFixture(f)
	fixture.serve(f, signedListURL, "revocation", 5)
	about := func(m node) node { return node{"id": "urn:uuid:e", "type": "Evidence", "about": m} }
	both := nodes{signedV2, signedExamples}
	credentials := []node{
		credentialOf(both, node{"validUntil": signedPast, "evidence": about(node{"id": "urn:uuid:c1"})}),
		credentialOf(both, node{"expirationDate": signedPast, "evidence": about(node{"id": "urn:uuid:c1"})}),
		credentialOf(both, node{"credentialStatus": entryOf(id, "revocation", signedListURL, "5"),
			"evidence": about(node{"id": id, "type": "BitstringStatusListEntry", "statusListIndex": "6"})}),
		credentialOf(both, node{"relatedResource": node{"id": signedExamples, "digestSRI": wrongDigest, "digestMultibase": examplesDigest},
			"evidence": about(node{"id": signedExamples})}),
	}
	presentations := []node{
		presentationOf(both, node{"validUntil": signedPast, "holder": node{"id": signedDID, "about": node{"id": "urn:uuid:p1"}}}),
		presentationOf(nodes{signedV2, signedUndefined}, node{"expirationDate": signedPast}),
	}
	for i := range credentials {
		credentials[i] = fixture.credential(f, credentials[i])
	}
	for i := range presentations {
		presentations[i] = fixture.presentation(f, presentations[i])
	}
	verify := func(t testing.TB, which int, m node) error {
		if which < len(credentials) {
			return fixture.verifyCredential(t, m, vc.WithCheckExpiration(), vc.WithCheckRevocation())
		}
		return fixture.verifyPresentation(t, m, vp.WithCheckExpiration())
	}
	documents := slices.Concat(credentials, presentations)
	for i, m := range documents {
		require.Error(f, verify(f, i, m))
	}
	// Each of these writes a document so that the JSON alone says it is good.
	f.Add(byte(2), []byte{4, 10, 5})
	f.Add(byte(3), []byte{9, 7, 7})
	f.Add(byte(5), []byte("0100001"))
	f.Fuzz(func(t *testing.T, which byte, script []byte) {
		i := int(which) % len(documents)
		m := decoded(t, encoded(t, documents[i]))
		restate(m, script[:min(len(script), 40)])
		if verify(t, i, m) == nil {
			t.Errorf("accepted, and refused as signed: %s", encoded(t, m))
		}
	})
}
