package vp_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

const (
	challengedHolder = "did:example:challenged-holder"
	challengedDomain = "https://verifier.example"
)

// challengedProofs returns, by proof form, a presentation whose proof states
// challenge "n-1" and domain challengedDomain. The two old forms do not sign
// them. key-1 is P-256 and key-2 secp256k1.
func challengedProofs(t *testing.T) (map[string]jsonmap.JSONMap, vmpkg.ResolverProvider) {
	t.Helper()
	resolver, p256 := joseVPFixture(t, challengedHolder)
	doc, err := resolver.ResolveDocument(t.Context(), challengedHolder)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	k1 := mustDefaultSigner(t, hex.EncodeToString(ethcrypto.FromECDSA(priv)))
	resolver = vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(challengedHolder, doc.VerificationMethod[0],
		vmpkg.NewSecp256k1VM(challengedHolder, "key-2", hex.EncodeToString(ethcrypto.CompressPubkey(&priv.PublicKey)))))

	stated := []jsonmap.ProofOpt{jsonmap.WithChallenge("n-1"), jsonmap.WithDomain(challengedDomain)}
	const key1, key2 = challengedHolder + "#key-1", challengedHolder + "#key-2"
	oldProof := func(m jsonmap.JSONMap, prov signer.SignerProvider, key string, proof map[string]interface{}, input func(digest []byte) []byte, field string, encode func(sig []byte) string) error {
		digest, err := m.LegacyHexCanonicalize()
		if err != nil {
			return err
		}
		sig, err := prov.Sign(input(digest))
		if err != nil {
			return err
		}
		proof["created"], proof["proofPurpose"], proof["verificationMethod"] = "2026-01-01T00:00:00Z", "authentication", key
		proof["challenge"], proof["domain"], proof[field] = "n-1", challengedDomain, encode(sig)
		m["proof"] = proof
		return nil
	}

	signed := map[string]jsonmap.JSONMap{}
	for name, sign := range map[string]func(m jsonmap.JSONMap) error{
		"ecdsa-rdfc-2019": func(m jsonmap.JSONMap) error { return m.AddECDSAProof(p256, key1, "authentication", stated...) },
		"EcdsaSecp256k1Signature2019": func(m jsonmap.JSONMap) error {
			return m.AddEcdsaSecp256k1Proof(k1, key2, "authentication", stated...)
		},
		"JsonWebSignature2020": func(m jsonmap.JSONMap) error { return m.AddJWSProof(p256, key1, "authentication", stated...) },
		// SDK v1.10.0 and earlier.
		"hex": func(m jsonmap.JSONMap) error {
			return oldProof(m, k1, key2, map[string]interface{}{"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019"},
				func(digest []byte) []byte { return digest }, "proofValue", hex.EncodeToString)
		},
		// SDK v1.8.0 to v1.15.1.
		"old JsonWebSignature2020": func(m jsonmap.JSONMap) error {
			header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","b64":false,"crit":["b64"]}`))
			return oldProof(m, p256, key1, map[string]interface{}{"type": "JsonWebSignature2020"},
				func(digest []byte) []byte {
					d := sha256.Sum256(append([]byte(header+"."), digest...))
					return d[:]
				}, "jws", func(sig []byte) string { return header + ".." + base64.RawURLEncoding.EncodeToString(sig) })
		},
	} {
		var m jsonmap.JSONMap
		if err := json.Unmarshal(vpDoc(challengedHolder), &m); err != nil {
			t.Fatal(err)
		}
		m["id"] = "urn:uuid:5a4e8f8e-1111-4c1d-9e1e-000000000005"
		if err := sign(m); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		signed[name] = m
	}
	return signed, resolver
}

// VC Data Integrity 1.0 §4.4 has the verifier compare challenge and domain. A
// proof that does not sign them carries whatever its last holder wrote, so with
// an expectation it is refused before the comparison, unless the verifier passed
// WithAcceptUnsignedChallenge.
func TestVerify_ChallengeTheProofDoesNotSign(t *testing.T) {
	signed, resolver := challengedProofs(t)
	legacy, waived := vp.WithLegacyDocuments(), vp.WithAcceptUnsignedChallenge()
	errOldProof := errors.New("the proof does not verify") // any refusal but the sentinels below
	sentinels := []error{vp.ErrChallengeUnsigned, vp.ErrChallengeMismatch, vp.ErrDomainMismatch}

	type set map[string]error // by option set
	unsignedOld := set{"none": errOldProof, "waived": errOldProof, "legacy": vp.ErrChallengeUnsigned, "both": nil}
	unsignedHex := set{"none": vp.ErrChallengeUnsigned, "waived": nil, "legacy": vp.ErrChallengeUnsigned, "both": nil}
	optionSets := map[string][]vp.PresentationOpt{"none": nil, "waived": {waived}, "legacy": {legacy}, "both": {legacy, waived}}
	expectations := map[string][]vp.PresentationOpt{
		"challenge":        {vp.WithExpectedChallenge("n-1")},
		"domain":           {vp.WithExpectedDomain(challengedDomain)},
		"both":             {vp.WithExpectedChallenge("n-1"), vp.WithExpectedDomain(challengedDomain)},
		"require audience": {vp.WithExpectedDomain(challengedDomain), vp.WithRequireAudience()},
	}

	for form, tc := range map[string]struct {
		proofs []string // of the proof set, the first giving the document
		pin    string
		want   set // with a matching expectation; without one, the same but for ErrChallengeUnsigned
	}{
		"ecdsa-rdfc-2019":             {proofs: []string{"ecdsa-rdfc-2019"}, want: set{}},
		"EcdsaSecp256k1Signature2019": {proofs: []string{"EcdsaSecp256k1Signature2019"}, want: set{}},
		"JsonWebSignature2020":        {proofs: []string{"JsonWebSignature2020"}, want: set{}},
		"hex":                         {proofs: []string{"hex"}, want: unsignedHex},
		"old JsonWebSignature2020":    {proofs: []string{"old JsonWebSignature2020"}, want: unsignedOld},

		"a signed and a hex proof":              {proofs: []string{"ecdsa-rdfc-2019", "hex"}, want: unsignedHex},
		"a hex and a signed proof":              {proofs: []string{"hex", "ecdsa-rdfc-2019"}, want: unsignedHex},
		"of the two, the signed one checked":    {proofs: []string{"hex", "ecdsa-rdfc-2019"}, pin: "#key-1", want: set{}},
		"of the two, the hex one checked":       {proofs: []string{"hex", "ecdsa-rdfc-2019"}, pin: "#key-2", want: unsignedHex},
		"an old JsonWebSignature2020 and a hex": {proofs: []string{"old JsonWebSignature2020", "hex"}, want: unsignedOld},
	} {
		doc := jsonmap.JSONMap{}
		for k, v := range signed[tc.proofs[0]] {
			doc[k] = v
		}
		if len(tc.proofs) > 1 {
			list := []interface{}{}
			for _, name := range tc.proofs {
				list = append(list, signed[name]["proof"])
			}
			doc["proof"] = list
		}
		raw, err := doc.ToJSON()
		if err != nil {
			t.Fatal(err)
		}

		for optionSet, options := range optionSets {
			verify := func(more ...vp.PresentationOpt) error {
				opts := append([]vp.PresentationOpt{vp.WithResolver(resolver)}, append(options, more...)...)
				if tc.pin != "" {
					opts = append(opts, vp.WithProofVerificationMethod(challengedHolder+tc.pin))
				}
				pres, err := vp.ParsePresentation(raw)
				if err != nil {
					t.Fatal(err)
				}
				errVerify := pres.Verify(opts...)
				if _, errParse := vp.ParsePresentation(raw, append(opts, vp.WithVerifyProof())...); (errParse == nil) != (errVerify == nil) {
					t.Errorf("%s, options %s: Parse gives %v, Verify %v", form, optionSet, errParse, errVerify)
				}
				return errVerify
			}
			check := func(what string, err, want error) {
				t.Helper()
				ok := (err == nil) == (want == nil)
				for _, sentinel := range sentinels {
					ok = ok && errors.Is(err, sentinel) == (want == sentinel)
				}
				if !ok {
					t.Errorf("%s, options %s, %s: err = %v, want %v", form, optionSet, what, err, want)
				}
			}

			want := tc.want[optionSet]
			for name, expectation := range expectations {
				check("expects "+name, verify(expectation...), want)
			}
			mismatch := vp.ErrChallengeMismatch
			if want != nil {
				mismatch = want
			}
			check("expects another challenge", verify(vp.WithExpectedChallenge("n-2")), mismatch)
			mismatch = vp.ErrDomainMismatch
			if want != nil {
				mismatch = want
			}
			check("expects another domain", verify(vp.WithExpectedDomain("https://other.example")), mismatch)

			if want == vp.ErrChallengeUnsigned {
				want = nil
			}
			check("no expectation", verify(), want)
		}
	}
}

// Accepting a revoked key and accepting an unsigned challenge are two decisions:
// neither option makes the other.
func TestVerify_UnsignedChallengeOfARevokedKey(t *testing.T) {
	signed, resolver := challengedProofs(t)
	doc, err := resolver.ResolveDocument(t.Context(), challengedHolder)
	if err != nil {
		t.Fatal(err)
	}
	revoked := time.Now().Add(-time.Hour)
	for i := range doc.VerificationMethod {
		doc.VerificationMethod[i].Revoked, doc.VerificationMethod[i].RevocationReason = &revoked, "superseded"
	}
	hexProof := signed["hex"]
	raw, err := hexProof.ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	key, challenge := vp.WithAcceptRevokedKeys("superseded"), vp.WithAcceptUnsignedChallenge()
	for name, tc := range map[string]struct {
		opts []vp.PresentationOpt
		want error
	}{
		"the challenge alone": {[]vp.PresentationOpt{challenge}, vmpkg.ErrKeyRevoked},
		"the key alone":       {[]vp.PresentationOpt{key}, vp.ErrChallengeUnsigned},
		"both":                {[]vp.PresentationOpt{key, challenge}, nil},
	} {
		_, err := vp.ParsePresentation(raw, append(tc.opts, vp.WithResolver(vmpkg.NewStaticResolver(doc)), vp.WithExpectedChallenge("n-1"))...)
		if !errors.Is(err, tc.want) {
			t.Errorf("accepts %s: err = %v, want %v", name, err, tc.want)
		}
	}
}

// The old form WithLegacyDocuments reads of an EcdsaSecp256k1Signature2019 or
// multibase proof signs the proof options, unlike the two others: a challenge
// cannot be added to it.
func TestVerify_ChallengeOfTheOldForms(t *testing.T) {
	resolver := legacyOwnProofResolver(t)
	for name, signs := range map[string]bool{
		"hex, undefined term":               false,
		"JsonWebSignature2020 PS256":        false,
		"EcdsaSecp256k1Signature2019 @json": true,
		"ecdsa-rdfc-2019 multibase @json":   true,
	} {
		var m map[string]any
		if err := json.Unmarshal([]byte(legacyOwnProofVPs[name]), &m); err != nil {
			t.Fatal(err)
		}
		verify := func(opts ...vp.PresentationOpt) error {
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			_, err = vp.ParsePresentation(raw, append(opts, vp.WithResolver(resolver), vp.WithKnownContexts(m["@context"]),
				vp.WithLegacyDocuments(), vp.WithExpectedChallenge("n-1"))...)
			return err
		}
		want := vp.ErrChallengeUnsigned
		if signs {
			want = vp.ErrChallengeMismatch
		}
		err := verify()
		if !errors.Is(err, want) {
			t.Errorf("%s: err = %v, want %v", name, err, want)
		}
		if !signs && err != nil && !strings.Contains(err.Error(), "vp.WithAcceptUnsignedChallenge") {
			t.Errorf("%s: err = %v, want it to name the option", name, err)
		}
		if err := verify(vp.WithAcceptUnsignedChallenge()); !errors.Is(err, vp.ErrChallengeMismatch) {
			t.Errorf("%s, not required: err = %v, want ErrChallengeMismatch", name, err)
		}
		m["proof"].(map[string]any)["challenge"] = "n-1"
		if err := verify(vp.WithAcceptUnsignedChallenge()); (err == nil) == signs {
			t.Errorf("%s, not required, the challenge added: err = %v, want it refused: %v", name, err, signs)
		}
	}
}

// Every token signs its nonce and aud, so the waiver changes nothing there: the
// signed values are compared with or without it.
func TestVerify_AcceptUnsignedChallengeOnTokens(t *testing.T) {
	const holder = "did:example:challenged-token"
	resolver, prov := joseVPFixture(t, holder)
	for format, pres := range signedInEveryForm(t, holder, resolver, prov) {
		for name, opts := range map[string][]vp.PresentationOpt{"without": nil, "with": {vp.WithAcceptUnsignedChallenge()}} {
			opts = append(opts, vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience))
			if err := pres.Verify(append(opts, vp.WithExpectedChallenge("nonce-1"))...); err != nil {
				t.Errorf("%s, %s the option: %v", format, name, err)
			}
			if err := pres.Verify(append(opts, vp.WithExpectedChallenge("nonce-2"))...); !errors.Is(err, vp.ErrChallengeMismatch) {
				t.Errorf("%s, %s the option, another challenge: err = %v, want ErrChallengeMismatch", format, name, err)
			}
		}
	}
}
