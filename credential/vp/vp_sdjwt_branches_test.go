package vp_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// RFC 9901 §4: an SD-JWT without a KB-JWT ends in "~". A token typed
// vp+sd-jwt without one is refused rather than read as a vp+jwt.
func TestVPSDJWT_MissingFinalTildeRefused(t *testing.T) {
	token := buildVPSDJWTToken(t,
		map[string]interface{}{"typ": "vp+sd-jwt", "alg": "ES256", "kid": "did:example:holder#key-1"},
		map[string]interface{}{
			"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
			"type":     []interface{}{"VerifiablePresentation"},
			"holder":   "did:example:holder",
			"_sd_alg":  "sha-256",
		}, nil)
	_, err := vp.ParseJOSEPresentation(strings.TrimSuffix(token, "~"))
	if err == nil || !strings.Contains(err.Error(), `ends in "~"`) {
		t.Fatalf("err = %v, want a vp+sd-jwt without its final ~ refused", err)
	}
}

// signVPSDJWT signs payload as a vp+sd-jwt by hand and appends disclosures,
// so a test can present a token NewJOSEPresentation would never build.
func signVPSDJWT(t *testing.T, prov signer.SignerProvider, kid string, payload map[string]interface{}, disclosures []string) string {
	t.Helper()
	header, _ := json.Marshal(map[string]interface{}{"typ": "vp+sd-jwt", "alg": "ES256", "kid": kid})
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(body)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := prov.Sign(digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	// ES256 is r||s, 64 bytes; a provider may append a recovery byte.
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig[:64]) + "~" + strings.Join(append(disclosures, ""), "~")
}

// RFC 9901 §7.1 step 6 checks validity on the payload after the disclosures
// are put back: a disclosed exp is checked like a signed one. A withheld one
// cannot be told from a presentation that never had exp, so while a root
// digest is undisclosed the presentation is refused (RFC 9901 §9.7).
func TestVPSDJWT_DisclosedExpChecked(t *testing.T) {
	const did = "did:example:vp-sd-exp"
	resolver, prov := vpRulesHolder(t, did)
	signed := func(exp int64) (withDisc, withheld string) {
		disc := encodeDisclosure(t, []interface{}{"salt-exp", "exp", exp})
		payload := map[string]interface{}{
			"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
			"type":     []interface{}{"VerifiablePresentation"},
			"holder":   did,
			"aud":      testVerifierAudience,
			"_sd_alg":  "sha-256",
			"_sd":      []interface{}{digestSHA256(t, disc)},
		}
		return signVPSDJWT(t, prov, did+"#key-1", payload, []string{disc}),
			signVPSDJWT(t, prov, did+"#key-1", payload, nil)
	}

	expired, expiredWithheld := signed(time.Now().Add(-time.Hour).Unix())
	if _, err := vp.ParseJOSEPresentation(expired, vp.WithResolver(resolver), vp.WithVerifyProof(), vp.WithExpectedDomain(testVerifierAudience)); err == nil || !strings.Contains(err.Error(), "exp") {
		t.Fatalf("disclosed past exp: err = %v, want the presentation refused as expired", err)
	}
	if _, err := vp.ParseJOSEPresentation(expiredWithheld, vp.WithResolver(resolver), vp.WithVerifyProof(), vp.WithExpectedDomain(testVerifierAudience)); err == nil || !strings.Contains(err.Error(), "lacks exp, nbf while 1 top-level claim(s) are concealed") {
		t.Fatalf("withheld exp: err = %v, want it refused as possibly withheld", err)
	}
	// WithCheckExpiration reads both validity pairs, so they cannot be
	// withheld either, even on a parse that checks no proof.
	if _, err := vp.ParseJOSEPresentation(expiredWithheld, vp.WithCheckExpiration()); err == nil || !strings.Contains(err.Error(), "lacks validFrom, validUntil, issuanceDate, expirationDate while") {
		t.Fatalf("withheld validity pairs: err = %v, want them refused as possibly withheld", err)
	}
	valid, _ := signed(time.Now().Add(time.Hour).Unix())
	parsed, err := vp.ParseJOSEPresentation(valid, vp.WithResolver(resolver), vp.WithVerifyProof(), vp.WithExpectedDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("disclosed future exp: err = %v, want it accepted", err)
	}
	contents, err := parsed.GetContents()
	if err != nil || !strings.Contains(string(contents), `"exp"`) {
		t.Fatalf("GetContents = %s, %v; want the disclosed exp in the presentation", contents, err)
	}

	// Disclosed exp and nbf count as present although a root decoy stays
	// undisclosed: the refusal reads the payload with disclosures put back.
	expDisc := encodeDisclosure(t, []interface{}{"salt-exp", "exp", time.Now().Add(time.Hour).Unix()})
	nbfDisc := encodeDisclosure(t, []interface{}{"salt-nbf", "nbf", time.Now().Add(-time.Hour).Unix()})
	decoy := digestSHA256(t, encodeDisclosure(t, []interface{}{"salt-decoy", "decoy", "x"}))
	withDecoy := signVPSDJWT(t, prov, did+"#key-1", map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		"type":     []interface{}{"VerifiablePresentation"},
		"holder":   did,
		"aud":      testVerifierAudience,
		"_sd_alg":  "sha-256",
		"_sd":      []interface{}{digestSHA256(t, expDisc), digestSHA256(t, nbfDisc), decoy},
	}, []string{expDisc, nbfDisc})
	if _, err := vp.ParseJOSEPresentation(withDecoy, vp.WithResolver(resolver), vp.WithVerifyProof(), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("disclosed exp and nbf beside a root decoy: err = %v, want it accepted", err)
	}
}

// A disclosed aud is checked like a signed one. A withheld one would make a
// presentation bound to another verifier look unbound, which a verifier that
// names nobody accepts, so while a root digest is undisclosed the presentation
// is refused (RFC 9901 §9.7). exp and nbf are signed, so only aud is missing.
func TestVPSDJWT_DisclosedAudChecked(t *testing.T) {
	const did = "did:example:vp-sd-aud"
	resolver, prov := vpRulesHolder(t, did)
	signed := func(aud string) (withDisc, withheld string) {
		disc := encodeDisclosure(t, []interface{}{"salt-aud", "aud", aud})
		payload := map[string]interface{}{
			"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
			"type":     []interface{}{"VerifiablePresentation"},
			"holder":   did,
			"exp":      time.Now().Add(time.Hour).Unix(),
			"nbf":      time.Now().Add(-time.Hour).Unix(),
			"_sd_alg":  "sha-256",
			"_sd":      []interface{}{digestSHA256(t, disc)},
		}
		return signVPSDJWT(t, prov, did+"#key-1", payload, []string{disc}),
			signVPSDJWT(t, prov, did+"#key-1", payload, nil)
	}

	forOther, forOtherWithheld := signed("https://other.example")
	if _, err := vp.ParseJOSEPresentation(forOtherWithheld, vp.WithResolver(resolver), vp.WithVerifyProof()); err == nil || !strings.Contains(err.Error(), "lacks aud while 1 top-level claim(s) are concealed") {
		t.Fatalf("withheld aud: err = %v, want it refused as possibly withheld", err)
	}
	if _, err := vp.ParseJOSEPresentation(forOther, vp.WithResolver(resolver), vp.WithVerifyProof()); !errors.Is(err, vp.ErrAudienceUnbound) {
		t.Fatalf("disclosed aud, verifier names nobody: err = %v, want %v", err, vp.ErrAudienceUnbound)
	}
	if _, err := vp.ParseJOSEPresentation(forOther, vp.WithResolver(resolver), vp.WithVerifyProof(), vp.WithExpectedDomain(testVerifierAudience)); !errors.Is(err, vp.ErrDomainMismatch) {
		t.Fatalf("disclosed aud for another verifier: err = %v, want %v", err, vp.ErrDomainMismatch)
	}
	// A verifier that names itself refuses a missing aud anyway, so a
	// withheld one is refused as missing.
	if _, err := vp.ParseJOSEPresentation(forOtherWithheld, vp.WithResolver(resolver), vp.WithVerifyProof(), vp.WithExpectedDomain(testVerifierAudience)); !errors.Is(err, vp.ErrDomainMismatch) {
		t.Fatalf("withheld aud, verifier names itself: err = %v, want %v", err, vp.ErrDomainMismatch)
	}
	forUs, _ := signed(testVerifierAudience)
	if _, err := vp.ParseJOSEPresentation(forUs, vp.WithResolver(resolver), vp.WithVerifyProof(), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("disclosed aud naming the verifier: err = %v, want it accepted", err)
	}
}

// A withheld verifiableCredential would make a presentation look like one that
// carries no credential, so the check of the carried credentials would pass
// having checked none. While a root digest is undisclosed the presentation is
// refused (RFC 9901 §9.7), unless the caller turns that check off. Every other
// claim a check reads is signed, so only verifiableCredential is missing.
func TestVPSDJWT_WithheldCredentialsRefused(t *testing.T) {
	issuer := newAudKey(t, "did:example:vp-sd-issuer")
	holder := newAudKey(t, "did:example:vp-sd-credentials")
	did, prov := holder.did, holder.prov
	credential, err := audVCJWT(t, issuer, nil).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	disc := encodeDisclosure(t, []interface{}{"salt-vc", "verifiableCredential", []interface{}{
		map[string]interface{}{
			"@context": "https://www.w3.org/ns/credentials/v2",
			"type":     "EnvelopedVerifiableCredential",
			"id":       "data:application/vc+jwt," + credential.(string),
		},
	}})
	payload := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		"type":     []interface{}{"VerifiablePresentation"},
		"holder":   did,
		"aud":      testVerifierAudience,
		"exp":      time.Now().Add(time.Hour).Unix(),
		"nbf":      time.Now().Add(-time.Hour).Unix(),
	}
	noneCarried := signVPSDJWT(t, prov, did+"#key-1", payload, nil)
	payload["_sd_alg"] = "sha-256"
	payload["_sd"] = []interface{}{digestSHA256(t, disc)}
	withheld := signVPSDJWT(t, prov, did+"#key-1", payload, nil)
	disclosed := signVPSDJWT(t, prov, did+"#key-1", payload, []string{disc})

	const refusal = "lacks verifiableCredential while 1 top-level claim(s) are concealed"
	base := []vp.PresentationOpt{vp.WithResolver(vmpkg.NewStaticResolver(issuer.doc, holder.doc)), vp.WithExpectedDomain(testVerifierAudience)}
	for name, tc := range map[string]struct {
		token string
		opts  []vp.PresentationOpt
		want  string
	}{
		"withheld":                      {withheld, nil, refusal},
		"withheld, credentials skipped": {withheld, []vp.PresentationOpt{vp.WithSkipVCValidation()}, ""},
		"disclosed":                     {disclosed, nil, ""},
		"none carried, none concealed":  {noneCarried, nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			parsed, err := vp.ParseJOSEPresentation(tc.token)
			if err != nil {
				t.Fatalf("parse without checks: %v", err)
			}
			err = parsed.Verify(append(base[:len(base):len(base)], tc.opts...)...)
			if tc.want == "" && err != nil {
				t.Fatalf("Verify: err = %v, want it accepted", err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("Verify: err = %v, want %q", err, tc.want)
			}
		})
	}

	// A parse checks the carried credentials only when asked.
	if _, err := vp.ParseJOSEPresentation(withheld, append(base, vp.WithVerifyProof())...); err != nil {
		t.Fatalf("parse that checks no credential: err = %v, want it accepted", err)
	}
	if _, err := vp.ParseJOSEPresentation(withheld, vp.WithVCValidation()); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Fatalf("parse that checks the credentials: err = %v, want %q", err, refusal)
	}
}

// A disclosed nonce answers the challenge like a signed one; withheld, an
// expected challenge finds no nonce and the presentation is refused. exp and
// nbf are signed, so the withheld-claim refusal does not answer first.
func TestVPSDJWT_DisclosedNonceChecked(t *testing.T) {
	const did = "did:example:vp-sd-nonce"
	resolver, prov := vpRulesHolder(t, did)
	disc := encodeDisclosure(t, []interface{}{"salt-nonce", "nonce", "challenge-1"})
	payload := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		"type":     []interface{}{"VerifiablePresentation"},
		"holder":   did,
		"aud":      testVerifierAudience,
		"exp":      time.Now().Add(time.Hour).Unix(),
		"nbf":      time.Now().Add(-time.Hour).Unix(),
		"_sd_alg":  "sha-256",
		"_sd":      []interface{}{digestSHA256(t, disc)},
	}
	disclosed := signVPSDJWT(t, prov, did+"#key-1", payload, []string{disc})
	if _, err := vp.ParseJOSEPresentation(disclosed, vp.WithResolver(resolver), vp.WithExpectedChallenge("challenge-1"), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("disclosed nonce: err = %v, want it accepted", err)
	}
	withheld := signVPSDJWT(t, prov, did+"#key-1", payload, nil)
	if _, err := vp.ParseJOSEPresentation(withheld, vp.WithResolver(resolver), vp.WithExpectedChallenge("challenge-1"), vp.WithExpectedDomain(testVerifierAudience)); err == nil || !strings.Contains(err.Error(), "does not match expected challenge") {
		t.Fatalf("withheld nonce: err = %v, want the challenge check to fail", err)
	}
}

// The proof check reads type, holder and iss, and the KB-JWT check reads cnf,
// from the signed payload. A disclosure supplying one would hand a consumer a
// value no check saw, so it is refused.
func TestVPSDJWT_SignedReadClaimsRefusedAsDisclosures(t *testing.T) {
	for name, value := range map[string]interface{}{
		"type":   []interface{}{"VerifiablePresentation"},
		"holder": "did:example:victim",
		"iss":    "did:example:victim",
		"cnf":    map[string]interface{}{"jwk": map[string]interface{}{"kty": "EC"}},
	} {
		t.Run(name, func(t *testing.T) {
			disc := encodeDisclosure(t, []interface{}{"salt-" + name, name, value})
			payload := map[string]interface{}{
				"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
				"type":     []interface{}{"VerifiablePresentation"},
				"holder":   "did:example:holder",
				"_sd_alg":  "sha-256",
				"_sd":      []interface{}{digestSHA256(t, disc)},
			}
			delete(payload, name)
			token := buildVPSDJWTToken(t,
				map[string]interface{}{"typ": "vp+sd-jwt", "alg": "ES256", "kid": "did:example:holder#key-1"},
				payload, []string{disc})
			_, err := vp.ParseJOSEPresentation(token)
			if err == nil || !strings.Contains(err.Error(), `"`+name+`" was selectively disclosed`) {
				t.Fatalf("err = %v, want %s refused as a disclosure", err, name)
			}
		})
	}
}

// The disclosures are fixed when the presentation is built. An SD option
// passed when signing is refused rather than ignored.
func TestVPSDJWT_SDOptionsRefusedAtSigning(t *testing.T) {
	const did = "did:example:vp-sd-signing"
	resolver, prov := vpRulesHolder(t, did)
	pres, err := vp.NewJOSEPresentation(vp.PresentationContents{
		Context:      []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		Types:        []string{"VerifiablePresentation"},
		Holder:       did,
		CustomFields: map[string]interface{}{"note": map[string]interface{}{"text": "hello"}},
	},
		vp.WithSDSelectivePaths([]string{"note.text"}),
		vp.WithVerificationMethodKey("key-1"),
		vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience),
	)
	if err != nil {
		t.Fatalf("NewJOSEPresentation: %v", err)
	}
	err = pres.AddProofByProvider(prov, vp.WithResolver(resolver), vp.WithSDSelectivePaths([]string{"note.text"}))
	if !errors.Is(err, vp.ErrOptionNotApplicable) || !strings.Contains(err.Error(), "WithSDSelectivePaths or WithSDHashAlgorithm cannot be used when signing") {
		t.Fatalf("err = %v, want WithSDSelectivePaths refused at signing", err)
	}
}

// A parsed SD-JWT+KB serializes back to the same bytes, KB-JWT included, so
// passing it on does not strip the key binding.
func TestVPSDJWT_SerializeKeepsKBJWT(t *testing.T) {
	token, resolver := vpKBJWTFixture(t, "verifier-1", "nonce-1")
	parsed, err := vp.ParseJOSEPresentation(token, vp.WithResolver(resolver))
	if err != nil {
		t.Fatalf("ParseJOSEPresentation: %v", err)
	}
	s, err := parsed.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	if s.(string) != token {
		t.Fatalf("Serialize changed the token:\n got %q\nwant %q", s, token)
	}
}

// WithSDHashAlgorithm names the hash of the digests; with no path to digest
// it is refused, whatever the algorithm, instead of being dropped unchecked.
func TestVPSDJWT_SDHashAlgorithmWithoutPathsRefused(t *testing.T) {
	const did = "did:example:vp-sd-alg-alone"
	resolver, _ := vpRulesHolder(t, did)
	for _, alg := range []string{"sha-512", "md5"} {
		_, err := vp.NewJOSEPresentation(vp.PresentationContents{
			Context: []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
			Types:   []string{"VerifiablePresentation"},
			Holder:  did,
		},
			vp.WithSDHashAlgorithm(alg),
			vp.WithVerificationMethodKey("key-1"),
			vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience),
		)
		if !errors.Is(err, vp.ErrOptionNotApplicable) || !strings.Contains(err.Error(), "WithSDHashAlgorithm cannot be used when building") {
			t.Fatalf("%s: err = %v, want WithSDHashAlgorithm without paths refused", alg, err)
		}
	}
}

// iat is the signing time a key revocation is compared against, and the
// proof check reads it from the signed payload, so the builder keeps it there.
func TestVPSDJWT_IATNotDisclosableAtBuild(t *testing.T) {
	const did = "did:example:vp-sd-iat"
	resolver, _ := vpRulesHolder(t, did)
	_, err := vp.NewJOSEPresentation(vp.PresentationContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		Types:   []string{"VerifiablePresentation"},
		Holder:  did,
	},
		vp.WithSDSelectivePaths([]string{"iat"}),
		vp.WithVerificationMethodKey("key-1"),
		vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience),
	)
	if err == nil || !strings.Contains(err.Error(), `"iat" was selectively disclosed`) {
		t.Fatalf("err = %v, want iat refused as a disclosable path", err)
	}
}

// The builder refuses concealing part of a claim it keeps signed, not only
// the whole claim: an element of @context stays in the signed payload.
func TestVPSDJWT_ConcealedPartOfSecuredClaimRefusedAtBuild(t *testing.T) {
	const did = "did:example:vp-sd-part"
	resolver, _ := vpRulesHolder(t, did)
	_, err := vp.NewJOSEPresentation(vp.PresentationContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/examples/v2"},
		Types:   []string{"VerifiablePresentation"},
		Holder:  did,
	},
		vp.WithSDSelectivePaths([]string{"@context[1]"}),
		vp.WithVerificationMethodKey("key-1"),
		vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience),
	)
	if err == nil || !strings.Contains(err.Error(), `selective disclosure is not permitted inside "@context"`) {
		t.Fatalf("err = %v, want concealing part of @context refused", err)
	}
}
