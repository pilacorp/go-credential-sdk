package vp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

type vpCountingSigner struct{ calls int }

func (s *vpCountingSigner) Sign([]byte) ([]byte, error) {
	s.calls++
	return nil, errors.New("signer reached")
}

func vpHolderFixture(t *testing.T, did string) (vmpkg.ResolverProvider, signer.SignerProvider) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	vm, err := vmpkg.NewP256VM(did, "key-1", &priv.PublicKey)
	if err != nil {
		t.Fatalf("NewP256VM: %v", err)
	}
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("NewP256Provider: %v", err)
	}
	return vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm)), prov
}

func vpContentsWith(did string, custom map[string]interface{}) vp.PresentationContents {
	return vp.PresentationContents{
		Context:      []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		ID:           "urn:uuid:vp-opt-rules",
		Types:        []string{"VerifiablePresentation"},
		Holder:       did,
		CustomFields: custom,
	}
}

// Every row of the option table, at each entry and format it lists: the call
// is refused with ErrOptionNotApplicable and a text naming the option, the
// call and the format, before anything is signed.
func TestPresentationOptionRefusedWhereItCannotApply(t *testing.T) {
	const did = "did:example:vp-opt-rules"
	resolver, prov := vpHolderFixture(t, did)
	signerSpy := &vpCountingSigner{}
	attached := &dto.Proof{Signature: []byte("AAAA")}
	custom := map[string]interface{}{"note": "n"}

	jsonLD := func() *vp.JSONPresentation {
		p, err := vp.NewJSONPresentation(vpContentsWith(did, custom))
		if err != nil {
			t.Fatalf("NewJSONPresentation: %v", err)
		}
		return p
	}
	jwt11 := func() *vp.JWTPresentation {
		p, err := vp.NewJWTPresentation(vp11(vpContentsWith(did, custom)), vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
		if err != nil {
			t.Fatalf("NewJWTPresentation: %v", err)
		}
		return p
	}
	jose := func() *vp.JOSEPresentation {
		p, err := vp.NewJOSEPresentation(vpContentsWith(did, custom), vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
		if err != nil {
			t.Fatalf("NewJOSEPresentation: %v", err)
		}
		return p
	}
	cose := func() *vp.COSEPresentation {
		p, err := vp.NewCOSEPresentation(vpContentsWith(did, custom), vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
		if err != nil {
			t.Fatalf("NewCOSEPresentation: %v", err)
		}
		return p
	}
	signedJWT11, signedJOSE, signedCOSE := jwt11(), jose(), cose()
	if err := signedCOSE.AddProofByProvider(prov); err != nil {
		t.Fatalf("sign vp+cose: %v", err)
	}
	if err := signedJWT11.AddProofByProvider(prov); err != nil {
		t.Fatalf("sign VP 1.1 JWT: %v", err)
	}
	if err := signedJOSE.AddProofByProvider(prov); err != nil {
		t.Fatalf("sign vp+jwt: %v", err)
	}
	newOn := func(f func(vp.PresentationContents, ...vp.PresentationOpt) error, opt vp.PresentationOpt) error {
		return f(vpContentsWith(did, custom), opt, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
	}
	newJSON := func(c vp.PresentationContents, o ...vp.PresentationOpt) error {
		_, err := vp.NewJSONPresentation(c, o...)
		return err
	}
	newJWT := func(c vp.PresentationContents, o ...vp.PresentationOpt) error {
		_, err := vp.NewJWTPresentation(vp11(c), o...)
		return err
	}
	newJOSE := func(c vp.PresentationContents, o ...vp.PresentationOpt) error {
		_, err := vp.NewJOSEPresentation(c, o...)
		return err
	}
	newCOSE := func(c vp.PresentationContents, o ...vp.PresentationOpt) error {
		_, err := vp.NewCOSEPresentation(c, o...)
		return err
	}

	vm := vp.WithVerificationMethodKey("key-1")
	ch := vp.WithChallenge("n-1")
	sd := vp.WithSDSelectivePaths([]string{"note"})
	kb := vp.WithKBJWT("verifier-1", "abc")
	legacy := vp.WithLegacyDocuments()
	known := vp.WithKnownContexts([]interface{}{"https://www.w3.org/ns/credentials/v2"})
	for _, tc := range []struct {
		want string // the refusal's text up to the reason
		err  error
	}{
		{"WithVerificationMethodKey cannot be used when signing a VCDM 1.1 JWT presentation", jwt11().AddProofByProvider(signerSpy, vm)},
		{"WithVerificationMethodKey cannot be used when attaching a signature made outside the SDK to a VCDM 1.1 JWT presentation", jwt11().AddCustomProof(attached, vm)},
		{"WithVerificationMethodKey cannot be used when signing a VC-JOSE-COSE presentation", jose().AddProofByProvider(signerSpy, vm)},
		{"WithVerificationMethodKey cannot be used when attaching a signature made outside the SDK to a VC-JOSE-COSE presentation", jose().AddCustomProof(attached, vm)},
		{"WithChallenge or WithDomain cannot be used when attaching a signature made outside the SDK to a VCDM 1.1 JWT presentation", jwt11().AddCustomProof(attached, ch)},
		{"WithChallenge or WithDomain cannot be used when attaching a signature made outside the SDK to a VC-JOSE-COSE presentation", jose().AddCustomProof(attached, vp.WithDomain("https://rp.example"))},
		{"WithChallenge, WithDomain or WithVerificationMethodKey cannot be used when attaching a signature made outside the SDK to a JSON-LD presentation", jsonLD().AddCustomProof(attached, ch)},
		{"WithChallenge or WithDomain cannot be used when building a JSON-LD presentation", newOn(newJSON, ch)},
		{"WithChallenge or WithDomain cannot be used when parsing or verifying a JSON-LD presentation", jsonLD().Verify(ch)},
		{"WithChallenge or WithDomain cannot be used when parsing or verifying a VCDM 1.1 JWT presentation", signedJWT11.Verify(vp.WithResolver(resolver), vp.WithDomain("https://rp.example"))},
		{"WithChallenge or WithDomain cannot be used when parsing or verifying a VC-JOSE-COSE presentation", signedJOSE.Verify(vp.WithResolver(resolver), ch)},
		{"WithSDSelectivePaths or WithSDHashAlgorithm cannot be used when building a JSON-LD presentation", newOn(newJSON, sd)},
		{"WithSDSelectivePaths or WithSDHashAlgorithm cannot be used when building a VCDM 1.1 JWT presentation", newOn(newJWT, vp.WithSDHashAlgorithm("sha-256"))},
		{"WithSDSelectivePaths or WithSDHashAlgorithm cannot be used when parsing or verifying a JSON-LD presentation", jsonLD().Verify(sd)},
		{"WithSDSelectivePaths or WithSDHashAlgorithm cannot be used when parsing or verifying a VCDM 1.1 JWT presentation", signedJWT11.Verify(vp.WithResolver(resolver), sd)},
		{"WithSDSelectivePaths or WithSDHashAlgorithm cannot be used when signing a VC-JOSE-COSE presentation", jose().AddProofByProvider(signerSpy, sd)},
		{"WithSDSelectivePaths or WithSDHashAlgorithm cannot be used when attaching a signature made outside the SDK to a VC-JOSE-COSE presentation", jose().AddCustomProof(attached, sd)},
		{"WithSDSelectivePaths or WithSDHashAlgorithm cannot be used when parsing or verifying a VC-JOSE-COSE presentation", signedJOSE.Verify(vp.WithResolver(resolver), sd)},
		{"WithSDHashAlgorithm cannot be used when building a VC-JOSE-COSE presentation", newOn(newJOSE, vp.WithSDHashAlgorithm("sha-256"))},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when parsing or verifying a JSON-LD presentation", jsonLD().Verify(kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when parsing or verifying a VCDM 1.1 JWT presentation", signedJWT11.Verify(vp.WithResolver(resolver), kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when building a VC-JOSE-COSE presentation", newOn(newJOSE, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when signing a VC-JOSE-COSE presentation", jose().AddProofByProvider(signerSpy, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when attaching a signature made outside the SDK to a VC-JOSE-COSE presentation", jose().AddCustomProof(attached, kb)},
		{"WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when parsing or verifying a VC-JOSE-COSE presentation", signedJOSE.Verify(vp.WithResolver(resolver), vp.WithKBJWTMaxAge(time.Minute))},
		{"WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when parsing or verifying a VC-JOSE-COSE presentation", signedJOSE.Verify(vp.WithResolver(resolver), vp.WithKBJWTClockSkew(time.Second))},
		{"WithVerificationMethodKey cannot be used when signing a COSE_Sign1 presentation", cose().AddProofByProvider(signerSpy, vm)},
		{"WithVerificationMethodKey cannot be used when attaching a signature made outside the SDK to a COSE_Sign1 presentation", cose().AddCustomProof(attached, vm)},
		{"WithChallenge or WithDomain cannot be used when parsing or verifying a COSE_Sign1 presentation", signedCOSE.Verify(vp.WithResolver(resolver), ch)},
		{"WithSDSelectivePaths or WithSDHashAlgorithm cannot be used when building a COSE_Sign1 presentation", newOn(newCOSE, sd)},
		{"WithSDSelectivePaths or WithSDHashAlgorithm cannot be used when parsing or verifying a COSE_Sign1 presentation", signedCOSE.Verify(vp.WithResolver(resolver), sd)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when building a COSE_Sign1 presentation", newOn(newCOSE, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when parsing or verifying a COSE_Sign1 presentation", signedCOSE.Verify(vp.WithResolver(resolver), kb)},
		{"WithReplaceProof cannot be used when signing a JSON-LD presentation", jsonLD().AddProofByProvider(signerSpy, vp.WithReplaceProof())},
		{"WithReplaceProof cannot be used when attaching a signature made outside the SDK to a JSON-LD presentation", jsonLD().AddCustomProof(attached, vp.WithReplaceProof())},
		{"WithLegacyDocuments cannot be used when building a JSON-LD presentation", newOn(newJSON, legacy)},
		{"WithLegacyDocuments cannot be used when building a VCDM 1.1 JWT presentation", newOn(newJWT, legacy)},
		{"WithLegacyDocuments cannot be used when building a VC-JOSE-COSE presentation", newOn(newJOSE, legacy)},
		{"WithLegacyDocuments cannot be used when building a COSE_Sign1 presentation", newOn(newCOSE, legacy)},
		{"WithLegacyDocuments cannot be used when signing a JSON-LD presentation", jsonLD().AddProofByProvider(signerSpy, legacy)},
		{"WithLegacyDocuments cannot be used when signing a VCDM 1.1 JWT presentation", jwt11().AddProofByProvider(signerSpy, legacy)},
		{"WithLegacyDocuments cannot be used when signing a VC-JOSE-COSE presentation", jose().AddProofByProvider(signerSpy, legacy)},
		{"WithLegacyDocuments cannot be used when signing a COSE_Sign1 presentation", cose().AddProofByProvider(signerSpy, legacy)},
		{"WithLegacyDocuments cannot be used when attaching a signature made outside the SDK to a JSON-LD presentation", jsonLD().AddCustomProof(attached, legacy)},
		{"WithLegacyDocuments cannot be used when attaching a signature made outside the SDK to a VCDM 1.1 JWT presentation", jwt11().AddCustomProof(attached, legacy)},
		{"WithLegacyDocuments cannot be used when attaching a signature made outside the SDK to a VC-JOSE-COSE presentation", jose().AddCustomProof(attached, legacy)},
		{"WithLegacyDocuments cannot be used when attaching a signature made outside the SDK to a COSE_Sign1 presentation", cose().AddCustomProof(attached, legacy)},
		{"WithKnownContexts cannot be used when building a JSON-LD presentation", newOn(newJSON, known)},
		{"WithKnownContexts cannot be used when building a VCDM 1.1 JWT presentation", newOn(newJWT, known)},
		{"WithKnownContexts cannot be used when building a VC-JOSE-COSE presentation", newOn(newJOSE, known)},
		{"WithKnownContexts cannot be used when building a COSE_Sign1 presentation", newOn(newCOSE, known)},
		{"WithKnownContexts cannot be used when signing a JSON-LD presentation", jsonLD().AddProofByProvider(signerSpy, known)},
		{"WithKnownContexts cannot be used when signing a VCDM 1.1 JWT presentation", jwt11().AddProofByProvider(signerSpy, known)},
		{"WithKnownContexts cannot be used when signing a VC-JOSE-COSE presentation", jose().AddProofByProvider(signerSpy, known)},
		{"WithKnownContexts cannot be used when signing a COSE_Sign1 presentation", cose().AddProofByProvider(signerSpy, known)},
		{"WithKnownContexts cannot be used when attaching a signature made outside the SDK to a JSON-LD presentation", jsonLD().AddCustomProof(attached, known)},
		{"WithKnownContexts cannot be used when attaching a signature made outside the SDK to a VCDM 1.1 JWT presentation", jwt11().AddCustomProof(attached, known)},
		{"WithKnownContexts cannot be used when attaching a signature made outside the SDK to a VC-JOSE-COSE presentation", jose().AddCustomProof(attached, known)},
		{"WithKnownContexts cannot be used when attaching a signature made outside the SDK to a COSE_Sign1 presentation", cose().AddCustomProof(attached, known)},
		{"WithSDSelectivePaths or WithSDHashAlgorithm cannot be used when signing a JSON-LD presentation", jsonLD().AddProofByProvider(signerSpy, sd)},
		{"WithSDSelectivePaths or WithSDHashAlgorithm cannot be used when signing a VCDM 1.1 JWT presentation", jwt11().AddProofByProvider(signerSpy, sd)},
		{"WithSDSelectivePaths or WithSDHashAlgorithm cannot be used when signing a COSE_Sign1 presentation", cose().AddProofByProvider(signerSpy, sd)},
		{"WithSDSelectivePaths or WithSDHashAlgorithm cannot be used when attaching a signature made outside the SDK to a JSON-LD presentation", jsonLD().AddCustomProof(attached, sd)},
		{"WithSDSelectivePaths or WithSDHashAlgorithm cannot be used when attaching a signature made outside the SDK to a VCDM 1.1 JWT presentation", jwt11().AddCustomProof(attached, sd)},
		{"WithSDSelectivePaths or WithSDHashAlgorithm cannot be used when attaching a signature made outside the SDK to a COSE_Sign1 presentation", cose().AddCustomProof(attached, sd)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when building a JSON-LD presentation", newOn(newJSON, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when building a VCDM 1.1 JWT presentation", newOn(newJWT, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when signing a JSON-LD presentation", jsonLD().AddProofByProvider(signerSpy, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when signing a VCDM 1.1 JWT presentation", jwt11().AddProofByProvider(signerSpy, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when signing a COSE_Sign1 presentation", cose().AddProofByProvider(signerSpy, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when attaching a signature made outside the SDK to a JSON-LD presentation", jsonLD().AddCustomProof(attached, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when attaching a signature made outside the SDK to a VCDM 1.1 JWT presentation", jwt11().AddCustomProof(attached, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when attaching a signature made outside the SDK to a COSE_Sign1 presentation", cose().AddCustomProof(attached, kb)},
	} {
		if !errors.Is(tc.err, vp.ErrOptionNotApplicable) || !strings.HasPrefix(tc.err.Error(), tc.want+": ") {
			t.Errorf("want %q, got %v", tc.want, tc.err)
		}
	}
	if signerSpy.calls != 0 {
		t.Errorf("the signer ran %d time(s) before a refusal", signerSpy.calls)
	}
	// A verifier has nothing to build, so the text tells it to drop the option.
	for _, err := range []error{jsonLD().Verify(sd), signedJWT11.Verify(vp.WithResolver(resolver), sd)} {
		if err == nil || !strings.HasSuffix(err.Error(), "; drop them") {
			t.Errorf("SD options at Verify on JSON-LD or VCDM 1.1 JWT: err = %v, want a refusal ending in \"; drop them\"", err)
		}
	}
}

// Present refuses a disclosure whose parent claim's disclosure is not
// selected (RFC 9901 §7.2), naming the parent, as vc's Present does.
func TestJOSEPresentationPresentRefusesMissingParent(t *testing.T) {
	const did = "did:example:vp-parents"
	resolver, prov := vpHolderFixture(t, did)
	pres, err := vp.NewJOSEPresentation(vpContentsWith(did, map[string]interface{}{
		"consent": map[string]interface{}{
			"termsOfAgreement": map[string]interface{}{"type": "ConsentReceipt", "consentedTo": "policy-v2"},
		},
	}),
		vp.WithSDSelectivePaths([]string{"consent.termsOfAgreement", "consent.termsOfAgreement.consentedTo"}),
		vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
	if err != nil {
		t.Fatalf("NewJOSEPresentation: %v", err)
	}
	if err := pres.AddProofByProvider(prov); err != nil {
		t.Fatalf("sign: %v", err)
	}
	decoded, err := pres.DecodedDisclosures()
	if err != nil {
		t.Fatalf("DecodedDisclosures: %v", err)
	}
	var parent, child string
	for _, d := range decoded {
		switch d.FieldName {
		case "termsOfAgreement":
			parent = d.Disclosure
		case "consentedTo":
			child = d.Disclosure
		}
	}
	if parent == "" || child == "" {
		t.Fatalf("want a parent and a child disclosure, got %+v", decoded)
	}

	_, err = pres.Present([]string{child})
	var perr *vc.ParentDisclosureError
	if !errors.As(err, &perr) || perr.Disclosure != child || len(perr.Missing) != 1 || perr.Missing[0] != parent {
		t.Fatalf("Present(child only): err = %v, want ParentDisclosureError naming the parent", err)
	}
	if _, err := pres.Present([]string{parent, child}); err != nil {
		t.Fatalf("Present(parent, child): %v", err)
	}
}

// Signing with a challenge signs the payload the presentation was built with,
// plus nonce: a later change to the caller's CustomFields does not reach the
// signature, and an integer over 2^53 keeps its digits.
func TestPresentationChallengeSignsTheBuiltPayload(t *testing.T) {
	const did = "did:example:vp-challenge-bytes"
	const big = "9007199254740993" // 2^53 + 1, which float64 rounds to ...992
	resolver, prov := vpHolderFixture(t, did)

	type signable interface {
		AddProofByProvider(signer.SignerProvider, ...vp.PresentationOpt) error
		Serialize() (any, error)
	}
	for name, build := range map[string]func(vp.PresentationContents) (signable, error){
		"vp+jwt": func(c vp.PresentationContents) (signable, error) {
			return vp.NewJOSEPresentation(c, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
		},
		"VCDM 1.1 JWT": func(c vp.PresentationContents) (signable, error) {
			return vp.NewJWTPresentation(vp11(c), vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
		},
	} {
		terms := map[string]interface{}{"version": "v1"}
		raw := map[string]interface{}{"terms": terms}
		contents := vpContentsWith(did, raw)
		contents.CustomFields["bigNumber"] = json.Number(big)
		pres, err := build(contents)
		if err != nil {
			t.Fatalf("%s: build: %v", name, err)
		}
		terms["version"] = "changed after build"

		if err := pres.AddProofByProvider(prov, vp.WithChallenge("n-1")); err != nil {
			t.Fatalf("%s: sign: %v", name, err)
		}
		token, _ := pres.Serialize()
		seg, _ := base64.RawURLEncoding.DecodeString(strings.Split(token.(string), ".")[1])
		payload := string(seg)
		if strings.Contains(payload, "changed after build") || !strings.Contains(payload, `"v1"`) {
			t.Errorf("%s: signed payload took the caller's later change: %s", name, payload)
		}
		if !strings.Contains(payload, big) {
			t.Errorf("%s: signed payload lost the digits of %s: %s", name, big, payload)
		}
		if !strings.Contains(payload, `"nonce":"n-1"`) {
			t.Errorf("%s: signed payload has no nonce: %s", name, payload)
		}
	}
}

// Two reserved CustomFields keys give the same refusal on every call.
func TestPresentationReservedCustomFieldsRefusalIsStable(t *testing.T) {
	const did = "did:example:vp-reserved"
	for i := 0; i < 20; i++ {
		_, err := vp.NewJSONPresentation(vpContentsWith(did, map[string]interface{}{"verifiableCredential": 1, "Holder": 2}))
		if err == nil || !strings.Contains(err.Error(), `"Holder"`) {
			t.Fatalf("call %d: err = %v, want the refusal to name \"Holder\"", i, err)
		}
	}
}

// A KB policy the verifier cannot apply is its own mistake, not the token's,
// so the refusal names the option and does not wrap ErrKeyBinding.
func TestPresentationKeyBindingBadPolicyIsNotATokenRefusal(t *testing.T) {
	token, _, resolver := vpSDJWTFixture(t)
	pres, err := vp.ParseJOSEPresentation(token)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		opts []vp.PresentationOpt
		want string
	}{
		"empty audience":      {[]vp.PresentationOpt{vp.WithKBJWT("", "n")}, "WithKBJWT needs a non-empty audience and nonce"},
		"empty nonce":         {[]vp.PresentationOpt{vp.WithKBJWT("v", "")}, "WithKBJWT needs a non-empty audience and nonce"},
		"negative max age":    {[]vp.PresentationOpt{vp.WithKBJWT("v", "n"), vp.WithKBJWTMaxAge(-time.Second)}, "WithKBJWTMaxAge cannot be negative"},
		"negative clock skew": {[]vp.PresentationOpt{vp.WithKBJWT("v", "n"), vp.WithKBJWTClockSkew(-time.Second)}, "WithKBJWTClockSkew cannot be negative"},
	} {
		t.Run(name, func(t *testing.T) {
			opts := append([]vp.PresentationOpt{vp.WithResolver(resolver)}, tc.opts...)
			for call, run := range map[string]func() error{
				"parse":  func() error { _, err := vp.ParseJOSEPresentation(token, opts...); return err },
				"verify": func() error { return pres.Verify(opts...) },
			} {
				err := run()
				if err == nil || !strings.Contains(err.Error(), tc.want) || errors.Is(err, vp.ErrKeyBinding) {
					t.Errorf("%s: err = %v, want %q and not ErrKeyBinding", call, err, tc.want)
				}
			}
		})
	}
}

// Without a proof check a Parse function reads neither the pinned proof nor the
// expected purpose, so it refuses them instead of returning as if they held.
func TestParsePresentation_ProofExpectationsNeedTheProofCheck(t *testing.T) {
	const did = "did:example:vp-parse-unchecked"
	keys, prov := vpHolderFixture(t, did)
	resolver := vp.WithResolver(keys)
	signed := signedInEveryForm(t, did, keys, prov)
	pin, purpose := vp.WithProofVerificationMethod(did+"#key-1"), vp.WithExpectedProofPurpose("authentication")
	for name, s := range signed {
		t.Run(name, func(t *testing.T) {
			out, err := s.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			var raw []byte
			switch out := out.(type) {
			case string:
				raw = []byte(out)
			case []byte:
				raw = out
			default:
				if raw, err = json.Marshal(out); err != nil {
					t.Fatal(err)
				}
			}
			parse := func(opts ...vp.PresentationOpt) error {
				_, err := vp.ParsePresentation(raw, append(opts, resolver)...)
				return err
			}
			dates := vp.WithCheckExpiration()
			for option, err := range map[string]error{
				"pin": parse(pin), "purpose": parse(purpose), "purpose with the dates": parse(purpose, dates),
			} {
				if !errors.Is(err, vp.ErrOptionNotApplicable) {
					t.Errorf("%s: %v, want ErrOptionNotApplicable", option, err)
				}
			}
			accepted := map[string]error{
				"nothing": parse(), "the signing key": parse(vp.WithVerificationMethodKey("key-1")),
				"an empty pin and purpose":     parse(vp.WithProofVerificationMethod(""), vp.WithExpectedProofPurpose("")),
				"purpose with the proof check": parse(purpose, vp.WithVerifyProof(), vp.WithExpectedDomain(testVerifierAudience)),
			}
			// A token refuses the pin in any call, with a reason of its own.
			if name == "JSON-LD" {
				for option, err := range map[string]error{"WithProofVerificationMethod": parse(pin), "WithExpectedProofPurpose": parse(purpose)} {
					if err == nil || !strings.HasPrefix(err.Error(), option+" ") || !strings.Contains(err.Error(), "pass WithVerifyProof") {
						t.Errorf("%v, want a text naming %s and WithVerifyProof", err, option)
					}
				}
				accepted["pin with the proof check"] = parse(pin, vp.WithVerifyProof(), vp.WithExpectedDomain(testVerifierAudience))
				accepted["pin with the dates"] = parse(pin, dates)
			}
			for option, err := range accepted {
				if err != nil {
					t.Errorf("%s: %v", option, err)
				}
			}
		})
	}
}
