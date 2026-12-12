package vp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

const sdOnlyHolder = "did:example:sd-only-holder"

func sdOnlyHolderKey(t *testing.T) (vmpkg.ResolverProvider, signer.SignerProvider) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	vm, _ := vmpkg.NewP256VM(sdOnlyHolder, "key-1", &priv.PublicKey)
	prov, _ := signer.NewP256Provider(priv)
	return vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(sdOnlyHolder, vm)), prov
}

func sdOnlyContents(custom map[string]interface{}) vp.PresentationContents {
	return vp.PresentationContents{
		Context:      []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		Types:        []string{"VerifiablePresentation"},
		Holder:       sdOnlyHolder,
		CustomFields: custom,
	}
}

// A VP 1.1 JWT and a JSON-LD presentation carry no KB-JWT. A verifier that
// requires one is refused rather than handed a success (RFC 9901 §7.3 step 2).
func TestWithKBJWT_RefusedOnNonSDPresentations(t *testing.T) {
	resolver, prov := sdOnlyHolderKey(t)

	jp, err := vp.NewJWTPresentation(vp11(sdOnlyContents(nil)), vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
	if err != nil {
		t.Fatalf("NewJWTPresentation: %v", err)
	}
	if err := jp.AddProofByProvider(prov, vp.WithResolver(resolver)); err != nil {
		t.Fatalf("sign: %v", err)
	}
	s, _ := jp.Serialize()
	_, err = vp.ParsePresentation([]byte(s.(string)), vp.WithResolver(resolver), vp.WithKBJWT("verifier-1", "n-1"))
	if !errors.Is(err, vp.ErrOptionNotApplicable) || !strings.Contains(err.Error(), "WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used") {
		t.Errorf("VP 1.1 JWT: want refusal, got %v", err)
	}

	lp, err := vp.NewJSONPresentation(sdOnlyContents(nil), vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
	if err != nil {
		t.Fatalf("NewJSONPresentation: %v", err)
	}
	if err := lp.AddProofByProvider(prov, vp.WithResolver(resolver)); err != nil {
		t.Fatalf("sign: %v", err)
	}
	doc, _ := lp.Serialize()
	raw, _ := json.Marshal(doc)
	_, err = vp.ParsePresentation(raw, vp.WithResolver(resolver), vp.WithKBJWT("verifier-1", "n-1"))
	if !errors.Is(err, vp.ErrOptionNotApplicable) || !strings.Contains(err.Error(), "WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used") {
		t.Errorf("JSON-LD: want refusal, got %v", err)
	}
}

// Selective disclosure exists only as vp+sd-jwt. The other constructors
// refuse the options instead of signing in clear what the holder meant to
// withhold.
func TestSDOptions_RefusedOnNonSDPresentations(t *testing.T) {
	custom := map[string]interface{}{"secret": "s3cr3t"}
	for name, opt := range map[string]vp.PresentationOpt{
		"WithSDSelectivePaths": vp.WithSDSelectivePaths([]string{"secret"}),
		"WithSDHashAlgorithm":  vp.WithSDHashAlgorithm("sha-384"),
	} {
		// Refused before the DID is resolved: the empty resolver would fail first.
		if _, err := vp.NewJWTPresentation(vp11(sdOnlyContents(custom)), opt,
			vp.WithVerificationMethodKey("key-1"), vp.WithResolver(vmpkg.NewStaticResolver())); err == nil ||
			!errors.Is(err, vp.ErrOptionNotApplicable) || !strings.Contains(err.Error(), "WithSDSelectivePaths or WithSDHashAlgorithm cannot be used when building") {
			t.Errorf("NewJWTPresentation with %s: want refusal before resolution, got %v", name, err)
		}
		if _, err := vp.NewJSONPresentation(sdOnlyContents(custom), opt); err == nil {
			t.Errorf("NewJSONPresentation accepted %s", name)
		}
	}
}

// CustomFields cannot set a JWT claim the SDK writes itself: nonce and aud
// come from WithChallenge and WithDomain, and vc/vp are forbidden in a VC-JOSE
// claims set (§1.1.2.1).
func TestCustomFields_RefusesJWTClaims(t *testing.T) {
	resolver, _ := sdOnlyHolderKey(t)
	for _, key := range []string{"nonce", "aud", "iat", "exp", "nbf", "iss", "vc", "vp", "Nonce"} {
		_, err := vp.NewJOSEPresentation(sdOnlyContents(map[string]interface{}{key: "x"}),
			vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
		if err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("CustomFields %q: want reserved-key refusal, got %v", key, err)
		}
	}
}

// A KB policy that cannot be applied is refused before the holder's
// signature is checked: the empty resolver would otherwise fail first with a
// resolution error.
func TestVPKBJWT_NegativePolicyRefusedFirst(t *testing.T) {
	token, _ := vpKBJWTFixture(t, "verifier-1", "n-1")
	empty := vmpkg.NewStaticResolver()
	for name, opt := range map[string]vp.PresentationOpt{
		"WithKBJWTClockSkew": vp.WithKBJWTClockSkew(-time.Second),
		"WithKBJWTMaxAge":    vp.WithKBJWTMaxAge(-time.Second),
	} {
		_, err := vp.ParsePresentation([]byte(token), vp.WithResolver(empty), vp.WithKBJWT("verifier-1", "n-1"), opt)
		if err == nil || !strings.Contains(err.Error(), name+" cannot be negative") {
			t.Errorf("%s(-1s): want refusal before verification, got %v", name, err)
		}
	}
}
