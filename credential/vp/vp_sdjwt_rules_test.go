package vp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

func vpRulesHolder(t *testing.T, did string) (vmpkg.ResolverProvider, signer.SignerProvider) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vm, _ := vmpkg.NewP256VM(did, "key-1", &priv.PublicKey)
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	return vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm)), prov
}

// A reserved name in other letters is a field of the caller's own: signed where
// a context defines it, refused where none does (VC Data Model 2.0 §5.2).
func TestCustomFields_AReservedNameInOtherLetters(t *testing.T) {
	const did = "did:example:vp-sd-case"
	resolver, prov := vpRulesHolder(t, did)
	for _, name := range []string{"Holder", "NONCE", "Exp"} {
		for context, defined := range map[string]bool{"https://www.w3.org/ns/credentials/undefined-terms/v2": true, "": false} {
			contexts := []interface{}{"https://www.w3.org/ns/credentials/v2"}
			if context != "" {
				contexts = append(contexts, context)
			}
			p, err := vp.NewJOSEPresentation(vp.PresentationContents{
				Context:      contexts,
				Types:        []string{"VerifiablePresentation"},
				Holder:       did,
				CustomFields: map[string]interface{}{name: "did:example:other"},
			},
				vp.WithVerificationMethodKey("key-1"),
				vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience),
			)
			if err == nil {
				err = p.AddProofByProvider(prov, vp.WithResolver(resolver))
			}
			if err == nil {
				err = p.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience))
			}
			if defined != (err == nil) {
				t.Errorf("%s, defined %v: err = %v", name, defined, err)
			}
		}
	}
}

// A VC 1.1 JWT has no rule on undefined terms: the field is signed as given, and
// the holder stays the one of PresentationContents.
func TestCustomFields_AReservedNameInOtherLettersInA11JWT(t *testing.T) {
	const did, other = "did:example:vp-11-case", "did:example:other"
	resolver, prov := vpRulesHolder(t, did)
	for _, name := range []string{"foo", "Holder"} {
		p, err := vp.NewJWTPresentation(vp.PresentationContents{
			Context:      []interface{}{"https://www.w3.org/2018/credentials/v1"},
			Types:        []string{"VerifiablePresentation"},
			Holder:       did,
			CustomFields: map[string]interface{}{name: other},
		}, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err := p.AddProofByProvider(prov, vp.WithResolver(resolver)); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		token, err := p.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := vp.ParsePresentation([]byte(token.(string)), vp.WithResolver(resolver), vp.WithVerifyProof())
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if parsed.ExtractField(name) != other || parsed.ExtractField("holder") != did {
			t.Errorf("%s = %v, holder = %v", name, parsed.ExtractField(name), parsed.ExtractField("holder"))
		}
	}
}

// A vp+jwt is a plain JWS (vc-jose-cose §3.1.2): _sd and _sd_alg in its
// payload are claims a verifier does not know, which RFC 7519 §4 says it
// ignores, not SD-JWT machinery.
func TestVPJWT_SDNamedClaimsArePlainClaims(t *testing.T) {
	const did = "did:example:vp-jwt-plain"
	resolver, prov := vpRulesHolder(t, did)
	p, err := vp.NewJOSEPresentation(vp.PresentationContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
		Types:   []string{"VerifiablePresentation"},
		Holder:  did,
		CustomFields: map[string]interface{}{
			"_sd":     []interface{}{"not-a-digest"},
			"_sd_alg": "sha-256",
		},
	}, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("NewJOSEPresentation: %v", err)
	}
	if err := p.AddProofByProvider(prov, vp.WithResolver(resolver)); err != nil {
		t.Fatalf("sign: %v", err)
	}
	token, _ := p.Serialize()
	parsed, err := vp.ParseJOSEPresentation(token.(string), vp.WithResolver(resolver), vp.WithVerifyProof(), vp.WithExpectedDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("a vp+jwt carrying _sd as a plain claim was refused: %v", err)
	}
	if parsed.ExtractField("_sd_alg") != "sha-256" {
		t.Fatalf("_sd_alg = %v, want the claim kept as issued", parsed.ExtractField("_sd_alg"))
	}
}
