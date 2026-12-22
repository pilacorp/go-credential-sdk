package vp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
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

// A disclosed claim whose name differs from a secured one only by case is
// refused: encoding/json reads "Holder" into a Holder field (sdclaims, as on
// the credential path).
func TestVPSDJWT_CaseVariantOfSecuredClaimRefused(t *testing.T) {
	const did = "did:example:vp-sd-case"
	resolver, _ := vpRulesHolder(t, did)
	for _, name := range []string{"Holder", "NONCE", "Exp"} {
		t.Run(name, func(t *testing.T) {
			_, err := vp.NewJOSEPresentation(vp.PresentationContents{
				Context:      []interface{}{"https://www.w3.org/ns/credentials/v2"},
				Types:        []string{"VerifiablePresentation"},
				Holder:       did,
				CustomFields: map[string]interface{}{name: "did:example:attacker"},
			},
				vp.WithSDSelectivePaths([]string{name}),
				vp.WithVerificationMethodKey("key-1"),
				vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience),
			)
			// "Holder" is refused as a reserved CustomFields key; NONCE and Exp
			// by the secured-claim rule. Either way the presentation is not built.
			if err == nil || (!strings.Contains(err.Error(), "only by case") && !strings.Contains(err.Error(), "reserved presentation property")) {
				t.Fatalf("err = %v, want the case variant of a secured claim refused", err)
			}
		})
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
