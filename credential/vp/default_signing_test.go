package vp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// signUnpinned signs one presentation in format with no method pinned, verifies
// it, and returns it written out.
func signUnpinned(format, holder string, prov signer.SignerProvider, resolver vmpkg.ResolverProvider) (string, error) {
	contents := joseVPContents(holder)
	opts := []vp.PresentationOpt{vp.WithResolver(resolver)}
	var pres interface {
		vp.Presentation
		AddProofByProvider(signer.SignerProvider, ...vp.PresentationOpt) error
	}
	var err error
	switch format {
	case "vp+jwt":
		pres, err = vp.NewJOSEPresentation(contents, opts...)
		opts = nil
	case "vp+sd-jwt":
		contents.CustomFields = map[string]interface{}{"termsOfAgreement": map[string]interface{}{"type": "ConsentReceipt", "consentedTo": "v"}}
		pres, err = vp.NewJOSEPresentation(contents, append(opts, vp.WithSDSelectivePaths([]string{"termsOfAgreement.consentedTo"}))...)
		opts = nil
	case "vp+cose":
		pres, err = vp.NewCOSEPresentation(contents, opts...)
		opts = nil
	case "VP-JWT 1.1":
		contents.Context = []interface{}{"https://www.w3.org/2018/credentials/v1"}
		pres, err = vp.NewJWTPresentation(contents, opts...)
		opts = nil
	case "JSON-LD":
		pres, err = vp.NewJSONPresentation(contents)
	default:
		return "", fmt.Errorf("unknown format %q", format)
	}
	if err != nil {
		return "", err
	}
	if err := pres.AddProofByProvider(prov, opts...); err != nil {
		return "", err
	}
	if err := pres.Verify(vp.WithResolver(resolver)); err != nil {
		return "", fmt.Errorf("verify: %w", err)
	}
	out, err := pres.Serialize()
	if err != nil {
		return "", err
	}
	switch v := out.(type) {
	case string:
		return v, nil
	case []byte:
		return string(v), nil
	}
	raw, err := json.Marshal(out)
	return string(raw), err
}

// A DID that lists one secp256k1 key as hex and again as a JsonWebKey, with a
// P-256 Multikey between them, signs JOSE and COSE with the JsonWebKey and the
// other formats with the Multikey.
func TestUnpinnedSigningMethod(t *testing.T) {
	const did = "did:example:default-signing"
	scalar := strings.Repeat("07", 32)
	raw, _ := hex.DecodeString(scalar)
	k1, err := crypto.ToECDSA(raw)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		t.Fatal(err)
	}
	k1Prov, err := signer.NewDefaultProvider(scalar)
	if err != nil {
		t.Fatal(err)
	}
	p256Prov, err := signer.NewP256Provider(p256)
	if err != nil {
		t.Fatal(err)
	}
	point := crypto.FromECDSAPub(&k1.PublicKey)
	hexVM := vmpkg.NewSecp256k1VM(did, "key-1", hex.EncodeToString(point))
	multikey, err := vmpkg.NewP256MultikeyVM(did, "key-2", &p256.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	jwk := vmpkg.VerificationMethodEntry{
		ID: did + "#key-3", Type: "JsonWebKey", Controller: did,
		PublicKeyJwk: &vmpkg.JWK{
			Kty: "EC", Crv: "secp256k1",
			X: base64.RawURLEncoding.EncodeToString(point[1:33]),
			Y: base64.RawURLEncoding.EncodeToString(point[33:]),
		},
	}
	withJWK := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, hexVM, multikey, jwk))
	withoutJWK := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, hexVM, multikey))

	methodURL := regexp.MustCompile(regexp.QuoteMeta(did) + `#key-[0-9]`)
	signedWith := func(out string) string {
		if header, _, isJWT := strings.Cut(out, "."); isJWT {
			if decoded, err := base64.RawURLEncoding.DecodeString(header); err == nil {
				out = string(decoded)
			}
		}
		return strings.TrimPrefix(methodURL.FindString(out), did)
	}

	for format, want := range map[string]string{
		"vp+jwt": "#key-3", "vp+sd-jwt": "#key-3", "vp+cose": "#key-3", "VP-JWT 1.1": "#key-2", "JSON-LD": "#key-2",
	} {
		t.Run(format, func(t *testing.T) {
			prov := signer.SignerProvider(p256Prov)
			if want == "#key-3" {
				prov = k1Prov
			}
			out, err := signUnpinned(format, did, prov, withJWK)
			if err != nil {
				t.Fatalf("with a JsonWebKey: %v", err)
			}
			if got := signedWith(out); got != want {
				t.Errorf("with a JsonWebKey: signed with %s, want %s", got, want)
			}
			out, err = signUnpinned(format, did, p256Prov, withoutJWK)
			if err != nil {
				t.Fatalf("without a JsonWebKey: %v", err)
			}
			if got := signedWith(out); got != "#key-2" {
				t.Errorf("without a JsonWebKey: signed with %s, want #key-2", got)
			}
		})
	}
}
