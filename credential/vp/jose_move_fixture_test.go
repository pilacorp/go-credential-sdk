package vp_test

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil/jwtutiltest"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// A fixed secp256k1 key and its holder DID, so a presentation signed once on
// main 6e9fde1, before VP moved onto module jose (#152), stays verifiable.
const (
	fixture152VPKey = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
	fixture152VPDID = "did:example:fixture-152-holder"
)

func fixture152VP(t *testing.T) (signer.SignerProvider, vmpkg.ResolverProvider) {
	t.Helper()
	priv, err := ethcrypto.HexToECDSA(fixture152VPKey)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := signer.NewDefaultProvider(fixture152VPKey)
	if err != nil {
		t.Fatal(err)
	}
	return prov, vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(fixture152VPDID,
		vmpkg.NewSecp256k1VM(fixture152VPDID, "key-1", hex.EncodeToString(ethcrypto.FromECDSAPub(&priv.PublicKey)))))
}

func fixture152VPContents() vp.PresentationContents {
	return vp.PresentationContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
		ID:      "urn:uuid:fixture-152-vp",
		Types:   []string{"VerifiablePresentation"},
		Holder:  fixture152VPDID,
	}
}

// Signed on main 6e9fde1 with fixture152VPKey: a vp+jwt with its Hash() and a
// VP-JWT 1.1.
const (
	fixture152VPJOSE     = "eyJhbGciOiJFUzI1NksiLCJraWQiOiJkaWQ6ZXhhbXBsZTpmaXh0dXJlLTE1Mi1ob2xkZXIja2V5LTEiLCJ0eXAiOiJ2cCtqd3QifQ.eyJAY29udGV4dCI6WyJodHRwczovL3d3dy53My5vcmcvbnMvY3JlZGVudGlhbHMvdjIiXSwiaG9sZGVyIjoiZGlkOmV4YW1wbGU6Zml4dHVyZS0xNTItaG9sZGVyIiwiaWF0IjoxNzk1ODYxOTQ5LCJpZCI6InVybjp1dWlkOmZpeHR1cmUtMTUyLXZwIiwidHlwZSI6IlZlcmlmaWFibGVQcmVzZW50YXRpb24ifQ.5j8LyefhhhfzwpA4e7RA6zkfPNnGsRFvUXRpXd65guZYqU_j4xYLwyEjJswnY2x6Xb7BBQuKd2CPKKNeDOdz2w"
	fixture152VPJOSEHash = "095fa5a5cb7dd87295ef0433a4f0ddc4a1e903248fcf41a73264fc35e8565dab"
	fixture152VPJWT      = "eyJhbGciOiJFUzI1NksiLCJraWQiOiJkaWQ6ZXhhbXBsZTpmaXh0dXJlLTE1Mi1ob2xkZXIja2V5LTEiLCJ0eXAiOiJKV1QifQ.eyJpc3MiOiJkaWQ6ZXhhbXBsZTpmaXh0dXJlLTE1Mi1ob2xkZXIiLCJqdGkiOiJ1cm46dXVpZDpmaXh0dXJlLTE1Mi12cCIsInN1YiI6ImRpZDpleGFtcGxlOmZpeHR1cmUtMTUyLWhvbGRlciIsInZwIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy9ucy9jcmVkZW50aWFscy92MiJdLCJob2xkZXIiOiJkaWQ6ZXhhbXBsZTpmaXh0dXJlLTE1Mi1ob2xkZXIiLCJpZCI6InVybjp1dWlkOmZpeHR1cmUtMTUyLXZwIiwidHlwZSI6IlZlcmlmaWFibGVQcmVzZW50YXRpb24ifX0.Xe47z0PbBw7QAyHptkD_xz_fOMv_71OO3ScIgCeEALUuYvOgLTq1zH9F9DXpNzWIyodCqD9ybcp-cS95dH2gkQ"
)

// Each presentation signed before the move parses, verifies and serializes to
// the same bytes, and the vp+jwt keeps its Hash(). The VP-JWT 1.1 carries a VC
// 2.0 presentation in a vp claim (VC-JOSE-COSE §1.1.2.1), so Verify takes it
// under WithLegacyDocuments only.
func TestPresentationsSignedBeforeJoseMove_KeepBytesAndHash(t *testing.T) {
	_, resolver := fixture152VP(t)
	for name, token := range map[string]string{"vp+jwt": fixture152VPJOSE, "VP-JWT 1.1": fixture152VPJWT} {
		t.Run(name, func(t *testing.T) {
			p, err := vp.ParsePresentation([]byte(token), vp.WithResolver(resolver))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			opts := []vp.PresentationOpt{vp.WithResolver(resolver)}
			if name == "VP-JWT 1.1" {
				if err := p.Verify(opts...); !errors.Is(err, vp.ErrNonConformingDocument) {
					t.Fatalf("verify without WithLegacyDocuments: err = %v, want %v", err, vp.ErrNonConformingDocument)
				}
				opts = append(opts, vp.WithLegacyDocuments())
			}
			// The fixture carries no aud: a verifier that names nobody reads it,
			// and one that names itself refuses it.
			if err := p.Verify(opts...); err != nil {
				t.Fatalf("verify without an expected domain: %v", err)
			}
			if err := p.Verify(append(opts, vp.WithExpectedDomain(testVerifierAudience))...); !errors.Is(err, vp.ErrDomainMismatch) {
				t.Fatalf("verify with an expected domain: err = %v, want ErrDomainMismatch", err)
			}
			s, err := p.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			if s != token {
				t.Fatalf("serialized bytes changed:\n got %v\nwant %s", s, token)
			}
			if j, ok := p.(*vp.JOSEPresentation); ok {
				if h, err := j.Hash(); err != nil || h != fixture152VPJOSEHash {
					t.Fatalf("Hash() = %s, %v, want %s", h, err, fixture152VPJOSEHash)
				}
			}
		})
	}
}

// Issuing the same contents after the move writes main's header and payload,
// plus iat, which states the build time (RFC 7519 §4.1.6), and under the 1.1
// context: main put a VC 2.0 presentation in the vp claim, which the builder
// now refuses (VC-JOSE-COSE §1.1.2.1). The signature covers that iat, so it
// is checked by verifying rather than by its bytes.
func TestPresentationIssuanceAfterJoseMove_SameButIat(t *testing.T) {
	prov, resolver := fixture152VP(t)
	if _, err := vp.NewJWTPresentation(fixture152VPContents(), vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver)); !errors.Is(err, vp.ErrNonConformingDocument) {
		t.Fatalf("building main's contents as they were: err = %v, want %v", err, vp.ErrNonConformingDocument)
	}
	parts := strings.Split(fixture152VPJWT, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	const v2, v1 = `"https://www.w3.org/ns/credentials/v2"`, `"https://www.w3.org/2018/credentials/v1"`
	if strings.Count(string(payload), v2) != 1 {
		t.Fatalf("fixture payload names the 2.0 context %d times, want once: %s", strings.Count(string(payload), v2), payload)
	}
	want := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(payload), v2, v1, 1)))

	buildStart := time.Now().Unix()
	p, err := vp.NewJWTPresentation(vp11(fixture152VPContents()), vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
	if err != nil {
		t.Fatal(err)
	}
	buildEnd := time.Now().Unix()
	if err := p.AddProofByProvider(prov, vp.WithResolver(resolver)); err != nil {
		t.Fatal(err)
	}
	got, err := p.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	jwtutiltest.SameButIAT(t, got.(string), want, buildStart, buildEnd)
	if err := p.Verify(vp.WithResolver(resolver)); err != nil {
		t.Fatalf("verify the issued token: %v", err)
	}
}
