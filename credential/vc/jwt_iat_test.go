package vc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// RFC 7519 §4.1.6: iat is when the JWT was issued. validFrom is when the
// credential becomes valid, written as nbf (VC Data Model 1.1 §6.3.1), and may
// lie on either side of that time or be absent; iat is the build time in each
// case.
func TestJWTCredential_IatIsBuildTimeNotValidFrom(t *testing.T) {
	const did = "did:example:vc11-iat"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen p256: %v", err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &priv.PublicKey)))
	now := time.Now()
	for _, tc := range []struct {
		name      string
		validFrom time.Time
	}{
		{"validFrom in the past", now.Add(-2 * time.Hour)},
		{"validFrom in the future", now.Add(2 * time.Hour)},
		{"no validFrom", time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := jwtMultikeyContents(did)
			c.ValidFrom = tc.validFrom
			buildStart := time.Now().Unix()
			cred, err := vc.NewJWTCredential(c, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			buildEnd := time.Now().Unix()
			input, err := cred.GetSigningInput()
			if err != nil {
				t.Fatalf("signing input: %v", err)
			}
			payload, err := base64.RawURLEncoding.DecodeString(strings.Split(string(input), ".")[1])
			if err != nil {
				t.Fatalf("payload: %v", err)
			}
			var claims struct {
				IAT *int64 `json:"iat"`
				NBF *int64 `json:"nbf"`
			}
			if err := json.Unmarshal(payload, &claims); err != nil {
				t.Fatalf("payload: %v", err)
			}
			if claims.IAT == nil || *claims.IAT < buildStart || *claims.IAT > buildEnd {
				t.Errorf("iat = %v, want the build time in [%d, %d]", claims.IAT, buildStart, buildEnd)
			}
			switch {
			case tc.validFrom.IsZero() && claims.NBF != nil:
				t.Errorf("nbf = %d, want none without validFrom", *claims.NBF)
			case !tc.validFrom.IsZero() && (claims.NBF == nil || *claims.NBF != tc.validFrom.Unix()):
				t.Errorf("nbf = %v, want validFrom %d", claims.NBF, tc.validFrom.Unix())
			}
		})
	}
}
