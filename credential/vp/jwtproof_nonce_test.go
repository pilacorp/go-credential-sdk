package vp_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// A JwtProof2020 presentation signs its challenge and domain as the JWT's
// nonce and aud; proof.challenge and proof.domain sit outside the signature.
// WithExpectedChallenge and WithExpectedDomain read the signed values, so a
// presentation made for one verifier cannot be replayed to another by
// rewriting the proof members.
func TestVP_JwtProof2020_ChallengeAndDomainFromTheJWT(t *testing.T) {
	const holder = "did:example:jwt-holder"
	priv, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(holder,
		vmpkg.NewSecp256k1VM(holder, "key-1", hex.EncodeToString(ethcrypto.CompressPubkey(&priv.PublicKey)))))
	body := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"},
		"type":     []interface{}{"VerifiablePresentation"},
		"holder":   holder,
	}
	present := func(t *testing.T, aud interface{}, proofMembers map[string]interface{}) []byte {
		t.Helper()
		claims := map[string]interface{}{"vp": body, "iss": holder, "iat": 1704067200, "nonce": "n-1"}
		if aud != nil {
			claims["aud"] = aud
		}
		h, _ := json.Marshal(map[string]interface{}{"alg": "ES256K", "typ": "JWT"})
		c, _ := json.Marshal(claims)
		input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
		digest := sha256.Sum256([]byte(input))
		sig, err := ethcrypto.Sign(digest[:], priv)
		if err != nil {
			t.Fatal(err)
		}
		proof := map[string]interface{}{"type": "JwtProof2020", "jwt": input + "." + base64.RawURLEncoding.EncodeToString(sig[:64])}
		for k, v := range proofMembers {
			proof[k] = v
		}
		doc := map[string]interface{}{"proof": proof}
		for k, v := range body {
			doc[k] = v
		}
		raw, _ := json.Marshal(doc)
		return raw
	}
	for _, c := range []struct {
		name         string
		aud          interface{}
		proofMembers map[string]interface{}
		opts         []vp.PresentationOpt
		wantErr      string
	}{
		{"signed nonce and aud match", "v-1", nil,
			[]vp.PresentationOpt{vp.WithExpectedChallenge("n-1"), vp.WithExpectedDomain("v-1")}, ""},
		{"aud array holds the domain", []interface{}{"v-0", "v-1"}, nil,
			[]vp.PresentationOpt{vp.WithExpectedDomain("v-1")}, ""},
		{"proof.challenge rewritten for another verifier", "v-1", map[string]interface{}{"challenge": "n-2"},
			[]vp.PresentationOpt{vp.WithExpectedChallenge("n-2"), vp.WithExpectedDomain("v-1")}, "nonce"},
		{"proof.domain rewritten for another verifier", "v-1", map[string]interface{}{"domain": "v-2"},
			[]vp.PresentationOpt{vp.WithExpectedDomain("v-2")}, "aud"},
		{"no aud signed", nil, map[string]interface{}{"domain": "v-1"},
			[]vp.PresentationOpt{vp.WithExpectedDomain("v-1")}, "aud"},
	} {
		t.Run(c.name, func(t *testing.T) {
			opts := append([]vp.PresentationOpt{vp.WithResolver(resolver)}, c.opts...)
			_, err := vp.ParseJSONPresentation(present(t, c.aud, c.proofMembers), opts...)
			if c.wantErr == "" && err != nil {
				t.Fatalf("err = %v", err)
			}
			if c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
				t.Fatalf("err = %v, want one naming %q", err, c.wantErr)
			}
			if c.wantErr == "nonce" && !errors.Is(err, vp.ErrChallengeMismatch) {
				t.Fatalf("err = %v, want one wrapping vp.ErrChallengeMismatch", err)
			}
			if c.wantErr == "aud" && !errors.Is(err, vp.ErrDomainMismatch) {
				t.Fatalf("err = %v, want one wrapping vp.ErrDomainMismatch", err)
			}
		})
	}
}
