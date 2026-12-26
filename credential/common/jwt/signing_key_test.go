package jwt

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

// signingInputFor builds a valid base64url(header).base64url(payload) string
// whose header carries alg, so jws.Verify can parse the compact token that
// Accept builds from it.
func signingInputFor(t *testing.T, alg string) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]string{"alg": alg})
	pay, _ := json.Marshal(map[string]bool{"test": true})
	return base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
}

// Accept is the one check every JWT signing path goes through. Each accepted
// signature is re-checked with the standard library, not with the code under
// test.
func TestSigningKeyAccept(t *testing.T) {
	p256Input := signingInputFor(t, AlgES256)
	secpInput := signingInputFor(t, AlgES256K)

	mismatchedAlgInput := signingInputFor(t, AlgES256K)
	critHdr, _ := json.Marshal(map[string]interface{}{"alg": AlgES256, "crit": []string{"urn:x"}, "urn:x": true})
	critInput := base64.RawURLEncoding.EncodeToString(critHdr) + "." + strings.SplitN(p256Input, ".", 2)[1]

	p256Digest := sha256.Sum256([]byte(p256Input))
	secpDigest := sha256.Sum256([]byte(secpInput))

	p256Key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	secp, _ := crypto.GenerateKey()

	rs := func(k *ecdsa.PrivateKey, data string) []byte {
		d := sha256.Sum256([]byte(data))
		r, s, err := ecdsa.Sign(rand.Reader, k, d[:])
		if err != nil {
			t.Fatal(err)
		}
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out
	}
	// highS returns sig with s replaced by n-s when it is low, so the case
	// below always hands Accept the high-S form (#99 item 14).
	highS := func(sig []byte, n *big.Int) []byte {
		out := append([]byte{}, sig...)
		s := new(big.Int).SetBytes(out[32:64])
		if s.Cmp(new(big.Int).Rsh(n, 1)) <= 0 {
			new(big.Int).Sub(n, s).FillBytes(out[32:64])
		}
		return out
	}
	secp65, err := crypto.Sign(secpDigest[:], secp) // r||s||v
	if err != nil {
		t.Fatal(err)
	}

	p256SigningKey := SigningKey{ID: "did:example:x#key-1", Alg: AlgES256, PublicKey: &p256Key.PublicKey}
	secpSigningKey := SigningKey{ID: "did:example:x#key-1", Alg: AlgES256K, PublicKey: &secp.PublicKey}

	cases := []struct {
		name    string
		key     SigningKey
		input   string
		sig     []byte
		wantErr string // empty: accepted
	}{
		{"right key", p256SigningKey, p256Input, rs(p256Key, p256Input), ""},
		{"right key, high-S", p256SigningKey, p256Input, highS(rs(p256Key, p256Input), elliptic.P256().Params().N), ""},
		{"secp256k1 r||s||v is trimmed", secpSigningKey, secpInput, secp65, ""},
		{"another key", p256SigningKey, p256Input, rs(other, p256Input), "does not verify against verification method"},
		{"right key over other data", p256SigningKey, p256Input, rs(p256Key, p256Input+"x"), "does not verify against verification method"},
		{"32 bytes", p256SigningKey, p256Input, make([]byte, 32), "got 32 bytes"},
		{"63 bytes", p256SigningKey, p256Input, make([]byte, 63), "got 63 bytes"},
		{"72 bytes (DER)", p256SigningKey, p256Input, make([]byte, 72), "got 72 bytes"},
		{"256 bytes (RSA)", p256SigningKey, p256Input, make([]byte, 256), "got 256 bytes"},
		// The self-check is jws.Verify on the finished token, so a header the
		// token could not be verified with is refused even though the
		// signature itself is valid for the key.
		{"header alg differs from the key's", p256SigningKey, mismatchedAlgInput, rs(p256Key, mismatchedAlgInput), "does not verify against verification method"},
		{"header carries crit", p256SigningKey, critInput, rs(p256Key, critInput), "does not verify against verification method"},
		{"parsed token: no key, another key's signature", SigningKey{}, p256Input, rs(other, p256Input), "no verification method is bound"},
		{"parsed token: no key, wrong length", SigningKey{}, p256Input, make([]byte, 72), "got 72 bytes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.key.Accept(tc.input, tc.sig)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				if strings.HasPrefix(tc.wantErr, "got ") && strings.Contains(err.Error(), "another key") {
					t.Fatalf("a wrong length must not be blamed on the key: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Accept: %v", err)
			}
			// The token keeps r and carries the low one of s and n-s (#99 item 14).
			raw, err := base64.RawURLEncoding.DecodeString(got)
			if err != nil || len(raw) != 64 || !bytes.Equal(raw[:32], tc.sig[:32]) {
				t.Fatalf("encoded signature = %q, want r of the first 64 bytes", got)
			}
			n := tc.key.PublicKey.Curve.Params().N
			s, gotS := new(big.Int).SetBytes(tc.sig[32:64]), new(big.Int).SetBytes(raw[32:])
			want := s
			if s.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
				want = new(big.Int).Sub(n, s)
			}
			if gotS.Cmp(want) != 0 {
				t.Fatalf("s = %s, want %s", gotS, want)
			}
			digest := p256Digest
			if tc.key.Alg == AlgES256K {
				digest = secpDigest
			}
			if tc.key.PublicKey != nil && !ecdsa.Verify(tc.key.PublicKey, digest[:],
				new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])) {
				t.Fatal("the standard library rejects a signature Accept took")
			}
		})
	}
}

// The signing path holds the chosen key to the verifier's JWK rules, so it
// does not sign with a secp256k1 key the verifier refuses (RFC 8812 §3.2: use
// other than sig). The same key with use sig signs.
func TestResolveSigningKey_RefusesAJWKTheVerifierRefuses(t *testing.T) {
	const did = "did:example:sign"
	priv, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	point := crypto.FromECDSAPub(&priv.PublicKey) // 0x04 || x || y
	x := base64.RawURLEncoding.EncodeToString(point[1:33])
	y := base64.RawURLEncoding.EncodeToString(point[33:])
	for use, ok := range map[string]bool{"sig": true, "enc": false} {
		var jwk verificationmethod.JWK
		raw := fmt.Sprintf(`{"kty":"EC","crv":"secp256k1","x":%q,"y":%q,"use":%q}`, x, y, use)
		if err := json.Unmarshal([]byte(raw), &jwk); err != nil {
			t.Fatal(err)
		}
		vm := verificationmethod.VerificationMethodEntry{ID: did + "#key-1", Type: "JsonWebKey2020", Controller: did, PublicKeyJwk: &jwk}
		doc := verificationmethod.NewDIDDocument(did, vm)
		_, err := ResolveSigningKey(context.Background(), did, "assertionMethod", "key-1", verificationmethod.NewStaticResolver(doc))
		if (err == nil) != ok {
			t.Errorf("use %s: err = %v, want signing allowed = %v", use, err, ok)
		}
	}
}
