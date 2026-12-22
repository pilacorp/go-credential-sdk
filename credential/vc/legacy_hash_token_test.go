package vc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// A token has one hash in every release: SHA-256 of its bytes.
func TestLegacyHash_JOSEAndCOSEAreTheTokenDigest(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	jose := issueSDJWTWithCNF(t, "did:example:issuer", key, &key.PublicKey)
	token, err := jose.Serialize()
	require.NoError(t, err)

	cose, _ := signedCOSECredential(t)
	message, err := cose.Serialize()
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		credential vc.Credential
		bytes      []byte
	}{
		"jose": {jose, []byte(token.(string))},
		"cose": {cose, message.([]byte)},
	} {
		t.Run(name, func(t *testing.T) {
			digest := sha256.Sum256(tc.bytes)
			got, err := vc.LegacyHash(tc.credential)
			require.NoError(t, err)
			require.Equal(t, hex.EncodeToString(digest[:]), got)
		})
	}
}
