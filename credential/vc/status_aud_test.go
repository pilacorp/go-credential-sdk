package vc

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	"github.com/pilacorp/go-credential-sdk/credential/common/util"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	josejwt "github.com/pilacorp/go-credential-sdk/jose/jwt"
)

// serveJwtProofStatusList serves a VCDM 1.1 revocation list with no bit set,
// secured by a JwtProof2020 proof whose JWT carries aud.
func serveJwtProofStatusList(t *testing.T, aud string) (url string, resolver verificationmethod.ResolverProvider) {
	t.Helper()
	priv, err := ethcrypto.GenerateKey()
	require.NoError(t, err)
	vm := verificationmethod.NewSecp256k1VM(entriesIssuer, "key-1", hex.EncodeToString(ethcrypto.CompressPubkey(&priv.PublicKey)))
	resolver = verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(entriesIssuer, vm))

	encoded, err := util.CompressToBase64URL(make([]byte, 16384))
	require.NoError(t, err)
	now := time.Now().UTC()
	list := map[string]interface{}{
		"@context":       []interface{}{"https://www.w3.org/2018/credentials/v1"},
		"type":           []interface{}{"VerifiableCredential", "BitstringStatusListCredential"},
		"issuer":         entriesIssuer,
		"issuanceDate":   now.Add(-time.Hour).Format(time.RFC3339),
		"expirationDate": now.Add(time.Hour).Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{
			"type": "BitstringStatusList", "statusPurpose": "revocation", "encodedList": encoded,
		},
	}
	header, _ := json.Marshal(map[string]interface{}{"typ": "JWT", "alg": "ES256K", "kid": entriesIssuer + "#key-1"})
	payload, _ := json.Marshal(map[string]interface{}{"iss": entriesIssuer, "aud": aud, "vc": list})
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))
	sig, err := ethcrypto.Sign(digest[:], priv)
	require.NoError(t, err)
	body := map[string]interface{}{"proof": map[string]interface{}{
		"type": "JwtProof2020", "jwt": input + "." + base64.RawURLEncoding.EncodeToString(sig[:64]),
		"verificationMethod": entriesIssuer + "#key-1",
	}}
	for k, v := range list {
		body[k] = v
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(server.Close)
	return server.URL, resolver
}

// WithExpectedAudience names the verifier to the status lists a credential
// points to as well: a list whose JWT names this verifier is read, one naming
// another verifier is refused, and without the option no aud can name it.
func TestCheckRevocation_StatusListAudience(t *testing.T) {
	const verifier = "https://verifier.example"
	url, resolver := serveJwtProofStatusList(t, verifier)
	data := CredentialData{
		"issuer":           entriesIssuer,
		"credentialStatus": revocationEntry(url, "3"),
	}
	for _, tc := range []struct {
		name     string
		audience string
		wantErr  bool
	}{
		{"names the list's audience", verifier, false},
		{"names another verifier", "https://other.example", true},
		{"names nobody", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkRevocation(data, &credentialOptions{resolver: resolver, acceptLegacyStatusList: true, expectedAudience: tc.audience,
				statusListHTTPClient: &http.Client{Timeout: 10 * time.Second}})
			if !tc.wantErr {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, josejwt.ErrAudience)
			require.Contains(t, err.Error(), "WithExpectedAudience")
		})
	}
}
