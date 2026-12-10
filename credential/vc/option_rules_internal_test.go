package vc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules/optrulestest"
)

// Every exported option either has rows in credentialRules or is listed here
// as accepted everywhere, with the reason.
func TestEveryCredentialOptionIsDecided(t *testing.T) {
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	samples := map[string]*credentialOptions{
		"WithVerificationMethodKey": getOptions(WithVerificationMethodKey("key-1")),
		"WithSDDisclosures":         getOptions(WithSDDisclosures([]string{"WyJzIiwibiIsInYiXQ"})),
		"WithSDSelectivePaths":      getOptions(WithSDSelectivePaths([]string{"credentialSubject.name"})),
		"WithSDHashAlgorithm":       getOptions(WithSDHashAlgorithm("sha-256")),
		"WithSDShuffle":             getOptions(WithSDShuffle(true)),
		"WithSDDecoyDigests":        getOptions(WithSDDecoyDigests([]Decoy{{Path: "credentialSubject", Count: 1}})),
		"WithKBJWT":                 getOptions(WithKBJWT("verifier", "nonce")),
		"WithKBJWTMaxAge":           getOptions(WithKBJWTMaxAge(time.Minute)),
		"WithKBJWTClockSkew":        getOptions(WithKBJWTClockSkew(time.Second)),
		"WithConfirmationKey":       getOptions(WithConfirmationKey(&holder.PublicKey)),
		"WithReplaceProof":          getOptions(WithReplaceProof()),
		"WithExpectedAudience":      getOptions(WithExpectedAudience("did:example:verifier")),
		"WithLegacyDocuments":       getOptions(WithLegacyDocuments()),
		"WithKnownContexts":         getOptions(WithKnownContexts([]string{"https://www.w3.org/ns/credentials/v2"})),
	}
	const (
		verifying = "a verifier's check or limit; building and signing never read it, and it was accepted there before the option table"
		resolving = "used wherever a DID or a remote document is resolved, which every entry may do"
	)
	unrestricted := map[string]string{
		"WithExpectedProofPurpose":    verifying,
		"WithProofVerificationMethod": verifying,
		"WithMaxProofs":               verifying,
		"WithSchemaValidation":        verifying,
		"WithSchemaLoader":            verifying,
		"WithVerifyProof":             verifying,
		"WithCheckExpiration":         verifying,
		"WithLeeway":                  verifying,
		"WithCheckRevocation":         verifying,
		"WithLegacyStatusList":        verifying,
		"WithMaxStatusLists":          verifying,
		"WithStatusListIssuers":       verifying,
		"WithStatusListHTTPClient":    verifying,
		"WithResolver":                resolving,
		"WithBaseURL":                 resolving,
		"WithJSONLDLimits":            verifying,
	}
	optrulestest.Covered(t, credentialRules, "CredentialOpt", samples, unrestricted)
}
