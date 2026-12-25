package vp

import (
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules/optrulestest"
)

// Every exported option either has rows in presentationRules or is listed
// here as accepted everywhere, with the reason.
func TestEveryPresentationOptionIsDecided(t *testing.T) {
	samples := map[string]*presentationOptions{
		"WithVerificationMethodKey":   getOptions(WithVerificationMethodKey("key-1")),
		"WithChallenge":               getOptions(WithChallenge("c")),
		"WithDomain":                  getOptions(WithDomain("d")),
		"WithSDSelectivePaths":        getOptions(WithSDSelectivePaths([]string{"termsOfAgreement"})),
		"WithSDHashAlgorithm":         getOptions(WithSDHashAlgorithm("sha-256")),
		"WithKBJWT":                   getOptions(WithKBJWT("verifier", "nonce")),
		"WithKBJWTMaxAge":             getOptions(WithKBJWTMaxAge(time.Minute)),
		"WithKBJWTClockSkew":          getOptions(WithKBJWTClockSkew(time.Second)),
		"WithReplaceProof":            getOptions(WithReplaceProof()),
		"WithProofVerificationMethod": getOptions(WithProofVerificationMethod("did:example:holder#key-1")),
		"WithExpectedProofPurpose":    getOptions(WithExpectedProofPurpose("assertionMethod")),
		"WithLegacyDocuments":         getOptions(WithLegacyDocuments()),
		"WithKnownContexts":           getOptions(WithKnownContexts([]string{"https://www.w3.org/ns/credentials/v2"})),
	}
	const (
		verifying = "a verifier's check or limit; accepted by building and signing before the option table, which ignore it or run the check on the content"
		embedded  = "decides how the embedded credentials are checked, which constructors and parsers both do"
		resolving = "used wherever a DID or a remote document is resolved, which every entry may do"
	)
	unrestricted := map[string]string{
		"WithMaxProofs":         verifying,
		"WithVerifyProof":       verifying,
		"WithCheckExpiration":   verifying,
		"WithLeeway":            verifying,
		"WithExpectedChallenge": verifying,
		"WithExpectedDomain":    verifying,
		"WithRequireAudience":   verifying,
		"WithJSONLDLimits":      verifying,
		"WithMaxCredentials":    embedded,
		"WithVCValidation":      embedded,
		"WithSkipVCValidation":  embedded,
		"WithResolver":          resolving,
		"WithBaseURL":           resolving,
		"WithContextLoader":     "used wherever a context is read, which every entry may do",
	}
	optrulestest.Covered(t, presentationRules, "PresentationOpt", samples, unrestricted)
}
