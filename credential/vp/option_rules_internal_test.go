package vp

import (
	"errors"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules/optrulestest"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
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
		"WithRequireHolderMatch":      getOptions(WithRequireHolderMatch()),
		"WithKBJWTNotRequired":        getOptions(WithKBJWTNotRequired(), WithKBJWT("v", "n")),
		"WithKBJWTMaxAge":             getOptions(WithKBJWTMaxAge(time.Minute)),
		"WithKBJWTClockSkew":          getOptions(WithKBJWTClockSkew(time.Second)),
		"WithReplaceProof":            getOptions(WithReplaceProof()),
		"WithProofVerificationMethod": getOptions(WithProofVerificationMethod("did:example:holder#key-1")),
		"WithExpectedProofPurpose":    getOptions(WithExpectedProofPurpose("assertionMethod")),
		"WithLegacyDocuments":         getOptions(WithLegacyDocuments()),
		"WithAcceptKey":               getOptions(WithAcceptKey(didresolver.DefaultAcceptKey)),
		"WithAcceptRevokedKeys":       getOptions(WithAcceptRevokedKeys("superseded")),
		"WithKnownContexts":           getOptions(WithKnownContexts([]string{"https://www.w3.org/ns/credentials/v2"})),
		"WithAcceptUnsignedChallenge": getOptions(WithAcceptUnsignedChallenge()),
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

// How far each option goes when the embedded credentials are verified. What
// vc hands on to a credential's status lists is in its TestCredentialOptionReach.
func TestPresentationOptionReach(t *testing.T) {
	const (
		handedOn = "holds for each embedded credential: verifyCredentials hands it on, and the vc option in WithVCValidation overrides it"
		choosing = "says whether and how many embedded credentials are verified"
		building = "shapes what the holder builds or signs"
		ownProof = "picks or judges the presentation's own proof or key binding"
	)
	optrulestest.Reach(t, "PresentationOpt", map[string]string{
		"WithResolver":          handedOn,
		"WithBaseURL":           handedOn,
		"WithContextLoader":     handedOn,
		"WithLeeway":            handedOn,
		"WithCheckExpiration":   handedOn,
		"WithJSONLDLimits":      handedOn,
		"WithMaxProofs":         handedOn,
		"WithLegacyDocuments":   handedOn,
		"WithAcceptKey":         handedOn,
		"WithAcceptRevokedKeys": handedOn,
		"WithExpectedDomain":    "holds for each embedded credential as its vc.WithExpectedAudience",
		"WithDomain":            "holds for each embedded credential a signing call checks, as its vc.WithExpectedAudience",

		"WithVCValidation":     choosing,
		"WithSkipVCValidation": choosing,
		"WithMaxCredentials":   choosing,

		"WithKnownContexts":   "stays: approving a context for the presentation is not approving it for what each issuer signed; vc.WithKnownContexts does that",
		"WithVerifyProof":     "stays: the proof of an embedded credential is always checked",
		"WithRequireAudience": "stays: a credential need not name an audience",

		"WithProofVerificationMethod": ownProof,
		"WithExpectedProofPurpose":    ownProof,
		"WithExpectedChallenge":       ownProof,
		"WithAcceptUnsignedChallenge": ownProof,
		"WithKBJWT":                   ownProof,
		"WithKBJWTNotRequired":        ownProof,
		"WithRequireHolderMatch":      ownProof,
		"WithKBJWTMaxAge":             ownProof,
		"WithKBJWTClockSkew":          ownProof,

		"WithVerificationMethodKey": building,
		"WithChallenge":             building,
		"WithReplaceProof":          building,
		"WithSDSelectivePaths":      building,
		"WithSDHashAlgorithm":       building,
	})
}

// An option that states what a verifier asks for is refused, alone, where nothing
// is verified: a signer that passed it would think it changed the signature.
func TestPresentationRules_RefusedWhereNothingIsVerified(t *testing.T) {
	everyFormat := []optrules.Format{optrules.JSONLD, optrules.JWT11, optrules.JOSE, optrules.COSE}
	for name, tc := range map[string]struct {
		opt     PresentationOpt
		formats []optrules.Format
	}{
		"WithKBJWTNotRequired":   {WithKBJWTNotRequired(), []optrules.Format{optrules.JOSE}},
		"WithRequireHolderMatch": {WithRequireHolderMatch(), everyFormat},
	} {
		for _, format := range tc.formats {
			for entry, refused := range map[optrules.Entry]bool{optrules.Build: true, optrules.Sign: true, optrules.Attach: true, optrules.Verify: false} {
				_, err := checkOptions([]PresentationOpt{tc.opt}, entry, format)
				if errors.Is(err, ErrOptionNotApplicable) != refused {
					t.Errorf("%s, %v, %v: err = %v, want refused = %v", name, format, entry, err, refused)
				}
			}
		}
	}
}
