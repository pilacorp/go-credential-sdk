package vc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules/optrulestest"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
)

// Every exported option either has rows in credentialRules or is listed here
// as accepted everywhere, with the reason.
func TestEveryCredentialOptionIsDecided(t *testing.T) {
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	samples := map[string]*credentialOptions{
		"WithVerificationMethodKey":   getOptions(WithVerificationMethodKey("key-1")),
		"WithSDDisclosures":           getOptions(WithSDDisclosures([]string{"WyJzIiwibiIsInYiXQ"})),
		"WithSDSelectivePaths":        getOptions(WithSDSelectivePaths([]string{"credentialSubject.name"})),
		"WithSDHashAlgorithm":         getOptions(WithSDHashAlgorithm("sha-256")),
		"WithSDShuffle":               getOptions(WithSDShuffle(true)),
		"WithSDDecoyDigests":          getOptions(WithSDDecoyDigests([]Decoy{{Path: "credentialSubject", Count: 1}})),
		"WithKBJWT":                   getOptions(WithKBJWT("verifier", "nonce")),
		"WithKBJWTNotRequired":        getOptions(WithKBJWTNotRequired(), WithKBJWT("v", "n")),
		"WithIssuerMatchNotRequired":  getOptions(WithIssuerMatchNotRequired()),
		"WithKBJWTMaxAge":             getOptions(WithKBJWTMaxAge(time.Minute)),
		"WithKBJWTClockSkew":          getOptions(WithKBJWTClockSkew(time.Second)),
		"WithConfirmationKey":         getOptions(WithConfirmationKey(&holder.PublicKey)),
		"WithReplaceProof":            getOptions(WithReplaceProof()),
		"WithExpectedAudience":        getOptions(WithExpectedAudience("did:example:verifier")),
		"WithCheckRevocation":         getOptions(WithCheckRevocation()),
		"WithProofVerificationMethod": getOptions(WithProofVerificationMethod("did:example:issuer#key-1")),
		"WithExpectedProofPurpose":    getOptions(WithExpectedProofPurpose("authentication")),
		"WithLegacyDocuments":         getOptions(WithLegacyDocuments()),
		"WithAcceptKey":               getOptions(WithAcceptKey(didresolver.DefaultAcceptKey)),
		"WithAcceptRevokedKeys":       getOptions(WithAcceptRevokedKeys("superseded")),
		"WithKnownContexts":           getOptions(WithKnownContexts([]string{"https://www.w3.org/ns/credentials/v2"})),
	}
	const (
		verifying = "a verifier's check or limit; accepted by building and signing before the option table, which ignore it or run the check on the content"
		resolving = "used wherever a DID or a remote document is resolved, which every entry may do"
	)
	unrestricted := map[string]string{
		"WithMaxProofs":            verifying,
		"WithSchemaValidation":     verifying,
		"WithSchemaLoader":         verifying,
		"WithCheckSchemaFormat":    verifying,
		"WithVerifyProof":          verifying,
		"WithCheckExpiration":      verifying,
		"WithSkipExpirationCheck":  verifying,
		"WithLeeway":               verifying,
		"WithLegacyStatusList":     verifying,
		"WithMaxStatusLists":       verifying,
		"WithStatusListIssuers":    verifying,
		"WithStatusListHTTPClient": verifying,
		"WithResolver":             resolving,
		"WithBaseURL":              resolving,
		"WithJSONLDLimits":         verifying,
		"WithContextLoader":        "used wherever a context is read, which every entry may do",
	}
	optrulestest.Covered(t, credentialRules, "CredentialOpt", samples, unrestricted)
}

// An option that states what a verifier accepts is refused, alone, where nothing
// is verified: a signer that passed it would think it changed the signature.
func TestCredentialRules_RefusedWhereNothingIsVerified(t *testing.T) {
	everyFormat := []optrules.Format{optrules.JSONLD, optrules.JWT11, optrules.JOSE, optrules.COSE}
	for name, tc := range map[string]struct {
		opt     CredentialOpt
		formats []optrules.Format
	}{
		"WithKBJWTNotRequired":       {WithKBJWTNotRequired(), []optrules.Format{optrules.JOSE}},
		"WithIssuerMatchNotRequired": {WithIssuerMatchNotRequired(), everyFormat},
	} {
		for _, format := range tc.formats {
			for entry, refused := range map[optrules.Entry]bool{optrules.Build: true, optrules.Sign: true, optrules.Attach: true, optrules.Verify: false} {
				_, err := checkOptions([]CredentialOpt{tc.opt}, entry, format)
				if errors.Is(err, ErrOptionNotApplicable) != refused {
					t.Errorf("%s, %v, %v: err = %v, want refused = %v", name, format, entry, err, refused)
				}
			}
		}
	}
}

// Verify leaves the caller's options as they are, also when the slice has
// room for the option Verify adds: two calls may share one slice.
func TestVerify_LeavesTheCallersOptions(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := vmpkg.NewP256VM("did:example:issuer", "key-1", &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	resolver := WithResolver(vmpkg.NewStaticResolver(vmpkg.NewDIDDocument("did:example:issuer", vm)))
	// Verify refuses an unsigned COSE credential before it reads its options.
	signedCOSE, err := NewCOSECredential(CredentialContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
		Types:   []string{"VerifiableCredential"},
		Issuer:  "did:example:issuer",
		Subject: []Subject{{ID: "did:example:holder"}},
	}, WithVerificationMethodKey("key-1"), resolver)
	if err != nil {
		t.Fatal(err)
	}
	if err := signedCOSE.AddProofByProvider(provider, resolver); err != nil {
		t.Fatal(err)
	}
	for name, cred := range map[string]Credential{
		"JSON": &JSONCredential{}, "JWT": &JWTCredential{}, "JOSE": &JOSECredential{}, "COSE": signedCOSE,
	} {
		t.Run(name, func(t *testing.T) {
			opts := make([]CredentialOpt, 2)
			opts[0] = resolver
			_ = cred.Verify(opts[:1]...) // the empty ones are refused, after reading the options
			if opts[1] != nil {
				t.Fatal("Verify wrote into the caller's slice")
			}
		})
	}
}

// How far each option goes when Verify fetches a status list, which is a
// credential of its own.
func TestCredentialOptionReach(t *testing.T) {
	const (
		handedOn = "holds for each status list: checkRevocation hands it on"
		fetching = "says which lists are fetched, from where, and which are believed"
		building = "shapes what the issuer builds or signs"
		ownProof = "picks or judges the credential's own proof or key binding"
	)
	optrulestest.Reach(t, "CredentialOpt", map[string]string{
		"WithResolver":          handedOn,
		"WithBaseURL":           handedOn,
		"WithContextLoader":     handedOn,
		"WithKnownContexts":     handedOn,
		"WithMaxProofs":         handedOn,
		"WithJSONLDLimits":      handedOn,
		"WithExpectedAudience":  handedOn,
		"WithAcceptKey":         handedOn,
		"WithAcceptRevokedKeys": handedOn,

		"WithCheckRevocation":      fetching,
		"WithLegacyStatusList":     fetching,
		"WithMaxStatusLists":       fetching,
		"WithStatusListIssuers":    fetching,
		"WithStatusListHTTPClient": fetching,

		"WithLeeway":              "stays: a list has a fixed minute of skew, since a longer one would let whoever serves it hide a revocation behind an expired list for that long",
		"WithCheckExpiration":     "stays: the dates of a list are always checked",
		"WithSkipExpirationCheck": "stays: the dates of a list are always checked",
		"WithLegacyDocuments":     "stays: a list is issued anew each time it is served, so its issuer can sign it in a current form",
		"WithSchemaValidation":    "stays: the client checks the form of a list itself",
		"WithSchemaLoader":        "stays: the client checks the form of a list itself",
		"WithCheckSchemaFormat":   "stays: the client checks the form of a list itself",
		"WithVerifyProof":         "stays: the proof of a list is always checked",

		"WithProofVerificationMethod": ownProof,
		"WithExpectedProofPurpose":    ownProof,
		"WithKBJWT":                   ownProof,
		"WithKBJWTNotRequired":        ownProof,
		"WithIssuerMatchNotRequired":  "stays: every proof of a list must be by the list's issuer",
		"WithKBJWTMaxAge":             ownProof,
		"WithKBJWTClockSkew":          ownProof,

		"WithVerificationMethodKey": building,
		"WithReplaceProof":          building,
		"WithConfirmationKey":       building,
		"WithSDDisclosures":         building,
		"WithSDSelectivePaths":      building,
		"WithSDHashAlgorithm":       building,
		"WithSDShuffle":             building,
		"WithSDDecoyDigests":        building,
	})
}
