package vp

import (
	"fmt"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
)

// ErrOptionNotApplicable is wrapped by the error a call returns when it is
// given an option that cannot take effect there: a build option when
// verifying, a vp+sd-jwt option on another format, and the like. The text
// names the option, the call and the format, and what to do instead. It is
// the same value as vc.ErrOptionNotApplicable.
var ErrOptionNotApplicable = optrules.ErrNotApplicable

// presentationRules lists where each option is refused. An option is refused
// where it would otherwise be dropped in silence and the caller would get
// something other than what they asked for. An option without a row is
// accepted everywhere, as before this table: refusing those now could break
// running callers.
var presentationRules = optrules.Table[*presentationOptions]{
	Kind: "presentation",
	Rules: []optrules.Rule[*presentationOptions]{
		{
			Options: []string{"WithVerificationMethodKey"},
			Set:     (*presentationOptions).hasKid,
			Entries: []optrules.Entry{optrules.Sign, optrules.Attach},
			Formats: []optrules.Format{optrules.JWT11, optrules.JOSE},
			Why:     "the header's kid was fixed when the token was built; pass it to NewJWTPresentation or NewJOSEPresentation",
		},
		{
			Options: []string{"WithVerificationMethodKey"},
			Set:     (*presentationOptions).hasKid,
			Entries: []optrules.Entry{optrules.Sign, optrules.Attach},
			Formats: []optrules.Format{optrules.COSE},
			Why:     "the protected header's kid was fixed when the presentation was built; pass it to NewCOSEPresentation",
		},
		{
			Options: []string{"WithChallenge", "WithDomain"},
			Set:     (*presentationOptions).hasChallengeOrDomain,
			Entries: []optrules.Entry{optrules.Attach},
			Formats: []optrules.Format{optrules.JWT11, optrules.JOSE},
			Why:     "the signature already covers the signing input; pass them to NewJWTPresentation or NewJOSEPresentation before GetSigningInput, or sign with AddProofByProvider",
		},
		{
			Options: []string{"WithChallenge", "WithDomain"},
			Set:     (*presentationOptions).hasChallengeOrDomain,
			Entries: []optrules.Entry{optrules.Build},
			Formats: []optrules.Format{optrules.JSONLD},
			Why:     "a JSON-LD presentation carries them in its proof, which is written when signing; pass them to AddProof or AddProofByProvider",
		},
		{
			Options: []string{"WithChallenge", "WithDomain"},
			Set:     (*presentationOptions).hasChallengeOrDomain,
			Entries: []optrules.Entry{optrules.Verify},
			Why:     "they set what the holder signs; to check them pass WithExpectedChallenge or WithExpectedDomain",
		},
		{
			Options: []string{"WithChallenge", "WithDomain", "WithVerificationMethodKey"},
			Set:     func(o *presentationOptions) bool { return o.hasChallengeOrDomain() || o.hasKid() },
			Entries: []optrules.Entry{optrules.Attach},
			Formats: []optrules.Format{optrules.JSONLD},
			Why:     "the proof arrives signed and covers them; set proof.Challenge, proof.Domain and proof.VerificationMethod on the proof you sign",
		},
		{
			Options: []string{"WithSDSelectivePaths", "WithSDHashAlgorithm"},
			Set:     (*presentationOptions).hasSDOptions,
			Entries: []optrules.Entry{optrules.Verify},
			Formats: []optrules.Format{optrules.JSONLD, optrules.JWT11, optrules.COSE},
			Why:     "they shape a vp+sd-jwt the holder builds, and this presentation carries no disclosures; drop them",
		},
		{
			Options: []string{"WithSDSelectivePaths", "WithSDHashAlgorithm"},
			Set:     (*presentationOptions).hasSDOptions,
			Formats: []optrules.Format{optrules.JSONLD, optrules.JWT11, optrules.COSE},
			Why:     "selective disclosure of a presentation is issued only as vp+sd-jwt; use NewJOSEPresentation",
		},
		{
			Options: []string{"WithSDSelectivePaths", "WithSDHashAlgorithm"},
			Set:     (*presentationOptions).hasSDOptions,
			Entries: []optrules.Entry{optrules.Sign, optrules.Attach},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "the disclosures are fixed when the presentation is built; pass them to NewJOSEPresentation",
		},
		{
			Options: []string{"WithSDSelectivePaths", "WithSDHashAlgorithm"},
			Set:     (*presentationOptions).hasSDOptions,
			Entries: []optrules.Entry{optrules.Verify},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "they shape the presentation the holder builds, and a token keeps the disclosures it carries; drop them",
		},
		{
			Options: []string{"WithSDHashAlgorithm"},
			Set:     func(o *presentationOptions) bool { return o.sdAlg != "" && len(o.sdSelectivePaths) == 0 },
			Entries: []optrules.Entry{optrules.Build},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "without WithSDSelectivePaths nothing is disclosable, so the presentation is a vp+jwt and carries no _sd_alg; pass WithSDSelectivePaths as well",
		},
		{
			Options: []string{"WithKBJWT", "WithKBJWTMaxAge", "WithKBJWTClockSkew"},
			Set:     (*presentationOptions).hasKBOptions,
			Formats: []optrules.Format{optrules.JSONLD, optrules.JWT11, optrules.COSE},
			Why:     "only vp+sd-jwt carries a key binding JWT",
		},
		{
			Options: []string{"WithKBJWT", "WithKBJWTMaxAge", "WithKBJWTClockSkew"},
			Set:     (*presentationOptions).hasKBOptions,
			Entries: []optrules.Entry{optrules.Build, optrules.Sign, optrules.Attach},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "they state what a verifier requires of a presentation; pass them to Verify or ParseJOSEPresentation",
		},
		{
			Options: []string{"WithKBJWTNotRequired"},
			Set:     (*presentationOptions).waivesKB,
			Entries: []optrules.Entry{optrules.Build, optrules.Sign, optrules.Attach},
			Why:     "it states what a verifier accepts; pass it to Verify or a Parse function",
		},
		{
			Options: []string{"WithKBJWTNotRequired"},
			Set:     (*presentationOptions).contradictsKB,
			Entries: []optrules.Entry{optrules.Verify},
			Why:     "WithKBJWT was passed too, and requires what it waives; pass one of them",
		},
		{
			Options: []string{"WithRequireHolderMatch"},
			Set:     func(o *presentationOptions) bool { return o.requireHolderMatch },
			Entries: []optrules.Entry{optrules.Build, optrules.Sign, optrules.Attach},
			Why:     "it states what a verifier requires; pass it to Verify or a Parse function",
		},
		{
			Options: []string{"WithKBJWTMaxAge", "WithKBJWTClockSkew"},
			Set:     (*presentationOptions).hasKBBoundsOnly,
			Entries: []optrules.Entry{optrules.Verify},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "they bound the key binding JWT that WithKBJWT requires; pass WithKBJWT as well",
		},
		{
			Options: []string{"WithReplaceProof"},
			Set:     (*presentationOptions).replacesProof,
			Entries: []optrules.Entry{optrules.Sign, optrules.Attach},
			Formats: []optrules.Format{optrules.JSONLD},
			Why:     "proofs are appended to the proof set, not replaced; build a new presentation without the proof to re-sign",
		},
		{
			Options: []string{"WithProofVerificationMethod"},
			Set:     (*presentationOptions).selectsProof,
			Entries: []optrules.Entry{optrules.Verify},
			Formats: []optrules.Format{optrules.JWT11, optrules.JOSE, optrules.COSE},
			Why:     "it picks one proof of a proof set, and this presentation has one signature; to accept one key only, pass WithResolver a resolver whose documents list that key alone",
		},
		{
			Options: []string{"WithExpectedProofPurpose"},
			Set:     (*presentationOptions).expectsAnotherPurpose,
			Entries: []optrules.Entry{optrules.Verify},
			Formats: []optrules.Format{optrules.JWT11, optrules.JOSE, optrules.COSE},
			Why:     "the presentation names no proof purpose, and its key is always one the holder lists under authentication; pass authentication or leave the option out",
			Err:     jsonmap.ErrProofPurposeMismatch,
		},
		{
			Options: []string{"WithProofVerificationMethod"},
			Set:     (*presentationOptions).selectsUnreadProof,
			Entries: []optrules.Entry{optrules.Verify},
			Why:     "it picks the proof to check, and a Parse function checks none without WithVerifyProof; pass WithVerifyProof as well, or pass it to Verify",
		},
		{
			Options: []string{"WithExpectedProofPurpose"},
			Set:     (*presentationOptions).expectsUncheckedPurpose,
			Entries: []optrules.Entry{optrules.Verify},
			Why:     "a Parse function compares the purpose of no proof without WithVerifyProof; pass WithVerifyProof as well, or pass it to Verify",
		},
		{
			Options: []string{"WithLegacyDocuments"},
			Set:     (*presentationOptions).acceptsLegacyDocuments,
			Entries: []optrules.Entry{optrules.Build, optrules.Sign, optrules.Attach},
			Why:     "it lets Verify accept documents older releases signed, and the SDK signs conforming documents only; pass it to Verify or a Parse function, or vc.WithLegacyDocuments through WithVCValidation for the credentials a signing call checks",
		},
		{
			Options: []string{"WithKnownContexts"},
			Set:     (*presentationOptions).approvesContexts,
			Entries: []optrules.Entry{optrules.Build, optrules.Sign, optrules.Attach},
			Why:     "it approves contexts for Verify, and a build or a sign validates none (VC Data Integrity 1.0 §4.6 is the verifier's step); pass it to Verify or a Parse function, or vc.WithKnownContexts through WithVCValidation for the credentials a signing call checks",
		},
		{
			Options: []string{"WithAcceptUnsignedChallenge"},
			Set:     func(o *presentationOptions) bool { return o.acceptsUnsignedChallenge },
			Entries: []optrules.Entry{optrules.Build, optrules.Sign, optrules.Attach},
			Why:     "it states what a verifier accepts; pass it to Verify or a Parse function",
		},
		{
			Options: []string{"WithAcceptKey", "WithAcceptRevokedKeys"},
			Set:     (*presentationOptions).setsKeyRule,
			Entries: []optrules.Entry{optrules.Build, optrules.Sign, optrules.Attach},
			Why:     "it says which revoked or expired keys Verify accepts and does not decide which key may sign; pass it to Verify or a Parse function, or the vc option of the same name through WithVCValidation for the credentials a signing call checks",
		},
	},
}

// The predicates below read whether the caller passed an option, one per
// option or family the table names. They sit beside the table so a new
// field is added here too; TestEveryPresentationOptionIsDecided checks every
// exported option is decided.

func (o *presentationOptions) hasKid() bool { return o.verificationMethodKey != "" }

func (o *presentationOptions) hasChallengeOrDomain() bool { return o.challenge != "" || o.domain != "" }

// hasSDOptions reports whether any vp+sd-jwt issuing option was set.
func (o *presentationOptions) hasSDOptions() bool {
	return len(o.sdSelectivePaths) > 0 || o.sdAlg != ""
}

func (o *presentationOptions) hasKBOptions() bool { return o.kb.Set() }

func (o *presentationOptions) hasKBBoundsOnly() bool { return o.kb.BoundsOnly() }

func (o *presentationOptions) waivesKB() bool { return o.kb.NotRequired }

func (o *presentationOptions) contradictsKB() bool { return o.kb.Contradicts() }

func (o *presentationOptions) replacesProof() bool { return o.replaceProof }

func (o *presentationOptions) selectsProof() bool { return o.proofVerificationMethod != "" }

// expectsAnotherPurpose reports whether the caller expects a purpose other
// than the one every presentation secured as a token is verified under.
func (o *presentationOptions) expectsAnotherPurpose() bool {
	return o.diProofPurpose() != "authentication"
}

// selectsUnreadProof reports whether the caller picks a proof in a call that
// reads none: without the proof check, only WithCheckExpiration does, for the
// exp and nbf of a JwtProof2020 proof.
func (o *presentationOptions) selectsUnreadProof() bool {
	return o.selectsProof() && !o.isVerifyProof && !o.isCheckExpiration
}

func (o *presentationOptions) expectsUncheckedPurpose() bool {
	return o.expectedProofPurpose != "" && !o.isVerifyProof
}

func (o *presentationOptions) approvesContexts() bool { return len(o.knownContexts) > 0 }

func (o *presentationOptions) setsKeyRule() bool { return o.keyRule.IsSet() }

// checkOptions parses opts and refuses one that does not apply at this entry
// and format. Every public entry calls it first, before any DID is resolved
// or anything is signed.
func checkOptions(opts []PresentationOpt, at optrules.Entry, f optrules.Format) (*presentationOptions, error) {
	if err := optrules.RefuseNil(opts); err != nil {
		return nil, err
	}
	o := getOptions(opts...)
	if err := optrules.RefuseNil(o.vcOpts); err != nil {
		return nil, fmt.Errorf("WithVCValidation: %w", err)
	}
	if err := presentationRules.Check(o, at, f); err != nil {
		return nil, err
	}
	if err := o.keyRule.Err(); err != nil {
		return nil, err
	}
	return o, nil
}

// checkVerifyOptions is checkOptions for Verify, which always checks the proof.
func checkVerifyOptions(opts []PresentationOpt, f optrules.Format) error {
	_, err := checkOptions(append(opts[:len(opts):len(opts)], WithVerifyProof()), optrules.Verify, f)
	return err
}
