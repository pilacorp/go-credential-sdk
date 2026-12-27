package vc

import (
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
)

// ErrOptionNotApplicable is wrapped by the error a call returns when it is
// given an option that cannot take effect there: a build option when
// verifying, a vc+sd-jwt option on another format, and the like. The text
// names the option, the call and the format, and what to do instead.
var ErrOptionNotApplicable = optrules.ErrNotApplicable

// credentialRules lists where each option is refused. An option is refused
// where it would otherwise be dropped in silence and the caller would get
// something other than what they asked for. An option without a row is
// accepted everywhere, as before this table: refusing those now could break
// running callers.
var credentialRules = optrules.Table[*credentialOptions]{
	Kind: "credential",
	Rules: []optrules.Rule[*credentialOptions]{
		{
			Options: []string{"WithVerificationMethodKey"},
			Set:     (*credentialOptions).hasKid,
			Entries: []optrules.Entry{optrules.Sign, optrules.Attach},
			Formats: []optrules.Format{optrules.JWT11, optrules.JOSE},
			Why:     "the header's kid was fixed when the token was built; pass it to NewJWTCredential or NewJOSECredential",
		},
		{
			Options: []string{"WithVerificationMethodKey"},
			Set:     (*credentialOptions).hasKid,
			Entries: []optrules.Entry{optrules.Sign, optrules.Attach},
			Formats: []optrules.Format{optrules.COSE},
			Why:     "the protected header's kid was fixed when the credential was built; pass it to NewCOSECredential",
		},
		{
			Options: []string{"WithVerificationMethodKey"},
			Set:     (*credentialOptions).hasKid,
			Entries: []optrules.Entry{optrules.Attach},
			Formats: []optrules.Format{optrules.JSONLD},
			Why:     "the proof arrives signed and its verificationMethod is part of what the signature covers; set proof.VerificationMethod on the proof you sign",
		},
		{
			Options: []string{"WithSD*"},
			Set:     (*credentialOptions).hasSDOptions,
			Entries: []optrules.Entry{optrules.Verify},
			Formats: []optrules.Format{optrules.JSONLD, optrules.JWT11, optrules.COSE},
			Why:     "they shape a vc+sd-jwt the issuer builds, and this credential carries no disclosures; drop them",
			Err:     ErrSDJWTRequiresJOSE,
		},
		{
			Options: []string{"WithSD*"},
			Set:     (*credentialOptions).hasSDOptions,
			Formats: []optrules.Format{optrules.JSONLD, optrules.JWT11, optrules.COSE},
			Why:     "selective disclosure is issued only as vc+sd-jwt; use NewJOSECredential",
			Err:     ErrSDJWTRequiresJOSE,
		},
		{
			Options: []string{"WithSD*"},
			Set:     (*credentialOptions).hasSDOptions,
			Entries: []optrules.Entry{optrules.Sign, optrules.Attach},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "the disclosures were fixed when the token was built; pass them to NewJOSECredential",
		},
		{
			Options: []string{"WithSD*"},
			Set:     (*credentialOptions).hasSDOptions,
			Entries: []optrules.Entry{optrules.Verify},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "they shape the token the issuer builds, and a token keeps the disclosures it carries; drop them",
		},
		{
			Options: []string{"WithSDHashAlgorithm"},
			Set: func(o *credentialOptions) bool {
				return o.sdAlg != "" && len(o.sdSelectivePaths) == 0 && len(o.sdDecoys) == 0 &&
					len(o.sdDisclosures) == 0 && !o.bindHolder
			},
			Entries: []optrules.Entry{optrules.Build},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "without WithSDSelectivePaths, WithSDDecoyDigests, WithSDDisclosures or WithConfirmationKey the credential is a vc+jwt and carries no _sd_alg; pass one of them as well",
		},
		{
			Options: []string{"WithKBJWT", "WithKBJWTMaxAge", "WithKBJWTClockSkew"},
			Set:     (*credentialOptions).hasKBOptions,
			Formats: []optrules.Format{optrules.JSONLD, optrules.JWT11, optrules.COSE},
			Why:     "only vc+sd-jwt carries a key binding JWT",
		},
		{
			Options: []string{"WithKBJWT", "WithKBJWTMaxAge", "WithKBJWTClockSkew"},
			Set:     (*credentialOptions).hasKBOptions,
			Entries: []optrules.Entry{optrules.Build, optrules.Sign, optrules.Attach},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "they state what a verifier requires of a presented credential; pass them to Verify or ParseJOSECredential",
		},
		{
			Options: []string{"WithKBJWTNotRequired"},
			Set:     (*credentialOptions).waivesKB,
			Entries: []optrules.Entry{optrules.Build, optrules.Sign, optrules.Attach},
			Why:     "it states what a verifier accepts; pass it to Verify or a Parse function",
		},
		{
			Options: []string{"WithKBJWTNotRequired"},
			Set:     (*credentialOptions).contradictsKB,
			Entries: []optrules.Entry{optrules.Verify},
			Why:     "WithKBJWT was passed too, and requires what it waives; pass one of them",
		},
		{
			Options: []string{"WithIssuerMatchNotRequired"},
			Set:     func(o *credentialOptions) bool { return o.issuerMatchWaived },
			Entries: []optrules.Entry{optrules.Build, optrules.Sign, optrules.Attach},
			Why:     "it states what a verifier accepts; pass it to Verify or a Parse function",
		},
		{
			Options: []string{"WithKBJWTMaxAge", "WithKBJWTClockSkew"},
			Set:     (*credentialOptions).hasKBBoundsOnly,
			Entries: []optrules.Entry{optrules.Verify},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "they bound the key binding JWT that WithKBJWT requires; pass WithKBJWT as well",
		},
		{
			Options: []string{"WithConfirmationKey"},
			Set:     (*credentialOptions).bindsHolder,
			Formats: []optrules.Format{optrules.JSONLD, optrules.JWT11, optrules.COSE},
			Why:     "only vc+sd-jwt binds a holder key; issue the credential with NewJOSECredential",
		},
		{
			Options: []string{"WithConfirmationKey"},
			Set:     (*credentialOptions).bindsHolder,
			Entries: []optrules.Entry{optrules.Sign, optrules.Attach, optrules.Verify},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "cnf is written when the token is built; pass it to NewJOSECredential",
		},
		{
			Options: []string{"WithReplaceProof"},
			Set:     (*credentialOptions).replacesProof,
			Entries: []optrules.Entry{optrules.Sign, optrules.Attach},
			Formats: []optrules.Format{optrules.JSONLD},
			Why:     "proofs are appended to the proof set, not replaced; build a new credential without the proof to re-sign",
		},
		{
			Options: []string{"WithExpectedAudience"},
			Set:     (*credentialOptions).hasExpectedAudience,
			Entries: []optrules.Entry{optrules.Build, optrules.Sign, optrules.Attach},
			Why:     "it names the verifier a received credential is checked for and writes no aud; pass it to Verify or a Parse function",
		},
		{
			Options: []string{"WithCheckRevocation"},
			Set:     (*credentialOptions).checksRevocation,
			Entries: []optrules.Entry{optrules.Build, optrules.Sign, optrules.Attach},
			Why:     "it reads the status of a credential whose signature is verified, and there is none before signing; pass it to Verify or a Parse function",
		},
		{
			Options: []string{"WithProofVerificationMethod"},
			Set:     (*credentialOptions).selectsProof,
			Entries: []optrules.Entry{optrules.Verify},
			Formats: []optrules.Format{optrules.JWT11, optrules.JOSE, optrules.COSE},
			Why:     "it picks one proof of a proof set, and this credential has one signature; to accept one key only, pass WithResolver a resolver whose documents list that key alone",
		},
		{
			Options: []string{"WithExpectedProofPurpose"},
			Set:     (*credentialOptions).expectsAnotherPurpose,
			Entries: []optrules.Entry{optrules.Verify},
			Formats: []optrules.Format{optrules.JWT11, optrules.JOSE, optrules.COSE},
			Why:     "the credential names no proof purpose, and its key is always one the issuer lists under assertionMethod; pass assertionMethod or leave the option out",
			Err:     jsonmap.ErrProofPurposeMismatch,
		},
		{
			Options: []string{"WithProofVerificationMethod"},
			Set:     (*credentialOptions).selectsUnreadProof,
			Entries: []optrules.Entry{optrules.Verify},
			Why:     "it picks the proof to check, and a Parse function checks none without WithVerifyProof; pass WithVerifyProof as well, or pass it to Verify",
		},
		{
			Options: []string{"WithExpectedProofPurpose"},
			Set:     (*credentialOptions).expectsUncheckedPurpose,
			Entries: []optrules.Entry{optrules.Verify},
			Why:     "a Parse function compares the purpose of no proof without WithVerifyProof; pass WithVerifyProof as well, or pass it to Verify",
		},
		{
			Options: []string{"WithLegacyDocuments"},
			Set:     (*credentialOptions).acceptsLegacyDocuments,
			Entries: []optrules.Entry{optrules.Build, optrules.Sign, optrules.Attach},
			Why:     "it lets Verify accept documents older releases signed, and the SDK signs conforming documents only; pass it to Verify or a Parse function",
		},
		{
			Options: []string{"WithKnownContexts"},
			Set:     (*credentialOptions).approvesContexts,
			Entries: []optrules.Entry{optrules.Build, optrules.Sign, optrules.Attach},
			Why:     "it approves contexts for Verify, and a build or a sign validates none (VC Data Integrity 1.0 §4.6 is the verifier's step); pass it to Verify or a Parse function",
		},
		{
			Options: []string{"WithAcceptKey", "WithAcceptRevokedKeys"},
			Set:     (*credentialOptions).setsKeyRule,
			Entries: []optrules.Entry{optrules.Build, optrules.Sign, optrules.Attach},
			Why:     "it says which revoked or expired keys Verify accepts and does not decide which key may sign; pass it to Verify or a Parse function",
		},
	},
}

// The predicates below read whether the caller passed an option, one per
// option or family the table names. They sit beside the table so a new
// field is added here too; TestEveryCredentialOptionIsDecided checks every
// exported option is decided.

func (o *credentialOptions) hasKid() bool { return o.verificationMethodKey != "" }

// hasSDOptions reports whether any SD-JWT option was set.
func (o *credentialOptions) hasSDOptions() bool {
	return len(o.sdDisclosures) > 0 || len(o.sdSelectivePaths) > 0 || o.sdAlg != "" || o.sdShuffle || len(o.sdDecoys) > 0
}

func (o *credentialOptions) hasKBOptions() bool { return o.kb.Set() }

func (o *credentialOptions) hasKBBoundsOnly() bool { return o.kb.BoundsOnly() }

func (o *credentialOptions) waivesKB() bool { return o.kb.NotRequired }

func (o *credentialOptions) contradictsKB() bool { return o.kb.Contradicts() }

func (o *credentialOptions) bindsHolder() bool { return o.bindHolder }

func (o *credentialOptions) replacesProof() bool { return o.replaceProof }

func (o *credentialOptions) hasExpectedAudience() bool { return o.expectedAudience != "" }

func (o *credentialOptions) checksRevocation() bool { return o.isCheckRevocation }

func (o *credentialOptions) selectsProof() bool { return o.proofVerificationMethod != "" }

// expectsAnotherPurpose reports whether the caller expects a purpose other
// than the one every credential secured as a token is verified under.
func (o *credentialOptions) expectsAnotherPurpose() bool {
	return o.diProofPurpose() != "assertionMethod"
}

// selectsUnreadProof reports whether the caller picks a proof in a call that
// reads none: without the proof check, only WithCheckExpiration does, for the
// exp and nbf of a JwtProof2020 proof.
func (o *credentialOptions) selectsUnreadProof() bool {
	return o.selectsProof() && !o.isVerifyProof && !o.isCheckExpiration
}

func (o *credentialOptions) expectsUncheckedPurpose() bool {
	return o.expectedProofPurpose != "" && !o.isVerifyProof
}

func (o *credentialOptions) approvesContexts() bool { return len(o.knownContexts) > 0 }

func (o *credentialOptions) setsKeyRule() bool { return o.keyRule.IsSet() }

// checkOptions parses opts and refuses one that does not apply at this entry
// and format. Every public entry calls it first, before any DID is resolved
// or anything is signed.
func checkOptions(opts []CredentialOpt, at optrules.Entry, f optrules.Format) (*credentialOptions, error) {
	if err := optrules.RefuseNil(opts); err != nil {
		return nil, err
	}
	o := getOptions(opts...)
	if err := credentialRules.Check(o, at, f); err != nil {
		return nil, err
	}
	if err := o.keyRule.Err(); err != nil {
		return nil, err
	}
	return o, nil
}

// checkVerifyOptions is checkOptions for Verify, which always checks the proof.
func checkVerifyOptions(opts []CredentialOpt, f optrules.Format) error {
	_, err := checkOptions(append(opts[:len(opts):len(opts)], WithVerifyProof()), optrules.Verify, f)
	return err
}
