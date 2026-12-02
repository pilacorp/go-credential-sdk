package vp

import (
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
			Option:  "WithVerificationMethodKey",
			Set:     func(o *presentationOptions) bool { return o.verificationMethodKey != "" },
			Entries: []optrules.Entry{optrules.Sign, optrules.Attach},
			Formats: []optrules.Format{optrules.JWT11, optrules.JOSE},
			Why:     "the header's kid was fixed when the token was built; pass it to NewJWTPresentation or NewJOSEPresentation",
		},
		{
			Option:  "WithChallenge or WithDomain",
			Set:     func(o *presentationOptions) bool { return o.challenge != "" || o.domain != "" },
			Entries: []optrules.Entry{optrules.Attach},
			Formats: []optrules.Format{optrules.JWT11, optrules.JOSE},
			Why:     "the signature already covers the signing input; pass them to NewJWTPresentation or NewJOSEPresentation before GetSigningInput, or sign with AddProofByProvider",
		},
		{
			Option:  "WithChallenge or WithDomain",
			Set:     func(o *presentationOptions) bool { return o.challenge != "" || o.domain != "" },
			Entries: []optrules.Entry{optrules.Build},
			Formats: []optrules.Format{optrules.JSONLD},
			Why:     "a JSON-LD presentation carries them in its proof, which is written when signing; pass them to AddProof or AddProofByProvider",
		},
		{
			Option:  "WithChallenge or WithDomain",
			Set:     func(o *presentationOptions) bool { return o.challenge != "" || o.domain != "" },
			Entries: []optrules.Entry{optrules.Verify},
			Why:     "they set what the holder signs; to check them pass WithExpectedChallenge or WithExpectedDomain",
		},
		{
			Option: "WithChallenge, WithDomain or WithVerificationMethodKey",
			Set: func(o *presentationOptions) bool {
				return o.challenge != "" || o.domain != "" || o.verificationMethodKey != ""
			},
			Entries: []optrules.Entry{optrules.Attach},
			Formats: []optrules.Format{optrules.JSONLD},
			Why:     "the proof arrives signed and covers them; set proof.Challenge, proof.Domain and proof.VerificationMethod on the proof you sign",
		},
		{
			Option:  "WithSDSelectivePaths or WithSDHashAlgorithm",
			Set:     (*presentationOptions).hasSDOptions,
			Entries: []optrules.Entry{optrules.Verify},
			Formats: []optrules.Format{optrules.JSONLD, optrules.JWT11},
			Why:     "they shape a vp+sd-jwt the holder builds, and this presentation carries no disclosures; drop them",
		},
		{
			Option:  "WithSDSelectivePaths or WithSDHashAlgorithm",
			Set:     (*presentationOptions).hasSDOptions,
			Formats: []optrules.Format{optrules.JSONLD, optrules.JWT11},
			Why:     "selective disclosure of a presentation is issued only as vp+sd-jwt; use NewJOSEPresentation",
		},
		{
			Option:  "WithSDSelectivePaths or WithSDHashAlgorithm",
			Set:     (*presentationOptions).hasSDOptions,
			Entries: []optrules.Entry{optrules.Sign, optrules.Attach},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "the disclosures are fixed when the presentation is built; pass them to NewJOSEPresentation",
		},
		{
			Option:  "WithSDSelectivePaths or WithSDHashAlgorithm",
			Set:     (*presentationOptions).hasSDOptions,
			Entries: []optrules.Entry{optrules.Verify},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "they shape the presentation the holder builds, and a token keeps the disclosures it carries; drop them",
		},
		{
			Option:  "WithSDHashAlgorithm",
			Set:     func(o *presentationOptions) bool { return o.sdAlg != "" && len(o.sdSelectivePaths) == 0 },
			Entries: []optrules.Entry{optrules.Build},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "without WithSDSelectivePaths nothing is disclosable, so the presentation is a vp+jwt and carries no _sd_alg; pass WithSDSelectivePaths as well",
		},
		{
			Option:  "WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew",
			Set:     func(o *presentationOptions) bool { return o.kb.Set() },
			Formats: []optrules.Format{optrules.JSONLD, optrules.JWT11},
			Why:     "only vp+sd-jwt carries a key binding JWT",
		},
		{
			Option:  "WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew",
			Set:     func(o *presentationOptions) bool { return o.kb.Set() },
			Entries: []optrules.Entry{optrules.Build, optrules.Sign, optrules.Attach},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "they state what a verifier requires of a presentation; pass them to Verify or ParseJOSEPresentation",
		},
		{
			Option:  "WithKBJWTMaxAge or WithKBJWTClockSkew",
			Set:     func(o *presentationOptions) bool { return o.kb.Set() && !o.kb.Required },
			Entries: []optrules.Entry{optrules.Verify},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "they bound the key binding JWT that WithKBJWT requires; pass WithKBJWT as well",
		},
		{
			Option:  "WithReplaceProof",
			Set:     func(o *presentationOptions) bool { return o.replaceProof },
			Entries: []optrules.Entry{optrules.Sign, optrules.Attach},
			Formats: []optrules.Format{optrules.JSONLD},
			Why:     "proofs are appended to the proof set, not replaced; build a new presentation without the proof to re-sign",
		},
	},
}

// hasSDOptions reports whether any vp+sd-jwt issuing option was set. Kept
// beside the table so a new SD option is added here too.
func (o *presentationOptions) hasSDOptions() bool {
	return len(o.sdSelectivePaths) > 0 || o.sdAlg != ""
}

// checkOptions parses opts and refuses one that does not apply at this entry
// and format. Every public entry calls it first, before any DID is resolved
// or anything is signed.
func checkOptions(opts []PresentationOpt, at optrules.Entry, f optrules.Format) (*presentationOptions, error) {
	o := getOptions(opts...)
	if err := presentationRules.Check(o, at, f); err != nil {
		return nil, err
	}
	return o, nil
}
