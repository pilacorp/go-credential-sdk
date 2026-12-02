package vc

import (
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
			Option:  "WithVerificationMethodKey",
			Set:     func(o *credentialOptions) bool { return o.verificationMethodKey != "" },
			Entries: []optrules.Entry{optrules.Sign, optrules.Attach},
			Formats: []optrules.Format{optrules.JWT11, optrules.JOSE},
			Why:     "the header's kid was fixed when the token was built; pass it to NewJWTCredential or NewJOSECredential",
		},
		{
			Option:  "WithVerificationMethodKey",
			Set:     func(o *credentialOptions) bool { return o.verificationMethodKey != "" },
			Entries: []optrules.Entry{optrules.Attach},
			Formats: []optrules.Format{optrules.JSONLD},
			Why:     "the proof arrives signed and its verificationMethod is part of what the signature covers; set proof.VerificationMethod on the proof you sign",
		},
		{
			Option:  "WithSD*",
			Set:     (*credentialOptions).hasSDOptions,
			Entries: []optrules.Entry{optrules.Verify},
			Formats: []optrules.Format{optrules.JSONLD, optrules.JWT11},
			Why:     "they shape a vc+sd-jwt the issuer builds, and this credential carries no disclosures; drop them",
			Err:     ErrSDJWTRequiresJOSE,
		},
		{
			Option:  "WithSD*",
			Set:     (*credentialOptions).hasSDOptions,
			Formats: []optrules.Format{optrules.JSONLD, optrules.JWT11},
			Why:     "selective disclosure is issued only as vc+sd-jwt; use NewJOSECredential",
			Err:     ErrSDJWTRequiresJOSE,
		},
		{
			Option:  "WithSD*",
			Set:     (*credentialOptions).hasSDOptions,
			Entries: []optrules.Entry{optrules.Sign, optrules.Attach},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "the disclosures were fixed when the token was built; pass them to NewJOSECredential",
		},
		{
			Option:  "WithSD*",
			Set:     (*credentialOptions).hasSDOptions,
			Entries: []optrules.Entry{optrules.Verify},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "they shape the token the issuer builds, and a token keeps the disclosures it carries; drop them",
		},
		{
			Option: "WithSDHashAlgorithm",
			Set: func(o *credentialOptions) bool {
				return o.sdAlg != "" && len(o.sdSelectivePaths) == 0 && len(o.sdDecoys) == 0 &&
					len(o.sdDisclosures) == 0 && !o.bindHolder
			},
			Entries: []optrules.Entry{optrules.Build},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "without WithSDSelectivePaths, WithSDDecoyDigests, WithSDDisclosures or WithConfirmationKey the credential is a vc+jwt and carries no _sd_alg; pass one of them as well",
		},
		{
			Option:  "WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew",
			Set:     func(o *credentialOptions) bool { return o.kb.Set() },
			Formats: []optrules.Format{optrules.JSONLD, optrules.JWT11},
			Why:     "only vc+sd-jwt carries a key binding JWT",
		},
		{
			Option:  "WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew",
			Set:     func(o *credentialOptions) bool { return o.kb.Set() },
			Entries: []optrules.Entry{optrules.Build, optrules.Sign, optrules.Attach},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "they state what a verifier requires of a presented credential; pass them to Verify or ParseJOSECredential",
		},
		{
			Option:  "WithKBJWTMaxAge or WithKBJWTClockSkew",
			Set:     func(o *credentialOptions) bool { return o.kb.Set() && !o.kb.Required },
			Entries: []optrules.Entry{optrules.Verify},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "they bound the key binding JWT that WithKBJWT requires; pass WithKBJWT as well",
		},
		{
			Option:  "WithConfirmationKey",
			Set:     func(o *credentialOptions) bool { return o.bindHolder },
			Formats: []optrules.Format{optrules.JSONLD, optrules.JWT11},
			Why:     "only vc+sd-jwt binds a holder key; issue the credential with NewJOSECredential",
		},
		{
			Option:  "WithConfirmationKey",
			Set:     func(o *credentialOptions) bool { return o.bindHolder },
			Entries: []optrules.Entry{optrules.Sign, optrules.Attach, optrules.Verify},
			Formats: []optrules.Format{optrules.JOSE},
			Why:     "cnf is written when the token is built; pass it to NewJOSECredential",
		},
		{
			Option:  "WithReplaceProof",
			Set:     func(o *credentialOptions) bool { return o.replaceProof },
			Entries: []optrules.Entry{optrules.Sign, optrules.Attach},
			Formats: []optrules.Format{optrules.JSONLD},
			Why:     "proofs are appended to the proof set, not replaced; build a new credential without the proof to re-sign",
		},
	},
}

// hasSDOptions reports whether any SD-JWT option was set. Kept beside the
// table so a new sd* field is added here too.
func (o *credentialOptions) hasSDOptions() bool {
	return len(o.sdDisclosures) > 0 || len(o.sdSelectivePaths) > 0 || o.sdAlg != "" || o.sdShuffle || len(o.sdDecoys) > 0
}

// checkOptions parses opts and refuses one that does not apply at this entry
// and format. Every public entry calls it first, before any DID is resolved
// or anything is signed.
func checkOptions(opts []CredentialOpt, at optrules.Entry, f optrules.Format) (*credentialOptions, error) {
	o := getOptions(opts...)
	if err := credentialRules.Check(o, at, f); err != nil {
		return nil, err
	}
	return o, nil
}
