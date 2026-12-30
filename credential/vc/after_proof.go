package vc

import (
	"fmt"
	"slices"

	"github.com/pilacorp/go-credential-sdk/credential/internal/diproof"
)

// requireProofBeforeStatus refuses WithCheckRevocation without WithVerifyProof.
func (o *credentialOptions) requireProofBeforeStatus() error {
	if o.isCheckRevocation && !o.isVerifyProof {
		return fmt.Errorf("credential verification failed: WithCheckRevocation requires WithVerifyProof — the credential's proof must be verified before fetching its status list")
	}
	return nil
}

// afterProof is what checkAfterProof takes from the form of a credential.
type afterProof struct {
	// issuer is the iss of a VC 1.1 JWT: VC Data Model v1.1 (W3C REC
	// 2022-03-03) §6.3.1 sets the issuer from it when it is present.
	issuer string
	// tokenTimes checks the exp and nbf of the JWT that secures the credential.
	// Nil on a form that leaves them to its proof step.
	tokenTimes func() error
	// jose is set on the forms VC-JOSE-COSE secures (vc+jwt, vc+sd-jwt, vc+cose).
	jose bool
	// signed is the credential in the statements a proof over its RDF signs, nil
	// under any other. The JSON can give a signed value another name or place and
	// keep the proof, so each check that reads the JSON reads signed too.
	signed *diproof.Node
}

// ignoresType reports whether a check passes over an entry of the credential,
// such as one of credentialStatus or credentialSchema, because the SDK does not
// know its type t.
//
// Only the forms VC-JOSE-COSE secures do. Its §5.4 says "If the extension
// mechanism type is not understood, this property MUST be ignored." That speaks of
// a type that is there, so an entry without a well-formed one is checked. No
// standard asks it of any other form, and there a type the SDK does not know does
// not switch off a check the caller asked for.
func (f afterProof) ignoresType(t interface{}, known []string) bool {
	return f.jose && wellFormedType(t) && !slices.ContainsFunc(known, func(k string) bool { return hasType(t, k) })
}

// checkAfterProof runs the checks a caller asks for beside the proof, on every
// form of a credential. The form calls it last: the schema and the status list
// are read from URLs the credential names, which until the proof holds anyone
// may have chosen, and a forged credential is reported as forged, not as
// expired.
//
// A check here that reads one more member of the credential needs that member in
// form.signed (diproof.Node) and in JOSECredential.requireClaimsNotWithheld too. relatedResource is not listed
// there: when it is withheld, what the checks load is held to no digest
// (WithContextLoader says so to the caller).
func checkAfterProof(doc CredentialData, options *credentialOptions, form afterProof) error {
	if options.isValidateSchema {
		if err := validateCredential(doc, options, form); err != nil {
			return fmt.Errorf("credential verification failed: validate credential: %w", err)
		}
	}
	if options.isCheckRevocation {
		if err := checkRevocation(doc, options, form); err != nil {
			return fmt.Errorf("credential verification failed: check revocation: %w", err)
		}
	}
	if options.isCheckExpiration {
		if err := checkExpiration(doc, options.leeway); err != nil {
			return fmt.Errorf("failed to check expiration: %w", err)
		}
		if err := checkExpiration(form.signed.Validity(), options.leeway); err != nil {
			return fmt.Errorf("failed to check expiration: %w", err)
		}
		// The proof step reads exp and nbf. Without one nothing has, so
		// WithCheckExpiration reads them here.
		if !options.isVerifyProof && form.tokenTimes != nil {
			if err := form.tokenTimes(); err != nil {
				return fmt.Errorf("failed to check expiration: %w", err)
			}
		}
	}
	return nil
}
