package vc

import "fmt"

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
	// jose is set on the forms VC-JOSE-COSE secures (vc+jwt, vc+sd-jwt, vc+cose),
	// whose §5.4 says what to do with a credentialStatus type nobody knows.
	jose bool
}

// checkAfterProof runs the checks a caller asks for beside the proof, on every
// form of a credential. The form calls it last: the schema and the status list
// are read from URLs the credential names, which until the proof holds anyone
// may have chosen, and a forged credential is reported as forged, not as
// expired.
//
// A check here that reads one more member of the credential needs that member in
// JOSECredential.requireClaimsNotWithheld too. relatedResource is not listed
// there: when it is withheld, what the checks load is held to no digest
// (WithContextLoader says so to the caller).
func checkAfterProof(doc CredentialData, options *credentialOptions, form afterProof) error {
	if options.isValidateSchema {
		if err := validateCredential(doc, options); err != nil {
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
