package vp

import "fmt"

// checkAfterProof runs the checks a caller asks for beside the proof, on every
// form of a presentation. The form calls it last: each credential costs a DID
// resolution and a proof check, so a presentation the holder's own proof
// refuses costs none, and a forged one is reported as forged, not as expired.
//
// credentialsFailed is the text a form puts before the error of a credential.
// tokenTimes checks the exp and nbf of the JWT that secures the presentation;
// nil on a form that leaves them to its proof step.
//
// A check here that reads one more member of the presentation needs that member
// in JOSEPresentation.requireClaimsNotWithheld too. verifiableCredential is not
// listed there: a vp+sd-jwt that withholds it verifies as one that carries no
// credential.
func checkAfterProof(doc PresentationData, options *presentationOptions, credentialsFailed string, tokenTimes func() error) error {
	if options.isValidateVC {
		if err := verifyCredentials(doc, options); err != nil {
			return fmt.Errorf("%s: %w", credentialsFailed, err)
		}
	}
	if options.isCheckExpiration {
		if err := checkExpiration(doc, options.leeway); err != nil {
			return fmt.Errorf("failed to check expiration: %w", err)
		}
		// The proof step reads exp and nbf. Without one nothing has, so
		// WithCheckExpiration reads them here.
		if !options.isVerifyProof && tokenTimes != nil {
			if err := tokenTimes(); err != nil {
				return fmt.Errorf("failed to check expiration: %w", err)
			}
		}
	}
	return nil
}
