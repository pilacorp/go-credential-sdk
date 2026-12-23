// Package vcknown lets vp read the @context values a caller approved for
// credentials, vc.WithKnownContexts passed through vp.WithVCValidation. vp
// holds those options only as vc.CredentialOpt functions it cannot read, so
// vc sets Contexts when it is initialised, as it sets
// didmemo.CredentialOption.
package vcknown

// Contexts returns the values vc.WithKnownContexts approves among vcOpts, a
// []vc.CredentialOpt. It returns nil for anything else. vc sets it in init and
// it is not written afterwards; vp imports vc, so it is set before vp reads it.
var Contexts func(vcOpts any) []interface{}
