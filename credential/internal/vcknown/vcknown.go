// Package vcknown lets vp read what a caller said about the contexts of
// credentials, vc.WithKnownContexts and vc.WithContextLoader passed through
// vp.WithVCValidation. vp holds those options only as vc.CredentialOpt
// functions it cannot read, so vc sets Contexts and Loader when it is
// initialised, as it sets didmemo.CredentialOption.
package vcknown

import "github.com/pilacorp/go-credential-sdk/credential/common/processor"

// Contexts returns the values vc.WithKnownContexts approves among vcOpts, a
// []vc.CredentialOpt. It returns nil for anything else. vc sets it in init and
// it is not written afterwards; vp imports vc, so it is set before vp reads it.
var Contexts func(vcOpts any) []interface{}

// Loader returns the loader vc.WithContextLoader sets among vcOpts, nil when it
// sets none. It is set as Contexts is.
var Loader func(vcOpts any) processor.ContextLoaderFunc
