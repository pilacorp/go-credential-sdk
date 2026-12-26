// Package keyrule holds what the options of one vc or vp call say about the
// keys that may verify: WithAcceptKey, the verifier's own rule, and
// WithAcceptRevokedKeys, the short form of one. Both packages keep a
// Rule in their options, so the two options mean the same in both.
package keyrule

import (
	"fmt"
	"slices"
	"time"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// Rule collects the options of one call in their order. Of the two forms the
// later one is used, as of WithResolver and WithBaseURL. The zero Rule leaves
// the default of verificationmethod.VerificationMethodEntry.RequireUsableToVerify.
type Rule struct {
	accept  didresolver.AcceptKeyFunc
	reasons []string // what accept was made of, when the short form is in use
	err     error
}

// UseAcceptKey is WithAcceptKey; nil changes nothing.
func (r *Rule) UseAcceptKey(accept didresolver.AcceptKeyFunc) {
	if accept != nil {
		r.accept, r.reasons = accept, nil
	}
}

// AddReasons is WithAcceptRevokedKeys. A call it refuses is refused by
// Err, whatever options follow.
func (r *Rule) AddReasons(reasons ...string) {
	if err := checkReasons(reasons); err != nil {
		if r.err == nil {
			r.err = err
		}
		return
	}
	r.reasons = append(slices.Clip(r.reasons), reasons...)
	r.accept = acceptReasons(r.reasons)
}

// IsSet reports whether an option gave a rule, one Err refuses included.
func (r *Rule) IsSet() bool { return r.accept != nil || r.err != nil }

// Err wraps jose.ErrInvalidArgument when AddReasons was given no reason, the
// empty string or keyCompromise.
func (r *Rule) Err() error { return r.err }

// AcceptKey returns the rule, nil for the default.
func (r *Rule) AcceptKey() didresolver.AcceptKeyFunc { return r.accept }

func checkReasons(reasons []string) error {
	if len(reasons) == 0 {
		return fmt.Errorf("%w: WithAcceptRevokedKeys needs at least one reason; leave it out to accept no revoked key", jose.ErrInvalidArgument)
	}
	for _, reason := range reasons {
		if reason == "" || verificationmethod.IsHardRevocationReason(reason) {
			return fmt.Errorf("%w: WithAcceptRevokedKeys does not take the reason %q: such a key may be in other hands", jose.ErrInvalidArgument, reason)
		}
	}
	return nil
}

// acceptReasons is didresolver.AcceptRevokedKeys, which the
// digitalcredential release this module is built with may not have. It asks
// DefaultAcceptKey without the reason, since a release before that function
// kept a key revoked for some.
func acceptReasons(reasons []string) didresolver.AcceptKeyFunc {
	return func(k didresolver.KeyInfo) bool {
		if slices.Contains(reasons, k.RevocationReason) {
			k.Revoked = time.Time{}
		}
		k.RevocationReason = ""
		return didresolver.DefaultAcceptKey(k)
	}
}
