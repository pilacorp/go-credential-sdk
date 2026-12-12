// Package jwtbind checks that the body of a document with a JwtProof2020
// proof says what its signed JWT says. Bind compares the claims it is given
// and says nothing about who signed them: its callers check the signature,
// crypto.VerifyJwtProof before Bind and jsonmap after it (signerkey.Verify),
// and act on neither result alone, which is why it is not exported.
package jwtbind

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/pilacorp/go-credential-sdk/credential/internal/didjwtvc"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
)

// ErrBinding is crypto.ErrJwtProofBinding, which documents it.
var ErrBinding = errors.New("JwtProof2020 body binding failed")

// Bind checks that the JWT payload claims, decoded by the caller, cover body, the document the proof is
// attached to (its proof member is ignored): every member of body is in the
// vc or vp claim or moved to the registered claim VCDM 1.1 §6.3.1 names
// (mapping.go), or body is what did-jwt-vc decodes from the JWT
// (didjwtvc.go). presentation selects the vp claim and the presentation
// moves. crypto.VerifyJwtProof takes it from the document's type, jsonmap from
// its caller or the document's type, never from the JWT; the JWT must carry
// the matching claim and not the other (RFC 8725 §3.12), which Bind checks
// for both callers. A failure wraps ErrBinding.
func Bind(body, claims map[string]interface{}, presentation bool) error {
	if _, _, err := jwtutil.KindClaims(claims); err != nil {
		return fmt.Errorf("JWT %w: %w", err, ErrBinding)
	}
	claimKey := "vc"
	if presentation {
		claimKey = "vp"
	}
	raw, ok := claims[claimKey]
	if !ok {
		return bindingErr(fmt.Sprintf("JWT payload has no %s claim", claimKey))
	}
	container, ok := raw.(map[string]interface{})
	if !ok {
		return bindingErr(fmt.Sprintf("JWT %s claim is not a JSON object", claimKey))
	}

	// The body is the VCDM 1.1 §6.3.1 mapping form, or what did-jwt-vc
	// decodes from this JWT; the second is tried only when the first fails,
	// so the common mapped body pays nothing for it.
	var decoded *didjwtvc.Decoded
	if err := checkMappedBody(body, container, claims, presentation); err != nil {
		d, matched := didJwtVcForm(claims, body, presentation)
		if !matched {
			return fmt.Errorf("body does not match the JWT at %v, nor the object did-jwt-vc decodes from it: %w", err, ErrBinding)
		}
		decoded = &d
	}
	// Either way the body may show a member whose value has a second signed
	// copy: a registered claim, or a member of the vc or vp claim the decoder
	// left nested or overrode. Those must say the same as the body. A member
	// of the payload's own credentialSubject that vc.credentialSubject
	// overrides is dropped by did-jwt-vc and not compared here.
	if err := checkRegisteredClaims(claims, body, movesFor(presentation)); err != nil {
		return err
	}
	if decoded != nil {
		if err := checkNestedMembers(*decoded); err != nil {
			return err
		}
	}
	return nil
}

// jsonDeepEqual compares two values by normalizing them through a JSON
// round-trip and then using reflect.DeepEqual. This ensures that values
// parsed from different JSON sources compare correctly regardless of
// concrete Go types (e.g. CredentialData vs map[string]interface{}).
func jsonDeepEqual(a, b interface{}) bool {
	aj, err := json.Marshal(a)
	if err != nil {
		return false
	}
	bj, err := json.Marshal(b)
	if err != nil {
		return false
	}
	var av, bv interface{}
	if err := json.Unmarshal(aj, &av); err != nil {
		return false
	}
	if err := json.Unmarshal(bj, &bv); err != nil {
		return false
	}
	return reflect.DeepEqual(av, bv)
}

func bindingErr(msg string) error {
	return fmt.Errorf("%s: %w", msg, ErrBinding)
}

// memberErr names the body member at which the mapping check failed;
// Bind wraps it once both forms have failed.
func memberErr(key string) error {
	return fmt.Errorf("member %q", errtext.Clip(key))
}
