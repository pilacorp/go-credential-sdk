package jwtbind

import (
	"fmt"
	"sort"

	"github.com/pilacorp/go-credential-sdk/credential/internal/didjwtvc"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
)

// A JwtProof2020 body that fails the VCDM 1.1 §6.3.1 mapping check is
// accepted when it equals what did-jwt-vc, the library that defined
// JwtProof2020, gives for the signed JWT (internal/didjwtvc). That object
// keeps the claims §6.3.1 does not map to a data model property (iat,
// nonce, and aud of a credential; a presentation's aud becomes its verifier)
// and keeps some members of the vc or vp claim nested beside the top-level
// ones. Every member of it comes from the signed payload.
//
// Some objects did-jwt-vc returns are refused, because the top level, which
// is what a reader sees, hides or contradicts something the JWT signs under vc
// or vp (checkNestedMembers) or in a registered claim (checkRegisteredClaims).
// For example:
//   - a member that is only under vc or vp. The decoder leaves there every
//     member but @context, type, credentialSubject, verifiableCredential and,
//     of a credential, its additionalPropNames, so an expirationDate with no
//     exp, or an issuer with no iss, is out of sight of the checks that read
//     the top level;
//   - a date there that is not the instant the decoder set from nbf, iat or
//     exp (an exp of 1900000000.5 gives .500, so a vc.expirationDate of the
//     whole second differs, while the mapping form, which shows that date at
//     the top level, binds it to exp's second);
//   - an issuer or holder object there with members the top-level object
//     lacks; when one of the two is a string, only the ids are compared.
//
// Payloads the decoder port does not cover are listed in internal/didjwtvc.

// didJwtVcForm decodes claims as did-jwt-vc does and reports whether body,
// without its proof, is that object.
func didJwtVcForm(claims, body map[string]interface{}, isVP bool) (didjwtvc.Decoded, bool) {
	decode := didjwtvc.DecodeCredential
	if isVP {
		// Decoding parses every credential the JWT holds. The body's count
		// is bounded by the caller (vp WithMaxCredentials), the JWT's is
		// not, and an object with another count cannot equal the body.
		held, ok := body["verifiableCredential"].([]interface{})
		if !ok || len(held) != didjwtvc.CredentialCount(claims) {
			return didjwtvc.Decoded{}, false
		}
		decode = didjwtvc.DecodePresentation
	}
	d, err := decode(claims)
	if err != nil || !jsonDeepEqual(withoutProof(body), withoutProof(d.Form)) {
		return didjwtvc.Decoded{}, false
	}
	return d, true
}

// checkNestedMembers checks that each member of the vc or vp claim the
// decoder left nested or overrode says the same as the top-level member a
// reader sees: later checks read the top level, the SDK's VC-JWT path reads
// the vc claim. Members are taken in sorted order, so the one an error names
// does not change from run to run.
func checkNestedMembers(d didjwtvc.Decoded) error {
	members := make([]string, 0, len(d.Nested))
	for member := range d.Nested {
		members = append(members, member)
	}
	sort.Strings(members)
	for _, member := range members {
		top, present := memberAt(d.Form, member)
		if !present {
			return fmt.Errorf("member %q is signed only under the JWT's vc or vp claim, where a reader of the top level does not see it: %w",
				errtext.Clip(member), ErrBinding)
		}
		for _, v := range d.Nested[member] {
			if !copiesAgree(member, top, v) {
				return disagreeErr(member)
			}
		}
	}
	return nil
}

// copiesAgree reports whether two signed copies of member say the same. An
// issuer or holder written as a string names only its id, so against it only
// the id is compared; the decoder builds the top-level object from iss and the
// payload's issuer member. Otherwise sameAsSigned.
func copiesAgree(member string, a, b interface{}) bool {
	if isParty(member) {
		_, aID := a.(string)
		_, bID := b.(string)
		if aID || bID {
			a, b = partyID(a), partyID(b)
		}
	}
	return sameAsSigned(member, a, b)
}

func withoutProof(m map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		if k != "proof" {
			out[k] = v
		}
	}
	return out
}

func disagreeErr(member string) error {
	return fmt.Errorf("member %q differs from another signed value in the JWT: %w", errtext.Clip(member), ErrBinding)
}
