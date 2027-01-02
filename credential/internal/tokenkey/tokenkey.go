// Package tokenkey holds the rule on the type of a key that signs a token of
// VC-JOSE-COSE: vc+jwt, vc+sd-jwt, vc+cose and the vp ones. The builders ask it in
// verificationmethod and Verify in signerkey, so none signs what the other refuses.
//
// A VC or VP 1.1 JWT is not held to it: "The key discovery is out of the scope of this
// specification" (VC Data Model 1.1 §6.3.1). Nor is a proof on a JSON document.
package tokenkey

import (
	"fmt"
	"strings"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
)

// Method is what the rule reads of a verification method.
type Method struct {
	ID, Type             string // ID is absolute
	HasJWK               bool   // it has a publicKeyJwk
	HexKey, MultibaseKey string // publicKeyHex and publicKeyMultibase
}

// IsJWK reports whether m is a JsonWebKey with publicKeyJwk as its only key material:
// the type and property VC-JOSE-COSE §4.2 requires of a method used with it, and the
// single material property CID 1.0 §2.2.1 requires.
func (m Method) IsJWK() bool {
	return m.Type == "JsonWebKey" && m.HasJWK && m.HexKey == "" && m.MultibaseKey == ""
}

// Check refuses a method that may not sign a token of signer: one that is not a
// JsonWebKey (IsJWK), which VC-JOSE-COSE §4.2 requires with a controlled identifier
// document.
//
// A method of another type is taken only from the document of signer itself, when
// signer is a DID and the id has a fragment: released versions signed with those.
// signer is "" for a presentation that names no holder, which the document of the key
// signs.
func Check(signer string, m Method) error {
	document, _, hasFragment := strings.Cut(m.ID, "#")
	own := hasFragment && strings.HasPrefix(document, "did:") && (signer == "" || signer == document)
	if own || m.IsJWK() {
		return nil
	}
	return fmt.Errorf("verification method %q of type %q cannot sign a JOSE or COSE token of %q: a key of another document, a key whose id has no \"#\" and a key of a signer that is not a DID need the type JsonWebKey with the key in publicKeyJwk only",
		errtext.Clip(m.ID), errtext.Clip(m.Type), errtext.Clip(signer))
}
