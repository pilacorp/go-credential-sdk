package vp

import (
	"fmt"

	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// envelopeJOSECredential wraps a signed vc+jwt or vc+sd-jwt in the VCDM 2.0
// §4.13 EnvelopedVerifiableCredential that a presentation carries: the token
// goes in a data: URL whose media type names the scheme that secured it. A
// vp+jwt and a JSON presentation build the same envelope.
func envelopeJOSECredential(i int, cred *vc.JOSECredential) (map[string]interface{}, error) {
	serialized, err := cred.Serialize()
	if err != nil {
		return nil, fmt.Errorf("failed to serialize credential at index %d: %w", i, err)
	}

	return envelopeToken(i, serialized)
}

// envelopeToken builds the envelope of a credential already serialized: a
// JSON presentation has the token in hand, so serializing again cost a second
// pass per credential.
func envelopeToken(i int, serialized interface{}) (map[string]interface{}, error) {
	// The assertion cannot be skipped here: signingInput and signature
	// belong to vc.JOSECredential and are not reachable from this package.
	// Swallowing a failed assertion left credStr empty, and the error then
	// came out of envelopeMediaType as "credential is not signed" — right
	// by accident, about the wrong thing.
	credStr, ok := serialized.(string)
	if !ok {
		return nil, fmt.Errorf("credential at index %d serialized to %T, want a token string", i, serialized)
	}
	mediaType, err := envelopeMediaType(credStr)
	if err != nil {
		return nil, fmt.Errorf("credential at index %d: %w", i, err)
	}
	return map[string]interface{}{
		"@context": []interface{}{vcdm.ContextV2},
		"type":     []interface{}{vc.TypeEnvelopedVC},
		"id":       fmt.Sprintf("data:application/%s,%s", mediaType, credStr),
	}, nil
}

// envelopeForJSONPresentation replaces, in a JSON presentation's serialized
// verifiableCredential list, each vc+jwt or vc+sd-jwt token with its envelope,
// so the presentation's Data Integrity proof covers it (VCDM 2.0 §4.13). creds
// is the list m was serialized from, index for index.
func envelopeForJSONPresentation(m PresentationData, creds []vc.Credential) error {
	list, ok := m["verifiableCredential"].([]interface{})
	if !ok {
		return nil
	}
	for i, cred := range creds {
		switch cred.(type) {
		case *vc.JOSECredential:
			// SDK policy, as for vp+jwt: an envelope sits in a VCDM 2.0
			// presentation. The envelope carries its own v2 @context, but
			// beside a v1 presentation @context the two redefine protected
			// terms and the proof cannot be made at all.
			if first := vcdm.FirstContext(m["@context"]); first != vcdm.ContextV2 {
				return fmt.Errorf("%w: credential at index %d is a vc+jwt or vc+sd-jwt credential, "+
					"which needs the presentation's @context to start with %s",
					ErrCredentialNotObject, i, vcdm.ContextV2)
			}
			// list[i] is the token serializePresentationContents already
			// wrote for this credential.
			envelope, err := envelopeToken(i, list[i])
			if err != nil {
				return err
			}
			list[i] = envelope
		case *vc.JWTCredential:
			return fmt.Errorf("%w: credential at index %d was built with NewJWTCredential; "+
				"present it with NewJWTPresentation", ErrCredentialNotObject, i)
		}
	}
	return nil
}
