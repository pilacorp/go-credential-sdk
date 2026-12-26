package vp

import (
	"encoding/json"
	"fmt"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jsonldform"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtbind"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

// ErrNonConformingDocument is wrapped by the error a build, a sign, a parse
// or a Verify returns for a presentation that breaks a MUST of its data
// model: VC Data Model 2.0 §1.3 and §7.1, VC Data Model 1.1 §1.4. It wraps
// jose.ErrMalformed and is the same value as vc.ErrNonConformingDocument. The
// text names the member and the section.
//
// When a JSON presentation is signed, or its Data Integrity or legacy hex proof
// is verified, a form that is not compacted JSON-LD is ErrNotCompactedForm
// alone. A credential it cannot carry is ErrCredentialNotCarried alone there,
// and when it is built.
var ErrNonConformingDocument = vcdm.ErrNonConformingDocument

// ErrUnsupportedYear is vc.ErrUnsupportedYear for a presentation's dates: a
// year outside 0000 to 9999, which this SDK does not read.
var ErrUnsupportedYear = vcdm.ErrUnsupportedYear

// verifiesConformance reports whether this call is a Verify that holds the
// presentation to its data model: every Verify unless the caller passed
// WithLegacyDocuments. A bare Parse does not. A build always does. Signing
// does for a JSON presentation, the one route that signs a parsed document; a
// token signs the bytes its build checked.
//
// On every route the check is the last step of "the proof holds": after the
// signature and after what bounds it (the proof's expiry, the JWT's exp and
// nbf, challenge and domain, the key binding JWT). VC Data Model 2.0 §7.1
// allows that order, and it keeps the securing mechanism's errors first and a
// document nobody signed away from JSON-LD processing, which may ask
// the loader for a context.
func (o *presentationOptions) verifiesConformance() bool {
	return o.isVerifyProof && !o.acceptsLegacyDocuments()
}

// wireForm returns m as it reads on the wire. A built presentation holds Go
// values (a []string type, a time.Time); the rules read JSON.
func wireForm(m PresentationData) (map[string]interface{}, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("failed to encode the presentation: %w", err)
	}
	doc, err := vcdm.DecodeDocument(raw)
	if err != nil {
		return nil, fmt.Errorf("failed to read the presentation: %w", err)
	}
	return doc, nil
}

// requireConformingJSONLD holds a JSON presentation to its data model, less
// what its proof and the checks run with it have covered.
//
// VC Data Model 2.0 §4.13 has a presentation carry objects. Building, signing
// and a proof over the canonical form check that for every presentation
// (checkCarriedCredentials); under a JwtProof2020 only a 2.0 one owes it.
func requireConformingJSONLD(m PresentationData, o vcdm.Options, covered jsonldform.Covered, jsonld processor.JSONLDOptions) error {
	doc, err := wireForm(m)
	if err != nil {
		return err
	}
	if err := vcdm.CheckPresentation(doc, o); err != nil {
		return err
	}
	if vcdm.StartsWithV2(doc["@context"]) {
		if err := checkCarriedCredentials(doc); err != nil {
			return fmt.Errorf("%w (VC Data Model 2.0 §4.13): %w", err, ErrNonConformingDocument)
		}
	}
	return jsonldform.CheckJSON(doc, vpCompactedForm, covered, jsonld)
}

// requireConformingToSign is requireConformingJSONLD for a document about to
// be signed, or to have a proof attached: the caller's own, so no verifier
// limit applies. Every route that calls it checks the compacted form itself,
// after its options.
func requireConformingToSign(m PresentationData, jsonld processor.JSONLDOptions) error {
	if err := vcdm.RefuseSignerVariants(m, "holder"); err != nil {
		return err
	}
	return requireConformingJSONLD(m, vcdm.Options{Sign: true}, jsonldform.Covered{CompactedForm: true}, jsonld)
}

// requireConformingToBuild holds a presentation being built to the rules read
// by member name; NewJSONPresentation checks the credentials it carries. What
// needs JSON-LD processing (the terms, the compacted form) waits for
// requireConformingToSign, so a build reads no context.
func requireConformingToBuild(m PresentationData) error {
	doc, err := wireForm(m)
	if err != nil {
		return err
	}
	return vcdm.CheckPresentation(doc, vcdm.Options{Sign: true})
}

// requireConformingJWT11 holds the presentation of a VC Data Model 1.1 JWT to
// that data model, by member name only (VCDM 1.1 §5.3.1 asks a JSON processor
// for the expected @context values, not for JSON-LD processing). The document
// it judges is the one the JWT decodes to (jwtbind.Decode), so a jti that is
// no URI is refused as the id it stands for. An iss that is no URI is not:
// VCDM 1.1 §4.10 puts no MUST on holder.
//
// A presentation under the 2.0 context is refused: 2.0 is secured by
// VC-JOSE-COSE, whose §1.1.2.1 forbids the vp claim this format is built on.
func requireConformingJWT11(m PresentationData, claims map[string]interface{}, sign bool) error {
	if vcdm.StartsWithV2(m["@context"]) {
		return fmt.Errorf("the presentation names %q, and a VC Data Model 2.0 presentation is not carried in a vp claim (VC-JOSE-COSE §1.1.2.1); the SDK issues it as vp+jwt with NewJOSEPresentation, or, when it carries a VC 1.1 JWT, with NewJWTPresentation under the VC 1.1 context: %w",
			vcdm.ContextV2, ErrNonConformingDocument)
	}
	container, err := wireForm(m)
	if err != nil {
		return err
	}
	doc, err := jwtbind.Decode(container, claims, true)
	if err != nil {
		return err
	}
	if err := vcdm.CheckPresentation(doc, vcdm.Options{Sign: sign}); err != nil {
		return fmt.Errorf("presentation decoded from the JWT (VC Data Model 1.1 §6.3.1): %w", err)
	}
	return nil
}

// requireConformingJOSE holds the payload of a vp+jwt or vp+sd-jwt to VC Data
// Model 2.0: by member name, then as compacted JSON-LD without the claims of
// the token. A root claim no context defines is refused in a document being
// signed and ignored in a received one (jsonldform.CheckToken).
// The builders and the parsers have already held it to the 2.0 context
// (requireV2Presentation).
func requireConformingJOSE(m PresentationData, sign bool, jsonld processor.JSONLDOptions) error {
	return requireConformingPayload(m, sign, func(payload map[string]interface{}) error {
		return jsonldform.CheckPayload(jwtutil.WithoutRegisteredClaims(payload), vpCompactedForm, sign, jsonld)
	})
}

// requireConformingCOSE is requireConformingJOSE for a vp+cose. The claims of
// the token are in the CWT Claims header; only the challenge and the domain
// are in the payload, as nonce and aud, where the SDK writes them
// (NewCOSEPresentation).
func requireConformingCOSE(m PresentationData, sign bool, jsonld processor.JSONLDOptions) error {
	return requireConformingPayload(m, sign, func(payload map[string]interface{}) error {
		return jsonldform.Check(jwtutil.WithoutMembers(payload, "nonce", "aud"), vpCompactedForm, jsonld)
	})
}

// requireConformingPayload judges an enveloped payload by member name, then with
// asJSONLD.
func requireConformingPayload(m PresentationData, sign bool, asJSONLD func(payload map[string]interface{}) error) error {
	payload, err := wireForm(m)
	if err != nil {
		return err
	}
	return jsonldform.After(vcdm.CheckPresentation(payload, vcdm.Options{Sign: sign}), func() error { return asJSONLD(payload) })
}
