package vp

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/util"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// extractFieldFromMap returns the value at a dot-notation path in a
// presentation's data map (e.g. "holder" or "verifiableCredential.0.id"), or
// nil if any segment is missing or a non-map is traversed.
func extractFieldFromMap(m PresentationData, path string) interface{} {
	current := interface{}(map[string]interface{}(m))
	for _, part := range strings.Split(path, ".") {
		mm, ok := current.(map[string]interface{})
		if !ok {
			return nil
		}
		val, exists := mm[part]
		if !exists {
			return nil
		}
		current = val
	}
	return current
}

// checkExpiration checks the validity period the presentation states (vcdm.CheckValidity),
// widened by leeway on both sides to absorb clock skew.
func checkExpiration(c PresentationData, leeway time.Duration) error {
	return vcdm.CheckValidity("presentation", c, leeway)
}

// checkChallengeAndDomain enforces WithExpectedChallenge / WithExpectedDomain
// against the nonce and aud claims, which challengeDomainClaims writes. Every
// presentation that carries them as claims (vp+jwt, VC 1.1 JWT, vp+cose) calls
// it after the signature is verified, so the values compared are the signed
// ones.
func checkChallengeAndDomain(claims map[string]interface{}, options *presentationOptions) error {
	if options.expectedChallenge != "" {
		nonce, _ := claims["nonce"].(string)
		if nonce != options.expectedChallenge {
			return fmt.Errorf("nonce %.64q does not match expected challenge %q", nonce, options.expectedChallenge)
		}
	}
	return checkAudience(claims["aud"], options)
}

// envelopeCredentials wraps each credential as the EnvelopedVerifiableCredential
// a vp+jwt or vp+cose presentation carries, vc-jose-cose requiring that
// "Verifiable Credentials secured in verifiable presentations MUST use the
// Enveloped Verifiable Credential type". The credential's Go type picks the
// data: URL, not what Serialize returns: a VC 1.1 JWT also serializes to a
// string, and enveloped as vc+jwt it would be refused by the verifier after
// the holder had signed. Data Integrity secures the document from the inside,
// so there is nothing to envelope; those belong in a JSON presentation.
//
// No nil check: serializePresentationContents runs first in both builders and
// refuses a nil interface and an interface holding a nil pointer.
func envelopeCredentials(creds []vc.Credential, presentationType string) ([]interface{}, error) {
	enveloped := make([]interface{}, len(creds))
	for i, cred := range creds {
		var id string
		switch c := cred.(type) {
		case *vc.JOSECredential:
			serialized, err := c.Serialize()
			if err != nil {
				return nil, fmt.Errorf("failed to serialize credential at index %d: %w", i, err)
			}
			token, ok := serialized.(string)
			if !ok {
				return nil, fmt.Errorf("credential at index %d serialized to %T, want a token string", i, serialized)
			}
			mediaType, err := envelopeMediaType(token)
			if err != nil {
				return nil, fmt.Errorf("credential at index %d: %w", i, err)
			}
			id = fmt.Sprintf("data:application/%s,%s", mediaType, token)
		case *vc.COSECredential:
			serialized, err := c.Serialize()
			if err != nil {
				return nil, fmt.Errorf("failed to serialize credential at index %d: %w", i, err)
			}
			msg, ok := serialized.([]byte)
			if !ok {
				return nil, fmt.Errorf("credential at index %d serialized to %T, want COSE_Sign1 bytes", i, serialized)
			}
			id = fmt.Sprintf("data:application/%s;base64,%s", vc.TypeVCCOSE, base64.StdEncoding.EncodeToString(msg))
		default:
			return nil, fmt.Errorf("credential at index %d is %T: a %s presentation can only carry "+
				"enveloping-secured credentials; use a JSON presentation for Data Integrity credentials", i, cred, presentationType)
		}
		enveloped[i] = map[string]interface{}{
			"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"},
			"type":     []interface{}{vc.TypeEnvelopedVC},
			"id":       id,
		}
	}
	return enveloped, nil
}

// verifyCredentials verifies every embedded credential's proof, plus whatever
// vc options WithVCValidation forwarded. The presentation resolver and leeway
// go first so a caller-supplied vc.WithResolver or vc.WithLeeway overrides them.
//
// An absent verifiableCredential is accepted: VCDM 2.0 §4.13 says the
// property MAY be present. A present but null or empty value is rejected:
// §4.13 requires "one or more verifiable credential … objects" when the
// property exists.
func verifyCredentials(jsonPresentation PresentationData, options *presentationOptions) error {
	if err := refuseEmptyCredentialList(jsonPresentation); err != nil {
		return err
	}

	contents, err := parsePresentationContents(jsonPresentation)
	if err != nil {
		return fmt.Errorf("failed to parse presentation contents: %w", err)
	}

	vcs := contents.VerifiableCredentials

	vcOpts := make([]vc.CredentialOpt, 0, 3+len(options.vcOpts))
	vcOpts = append(vcOpts, vc.WithResolver(options.resolver), vc.WithLeeway(options.leeway))
	vcOpts = append(vcOpts, vc.WithJSONLDLimits(options.jsonldLimits))
	vcOpts = append(vcOpts, options.vcOpts...)

	for i, v := range vcs {
		if v == nil {
			return fmt.Errorf("credential at index %d is nil", i)
		}
		err := v.Verify(vcOpts...)
		if err != nil {
			return fmt.Errorf("failed to verify credential at index %d: %w", i, err)
		}
	}
	return nil
}

// refuseEmptyCredentialList refuses a verifiableCredential that is present
// but null or an empty array: VCDM 2.0 §4.13 lets the property be absent, and when
// present its value MUST be one or more credentials. Every parse route and
// verifyCredentials call it, so the rule does not depend on an option.
func refuseEmptyCredentialList(m PresentationData) error {
	v, present := m["verifiableCredential"]
	if !present {
		return nil
	}
	if arr, ok := v.([]interface{}); v == nil || ok && len(arr) == 0 {
		return fmt.Errorf("verifiableCredential is present but null or empty: " +
			"send at least one credential or leave the property out")
	}
	return nil
}

// checkCredentialCount applies WithMaxCredentials when the enclosed
// credentials are to be verified. Every route calls it before the holder's
// proof, so a presentation over the cap costs no signature check, DID
// resolution or credential parse.
func checkCredentialCount(m PresentationData, options *presentationOptions) error {
	n := options.maxCredentials
	if !options.isValidateVC || n <= 0 {
		return nil
	}
	if count := credentialCount(m); count > n {
		return fmt.Errorf("%w: the presentation holds %d credentials, at most %d are accepted",
			ErrTooManyCredentials, count, n)
	}
	return nil
}

// credentialCount is the number of credentials verifiableCredential holds:
// VCDM 2.0 lets it be one value or an array.
func credentialCount(m PresentationData) int {
	switch v := m["verifiableCredential"].(type) {
	case nil:
		return 0
	case []interface{}:
		return len(v)
	default:
		return 1
	}
}

// serializePresentationContents serializes PresentationContents into a JSON map.
func serializePresentationContents(vpc *PresentationContents) (PresentationData, error) {
	if vpc == nil {
		return nil, fmt.Errorf("presentation contents is nil")
	}

	if len(vpc.Context) == 0 && vpc.ID == "" && vpc.Holder == "" {
		return nil, fmt.Errorf("contents must have context, ID, or holder")
	}

	vpJSON := make(PresentationData)

	if len(vpc.Context) > 0 {
		validatedContext, err := util.SerializeContexts(vpc.Context)
		if err != nil {
			return nil, fmt.Errorf("invalid @context: %w", err)
		}
		vpJSON["@context"] = validatedContext
	}
	if vpc.ID != "" {
		vpJSON["id"] = vpc.ID
	}
	if len(vpc.Types) > 0 {
		vpJSON["type"] = util.SerializeTypes(vpc.Types)
	}
	if vpc.Holder != "" {
		vpJSON["holder"] = vpc.Holder
	}
	if !vpc.ValidFrom.IsZero() {
		vpJSON["validFrom"] = vpc.ValidFrom.Format(time.RFC3339)
	}
	if !vpc.ValidUntil.IsZero() {
		vpJSON["validUntil"] = vpc.ValidUntil.Format(time.RFC3339)
	}
	if err := validateCustomFields(vpc.CustomFields); err != nil {
		return nil, err
	}
	for k, v := range vpc.CustomFields {
		vpJSON[k] = v
	}

	if len(vpc.VerifiableCredentials) > 0 {
		// Serialize credentials for presentation storage
		credentialList := make([]interface{}, len(vpc.VerifiableCredentials))
		for i, vc := range vpc.VerifiableCredentials {
			// A nil credential here is a caller mistake, and it used to surface as
			// a nil pointer dereference out of Serialize — on all three builders,
			// since they all come through this function. Two shapes have to be
			// caught: a nil interface, and an interface holding a nil pointer
			// (vc.Credential((*vc.JOSECredential)(nil))), which is not == nil but
			// panics just the same.
			if isNilCredential(vc) {
				return nil, fmt.Errorf("credential at index %d is nil", i)
			}
			serialized, err := vc.Serialize()
			if err != nil {
				return nil, fmt.Errorf("failed to serialize credential %d: %w", i, err)
			}
			credentialList[i] = serialized
		}
		vpJSON["verifiableCredential"] = credentialList
	}

	return vpJSON, nil
}

// isNilCredential reports whether c is unusable: either a nil interface, or an
// interface carrying a nil pointer. Calling a method on the second panics, so the
// plain c == nil test is not enough on its own.
func isNilCredential(c vc.Credential) bool {
	if c == nil {
		return true
	}
	v := reflect.ValueOf(c)

	return v.Kind() == reflect.Ptr && v.IsNil()
}

// parseContext extracts the @context field from a Presentation.
func parseContext(vp PresentationData, contents *PresentationContents) error {
	if context, ok := vp["@context"].([]interface{}); ok {
		for _, ctx := range context {
			switch v := ctx.(type) {
			case string, map[string]interface{}:
				contents.Context = append(contents.Context, v)
			default:
				return fmt.Errorf("unsupported context type: %T", v)
			}
		}
	}
	return nil
}

// parseID extracts the ID field from a Presentation.
func parseID(vp PresentationData, contents *PresentationContents) error {
	if id, ok := vp["id"].(string); ok {
		contents.ID = id
	}
	return nil
}

// parseTypes extracts the type field from a Presentation.
func parseTypes(vp PresentationData, contents *PresentationContents) error {
	switch v := vp["type"].(type) {
	case string:
		contents.Types = append(contents.Types, v)
	case []interface{}:
		for _, t := range v {
			if typeStr, ok := t.(string); ok {
				contents.Types = append(contents.Types, typeStr)
			}
		}
	default:
		return fmt.Errorf("unsupported type field: %T", v)
	}
	return nil
}

// parseHolder extracts the holder field from a Presentation. Per the VC Data
// Model it may be a plain URL/DID string or an object with an id; either way
// Contents keeps only the id.
func parseHolder(vp PresentationData, contents *PresentationContents) error {
	if holder, ok := jsonmap.DIDFromField(vp["holder"]); ok {
		contents.Holder = holder
	}
	return nil
}

// parseDates extracts validFrom and validUntil fields from a Presentation.
func parseDates(vp PresentationData, contents *PresentationContents) error {
	if validFrom, ok := vp["validFrom"].(string); ok {
		t, err := vcdm.ParseDateTime(validFrom)
		if err != nil {
			return fmt.Errorf("failed to parse validFrom: %w", err)
		}
		contents.ValidFrom = t
	}

	if validUntil, ok := vp["validUntil"].(string); ok {
		t, err := vcdm.ParseDateTime(validUntil)
		if err != nil {
			return fmt.Errorf("failed to parse validUntil: %w", err)
		}
		contents.ValidUntil = t
	}

	return nil
}

// parseVerifiableCredentials extracts the verifiableCredential field from a Presentation.
func parseVerifiableCredentials(vp PresentationData, contents *PresentationContents) error {
	// Same shape rule as requireEnvelopedCredentials: a single value is valid
	// VCDM 2.0. Reading only the array form left a one-credential presentation
	// looking empty, and verifyCredentials then reported "credential input is
	// nil" about a presentation that carried one.
	var vcs []interface{}
	switch v := vp["verifiableCredential"].(type) {
	case nil:
		return nil // No verifiable credentials field
	case []interface{}:
		vcs = v
	default:
		vcs = []interface{}{v}
	}

	for i, vcItem := range vcs {
		if vcItem == nil {
			return fmt.Errorf("credential at index %d is nil", i)
		}

		var credential vc.Credential
		var err error

		if vcStr, isString := vcItem.(string); isString {
			credential, err = vc.ParseCredential([]byte(vcStr))
		} else {
			vcItemBytes, marshalErr := json.Marshal(vcItem)
			if marshalErr != nil {
				return fmt.Errorf("failed to marshal credential at index %d: %w", i, marshalErr)
			}
			credential, err = vc.ParseCredential(vcItemBytes)
		}

		if err != nil {
			return fmt.Errorf("failed to parse credential at index %d: %w", i, err)
		}
		contents.VerifiableCredentials = append(contents.VerifiableCredentials, credential)
	}
	return nil
}

// parseProofs extracts the proof field from a Presentation.
func parseProofs(vp PresentationData, contents *PresentationContents) error {
	proofRaw := vp["proof"]
	if proofRaw == nil {
		return nil
	}

	return nil
}

// parsePresentationContents parses the Presentation into structured contents.
func parsePresentationContents(vp PresentationData) (PresentationContents, error) {
	var contents PresentationContents
	parsers := []func(PresentationData, *PresentationContents) error{
		parseContext,
		parseID,
		parseTypes,
		parseHolder,
		parseDates,
		parseVerifiableCredentials,
		parseProofs,
	}

	for _, parser := range parsers {
		if err := parser(vp, &contents); err != nil {
			return contents, fmt.Errorf("failed to parse presentation contents: %w", err)
		}
	}
	return contents, nil
}

// openEnvelopedEntries holds every entry of a JSON-LD or VC 1.1 JWT
// presentation that claims to be an enveloped credential (vcdm.IsEnvelope) to
// vcdm.OpenEnvelope when the presentation is parsed, as the vp+jwt route does,
// so the same envelope gets the same answer on every route whether or not
// WithVCValidation opens it later. Bare credentials stay allowed on these
// routes.
func openEnvelopedEntries(m PresentationData) error {
	list, isList := m["verifiableCredential"].([]interface{})
	if !isList {
		list = []interface{}{m["verifiableCredential"]}
	}
	for i, item := range list {
		entry, ok := item.(map[string]interface{})
		if !ok || !vcdm.IsEnvelope(entry) {
			continue
		}
		if _, err := vcdm.OpenEnvelope(entry); err != nil {
			return fmt.Errorf("credential at index %d: %w", i, err)
		}
	}
	return nil
}

// vpReservedKeys are the VCDM 2.0 and JWT structural properties that
// serializePresentationContents already writes from typed fields. Letting a
// CustomFields entry silently overwrite one of them would either discard the
// typed value or produce a presentation that serializes with two conflicting
// sources of truth.
var vpReservedKeys = map[string]bool{
	"@context":             true,
	"type":                 true,
	"id":                   true,
	"holder":               true,
	"validFrom":            true,
	"validUntil":           true,
	"verifiableCredential": true,
	"proof":                true,
	// JWT claims the JOSE formats write themselves (nonce and aud from
	// WithChallenge and WithDomain), and vc/vp, which VC-JOSE-COSE §1.1.2.1
	// forbids in the claims set.
	"nonce": true,
	"aud":   true,
	"iat":   true,
	"exp":   true,
	"nbf":   true,
	"iss":   true,
	"vc":    true,
	"vp":    true,
}

// validateCustomFields refuses a CustomFields entry whose key clashes with a
// structural property the SDK writes from typed fields.
func validateCustomFields(fields map[string]interface{}) error {
	// In key order, so two reserved keys always name the same one.
	for _, k := range slices.Sorted(maps.Keys(fields)) {
		// Case-insensitively, as encoding/json matches a key to a field: a
		// "Holder" entry would be read as the holder by a consumer.
		for reserved := range vpReservedKeys {
			if strings.EqualFold(k, reserved) {
				return fmt.Errorf("CustomFields key %.64q is a reserved presentation property (%s); set it via PresentationContents instead", k, reserved)
			}
		}
	}
	return nil
}
