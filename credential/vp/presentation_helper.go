package vp

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/util"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/didmemo"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/signerkey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// extractFieldFromMap returns the value at a dot-notation path in a
// presentation's data map (e.g. "holder" or "termsOfAgreement.type"), or nil
// if any segment is missing or a non-map is traversed; an array is one, so no
// path reaches into verifiableCredential.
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

// requireHolderOrKeyURL is checked before a signing key is looked up. holder is
// optional (VCDM 2.0 §4.13), but without it only a key written as a full DID URL
// says whose key signs.
func requireHolderOrKeyURL(holder, key string) error {
	if holder != "" {
		return nil
	}
	if _, err := verificationmethod.DIDFromVerificationMethodURL(key); err == nil {
		return nil
	}
	return errors.New("holder is missing: set it, or pass WithVerificationMethodKey with the full DID URL of the signing key")
}

// namesNoHolder reports whether a token names neither holder nor iss, so that
// only its kid says who signed. iss stands for holder in a VC 1.1 JWT (VCDM 1.1
// §6.3.1); reading it so in the other formats is this SDK's rule. The arguments
// are those of signerkey.Signed.
func namesNoHolder(claims, registered map[string]interface{}) bool {
	_, err := signerkey.SignerOf("presentation", claims, registered, signerkey.Authentication)
	return errors.Is(err, signerkey.ErrNoSigner)
}

// checkTokenHolder applies WithRequireHolderMatch to a token whose signature
// holds. One that names a holder, or an iss, is signed by it, or
// signerkey.Verify would have refused it.
func checkTokenHolder(claims, registered map[string]interface{}, options *presentationOptions) error {
	if options.requireHolderMatch && namesNoHolder(claims, registered) {
		return fmt.Errorf("%w: it names no holder, only the signing key", ErrSignerNotHolder)
	}
	return nil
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
	if err := checkChallenge(claims, options); err != nil {
		return err
	}
	return checkAudience(claims, options)
}

// checkChallenge checks the nonce claim against WithExpectedChallenge, when
// the verifier gave one. A mismatch names the nonce received, a value of
// another type than string included.
func checkChallenge(claims map[string]interface{}, options *presentationOptions) error {
	if options.expectedChallenge != "" {
		raw, present := claims["nonce"]
		nonce, isString := raw.(string)
		if nonce != options.expectedChallenge {
			got := fmt.Sprintf("%.64q", nonce)
			if present && !isString {
				got = errtext.Value(raw)
			}
			return fmt.Errorf("nonce %s does not match expected challenge %q: %w", got, options.expectedChallenge, ErrChallengeMismatch)
		}
	}
	return nil
}

// envelopeCredentials wraps each credential as the EnvelopedVerifiableCredential
// a vp+jwt or vp+cose presentation carries, vc-jose-cose requiring that
// "Verifiable Credentials secured in verifiable presentations MUST use the
// Enveloped Verifiable Credential type". Data Integrity secures the document
// from the inside, so there is nothing to envelope; those belong in a JSON
// presentation. Any type envelopeCredential does not envelope, a caller's type
// wrapping a *vc.JOSECredential or *vc.COSECredential included, is refused
// with the two it accepts named.
//
// No nil check: carryCredentials calls it as the carrier of both
// builders, after refusing a nil interface and an interface holding a nil
// pointer.
func envelopeCredentials(creds []vc.Credential, presentationType string) ([]interface{}, error) {
	enveloped := make([]interface{}, len(creds))
	for i, cred := range creds {
		envelope, ok, err := envelopeCredential(i, cred)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("credential at index %d is %T: a %s presentation carries only "+
				"*vc.JOSECredential (vc+jwt, vc+sd-jwt) and *vc.COSECredential (vc+cose); a VC 1.1 JWT "+
				"(*vc.JWTCredential) goes in NewJWTPresentation under the VC 1.1 context", i, cred, presentationType)
		}
		enveloped[i] = envelope
	}
	return enveloped, nil
}

// envelopeCredential builds the VCDM 2.0 §4.13 EnvelopedVerifiableCredential
// of a *vc.JOSECredential or *vc.COSECredential, for every presentation that
// carries one; ok is false for any other type. The credential's Go type picks
// the data: URL, not what Serialize returns: a VC 1.1 JWT also serializes to a
// string, and enveloped as vc+jwt it would be refused by the verifier after
// the holder had signed.
func envelopeCredential(i int, cred vc.Credential) (envelope map[string]interface{}, ok bool, err error) {
	var id string
	switch c := cred.(type) {
	case *vc.JOSECredential:
		serialized, err := c.Serialize()
		if err != nil {
			return nil, false, fmt.Errorf("failed to serialize credential at index %d: %w", i, err)
		}
		token, ok := serialized.(string)
		if !ok {
			return nil, false, fmt.Errorf("credential at index %d serialized to %T, want a token string", i, serialized)
		}
		mediaType, err := envelopeMediaType(token)
		if err != nil {
			return nil, false, fmt.Errorf("credential at index %d: %w", i, err)
		}
		if id, ok = vcdm.EnvelopedDataURL(mediaType, token); !ok {
			return nil, false, fmt.Errorf("credential at index %d: no envelope for media type %q", i, mediaType)
		}
	case *vc.COSECredential:
		serialized, err := c.Serialize()
		if err != nil {
			return nil, false, fmt.Errorf("failed to serialize credential at index %d: %w", i, err)
		}
		msg, ok := serialized.([]byte)
		if !ok {
			return nil, false, fmt.Errorf("credential at index %d serialized to %T, want COSE_Sign1 bytes", i, serialized)
		}
		if id, ok = vcdm.EnvelopedDataURL(vc.TypeVCCOSE, base64.StdEncoding.EncodeToString(msg)); !ok {
			return nil, false, fmt.Errorf("credential at index %d: no envelope for media type %q", i, vc.TypeVCCOSE)
		}
	default:
		return nil, false, nil
	}
	return map[string]interface{}{
		"@context": []interface{}{vcdm.ContextV2},
		"type":     []interface{}{vc.TypeEnvelopedVC},
		"id":       id,
	}, true, nil
}

// verifyCredentials verifies every embedded credential's proof, plus whatever
// vc options WithVCValidation forwarded. What the caller set on the
// presentation to say who it is, where to read from, how much work to do and
// which dates count holds for the credentials too, and goes first, so an option
// passed through WithVCValidation overrides it. TestPresentationOptionReach
// lists every option and how far it goes.
//
// An absent verifiableCredential is accepted: VCDM 2.0 §4.13 says the
// property MAY be present. A present but null or empty value is rejected:
// §4.13 requires "one or more verifiable credential … objects" when the
// property exists.
func verifyCredentials(jsonPresentation PresentationData, options *presentationOptions) error {
	if err := checkCredentialMember(jsonPresentation); err != nil {
		return err
	}

	contents, err := parsePresentationContents(jsonPresentation)
	if err != nil {
		return fmt.Errorf("failed to parse presentation contents: %w", err)
	}

	vcs := contents.VerifiableCredentials

	vcOpts := make([]vc.CredentialOpt, 0, 12+len(options.vcOpts))
	if options.didSource.IsNamed() {
		vcOpts = append(vcOpts, vc.WithResolver(options.resolver))
	}
	vcOpts = append(vcOpts, vc.WithLeeway(options.leeway))
	vcOpts = append(vcOpts, vc.WithJSONLDLimits(options.jsonldLimits), vc.WithContextLoader(options.contextLoader), vc.WithMaxProofs(options.maxProofs))
	if options.isCheckExpiration {
		vcOpts = append(vcOpts, vc.WithCheckExpiration())
	}
	if options.acceptsLegacyDocuments() {
		vcOpts = append(vcOpts, vc.WithLegacyDocuments())
	}
	// nil, the default, changes nothing.
	vcOpts = append(vcOpts, vc.WithAcceptKey(options.keyRule.AcceptKey()))
	// The verifier of the presentation is the verifier of what it carries: the
	// one a verifier names, or, for a holder checking what it carries while it
	// builds, the one it signs the presentation for.
	if aud := cmp.Or(options.expectedDomain, options.domain); aud != "" {
		vcOpts = append(vcOpts, vc.WithExpectedAudience(aud))
	}
	vcOpts = pinCarriedLoader(append(vcOpts, options.vcOpts...), options.vcOpts)
	// One answer per DID for the whole list, from whichever resolver the
	// options end with: N credentials from one issuer resolved it N times, a
	// network request each with an HTTP resolver.
	if share, ok := didmemo.CredentialOption(&didmemo.Table{}, options.resolver).(vc.CredentialOpt); ok {
		vcOpts = append(vcOpts, share)
	}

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

// checkCredentialMember refuses a member whose name differs from
// verifiableCredential only by case, which WithVCValidation would never
// verify and a consumer's struct would still read, and a verifiableCredential
// that is present but null or an empty array. Both data models let the property be absent and,
// when present, say its value MUST be one or more credentials (VCDM 1.1 §4.10,
// VCDM 2.0 §4.13); VCDM 1.1 §1.4 has a conforming processor produce an error
// for such a document. Every parse route and verifyCredentials call it, so the
// rule does not depend on an option. A holder with nothing to present leaves
// the property out. Both refusals wrap jose.ErrMalformed, the second by way of
// ErrNonConformingDocument.
func checkCredentialMember(m PresentationData) error {
	if err := vcdm.RefuseCaseVariant("presentation", m, "verifiableCredential"); err != nil {
		return err
	}
	v, present := m["verifiableCredential"]
	if !present {
		return nil
	}
	if arr, ok := v.([]interface{}); v == nil || ok && len(arr) == 0 {
		return fmt.Errorf("verifiableCredential is present but null or empty: "+
			"send at least one credential or leave the property out: %w", vcdm.ErrNonConformingDocument)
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

// serializePresentationContents serializes PresentationContents into a JSON map,
// its credentials written by carry: carryForJSON for the JSON builder,
// carryByValue for the VC 1.1 JWT builder. The vp+jwt and vp+cose builders
// call its two halves themselves, so they check the document between them.
func serializePresentationContents(vpc *PresentationContents, carry credentialCarrier) (PresentationData, error) {
	vpJSON, err := serializePresentationFields(vpc)
	if err != nil {
		return nil, err
	}
	if err := vcdm.RequirePresentationType(vpJSON["type"]); err != nil {
		return nil, err
	}
	if err := carryCredentials(vpJSON, vpc.VerifiableCredentials, carry); err != nil {
		return nil, err
	}
	return vpJSON, nil
}

// serializePresentationFields serializes every property of PresentationContents
// but its credentials.
func serializePresentationFields(vpc *PresentationContents) (PresentationData, error) {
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

	return vpJSON, nil
}

// carryCredentials writes creds into vpJSON as its verifiableCredential
// entries through carry. Every builder writes its credentials here, so a
// credential its carrier cannot hold is refused before anything is signed.
func carryCredentials(vpJSON PresentationData, creds []vc.Credential, carry credentialCarrier) error {
	if len(creds) == 0 {
		return nil
	}
	for i, cred := range creds {
		// A nil credential here is a caller mistake, and it used to surface as
		// a nil pointer dereference out of Serialize — on every builder,
		// since they all come through this function. Two shapes have to be
		// caught: a nil interface, and an interface holding a nil pointer
		// (vc.Credential((*vc.JOSECredential)(nil))), which is not == nil but
		// panics just the same.
		if isNilCredential(cred) {
			return fmt.Errorf("credential at index %d is nil", i)
		}
	}
	credentialList, err := carry(creds)
	if err != nil {
		return err
	}
	vpJSON["verifiableCredential"] = credentialList
	return nil
}

// credentialCarrier turns a presentation's credentials into its
// verifiableCredential entries.
type credentialCarrier func(creds []vc.Credential) ([]interface{}, error)

// carryForJSON is the JSON builder's carrier. A credential secured from the
// outside goes in as the envelope envelopeCredential builds, so the
// presentation's Data Integrity proof covers it (VCDM 2.0 §4.13); any other
// credential goes in as its Serialize result, and NewJSONPresentation then
// holds every entry to checkCarriedCredentials. A VC 1.1 JWT is refused:
// vc.ParseCredential reads an envelope's token by its media type (vc+jwt,
// vc+sd-jwt, vc+cose), never as a VC 1.1 JWT, so its envelope would be built
// and then refused by the SDK itself.
func carryForJSON(creds []vc.Credential) ([]interface{}, error) {
	list := make([]interface{}, len(creds))
	for i, cred := range creds {
		if _, isJWT := cred.(*vc.JWTCredential); isJWT {
			return nil, fmt.Errorf("%w: credential at index %d is a VC 1.1 JWT (*vc.JWTCredential), which a JSON "+
				"presentation cannot carry: present it with NewJWTPresentation under the VC 1.1 context, or issue it as vc+jwt "+
				"(NewJOSECredential) to carry it here as an EnvelopedVerifiableCredential", ErrCredentialNotCarried, i)
		}
		envelope, enveloped, err := envelopeCredential(i, cred)
		if err != nil {
			return nil, err
		}
		if enveloped {
			list[i] = envelope
			continue
		}
		serialized, err := cred.Serialize()
		if err != nil {
			return nil, fmt.Errorf("failed to serialize credential %d: %w", i, err)
		}
		list[i] = serialized
	}
	return list, nil
}

// carrySerialized puts each credential's Serialize result in the
// presentation as it is.
func carrySerialized(creds []vc.Credential) ([]interface{}, error) {
	list := make([]interface{}, len(creds))
	for i, cred := range creds {
		serialized, err := cred.Serialize()
		if err != nil {
			return nil, fmt.Errorf("failed to serialize credential %d: %w", i, err)
		}
		list[i] = serialized
	}
	return list, nil
}

// carryByValue is the VC 1.1 JWT builder's carrier. A VC 1.1 presentation
// carries a credential as a JWT or as an embedded object, so an entry is
// accepted exactly when its JSON form is a string or an object. It decides by
// that form, not by the Go type, so a caller's type wrapping a credential, or
// returning *string, a named string or map type, or a json.RawMessage, is
// held to the same rule. The payload encodes each entry to the same bytes it
// did before this check.
//
// The one type it refuses by name is the SDK's own *vc.COSECredential: its
// Serialize returns the COSE_Sign1 bytes, whose JSON form is a string, so the
// rule above would sign a presentation no verifier reads back. A nil one is
// refused earlier, by carryCredentials, as every nil credential is.
func carryByValue(creds []vc.Credential) ([]interface{}, error) {
	for i, cred := range creds {
		if _, isCOSE := cred.(*vc.COSECredential); isCOSE {
			return nil, fmt.Errorf("credential at index %d is a vc+cose credential, which a VC 1.1 presentation "+
				"cannot carry: a vc+cose credential travels enveloped, "+
				"so present it with NewCOSEPresentation or NewJOSEPresentation", i)
		}
	}
	list, err := carrySerialized(creds)
	if err != nil {
		return nil, err
	}
	for i, cred := range creds {
		// The SDK's own tokens serialize unsigned; another type's string is
		// the caller's to vouch for.
		switch cred.(type) {
		case *vc.JWTCredential, *vc.JOSECredential:
			if token, isToken := list[i].(string); isToken {
				if err := requireSignedToken(token); err != nil {
					return nil, fmt.Errorf("credential at index %d: %w", i, err)
				}
			}
		}
	}
	for i, serialized := range list {
		if list[i], err = stringOrObjectEntry(serialized); err != nil {
			return nil, fmt.Errorf("credential at index %d %w; a VC 1.1 presentation carries a credential "+
				"as a token string or a JSON object: a vc+cose credential travels enveloped, "+
				"so present it with NewCOSEPresentation or NewJOSEPresentation", i, err)
		}
	}
	return list, nil
}

// stringOrObjectEntry returns v as a VC 1.1 verifiableCredential entry when
// its JSON form is a string or an object, and says what is wrong otherwise.
// A string or a non-nil map[string]interface{}, what the SDK's own
// credentials return, is kept as it is. Any other value is encoded here,
// once, and its encoding is the entry: a MarshalJSON that answers differently
// on a second call cannot get past the check and then be signed as something
// else.
func stringOrObjectEntry(v interface{}) (interface{}, error) {
	switch t := v.(type) {
	case string:
		return t, nil
	case map[string]interface{}:
		if t != nil {
			return t, nil
		}
		// A nil map encodes as null; the encoding below says so.
	}
	// json.Marshal is what the payload is encoded with (jwtutil.EncodeSegment),
	// so carrying its output re-encodes to the same bytes.
	data, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("serializes to %T, which does not encode as JSON: %w", v, err)
	}
	// json.Marshal writes compact JSON, so the first byte names the form.
	switch data[0] {
	case '"', '{':
		return json.RawMessage(data), nil
	case 'n':
		return nil, fmt.Errorf("serializes to %T, which encodes as JSON null", v)
	case '[':
		return nil, fmt.Errorf("serializes to %T, which encodes as a JSON array", v)
	case 't', 'f':
		return nil, fmt.Errorf("serializes to %T, which encodes as a JSON boolean", v)
	}
	return nil, fmt.Errorf("serializes to %T, which encodes as a JSON number", v)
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

// parseVerifiableCredentials extracts the verifiableCredential field from a
// Presentation. Parsing verifies nothing; verifyCredentials verifies them.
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
			return fmt.Errorf("credential at index %d is null: %w", i, vcdm.ErrNonConformingDocument)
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
		if _, _, err := vcdm.OpenEnvelope(entry); err != nil {
			return fmt.Errorf("credential at index %d: %w", i, err)
		}
	}
	return nil
}

// vpReservedKeys are the VCDM 2.0 and JWT structural properties that
// serializePresentationFields already writes from typed fields. Letting a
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
