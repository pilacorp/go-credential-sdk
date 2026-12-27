package vc

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	credentialstatus "github.com/pilacorp/go-credential-sdk/credential/common/credential-status"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/util"
	"github.com/pilacorp/go-credential-sdk/credential/internal/credschema"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jsonpointer"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// extractFieldFromMap extracts a field value from a map using dot-notation path.
// Returns nil if the field does not exist.
func extractFieldFromMap(m map[string]interface{}, path string) interface{} {
	if m == nil {
		return nil
	}

	parts := strings.Split(path, ".")
	current := interface{}(m)

	for _, part := range parts {
		if current == nil {
			return nil
		}

		// Try to convert to map
		if m, ok := current.(map[string]interface{}); ok {
			val, exists := m[part]
			if !exists {
				return nil
			}
			current = val
		} else {
			return nil
		}
	}

	return current
}

// serializeCredentialContents serializes CredentialContents into a Credential.
func serializeCredentialContents(vcc *CredentialContents) (CredentialData, error) {
	if vcc == nil {
		return nil, fmt.Errorf("credential contents is nil")
	}

	// Validate that at least one essential field is present
	if len(vcc.Context) == 0 && vcc.ID == "" && vcc.Issuer == "" {
		return nil, fmt.Errorf("credential contents must have at least one of: context, ID, or issuer")
	}

	vcJSON := make(CredentialData)
	if len(vcc.Context) > 0 {
		validatedContext, err := util.SerializeContexts(vcc.Context)
		if err != nil {
			return nil, fmt.Errorf("invalid @context: %w", err)
		}
		vcJSON["@context"] = validatedContext
	}

	if len(vcc.RenderMethods) > 0 {
		for i, method := range vcc.RenderMethods {
			if err := method.Validate(); err != nil {
				return nil, fmt.Errorf("invalid renderMethod[%d]: %w", i, err)
			}
		}
		renderMethods, err := serializeRenderMethods(vcc.RenderMethods)
		if err != nil {
			return nil, err
		}
		vcJSON["renderMethod"] = renderMethods
	}

	if vcc.ID != "" {
		vcJSON["id"] = vcc.ID
	}

	if len(vcc.Types) > 0 {
		vcJSON["type"] = util.SerializeTypes(vcc.Types)
	}

	if len(vcc.Subject) > 0 {
		vcJSON["credentialSubject"] = serializeSubjects(vcc.Subject)
	}

	if vcc.Issuer != "" {
		vcJSON["issuer"] = vcc.Issuer
	}

	if len(vcc.Schemas) > 0 {
		vcJSON["credentialSchema"] = serializeSchemas(vcc.Schemas)
	}

	if len(vcc.CredentialStatus) > 0 {
		for i, status := range vcc.CredentialStatus {
			if status.Type == "" {
				return nil, fmt.Errorf("credentialStatus[%d].type is required", i)
			}
		}
		vcJSON["credentialStatus"] = serializeStatuses(vcc.CredentialStatus)
	}

	if len(vcc.TermsOfUse) > 0 {
		for i, term := range vcc.TermsOfUse {
			if term.Type == "" {
				return nil, fmt.Errorf("termsOfUse[%d].type is required", i)
			}
		}
		vcJSON["termsOfUse"] = util.MapSlice(vcc.TermsOfUse, serializeTermsOfUse)
	}

	if !vcc.ValidFrom.IsZero() {
		vcJSON["validFrom"] = vcc.ValidFrom.Format(time.RFC3339)
	}

	if !vcc.ValidUntil.IsZero() {
		vcJSON["validUntil"] = vcc.ValidUntil.Format(time.RFC3339)
	}

	// Shared by NewJSONCredential and NewJWTCredential, so both reject a
	// credential missing a property the data model requires.
	if err := requireCredentialProperties(vcJSON); err != nil {
		return nil, err
	}

	return vcJSON, nil
}

func serializeRenderMethods(methods []RenderMethod) (interface{}, error) {
	values := make([]interface{}, len(methods))
	for i, method := range methods {
		raw, err := json.Marshal(method)
		if err != nil {
			return nil, fmt.Errorf("invalid renderMethod[%d]: %w", i, err)
		}
		var value map[string]interface{}
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, fmt.Errorf("invalid renderMethod[%d]: %w", i, err)
		}
		values[i] = value
	}
	if len(values) == 1 {
		return values[0], nil
	}
	return values, nil
}

// normalizeCredentialData converts a CredentialData (which is a named type around
// jsonmap.JSONMap) into a plain map[string]interface{}, recursively normalizing
// nested maps/slices so that generic processors (like sdjwt) can work with it.
func normalizeCredentialData(cd CredentialData) map[string]interface{} {
	return normalizeMap(map[string]interface{}(cd))
}

func normalizeMap(in map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(in))
	for k, v := range in {
		out[k] = normalizeValue(v)
	}
	return out
}

func normalizeValue(v interface{}) interface{} {
	switch val := v.(type) {
	case CredentialData:
		return normalizeMap(map[string]interface{}(val))
	case jsonmap.JSONMap:
		return normalizeMap(map[string]interface{}(val))
	case map[string]interface{}:
		return normalizeMap(val)
	case []CredentialData:
		// A caller may put []CredentialData in CustomFields, and generic
		// processors do not recognise it: json-gold stringifies it into a
		// literal instead of walking it as a list of nodes. Widen it to
		// []interface{} so the entries survive.
		out := make([]interface{}, len(val))
		for i, e := range val {
			out[i] = normalizeMap(map[string]interface{}(e))
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(val))
		for i, e := range val {
			out[i] = normalizeValue(e)
		}
		return out
	default:
		return v
	}
}

// serializeSubjects converts a slice of Subject structs to a JSON-LD compatible format.
func serializeSubjects(subjects []Subject) interface{} {
	if len(subjects) == 0 {
		return nil
	}

	if len(subjects) == 1 {
		return serializeSubject(subjects[0])
	}

	return util.MapSlice(subjects, serializeSubject)
}

// serializeSubject converts a single Subject struct to a JSON object. Like the
// other element serializers it returns a plain map, and as interface{} so that
// util.MapSlice gives []interface{}: the types a parsed credential has.
func serializeSubject(subject Subject) interface{} {
	jsonObj := util.ShallowCopyObj(subject.CustomFields)
	if subject.ID != "" {
		jsonObj["id"] = subject.ID
	}

	return map[string]interface{}(jsonObj)
}

// serializeSchemas converts a slice of Schema structs to a JSON-LD compatible format.
func serializeSchemas(schemas []Schema) interface{} {
	if len(schemas) == 0 {
		return nil
	}

	if len(schemas) == 1 {
		return serializeSchema(schemas[0])
	}

	return util.MapSlice(schemas, serializeSchema)
}

// serializeSchema converts a single Schema struct to a JSON object.
func serializeSchema(schema Schema) interface{} {
	return map[string]interface{}{
		"id":   schema.ID,
		"type": schema.Type,
	}
}

// serializeStatuses converts a slice of Status structs to a JSON-LD compatible format.
func serializeStatuses(statuses []Status) interface{} {
	if len(statuses) == 0 {
		return nil
	}

	if len(statuses) == 1 {
		return serializeStatus(statuses[0])
	}

	return util.MapSlice(statuses, serializeStatus)
}

// serializeStatus converts a single Status struct to a JSON object.
func serializeStatus(status Status) interface{} {
	result := map[string]interface{}{"type": status.Type}

	if status.ID != "" {
		result["id"] = status.ID
	}

	if status.StatusPurpose != "" {
		result["statusPurpose"] = status.StatusPurpose
	}

	if status.StatusListIndex != "" {
		result["statusListIndex"] = status.StatusListIndex
	}

	if status.StatusListCredential != "" {
		result["statusListCredential"] = status.StatusListCredential
	}

	return result
}

// serializeTermsOfUse converts a single TermsOfUse struct to a JSON object.
// Type is required by the W3C data model, so it is always written.
func serializeTermsOfUse(term TermsOfUse) interface{} {
	result := map[string]interface{}{"type": term.Type}

	if term.ID != "" {
		result["id"] = term.ID
	}

	return result
}

// SubjectFromJSON creates a credential subject from a JSON object.
func SubjectFromJSON(subjectObj CredentialData) (Subject, error) {
	flds, rest := util.SplitJSONObj(subjectObj, "id")

	id, err := parseStringField(flds, "id")
	if err != nil {
		return Subject{}, fmt.Errorf("failed to parse subject id: %w", err)
	}

	return Subject{ID: id, CustomFields: rest}, nil
}

// parseStringField extracts a string field from a JSON object.
func parseStringField(obj CredentialData, fieldName string) (string, error) {
	if value, ok := obj[fieldName]; ok {
		if str, ok := value.(string); ok {
			return str, nil
		}
		return "", fmt.Errorf("field %q must be a string, got %T", fieldName, value)
	}

	return "", nil
}

// wellFormedType reports whether t is a type as VCDM 2.0 §4.5 writes one: a
// non-empty string, or a non-empty array of non-empty strings.
func wellFormedType(t interface{}) bool {
	switch v := t.(type) {
	case string:
		return v != ""
	case []interface{}:
		for _, e := range v {
			if s, ok := e.(string); !ok || s == "" {
				return false
			}
		}
		return len(v) > 0
	}
	return false
}

// knownSchemaType reports whether the SDK implements a credentialSchema type.
func knownSchemaType(t interface{}) bool {
	return hasType(t, "JsonSchema") || hasType(t, "JsonSchemaValidator2018")
}

// validateCredential validates the Credential against its schema.
// Only schema entries with a type the SDK implements (JsonSchema,
// JsonSchemaValidator2018) are validated; an entry of another type is
// skipped. VC-JOSE-COSE §5.4 requires that for a JOSE- or COSE-secured
// credential: "If the extension mechanism type is not understood, this
// property MUST be ignored." VC Data Model 2.0 §4.11 does not say what a
// verifier of a Data Integrity credential does with such a type, and the SDK
// skips it the same way.
// If every entry has such a type, validation succeeds. An entry without a type,
// or with an empty one, is validated: v1.15.1 and earlier wrote an empty type
// when Schema.Type was empty, which every builder now refuses.
func validateCredential(m CredentialData, opts *credentialOptions) error {
	copyMap := util.ShallowCopyObj(m)

	// credentialSchema is optional per VC Data Model 2.0 §4.11, but this path
	// exists to validate against it, so here it is required.
	requiredKeys := append([]string{"credentialSchema"}, requiredCredentialProperties...)
	var schemaList []interface{}
	for _, key := range requiredKeys {
		if isEmptyValue(copyMap[key]) {
			return fmt.Errorf("%s is required", key)
		}
		if key == "credentialSchema" {
			schemaList = convertToArray(copyMap[key])
		}
	}

	schemas, err := credschema.New(m, opts.schemaSource(m))
	if err != nil {
		return err
	}
	for _, schema := range schemaList {
		var schemaMap map[string]interface{}

		marshalJsonMap, err := json.Marshal(schema)
		if err != nil {
			return fmt.Errorf("failed to marshal schema: %w", err)
		}
		err = json.Unmarshal(marshalJsonMap, &schemaMap)
		if err != nil {
			return fmt.Errorf("failed to unmarshal schema: %w", err)
		}

		// VC-JOSE-COSE §5.4 has a verifier ignore a type it does not
		// understand; type may be a string or an array. An entry with no
		// type, an empty one or one of another JSON kind (VCDM 2.0 §4.11
		// requires one) is not a type the verifier failed to understand, so
		// it is validated as a JSON Schema, as every entry was before
		// unknown types were skipped: credentials signed with "type": "",
		// which this SDK writes for an empty vc.Schema.Type as earlier versions
		// did, keep the check they had.
		if wellFormedType(schemaMap["type"]) && !knownSchemaType(schemaMap["type"]) {
			continue
		}

		if schemaMap["id"] == nil {
			return fmt.Errorf("credentialSchema.id is required")
		}

		schemaID, ok := schemaMap["id"].(string)
		if !ok || schemaID == "" {
			return fmt.Errorf("credentialSchema.id must be a non-empty string")
		}

		if err := schemas.Validate(schemaID); err != nil {
			return err
		}
	}

	return nil
}

// schemaSource returns what reads a schema of m: the loader of
// WithSchemaLoader. The bytes are held to the digest m states for them before
// they are evaluated: under a digest that differs, the rules are not the ones
// the issuer meant (VC Data Model 2.0 §5.3).
func (o *credentialOptions) schemaSource(m CredentialData) credschema.Load {
	digests := o.relatedDigests(m)
	return func(url string) ([]byte, error) {
		if o.loadedSchemaLoader == nil {
			return nil, ErrNoSchemaLoader
		}
		schema, err := o.loadedSchemaLoader(url)
		if err != nil {
			return nil, err
		}
		if len(schema) == 0 {
			return nil, errors.New("schema is empty")
		}
		if err := digests.Check(url, schema); err != nil {
			return nil, err
		}
		return schema, nil
	}
}

// checkExpiration checks the validity period the credential states (vcdm.CheckValidity),
// widened by leeway on both sides to absorb clock skew.
func checkExpiration(c CredentialData, leeway time.Duration) error {
	return vcdm.CheckValidity("credential", c, leeway)
}

// checkRevocation checks each credentialStatus entry, when there is one, and,
// for a status list entry, verifies the credential is not revoked. It also verifies the
// status list credential itself: its proof, issuer match, and validity period.
//
// readStatusEntries says which entries are read. Their fields are checked
// against §2.1; the list of a refresh or message entry is not read.
//
// A list is a credential the caller did not hand in, so what the caller set to
// say who it is, where to read from and how much work to do holds for it too.
// TestCredentialOptionReach lists every option and how far it goes.
//
// form names the issuer when it is not c["issuer"], and the form that secures c.
func checkRevocation(c CredentialData, options *credentialOptions, form afterProof) error {
	// If there's no credentialStatus at all, treat as not using revocation → no error.
	rawStatus, ok := c["credentialStatus"]
	if !ok || rawStatus == nil {
		return nil
	}

	// VC Data Model v2.0 §4.10: credentialStatus is a single object or a set
	// of one or more objects; every entry is checked.
	var entries []interface{}
	switch v := rawStatus.(type) {
	case map[string]interface{}:
		entries = []interface{}{v}
	case []interface{}:
		if len(v) == 0 {
			return fmt.Errorf("credentialStatus must not be an empty array")
		}
		entries = v
	default:
		return fmt.Errorf("credentialStatus must be an object or an array of objects")
	}

	// Extract the credential's issuer DID for the issuer-match check.
	// For JWT VCs, VC Data Model v1.1 (W3C REC 2022-03-03) §6.3.1: when "iss"
	// is present it sets the issuer.
	issuerDID := form.issuer
	if issuerDID == "" {
		issuerDID, _ = jsonmap.DIDFromField(c["issuer"])
	}

	digests := options.relatedDigests(c)
	clientOpts := []credentialstatus.Option{
		credentialstatus.WithResolver(options.resolver),
		credentialstatus.WithMaxProofs(options.maxProofs),
		credentialstatus.WithAcceptKey(options.keyRule.AcceptKey()),
		credentialstatus.WithJSONLDLimits(options.jsonldLimits),
		credentialstatus.WithExpectedAudience(options.expectedAudience),
		credentialstatus.WithKnownContexts(options.knownContexts...),
		credentialstatus.WithContextLoader(options.contextLoader),
		credentialstatus.WithBodyCheck(digests.Check),
	}
	if options.acceptLegacyStatusList {
		clientOpts = append(clientOpts, credentialstatus.WithLegacyStatusList())
	}
	for credentialIssuer, listIssuers := range options.statusListIssuers {
		clientOpts = append(clientOpts, credentialstatus.WithAcceptedListIssuers(credentialIssuer, listIssuers...))
	}
	if options.statusListHTTPClient != nil {
		clientOpts = append(clientOpts, credentialstatus.WithHTTPClient(options.statusListHTTPClient))
	}
	lists := &statusLists{
		client:    credentialstatus.NewClient(clientOpts...),
		issuerDID: issuerDID,
		verified:  map[string]*credentialstatus.StatusList{},
		remaining: map[string]int{},
	}
	// Check every entry before any list is fetched, so a malformed entry or
	// too many lists costs no fetch.
	reads, err := readStatusEntries(entries, form)
	if err != nil {
		return err
	}
	for _, r := range reads {
		lists.remaining[r.entry.ListURL]++
	}
	if n := options.maxStatusLists; n > 0 && len(lists.remaining) > n {
		return fmt.Errorf("%w: credentialStatus names %d status lists and this verifier accepts at most %d; raise WithMaxStatusLists", ErrTooManyStatusLists, len(lists.remaining), n)
	}

	for _, r := range reads {
		if err := lists.check(r.entry.ListURL, r.entry.Purpose, r.position); err != nil {
			return entryError(len(entries), r.index, fmt.Errorf("failed to check revocation: %w", err))
		}
	}
	return nil
}

// knownStatusType reports whether an entry's type is one WithCheckRevocation
// knows, by name or by the IRI its context gives it (for BitstringStatusListEntry
// only WithLegacyDocuments lets the IRI get this far). StatusList2021Entry states
// its purpose, list and index in the same members as BitstringStatusListEntry.
func knownStatusType(t interface{}) bool {
	return hasType(t, "BitstringStatusListEntry") || hasType(t, "https://www.w3.org/ns/credentials/status#BitstringStatusListEntry") ||
		hasType(t, "StatusList2021Entry") || hasType(t, "https://w3id.org/vc/status-list#StatusList2021Entry")
}

// readEntry is a credentialStatus entry whose list will be read.
type readEntry struct {
	index    int
	entry    credentialstatus.Entry
	position int
}

// readStatusEntries checks every entry of credentialStatus and returns the
// ones whose list is read. An empty object is skipped, and so is an
// informational entry once its fields are checked.
//
// An entry of a type nobody knows is skipped only in a credential secured with
// vc+jwt, vc+sd-jwt or vc+cose, where VC-JOSE-COSE §5.4 says "If the extension
// mechanism type is not understood, this property MUST be ignored." That speaks
// of a type that is there, so an entry without one is read there too. Elsewhere
// no standard asks to skip it, and it is read as a BitstringStatusListEntry, as
// releases up to v1.15.1 read every entry: a proof over RDF still holds once a
// holder has written the entry's type and members as IRIs, so passing what the
// SDK does not recognise would let the holder hide a revoked entry.
func readStatusEntries(entries []interface{}, form afterProof) ([]readEntry, error) {
	var reads []readEntry
	for i, raw := range entries {
		statusMap, ok := raw.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("credentialStatus[%d] must be an object", i)
		}
		if len(statusMap) == 0 {
			continue
		}
		if form.jose && wellFormedType(statusMap["type"]) && !knownStatusType(statusMap["type"]) {
			continue
		}
		entry, err := credentialstatus.ParseEntry(statusMap)
		if err != nil {
			err = fmt.Errorf("credentialStatus entry of type %s: %w", errtext.Value(statusMap["type"]), err)
			return nil, entryError(len(entries), i, err)
		}
		if entry.IsInformational() {
			continue
		}
		position, err := entry.Position()
		if err != nil {
			return nil, entryError(len(entries), i, err)
		}
		reads = append(reads, readEntry{index: i, entry: entry, position: position})
	}
	return reads, nil
}

// entryError names the entry's index when credentialStatus holds several.
func entryError(count, i int, err error) error {
	if count > 1 {
		return fmt.Errorf("credentialStatus[%d]: %w", i, err)
	}
	return err
}

// statusLists fetches and verifies each status list once per credential, so
// entries that share a list cost one fetch and one proof check between them.
// A list is kept only while a later entry still reads it: a decoded list can
// be 16 MiB, and a credential can name many lists.
type statusLists struct {
	client    *credentialstatus.Client
	issuerDID string
	verified  map[string]*credentialstatus.StatusList // by list URL
	remaining map[string]int                          // entries still to read each list
}

// check reads the entry's bit from the list at url, verifying the list first
// if no earlier entry of this credential has. A list verified for another
// purpose is reused when it also serves this one (Bitstring Status List v1.0
// §2.2, §3.2 step 5), so one list costs one fetch whatever purposes it serves.
func (s *statusLists) check(url, purpose string, position int) error {
	cached, ok := s.verified[url]
	if !ok {
		var err error
		if cached, err = s.client.VerifyStatusList(url, purpose, s.issuerDID); err != nil {
			return err
		}
		s.verified[url] = cached
	}
	if s.remaining[url]--; s.remaining[url] <= 0 {
		delete(s.verified, url)
	}
	list, err := cached.ForPurpose(purpose)
	if err != nil {
		return err
	}
	return list.Check(position)
}

// convertToArray ensures a value is represented as an array.
func convertToArray(value interface{}) []interface{} {
	if value == nil {
		return nil
	}
	if arr, ok := value.([]interface{}); ok {
		return arr
	}
	return []interface{}{value}
}

// dotPathsToPointers normalizes claim paths for the ecdsa-sd primitives, which
// take JSON Pointers (RFC 6901). A path starting with "/" is already a pointer
// — the form the W3C spec and test suites use — and passes through unchanged;
// anything else is a dot path ("credentialSubject.name") and is converted,
// escaping "~" and "/" within segments. The two cannot collide: a dot path
// never starts with "/" because JSON-LD drops such keys.
//
// An empty path is refused. RFC 6901 §5 reads it as the whole document, and it
// is also what a setting nobody filled in holds: a holder would disclose every
// claim without having asked for it.
func dotPathsToPointers(paths []string) ([]string, error) {
	out := make([]string, 0, len(paths))
	for i, p := range paths {
		if p == "" {
			return nil, fmt.Errorf("%w: path %d of %d is empty; to name the whole credential, list each of its top-level members except proof, such as \"/issuer\" and \"/credentialSubject\"", jose.ErrInvalidArgument, i+1, len(paths))
		}
		if strings.HasPrefix(p, "/") {
			out = append(out, p)
			continue
		}
		var b strings.Builder
		for _, seg := range strings.Split(p, ".") {
			b.WriteByte('/')
			b.WriteString(jsonpointer.Escape(seg))
		}
		out = append(out, b.String())
	}
	return out, nil
}
