package vc

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/xeipuuv/gojsonschema"

	credentialstatus "github.com/pilacorp/go-credential-sdk/credential/common/credential-status"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/util"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jsonpointer"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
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
		// util.MapSlice returns []CredentialData, which generic processors do not
		// recognise: json-gold stringifies it into a literal instead of walking it
		// as a list of nodes. Widen it to []interface{} so the entries survive.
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

// serializeSubject converts a single Subject struct to a JSON object.
func serializeSubject(subject Subject) CredentialData {
	jsonObj := util.ShallowCopyObj(subject.CustomFields)
	if subject.ID != "" {
		jsonObj["id"] = subject.ID
	}

	return jsonObj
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
func serializeSchema(schema Schema) CredentialData {
	return CredentialData{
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
func serializeStatus(status Status) CredentialData {
	result := CredentialData{"type": status.Type}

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
func serializeTermsOfUse(term TermsOfUse) CredentialData {
	result := CredentialData{"type": term.Type}

	if term.ID != "" {
		result["id"] = term.ID
	}

	return result
}

// parseContext extracts the @context field from a Credential.
func parseContext(c CredentialData, contents *CredentialContents) error {
	if context, ok := c["@context"].([]interface{}); ok {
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

// parseID extracts the ID field from a Credential.
func parseID(c CredentialData, contents *CredentialContents) error {
	if id, ok := c["id"].(string); ok {
		contents.ID = id
	}

	return nil
}

// parseTypes extracts the type field from a Credential.
func parseTypes(c CredentialData, contents *CredentialContents) error {
	switch v := c["type"].(type) {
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

// parseIssuer extracts the issuer field from a Credential. Per the VC Data
// Model it may be a plain URL/DID string or an object with an id; either way
// Contents keeps only the id.
func parseIssuer(c CredentialData, contents *CredentialContents) error {
	if issuer, ok := jsonmap.DIDFromField(c["issuer"]); ok {
		contents.Issuer = issuer
	}

	return nil
}

// parseDates extracts validFrom and validUntil fields from a Credential.
func parseDates(c CredentialData, contents *CredentialContents) error {
	if validFrom, ok := c["validFrom"].(string); ok {
		t, err := vcdm.ParseDateTime(validFrom)
		if err != nil {
			return fmt.Errorf("failed to parse validFrom: %w", err)
		}
		contents.ValidFrom = t
	}

	if validUntil, ok := c["validUntil"].(string); ok {
		t, err := vcdm.ParseDateTime(validUntil)
		if err != nil {
			return fmt.Errorf("failed to parse validUntil: %w", err)
		}
		contents.ValidUntil = t
	}

	return nil
}

// parseSubject extracts the credentialSubject field from a Credential.
func parseSubject(c CredentialData, contents *CredentialContents) error {
	subjectRaw := c["credentialSubject"]
	if subjectRaw == nil {
		return nil
	}

	switch subject := subjectRaw.(type) {
	case string:
		contents.Subject = []Subject{{ID: subject}}
	case map[string]interface{}:
		parsed, err := SubjectFromJSON(subject)
		if err != nil {
			return fmt.Errorf("failed to parse subject: %w", err)
		}

		contents.Subject = []Subject{parsed}
	case []interface{}:
		subjects := make([]Subject, 0, len(subject))
		for _, raw := range subject {
			sub, ok := raw.(map[string]interface{})
			if !ok {
				return fmt.Errorf("unsupported subject format: %T", raw)
			}
			parsed, err := SubjectFromJSON(sub)
			if err != nil {
				return fmt.Errorf("failed to parse subjects array: %w", err)
			}
			subjects = append(subjects, parsed)
		}

		contents.Subject = subjects
	default:
		return fmt.Errorf("unsupported subject format: %T", subject)
	}

	return nil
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

// parseSchema extracts the credentialSchema field from a Credential.
func parseSchema(c CredentialData, contents *CredentialContents) error {
	schemaRaw := c["credentialSchema"]
	if schemaRaw == nil {
		return nil
	}

	switch schema := schemaRaw.(type) {
	case map[string]interface{}:
		parsed, err := parseSchemaID(schema)
		if err != nil {
			return fmt.Errorf("failed to parse schema: %w", err)
		}
		contents.Schemas = append(contents.Schemas, parsed)
	case []interface{}:
		for _, raw := range schema {
			parsed, err := parseSchemaID(raw)
			if err != nil {
				return fmt.Errorf("failed to parse schema: %w", err)
			}
			contents.Schemas = append(contents.Schemas, parsed)
		}
	default:
		return fmt.Errorf("unsupported schema format: %T", schema)
	}

	return nil
}

// parseStatus extracts the credentialStatus field from a Credential.
func parseStatus(c CredentialData, contents *CredentialContents) error {
	statusRaw := c["credentialStatus"]
	if statusRaw == nil {
		return nil
	}

	switch status := statusRaw.(type) {
	case map[string]interface{}:
		parsed, err := parseStatusEntry(status)
		if err != nil {
			return fmt.Errorf("failed to parse status: %w", err)
		}

		contents.CredentialStatus = append(contents.CredentialStatus, parsed)
	case []interface{}:
		for _, raw := range status {
			if statusMap, ok := raw.(map[string]interface{}); ok {
				parsed, err := parseStatusEntry(statusMap)
				if err != nil {
					return fmt.Errorf("failed to parse status: %w", err)
				}

				contents.CredentialStatus = append(contents.CredentialStatus, parsed)
			} else {
				return fmt.Errorf("unsupported status format: %T", raw)
			}
		}
	default:
		return fmt.Errorf("unsupported status format: %T", status)
	}
	return nil
}

// parseStatusEntry parses a single status entry from a JSON object.
func parseStatusEntry(status map[string]interface{}) (Status, error) {
	s := Status{}

	if id, ok := status["id"].(string); ok {
		s.ID = id
	}

	s.Type = typeName(status["type"], "BitstringStatusListEntry")

	if purpose, ok := status["statusPurpose"].(string); ok {
		s.StatusPurpose = purpose
	}

	if index, ok := status["statusListIndex"].(string); ok {
		s.StatusListIndex = index
	}

	if cred, ok := status["statusListCredential"].(string); ok {
		s.StatusListCredential = cred
	}

	return s, nil
}

// typeName reads a type written as a string or as an array of strings (VCDM
// 2.0 §4.10, §4.11 allow both): of an array, the first type in known, or else
// its first string, so Contents shows the type checkRevocation and
// validateCredential act on.
func typeName(v interface{}, known ...string) string {
	switch t := v.(type) {
	case string:
		return t
	case []interface{}:
		first := ""
		for _, e := range t {
			s, ok := e.(string)
			if !ok {
				continue
			}
			for _, k := range known {
				if s == k {
					return s
				}
			}
			if first == "" {
				first = s
			}
		}
		return first
	}
	return ""
}

// parseSchemaID parses a Schema from a value.
func parseSchemaID(value interface{}) (Schema, error) {
	var schema Schema
	switch v := value.(type) {
	case string:
		schema.ID = v
	case map[string]interface{}:
		if id, ok := v["id"].(string); ok {
			schema.ID = id
		}
		schema.Type = typeName(v["type"], "JsonSchema", "JsonSchemaValidator2018")
	default:
		return schema, fmt.Errorf("invalid schema format: %T", v)
	}

	return schema, nil
}

// parseProofs extracts the proof field from a Credential.
func parseProofs(c CredentialData, contents *CredentialContents) error {
	proofRaw := c["proof"]
	if proofRaw == nil {
		return nil
	}

	return nil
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
// skips it the same way; checkRevocation does the same for credentialStatus.
// If every entry has such a type, validation succeeds.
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

	digests := opts.relatedDigests(m)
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

		// VC-JOSE-COSE §5.4 lets a verifier ignore a type it does not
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

		var schemaLoader gojsonschema.JSONLoader
		if opts != nil && opts.loadedSchemaLoader != nil {
			schemaBytes, err := opts.loadedSchemaLoader(schemaID)
			if err != nil {
				return fmt.Errorf("failed to load schema via custom loader: %w", err)
			}
			if len(schemaBytes) == 0 {
				return fmt.Errorf("failed to load schema via custom loader: schema is empty")
			}
			// Before the schema is evaluated: a digest that differs is an error
			// (VC Data Model 2.0 §5.3), and its rules are then not the ones the
			// issuer meant.
			if err := digests.Check(schemaID, schemaBytes); err != nil {
				return err
			}
			schemaLoader = gojsonschema.NewStringLoader(string(schemaBytes))
		} else {
			// Fallback to default behavior: load schema by reference (remote URL or file).
			if digests.Names(schemaID) {
				return fmt.Errorf("%w: %q: pass its bytes with WithSchemaLoader", ErrRelatedResourceUnchecked, errtext.Clip(schemaID))
			}
			schemaLoader = gojsonschema.NewReferenceLoader(schemaID)
		}
		credentialLoader := gojsonschema.NewGoLoader(copyMap)

		result, err := gojsonschema.Validate(schemaLoader, credentialLoader)
		if err != nil {
			return fmt.Errorf("failed to validate schema: %w", err)
		}
		if !result.Valid() {
			return fmt.Errorf("credential validation failed: %v", result.Errors())
		}
	}

	return nil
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
// Only BitstringStatusListEntry entries are read. An entry of another type is
// ignored, the same rule the SDK applies to a credentialSchema type it does
// not implement, rather than having its index read as a bitstring position.
// Every entry's fields are checked against §2.1; a refresh entry's list is not
// read.
//
// options supplies the resolver, WithLegacyStatusList, the proof cap of each
// status list (the WithMaxProofs value) and WithMaxStatusLists.
//
// issuerDIDFallbacks supplies additional DID strings to try when c["issuer"]
// is missing (e.g. the JWT "iss" claim for VC Data Model v1.1 §6.3.1).
func checkRevocation(c CredentialData, options *credentialOptions, issuerDIDFallbacks ...string) error {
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
	var issuerDID string
	for _, fb := range issuerDIDFallbacks {
		if fb != "" {
			issuerDID = fb
			break
		}
	}
	if issuerDID == "" {
		issuerDID, _ = jsonmap.DIDFromField(c["issuer"])
	}

	digests := options.relatedDigests(c)
	clientOpts := []credentialstatus.Option{
		credentialstatus.WithResolver(options.resolver),
		credentialstatus.WithMaxProofs(options.maxProofs),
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
	reads, err := readStatusEntries(entries)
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

// readEntry is a credentialStatus entry whose list will be read.
type readEntry struct {
	index    int
	entry    credentialstatus.Entry
	position int
}

// readStatusEntries checks every entry of credentialStatus and returns the
// ones whose list is read. An empty object and an entry of another type are
// skipped, as is a refresh entry once its fields are checked.
func readStatusEntries(entries []interface{}) ([]readEntry, error) {
	var reads []readEntry
	for i, raw := range entries {
		statusMap, ok := raw.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("credentialStatus[%d] must be an object", i)
		}
		if len(statusMap) == 0 || !hasType(statusMap["type"], "BitstringStatusListEntry") {
			continue
		}
		entry, err := credentialstatus.ParseEntry(statusMap)
		if err != nil {
			return nil, entryError(len(entries), i, err)
		}
		if entry.IsRefresh() {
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
func dotPathsToPointers(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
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
	return out
}
