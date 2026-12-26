package did

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/pilacorp/go-credential-sdk/didv2/did/jsoncanonicalizer"
)

// ContextList is the @context of a DID document: context URLs, and context
// definitions in the document itself. A definition is a JSON object; its entry is
// the canonical text of that object (RFC 8785), which starts with "{" as no URL
// does, and it is written back as an object. Copied into a []string it would be
// written as a string, which makes another document.
type ContextList []string

// UnmarshalJSON reads one string, as a list of that string, or a list of strings
// and objects. It refuses an object that Hash could not cover, such as one that
// holds a name twice, and a string that starts with "{": as an entry it would be
// the same as an object, and two documents would share one hash. A null in the list
// is read as an empty string.
func (c *ContextList) UnmarshalJSON(b []byte) error {
	var items []json.RawMessage
	if bytes.HasPrefix(b, []byte(`"`)) {
		items = []json.RawMessage{b}
	} else if err := json.Unmarshal(b, &items); err != nil {
		return fmt.Errorf("@context must be one string, or a list of strings and objects: %w", err)
	}
	if items == nil {
		*c = nil
		return nil
	}

	list := make(ContextList, len(items))
	for i, item := range items {
		if isDefinition(string(item)) {
			text, err := jsoncanonicalizer.Transform(item)
			if err != nil {
				return fmt.Errorf("@context[%d] is an object that cannot be hashed: %w", i, err)
			}
			list[i] = string(text)
			continue
		}
		if err := json.Unmarshal(item, &list[i]); err != nil {
			return fmt.Errorf("@context[%d] must be a string or an object: %w", i, err)
		}
		if isDefinition(list[i]) {
			return fmt.Errorf(`@context[%d] is a string that starts with "{": write a context definition as an object`, i)
		}
	}
	*c = list

	return nil
}

// MarshalJSON writes the list, each definition as the object it is, in canonical
// form. An entry that starts with "{" and is not an object that UnmarshalJSON reads
// is an error, here and in Hash.
func (c ContextList) MarshalJSON() ([]byte, error) {
	var items []any // nil is written as null
	if c != nil {
		items = make([]any, len(c))
	}
	for i, entry := range c {
		if !isDefinition(entry) {
			items[i] = entry
			continue
		}
		text, err := jsoncanonicalizer.Transform([]byte(entry))
		if err != nil {
			return nil, fmt.Errorf(`@context[%d] starts with "{" but is not a JSON object that can be hashed: %w`, i, err)
		}
		items[i] = json.RawMessage(text)
	}

	// The encoder that called this method decides whether HTML is escaped.
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(items); err != nil {
		return nil, err
	}

	return out.Bytes(), nil
}

func isDefinition(entry string) bool { return strings.HasPrefix(entry, "{") }
