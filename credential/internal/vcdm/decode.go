package vcdm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"unicode/utf8"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// DecodeDocument reads a JSON-LD credential, presentation or status list as
// encoding/json does, and refuses what two readers may read differently: a
// member name used twice in one object, compared after unescaping (JSON-LD 1.1
// §9, "in JSON-LD the keys in objects MUST be unique"), and bytes that are not
// UTF-8 (RFC 8259 §8.1). Every refusal wraps jose.ErrMalformed.
//
// It is not jwtutil.DecodeJSONObject, which stops at 64 levels: older releases
// signed deeper documents, and their hash must stay computable.
func DecodeDocument(data []byte) (map[string]interface{}, error) {
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("the document is not valid UTF-8: %w", jose.ErrMalformed)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: %w", jose.ErrMalformed, errtext.OneLine(err)) // it names members and numbers of data
	}
	if err := requireUniqueNames(data); err != nil {
		return nil, err
	}
	return doc, nil
}

// requireUniqueNames walks data, which json.Unmarshal has accepted, so only
// io.EOF ends the walk and a token in name position is a string.
func requireUniqueNames(data []byte) error {
	type container struct {
		names   map[string]struct{} // nil for an array
		inValue bool                // the next token is the value of a name already read
	}
	var open []container
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil
		}
		if tok == json.Delim('}') || tok == json.Delim(']') {
			open = open[:len(open)-1]
			continue
		}
		if n := len(open); n > 0 && open[n-1].names != nil {
			object := &open[n-1]
			if name, isString := tok.(string); isString && !object.inValue {
				if _, used := object.names[name]; used {
					return fmt.Errorf("member %.64q appears twice in one object: %w", name, jose.ErrMalformed)
				}
				object.names[name] = struct{}{}
				object.inValue = true
				continue
			}
			object.inValue = false
		}
		switch tok {
		case json.Delim('{'):
			open = append(open, container{names: map[string]struct{}{}})
		case json.Delim('['):
			open = append(open, container{})
		}
	}
}
