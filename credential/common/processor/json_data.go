package processor

import "github.com/pilacorp/json-gold/ld"

// asJSONData returns v as json-gold reads it: a value of a Go type
// encoding/json does not decode into, such as map[string]string, a named
// string type, a pointer or a struct, becomes the JSON it marshals to, with
// numbers as json.Number. A document already in that form, as a decoded one
// is, comes back as it is. The SDK's limits then count the tree json-gold
// processes. It is json-gold's own conversion, so the two cannot drift.
func asJSONData(v interface{}) (interface{}, error) {
	return ld.ToJSONData(v)
}
