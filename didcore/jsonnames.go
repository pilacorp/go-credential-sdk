package didcore

import (
	"reflect"
	"strings"
)

// jsonNames returns the member names encoding/json decodes into the exported
// fields of struct type t, the fields of an untagged embedded struct
// included, as encoding/json promotes them.
func jsonNames(t reflect.Type) []string {
	var names []string
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		// encoding/json reads the fields of an untagged embedded struct, or
		// pointer to one, as the outer type's. A name it leaves out because
		// two embedded fields give it is still listed: listing a name it does
		// not read only drops a case variant it would ignore anyway.
		ft := f.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if f.Anonymous && name == "" && ft.Kind() == reflect.Struct {
			names = append(names, jsonNames(ft)...)
			continue
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		names = append(names, name)
	}
	return names
}

// dropCaseVariants removes from doc, from each of its verification methods
// and from each method's publicKeyJwk the members whose name differs only in
// case from one the decoding type reads.
