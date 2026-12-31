package didcore

import (
	"reflect"
	"slices"
	"strings"
)

var (
	documentMembers = jsonNames(reflect.TypeOf(DIDDocument{}))
	methodMembers   = jsonNames(reflect.TypeOf(VerificationMethodEntry{}))
)

// dropCaseVariants removes from doc, from each of its verification methods
// and from each method's publicKeyJwk the members whose name differs only in
// case from one the decoding type reads.
func dropCaseVariants(doc map[string]any) {
	dropVariants(doc, documentMembers)
	// A method listed in verificationMethod or embedded in a relationship.
	for _, list := range []string{"verificationMethod", "authentication", "assertionMethod"} {
		entries, _ := doc[list].([]any)
		for _, e := range entries {
			vm, ok := e.(map[string]any)
			if !ok {
				continue // a reference
			}
			dropVariants(vm, methodMembers)
			if jwk, ok := vm["publicKeyJwk"].(map[string]any); ok {
				dropVariants(jwk, typedMembers)
			}
		}
	}
}

func dropVariants(obj map[string]any, names []string) {
	for name := range obj {
		if slices.Contains(names, name) {
			continue
		}
		for _, want := range names {
			if strings.EqualFold(name, want) {
				delete(obj, name)
				break
			}
		}
	}
}
