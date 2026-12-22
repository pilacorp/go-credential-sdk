// Package vmid reads the ids of a DID document's verification methods.
package vmid

import "strings"

// Absolute returns the full DID URL of a verification method id or reference
// of the document of did: "#key-1" is completed with did, any other text is
// returned as it is (the #fragment case of DID Core 1.0 §3.2.2).
func Absolute(did, id string) string {
	if strings.HasPrefix(id, "#") {
		return did + id
	}

	return id
}
