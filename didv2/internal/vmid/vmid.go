// Package vmid reads the ids of a DID document's verification methods and numbers
// the "#key-N" ones.
package vmid

import (
	"strconv"
	"strings"
)

const keyPrefix = "#key-"

// Absolute returns the full DID URL of a verification method id or reference
// of the document of did: "#key-1" is completed with did, any other text is
// returned as it is (the #fragment case of DID Core 1.0 §3.2.2).
func Absolute(did, id string) string {
	if strings.HasPrefix(id, "#") {
		return did + id
	}

	return id
}

// NextKey returns the id of a key added to the document of did, whose methods
// have these ids: the highest "#key-N" plus one. A number below it that is not in
// use may have named a key the document held before, so it is not given again.
// "#KEY-2" is not counted: the prefix is compared with case.
func NextKey(did string, ids []string) string {
	highest := 0
	for _, id := range ids {
		number, ok := strings.CutPrefix(strings.TrimPrefix(id, did), keyPrefix)
		if !ok {
			continue
		}
		if n, err := strconv.Atoi(number); err == nil {
			highest = max(highest, n)
		}
	}

	return did + keyPrefix + strconv.Itoa(highest+1)
}

// FirstFreeKey returns the id of a key in a new document of did, whose methods so
// far have these ids: the lowest "#key-N" none of them has. A new document held no
// key before, so a number that a higher one leaves out is free. "#KEY-2" takes
// "#key-2" too, since attribute records compare ids without case.
func FirstFreeKey(did string, ids []string) string {
	taken := make(map[string]bool, len(ids))
	for _, id := range ids {
		taken[strings.ToLower(Absolute(did, id))] = true
	}

	for n := 1; ; n++ {
		if id := did + keyPrefix + strconv.Itoa(n); !taken[strings.ToLower(id)] {
			return id
		}
	}
}
