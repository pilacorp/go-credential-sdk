package didresolver

import (
	"context"
	"encoding/json"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// A document writes an id of its own as "#k", which costs nothing of the length of its DID.
// Reading it must not either: a longer DID may add a few copies of itself, not one for each entry.
func TestKeys_ReadsRelativeIDsWithoutACopyOfTheDID(t *testing.T) {
	const entries, more, copies = 500, 200000, 50 // under -race a pool drops what it holds by chance: more than that by far
	repeat := func(entry string) string {
		list := make([]string, entries)
		for i := range list {
			list[i] = strings.ReplaceAll(entry, "N", strconv.Itoa(i))
		}
		return "[" + strings.Join(list, ",") + "]"
	}
	const method = `{"id":"#N","type":"Multikey","controller":"did:example:other"`
	for name, members := range map[string]string{
		"references to one method": `"verificationMethod":[{"id":"#","type":"","controller":""}],"authentication":` + repeat(`"#"`) + `,"assertionMethod":` + repeat(`"#"`),
		"references to no method":  `"assertionMethod":` + repeat(`"#N"`),
		"methods":                  `"verificationMethod":` + repeat(method+`}`) + `,"assertionMethod":` + repeat(`"#N"`),
		"embedded methods":         `"assertionMethod":` + repeat(method+`}`),
		"revoked methods":          `"keyAgreement":` + repeat(method+`,"revoked":"2020-01-01T00:00:00Z"}`),
	} {
		t.Run(name, func(t *testing.T) {
			allocated := func(length int) uint64 {
				did := "did:example:" + strings.Repeat("a", length)
				document := json.RawMessage(`{"id":"` + did + `",` + members + `}`)
				r, err := New(Config{Resolver: resolverFunc(func(context.Context, string) ([]byte, error) { return document, nil })})
				if err != nil {
					t.Fatal(err)
				}
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				_, err = r.Keys(context.Background(), did)
				runtime.ReadMemStats(&after)
				if err != nil {
					t.Fatal(err)
				}
				return after.TotalAlloc - before.TotalAlloc
			}
			allocated(10) // whatever is set up once
			if short, long := allocated(10), allocated(10+more); long > short+copies*more {
				t.Errorf("a DID %d bytes longer adds %d bytes, over %d copies of it, for %d entries", more, long-short, copies, entries)
			}
		})
	}
}
