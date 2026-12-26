package did

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
)

const didV1 = "https://www.w3.org/ns/did/v1"

func documentWithContext(context string) string {
	return `{"@context":` + context + `,"id":"` + keysDID + `","controller":"` + keysDID + `","didDocumentMetadata":null}`
}

// out is what the document is written as; the hash is taken over it by hand, with
// the members sorted and the missing lists as null.
func TestDocumentContextForms(t *testing.T) {
	const object = `{"@vocab":"https://ex.org/?a=1&b=2","n":{"@id":"ex:n"}}`
	for name, tc := range map[string]struct {
		in   string
		want ContextList
		out  string
	}{
		"one string":        {`"` + didV1 + `"`, ContextList{didV1}, `["` + didV1 + `"]`},
		"a list":            {`["` + didV1 + `","ex:b"]`, ContextList{didV1, "ex:b"}, `["` + didV1 + `","ex:b"]`},
		"an object in it":   {`["` + didV1 + `", ` + object + `,"ex:b"]`, ContextList{didV1, object, "ex:b"}, `["` + didV1 + `",` + object + `,"ex:b"]`},
		"an object, spaced": {`["` + didV1 + `", { "b" : "ex:b", "a" : "\u0065x:a" } ]`, ContextList{didV1, `{"a":"ex:a","b":"ex:b"}`}, `["` + didV1 + `",{"a":"ex:a","b":"ex:b"}]`},
		"an empty object":   {`["` + didV1 + `",{}]`, ContextList{didV1, "{}"}, `["` + didV1 + `",{}]`},
		"a null in it":      {`["` + didV1 + `",null]`, ContextList{didV1, ""}, `["` + didV1 + `",""]`},
		"a space before {":  {`["` + didV1 + `"," {}"]`, ContextList{didV1, " {}"}, `["` + didV1 + `"," {}"]`},
		"an empty list":     {`[]`, ContextList{}, `[]`},
		"null":              {`null`, nil, `null`},
	} {
		t.Run(name, func(t *testing.T) {
			var doc DIDDocument
			if err := json.Unmarshal([]byte(documentWithContext(tc.in)), &doc); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(doc.Context, tc.want) || (doc.Context == nil) != (tc.want == nil) {
				t.Errorf("Context = %q, want %q", doc.Context, tc.want)
			}

			var out bytes.Buffer
			enc := json.NewEncoder(&out)
			enc.SetEscapeHTML(false)
			if err := enc.Encode(doc); err != nil {
				t.Fatal(err)
			}
			if want := documentWithContext(tc.out) + "\n"; out.String() != want {
				t.Errorf("written as %swant %s", out.String(), want)
			}

			hashed := `{"@context":` + tc.out + `,"assertionMethod":null,"authentication":null,"controller":"` + keysDID +
				`","didDocumentMetadata":null,"id":"` + keysDID + `","verificationMethod":null}`
			if hash, err := doc.Hash(); err != nil || hash != crypto.Keccak256Hash([]byte(hashed)).Hex() {
				t.Errorf("hash = %s, %v, want the hash of %s", hash, err, hashed)
			}

			// Marshal escapes HTML; the entries are the same after another read.
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			var again DIDDocument
			if err := json.Unmarshal(raw, &again); err != nil || !slices.Equal(again.Context, tc.want) {
				t.Errorf("read again: %q, %v, want %q", again.Context, err, tc.want)
			}
		})
	}
}

func TestDocumentContextRefused(t *testing.T) {
	for _, in := range []string{`7`, `true`, `{"a":"ex:a"}`, `["` + didV1 + `",7]`, `["` + didV1 + `",["ex:b"]]`, `["` + didV1 + `","{\"a\":\"ex:a\"}"]`, `"{}"`, `["` + didV1 + `",{"a":1,"a":2}]`} {
		var doc DIDDocument
		if err := json.Unmarshal([]byte(documentWithContext(in)), &doc); err == nil {
			t.Errorf("%s: read as %q", in, doc.Context)
		}
	}

	for _, entry := range []string{`{`, `{"a":1} {}`, `{a}`, `{"a":1,"a":2}`} {
		doc := DIDDocument{Context: ContextList{didV1, entry}, Id: keysDID, Controller: keysDID}
		if hash, err := doc.Hash(); err == nil || !strings.Contains(err.Error(), `@context[1] starts with "{" but is not a JSON object that can be hashed`) {
			t.Errorf("entry %s: hash %q, %v", entry, hash, err)
		}
		if raw, err := json.Marshal(doc); err == nil {
			t.Errorf("entry %s: written as %s", entry, raw)
		}
	}
}

// An object in @context is part of what the hash covers, and a change of the
// document keeps it.
func TestDocumentContextObjectIsHashedAndKept(t *testing.T) {
	read := func(context string) *DIDDocument {
		var doc DIDDocument
		if err := json.Unmarshal([]byte(documentWithContext(context)), &doc); err != nil {
			t.Fatal(err)
		}
		return &doc
	}
	hash := func(doc *DIDDocument) string {
		h, err := doc.Hash()
		if err != nil {
			t.Fatal(err)
		}
		return h
	}

	with := read(`["` + didV1 + `",{"b":"ex:b","a":"ex:a"}]`)
	if hash(with) != hash(read(`["`+didV1+`", {"a":"ex:a", "b":"ex:b"}]`)) {
		t.Error("the order of the members of an object changes the hash")
	}
	if hash(with) == hash(read(`["`+didV1+`"]`)) || hash(with) == hash(read(`["`+didV1+`",{"b":"ex:c","a":"ex:a"}]`)) {
		t.Error("the hash does not cover the object")
	}

	with.ensureContext(cidContext)
	if want := (ContextList{didV1, `{"a":"ex:a","b":"ex:b"}`, cidContext}); !slices.Equal(with.Context, want) {
		t.Errorf("Context = %q, want %q", with.Context, want)
	}
}
