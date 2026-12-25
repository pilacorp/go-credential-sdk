package ecdsasd

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// A label map with several malformed keys names the same key on every run.
func TestCompressLabelMapErrorIsStable(t *testing.T) {
	labelMap := map[string]string{"c14nb": "uAA", "c14na": "uAA", "c14n0": "uAA"}
	for i := 0; i < 50; i++ {
		_, err := compressLabelMap(labelMap)
		if err == nil || !strings.Contains(err.Error(), `"c14na"`) {
			t.Fatalf("run %d: compressLabelMap = %v, want the error to name key \"c14na\"", i, err)
		}
	}
}

// A proof value has one spelling (RFC 4648 §3.5): the W3C vector parses, the
// same bytes written with a line break or with set pad bits do not.
func TestProofValueRefusesOtherSpellings(t *testing.T) {
	pv := w3cLoadExpected(t).BaseProofValue
	if _, err := parseBaseProofValue(pv); err != nil {
		t.Fatalf("vector: %v", err)
	}
	if (len(pv)-1)%4 == 0 {
		t.Fatal("vector has no pad bits to set")
	}
	last := strings.Index(base64URL, pv[len(pv)-1:])
	padBits := base64URL[last+1 : last+2] // same decoded bytes, a low bit set
	for name, alias := range map[string]string{
		"CR/LF":    pv[:10] + "\r\n" + pv[10:],
		"pad bits": pv[:len(pv)-1] + padBits,
	} {
		if _, err := parseBaseProofValue(alias); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := compressLabelMap(map[string]string{"c14n0": "AAAA"}); err == nil {
		t.Error("label map value without the 'u' prefix accepted")
	}
}

// The W3C derived proof verifies as given and is refused once a component is not
// what VC-DI-ECDSA 1.0 §3.5.8 lists, a map names a key twice (RFC 8949 §5.6), or
// the proof says what no issuer signed: one label for two nodes, a statement
// that is not there. Every case keeps the issuer's signatures.
func TestDerivedProofComponents(t *testing.T) {
	exp := w3cLoadExpected(t)
	dd, err := createDisclosureData(w3cCred(t), exp.BaseProofValue, exp.Derived.SelectivePointers, w3cJSONLD)
	if err != nil {
		t.Fatal(err)
	}
	_, issuerPub := w3cIssuer(t)
	labels, err := compressLabelMap(dd.labelMap)
	if err != nil {
		t.Fatal(err)
	}
	withLabel := func(n uint64, label []byte) map[uint64][]byte {
		out := maps.Clone(labels)
		out[n] = label
		return out
	}
	same := func(c []interface{}) []interface{} { return c }
	// {0: label 0, 0: label 1}: one node with two labels.
	twice := []byte{0xa2}
	for _, label := range [][]byte{labels[0], labels[1]} {
		twice = append(append(twice, 0x00, 0x58, 32), label...)
	}
	for name, tc := range map[string]struct {
		change func(c []interface{}) []interface{} // the components to encode
		want   string                              // "" verifies
	}{
		"as derived":                       {same, ""},
		"a label for an absent node":       {func(c []interface{}) []interface{} { c[3] = withLabel(99, make([]byte, 32)); return c }, ""},
		"a short label":                    {func(c []interface{}) []interface{} { c[3] = withLabel(99, []byte{1}); return c }, "a label is 1 bytes, want 32"},
		"one label twice":                  {func(c []interface{}) []interface{} { c[3] = withLabel(99, labels[0]); return c }, "gives two blank nodes one label"},
		"a 65-byte base signature":         {func(c []interface{}) []interface{} { c[0] = append(bytes.Clone(dd.baseSignature), 0); return c }, "issuer base signature invalid"},
		"a tagged component":               {func(c []interface{}) []interface{} { c[0] = cbor.Tag{Number: 24, Content: dd.baseSignature}; return c }, "tag isn't allowed"},
		"an index past the last statement": {func(c []interface{}) []interface{} { c[4] = append(slices.Clone(dd.mandatoryIndexes), 500); return c }, "mandatory index 500 is out of range"},
		"an index past int64":              {func(c []interface{}) []interface{} { c[4] = []uint64{1<<63 + 7}; return c }, "is out of range"},
		"a label index twice":              {func(c []interface{}) []interface{} { c[3] = cbor.RawMessage(twice); return c }, "duplicate map key"},
		"a signature as integers":          {func(c []interface{}) []interface{} { c[0] = integers(dd.baseSignature); return c }, "element 0 is not of the CBOR type"},
		"a public key as integers":         {func(c []interface{}) []interface{} { c[1] = integers(dd.publicKey); return c }, "element 1 is not of the CBOR type"},
		"a statement signature as integers": {func(c []interface{}) []interface{} {
			c[2] = append([]interface{}{integers(dd.signatures[0])}, anySlice(dd.signatures[1:])...)
			return c
		}, "element 2 is not of the CBOR type"},
		"null signatures": {func(c []interface{}) []interface{} { c[2] = nil; return c }, "element 2 is not of the CBOR type"},
		"a label as integers": {func(c []interface{}) []interface{} {
			c[3] = map[uint64]interface{}{0: integers(labels[0]), 1: labels[1]}
			return c
		}, "element 3 is not of the CBOR type"},
		"a node named by text": {func(c []interface{}) []interface{} {
			c[3] = map[interface{}]interface{}{"0": labels[0], uint64(1): labels[1]}
			return c
		}, "element 3 is not of the CBOR type"},
		"null labels":         {func(c []interface{}) []interface{} { c[3] = nil; return c }, "element 3 is not of the CBOR type"},
		"null indexes":        {func(c []interface{}) []interface{} { c[4] = nil; return c }, "element 4 is not of the CBOR type"},
		"a null index":        {func(c []interface{}) []interface{} { c[4] = append(anySlice(dd.mandatoryIndexes), nil); return c }, "element 4 is not of the CBOR type"},
		"a sixth component":   {func(c []interface{}) []interface{} { return append(c, []byte{}) }, "want 5 elements, got 6"},
		"a component missing": {func(c []interface{}) []interface{} { return c[:4] }, "want 5 elements, got 4"},
	} {
		t.Run(name, func(t *testing.T) {
			components := []interface{}{dd.baseSignature, dd.publicKey, dd.signatures, labels, dd.mandatoryIndexes}
			enc, err := cborDet.Marshal(tc.change(components))
			if err != nil {
				t.Fatal(err)
			}
			err = verifyDerivedProof(canonicalizer(dd.revealDoc, w3cJSONLD), w3cProofConfig(exp, dd.revealDoc["@context"]),
				multibaseProofValue(derivedProofHeader, enc), issuerPub, w3cJSONLD)
			if tc.want == "" && err != nil {
				t.Fatalf("verify: %v", err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("verify = %v, want %q", err, tc.want)
			}
		})
	}
}

// The key of a duplicate is the sender's, and callers log the error, which comes
// before any signature is checked.
func TestProofValue_DuplicateKeyIsQuotedAndClipped(t *testing.T) {
	key, err := cborDet.Marshal(strings.Repeat("A", 100<<10) + "\nlevel=error \x1b[31m")
	if err != nil {
		t.Fatal(err)
	}
	entry := append(key, 0x00)
	value := slices.Concat([]byte{0x81, 0xa2}, entry, entry) // [{key: 0, key: 0}]
	_, base := parseBaseProofValue(multibaseProofValue(baseProofHeader, value))
	_, derived := parseDisclosureProofValue(multibaseProofValue(derivedProofHeader, value))
	for name, err := range map[string]error{"base": base, "derived": derived} {
		var dup *cbor.DupMapKeyError
		if !errors.As(err, &dup) {
			t.Errorf("%s: err = %.200q, want a *cbor.DupMapKeyError in the chain", name, fmt.Sprint(err))
			continue
		}
		if text := err.Error(); len(text) > 1024 || strings.ContainsAny(text, "\n\x1b") {
			t.Errorf("%s: the error is %d bytes and starts %.200q, want a short one on one line", name, len(text), text)
		}
	}
}

// integers is b as the array of its byte values, which decodes into a []byte as
// a byte string does.
func integers(b []byte) []int {
	out := make([]int, len(b))
	for i, v := range b {
		out[i] = int(v)
	}
	return out
}

func anySlice[T any](in []T) []interface{} {
	out := make([]interface{}, len(in))
	for i, v := range in {
		out[i] = v
	}
	return out
}

// A base proof value is held to its types too, by the holder that derives from
// it and the verifier that checks it.
func TestBaseProofComponentTypes(t *testing.T) {
	bp, err := parseBaseProofValue(w3cLoadExpected(t).BaseProofValue)
	if err != nil {
		t.Fatal(err)
	}
	for i, wrong := range []interface{}{integers(bp.BaseSignature), integers(bp.PublicKey), integers(bp.HMACKey), nil, []interface{}{nil}} {
		components := []interface{}{bp.BaseSignature, bp.PublicKey, bp.HMACKey, bp.Signatures, bp.MandatoryPointers}
		components[i] = wrong
		enc, err := cborDet.Marshal(components)
		if err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf("element %d is not of the CBOR type", i)
		if _, err := parseBaseProofValue(multibaseProofValue(baseProofHeader, enc)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("element %d: parse = %v, want %q", i, err, want)
		}
	}
}

const base64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
