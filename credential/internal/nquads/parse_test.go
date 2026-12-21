package nquads_test

import (
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/pilacorp/json-gold/ld"

	"github.com/pilacorp/go-credential-sdk/credential/internal/nquads"
)

// Whatever text a literal holds, the dataset read back is the one written.
func TestParse_ReadsBackWhatWasWritten(t *testing.T) {
	pieces := []string{`"`, "@", "^^", "<", ">", "\\", `"@en`, `"^^<urn:t>`, "_:c14n0", " .\n", "\n", "\r", "\t", "\b", "\f",
		"\x00", "\x1f", "\x7f", "\u0085", "\u2028", "\ufffe", "\uffff", "n", "u0041", "é", "🔐", " "}
	rng := rand.New(rand.NewPCG(1, 2))
	for range 20000 {
		var text strings.Builder
		for range rng.IntN(6) {
			text.WriteString(pieces[rng.IntN(len(pieces))])
		}
		object := []ld.Node{
			ld.NewLiteral(text.String(), ld.XSDString, ""),
			ld.NewLiteral(text.String(), ld.RDFLangString, "en-gb"),
			ld.NewLiteral(text.String(), "urn:t", ""),
			ld.NewIRI("urn:o"),
			ld.NewBlankNode("_:c14n1"),
		}[rng.IntN(5)]
		subject := []ld.Node{ld.NewIRI("urn:s"), ld.NewBlankNode("_:c14n0")}[rng.IntN(2)]
		graph := []string{"@default", "urn:g", "_:c14n2"}[rng.IntN(3)]

		written := ld.NewRDFDataset()
		written.Graphs[graph] = []*ld.Quad{ld.NewQuad(subject, ld.NewIRI("urn:p"), object, graph)}
		line, err := (&ld.NQuadRDFSerializer{}).Serialize(written)
		if err != nil {
			t.Fatal(err)
		}
		// The same statement twice is one.
		read, err := nquads.Parse(line.(string) + line.(string))
		if err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		if len(read.Graphs[graph]) != 1 || *read.Graphs[graph][0] != *written.Graphs[graph][0] {
			t.Fatalf("%q: read back as %v, want %v", line, read.Graphs[graph], written.Graphs[graph][0])
		}
	}
}

func TestParse_RefusesAnythingElse(t *testing.T) {
	for _, line := range []string{
		"<urn:s> <urn:p> <urn:o> .", "<urn:s> <urn:p> .\n", "<urn:s>  <urn:p> <urn:o> .\n", "<urn:s> <urn:p> <urn:o> <urn:g> <urn:h> .\n",
		"# note\n", "\n", ".\n", "<urn:s> <urn:p> <urn:o> . # note\n",
		`"s" <urn:p> <urn:o> .` + "\n", `<urn:s> "p" <urn:o> .` + "\n", `<urn:s> <urn:p> <urn:o> "g" .` + "\n", "<urn:s> _:p <urn:o> .\n",
		"<> <urn:p> <urn:o> .\n", "<urn:s <urn:p> <urn:o> .\n", "_: <urn:p> <urn:o> .\n", `<urn:s\u0041> <urn:p> <urn:o> .` + "\n",
		`<urn:s> <urn:p> "a .` + "\n", `<urn:s> <urn:p> "a"b .` + "\n", `<urn:s> <urn:p> "a"@ .` + "\n", `<urn:s> <urn:p> "a"^^urn:t .` + "\n",
		`<urn:s> <urn:p> "\u00g1" .` + "\n", `<urn:s> <urn:p> "\`, `<urn:s> <urn:p> "\u00`,
	} {
		if _, err := nquads.Parse(line); err == nil {
			t.Errorf("%q was read", line)
		}
	}
}
