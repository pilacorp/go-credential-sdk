package nquads

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/pilacorp/json-gold/ld"
)

// Parse reads N-Quads written by json-gold, whose form is the canonical one of
// RDFC-1.0 Appendix A, back into a dataset, without duplicates. It is no
// general N-Quads reader: comments, blank lines and free spacing are refused.
//
// ld.ParseNQuads unescapes a literal before it looks for its end, so a value
// holding `"@` or `"^^<` is cut there. A signature covers the whole value.
func Parse(canonical string) (*ld.RDFDataset, error) {
	dataset := ld.NewRDFDataset()
	seen := make(map[string]struct{})
	number := 0
	for line := range strings.Lines(canonical) {
		number++
		if _, ok := seen[line]; ok {
			continue
		}
		seen[line] = struct{}{}

		graph, quad, err := parseLine(line)
		if err != nil {
			return nil, fmt.Errorf("parse N-Quads line %d: %w", number, err)
		}
		dataset.Graphs[graph] = append(dataset.Graphs[graph], quad)
	}
	return dataset, nil
}

var errForm = errors.New("not in the canonical form")

// parseLine reads `subject predicate object [graph] .\n`.
func parseLine(line string) (graph string, quad *ld.Quad, err error) {
	var terms []ld.Node
	rest := line
	for rest != ".\n" {
		var term ld.Node
		if term, rest, err = parseTerm(rest); err != nil {
			return "", nil, err
		}
		var ok bool
		if rest, ok = strings.CutPrefix(rest, " "); !ok {
			return "", nil, errForm
		}
		terms = append(terms, term)
	}

	graph = "@default"
	switch len(terms) {
	case 3:
	case 4:
		graph = terms[3].GetValue()
	default:
		return "", nil, errForm
	}
	for i, term := range terms {
		// Only an object is a literal, and a predicate is an IRI.
		if (ld.IsLiteral(term) && i != 2) || (ld.IsBlankNode(term) && i == 1) {
			return "", nil, errForm
		}
	}
	return graph, ld.NewQuad(terms[0], terms[1], terms[2], graph), nil
}

// parseTerm reads the term s starts with and returns what follows it.
func parseTerm(s string) (term ld.Node, rest string, err error) {
	switch {
	case strings.HasPrefix(s, "<"):
		iri, rest, err := parseIRI(s)
		return ld.NewIRI(iri), rest, err

	case strings.HasPrefix(s, "_:"):
		end := strings.IndexByte(s, ' ')
		if end <= len("_:") {
			return nil, "", errForm
		}
		return ld.NewBlankNode(s[:end]), s[end:], nil

	case strings.HasPrefix(s, `"`):
		value, rest, err := parseString(s)
		if err != nil {
			return nil, "", err
		}
		if tag, ok := strings.CutPrefix(rest, "@"); ok {
			end := strings.IndexByte(tag, ' ')
			if end <= 0 {
				return nil, "", errForm
			}
			return ld.NewLiteral(value, ld.RDFLangString, tag[:end]), tag[end:], nil
		}
		if datatype, ok := strings.CutPrefix(rest, "^^"); ok {
			iri, rest, err := parseIRI(datatype)
			return ld.NewLiteral(value, iri, ""), rest, err
		}
		return ld.NewLiteral(value, ld.XSDString, ""), rest, nil
	}
	return nil, "", errForm
}

// parseIRI reads `<iri>`. An IRI has none of the characters the writer would
// escape, or a space (RFC 3987 §2.2).
func parseIRI(s string) (iri, rest string, err error) {
	s, ok := strings.CutPrefix(s, "<")
	if !ok {
		return "", "", errForm
	}
	iri, rest, ok = strings.Cut(s, ">")
	if !ok || iri == "" || strings.ContainsAny(iri, "\\\"< \n\r\t") {
		return "", "", errForm
	}
	return iri, rest, nil
}

// parseString reads the quoted string s starts with, whose escapes are written
// as Go writes them.
func parseString(s string) (value, rest string, err error) {
	quoted, err := strconv.QuotedPrefix(s)
	if err != nil {
		return "", "", errForm
	}
	if value, err = strconv.Unquote(quoted); err != nil {
		return "", "", errForm
	}
	return value, s[len(quoted):], nil
}

// ReplaceTerms applies replace to a line of N-Quads but for its string, whose
// text can look like any term. An IRI, a blank node label and a language tag
// hold no quote, so the first and the last one delimit the string.
func ReplaceTerms(line string, replace func(string) string) string {
	first, last := strings.IndexByte(line, '"'), strings.LastIndexByte(line, '"')
	if first < 0 {
		return replace(line)
	}
	return replace(line[:first]) + line[first:last+1] + replace(line[last+1:])
}
