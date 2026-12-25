// Package optrulestest checks, from a package's own tests, that its option
// table decides every option the package exports. A Table refuses only what
// its rows list, so an option added without a row would be accepted at every
// entry and format without anyone having chosen that.
package optrulestest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
)

// Covered fails t unless every exported With* function in the current
// directory that returns optType is named by a row of table or listed in
// unrestricted, never both. unrestricted maps an option to the reason it is
// accepted everywhere. samples holds, for every option a row names, the
// options parsed from that option alone; each row's Set must report it, so a
// row cannot name an option its predicate does not read. A name ending in "*"
// in a row stands for every exported option with that prefix.
func Covered[O any](t *testing.T, table optrules.Table[O], optType string, samples map[string]O, unrestricted map[string]string) {
	t.Helper()
	declared := exportedOptions(t, optType)

	ruled := map[string]bool{}
	for i, r := range table.Rules {
		if len(r.Options) == 0 {
			t.Errorf("row %d names no option", i)
		}
		for _, name := range expand(r.Options, declared) {
			if !slices.Contains(declared, name) {
				t.Errorf("a row names %s, which the package does not export as a %s", name, optType)
				continue
			}
			ruled[name] = true
			sample, ok := samples[name]
			if !ok {
				t.Errorf("no sample for %s, which the row %v names", name, r.Options)
				continue
			}
			if !r.Set(sample) {
				t.Errorf("the row %v does not report %s passed alone", r.Options, name)
			}
		}
	}

	for _, name := range declared {
		_, listed := unrestricted[name]
		switch {
		case ruled[name] && listed:
			t.Errorf("%s has a row and is also listed as accepted everywhere; keep one", name)
		case !ruled[name] && !listed:
			t.Errorf("%s has no row in the option table: add rows where it cannot take effect, or list it as accepted everywhere with the reason", name)
		}
	}
	for name := range unrestricted {
		if !slices.Contains(declared, name) {
			t.Errorf("%s is listed as accepted everywhere but the package does not export it", name)
		}
	}
	for name := range samples {
		if !ruled[name] {
			t.Errorf("a sample is given for %s, which no row names", name)
		}
	}
}

// Reach fails t unless reach names every exported With* function that returns
// optType, and no other. Verifying one document leads on to others, embedded in
// it or fetched for it, and what the caller set is handed on option by option, so
// one left out holds for the outer document alone and nothing fails. reach is
// where that is decided: for each option, whether it holds for the documents
// further on, and why not when it does not.
func Reach(t *testing.T, optType string, reach map[string]string) {
	t.Helper()
	declared := exportedOptions(t, optType)
	for _, name := range declared {
		if reach[name] == "" {
			t.Errorf("%s does not say whether it holds for the documents verified with this one: hand it on and test that, or list why it stays", name)
		}
	}
	for name := range reach {
		if !slices.Contains(declared, name) {
			t.Errorf("%s is listed but the package does not export it", name)
		}
	}
}

// expand turns a row's Options into option names, a trailing "*" matching
// every declared name with that prefix. A pattern that matches nothing is
// kept as written, so the caller reports it.
func expand(options []string, declared []string) []string {
	var names []string
	for _, part := range options {
		prefix, wildcard := strings.CutSuffix(part, "*")
		if !wildcard {
			names = append(names, part)
			continue
		}
		before := len(names)
		for _, d := range declared {
			if strings.HasPrefix(d, prefix) {
				names = append(names, d)
			}
		}
		if len(names) == before {
			names = append(names, part)
		}
	}
	return names
}

// exportedOptions lists the exported functions named With* in the non-test
// Go files of the current directory whose only result is optType.
func exportedOptions(t *testing.T, optType string) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var names []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !fn.Name.IsExported() || !strings.HasPrefix(fn.Name.Name, "With") {
				continue
			}
			res := fn.Type.Results
			if res == nil || len(res.List) != 1 {
				continue
			}
			if id, ok := res.List[0].Type.(*ast.Ident); ok && id.Name == optType {
				names = append(names, fn.Name.Name)
			}
		}
	}
	if len(names) == 0 {
		t.Fatalf("no exported With* function returns %s here", optType)
	}
	sort.Strings(names)
	return names
}
