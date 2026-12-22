package attribute

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/pilacorp/go-credential-sdk/didv2/internal/errtext"
)

// recordNames are the member names of a Record, a RevokedRecord and a VMRecord.
var recordNames = []string{"id", "k", "p", "kt", "revoked", "t", "reason"}

// maxValueDepth is did-registrar's bound on how deep a value nests. A "vm"
// bundle needs three levels.
const maxValueDepth = 8

// requireExactNames refuses a value that encoding/json reads in one way and a
// reader that matches names exactly in another: a member named twice, also in
// two cases, or one of recordNames in another case. RFC 8259 §4 leaves a repeated
// name to the reader, and §8.3 compares names by code unit, so a name in another
// case is another name. It also refuses a value deeper than maxValueDepth. It stops
// after the first value; json.Unmarshal refuses what follows. did-registrar holds
// a value to the same rules before it writes it.
func requireExactNames(value []byte) error {
	dec := json.NewDecoder(bytes.NewReader(value))
	dec.UseNumber()

	return exactNamesIn(dec, 0)
}

// exactNamesIn reads one JSON value, depth levels deep, from dec.
func exactNamesIn(dec *json.Decoder, depth int) error {
	token, err := nextToken(dec)
	if err != nil {
		return err
	}

	open, nested := token.(json.Delim)
	if !nested {
		return nil
	}

	if depth == maxValueDepth {
		return fmt.Errorf("the JSON value nests deeper than %d levels", maxValueDepth)
	}

	seen := map[string]struct{}{}

	for dec.More() {
		if open == '{' {
			token, err := nextToken(dec)
			if err != nil {
				return err
			}

			// The decoder has checked that a member name is a string.
			name, _ := token.(string)
			if err := exactName(name, seen); err != nil {
				return err
			}
		}

		if err := exactNamesIn(dec, depth+1); err != nil {
			return err
		}
	}

	_, err = nextToken(dec) // the closing delimiter

	return err
}

// exactName checks one member name against the names seen in its object, and
// adds it to them.
func exactName(name string, seen map[string]struct{}) error {
	folded := foldName(name)
	if _, dup := seen[folded]; dup {
		return fmt.Errorf("member %s occurs twice, or in two cases", errtext.Quote(name))
	}

	seen[folded] = struct{}{}

	for _, want := range recordNames {
		if folded == want && name != want {
			return fmt.Errorf("member %s must be spelled %q", errtext.Quote(name), want)
		}
	}

	return nil
}

// foldName gives one spelling to the names encoding/json matches to one field:
// upper case first, so "ſ" becomes "s" and the Kelvin sign "k".
func foldName(name string) string {
	return strings.ToLower(strings.ToUpper(name))
}

// nextToken is dec.Token without the value a syntax error can quote.
func nextToken(dec *json.Decoder) (json.Token, error) {
	token, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid JSON: %s", errtext.Quote(err.Error()))
	}

	return token, nil
}
