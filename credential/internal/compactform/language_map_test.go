package compactform

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// text is a language-tagged string of the known form. No tag is an untagged one.
func text(value, tag string) object {
	if tag == "" {
		return object{"@value": value}
	}
	return object{"@value": value, "@language": tag}
}

// A language map says what the known form says when it has the same strings
// under the same tags, in any order and in any case of the tag.
func TestBoundContainer_LanguageMap(t *testing.T) {
	two := []interface{}{text("Hello", "en"), text("Xin chào", "vi")}
	for name, c := range map[string]struct {
		raw   object
		known []interface{}
		want  bool
	}{
		"same":                       {object{"en": "Hello", "vi": "Xin chào"}, two, true},
		"other case of the tag":      {object{"EN": "Hello", "Vi": "Xin chào"}, two, true},
		"other order":                {object{"en": []interface{}{"b", "a"}}, []interface{}{text("a", "en"), text("b", "en")}, true},
		"untagged under @none":       {object{"@none": "Hello", "vi": "x"}, []interface{}{text("Hello", ""), text("x", "vi")}, true},
		"empty tag":                  {object{"": "x", "en": "y"}, []interface{}{object{"@value": "x", "@language": ""}, text("y", "en")}, true},
		"cases of one tag, mixed":    {object{"EN": "b", "En": "a", "vi": "c"}, []interface{}{text("a", "en"), text("c", "vi"), text("b", "en")}, true},
		"other tag":                  {object{"en": "Hello", "fr": "Xin chào"}, two, false},
		"other region":               {object{"en-US": "Hello"}, []interface{}{text("Hello", "en-GB")}, false},
		"values swapped":             {object{"en": "Xin chào", "vi": "Hello"}, two, false},
		"other value":                {object{"en": "Hello", "vi": "Chào"}, two, false},
		"other case of the value":    {object{"en": "hello", "vi": "Xin chào"}, two, false},
		"value missing":              {object{"en": "Hello"}, two, false},
		"value added":                {object{"en": []interface{}{"Hello", "Hi"}, "vi": "Xin chào"}, two, false},
		"one value for another":      {object{"en": []interface{}{"a", "a"}}, []interface{}{text("a", "en"), text("b", "en")}, false},
		"value the known form lacks": {object{"en": []interface{}{"a", "b"}}, []interface{}{text("a", "en"), text("a", "en")}, false},
		"tag where there is none":    {object{"@none": "x", "en": "Hello"}, []interface{}{text("x", ""), text("Hello", "")}, false},
		"@none where there is a tag": {object{"@none": []interface{}{"x", "Hello"}}, []interface{}{text("x", ""), text("Hello", "en")}, false},
	} {
		t.Run(name, func(t *testing.T) {
			_, ok, handled := boundContainer(c.raw, c.known, document)
			if !handled || ok != c.want {
				t.Errorf("boundContainer = %v, handled %v; want %v, handled", ok, handled, c.want)
			}
		})
	}
}

// The tag is lowered once and not for every value. This runs the walk alone,
// without the JSON-LD expansion.
func TestBoundContainer_MemoryOfAnUpperCaseTag(t *testing.T) {
	allocated := func(size int) uint64 {
		tag := "en-" + strings.Repeat("a", size)
		var values, known []interface{}
		for i := range size / 50 {
			values = append(values, fmt.Sprint(i))
			known = append(known, text(fmt.Sprint(i), tag))
		}
		raw := object{strings.ToUpper(tag): values}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, ok, handled := boundContainer(raw, known, document)
		runtime.ReadMemStats(&after)
		if !ok || !handled {
			t.Fatalf("boundContainer = %v, handled %v", ok, handled)
		}
		return after.TotalAlloc - before.TotalAlloc
	}
	if one, four := allocated(16_000), allocated(64_000); four > 6*one {
		t.Errorf("%d kB allocated for a map, %d kB for one four times as large", one>>10, four>>10)
	}
}
