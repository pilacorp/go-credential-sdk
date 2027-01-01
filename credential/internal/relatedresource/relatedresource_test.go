package relatedresource

import (
	"crypto/sha3"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

const url = "https://example.org/list"

func document(entries ...interface{}) map[string]interface{} {
	return map[string]interface{}{"relatedResource": entries}
}

// A document can name one resource any number of times, by URLs that differ
// only in the fragment. A status list has up to 16 MiB, so hashing it again for
// each lets a small credential cost seconds.
func TestDigests_OneResourceIsHashedOnce(t *testing.T) {
	data := []byte("the resource")
	sum := sha3.Sum384(data)
	digest := "u" + base64.RawURLEncoding.EncodeToString(append([]byte{0x15, 48}, sum[:]...))
	var entries []interface{}
	for i := range 80 {
		entries = append(entries, map[string]interface{}{"id": fmt.Sprintf("%s#%d", url, i), "digestMultibase": digest})
	}
	runs, hash := 0, hashes["sha3-384"]
	hashes["sha3-384"] = func(b []byte) []byte { runs++; return hash(b) }
	defer func() { hashes["sha3-384"] = hash }()

	d := Of(document(entries...))
	if err := d.Check(url, data); err != nil || runs != 1 {
		t.Errorf("err = %v after %d runs of the hash, want none after 1", err, runs)
	}
	if err := d.Check(url, data[1:]); !errors.Is(err, ErrMismatch) {
		t.Errorf("other bytes: err = %v, want ErrMismatch", err)
	}
}

// A document names one list for each of its indexes, and the URL can be long.
func TestCheckAgree_OneURLIsParsedOnce(t *testing.T) {
	long := url + "?" + strings.Repeat("a", 1000)
	allocs := func(times int) float64 {
		urls := slices.Repeat([]string{long}, times)
		return testing.AllocsPerRun(5, func() { _ = Digests{}.CheckAgree(nil, processor.JSONLDOptions{}, urls) })
	}
	if one, many := allocs(1), allocs(1000); many > one+10 {
		t.Errorf("%v allocations for one URL, %v for the same a thousand times", one, many)
	}
}

// The URL Standard drops a space at the end of a URL and writes one before "#" as
// %20, so the digest belongs to the resource the whole URL fetches.
func TestDigests_AreThoseOfTheURLThatIsFetched(t *testing.T) {
	d := Digests{}
	d.Add(url+"/a #x", nil, []string{"not a digest"})
	if err := d.Check(url+"/a%20", nil); !errors.Is(err, ErrMismatch) {
		t.Errorf("/a%%20: err = %v, want ErrMismatch", err)
	}
	if err := d.Check(url+"/a", nil); err != nil {
		t.Errorf("/a: err = %v, want none", err)
	}
	d = Digests{}
	d.Add(url+"/a ", nil, []string{"not a digest"})
	if err := d.Check(url+"/a", nil); !errors.Is(err, ErrMismatch) {
		t.Errorf("/a after a trailing space: err = %v, want ErrMismatch", err)
	}
	d = Digests{}
	d.Add(url+"/a\x01#x", nil, []string{"not a digest"})
	if err := d.Check(url+"/a%01", nil); !errors.Is(err, ErrMismatch) {
		t.Errorf("/a%%01: err = %v, want ErrMismatch", err)
	}
	// An id can be a fragment alone.
	d = Digests{}
	d.Add("#x", nil, []string{"not a digest"})
	if err := d.Check("#x", nil); !errors.Is(err, ErrMismatch) {
		t.Errorf("#x: err = %v, want ErrMismatch", err)
	}
}

// vcdm.CheckRelatedResources refuses these too, but for a schema of a JOSE or
// COSE credential only after its digest is checked.
func TestDigests_AnEntryThatStatesNoDigest(t *testing.T) {
	for name, entry := range map[string]map[string]interface{}{
		"no member":         {"id": url},
		"an empty list":     {"id": url, "digestSRI": []interface{}{}},
		"another JSON kind": {"id": url, "digestSRI": 7.0},
		"null":              {"id": url, "digestMultibase": nil},
	} {
		if err := Of(document(entry)).Check(url, nil); !errors.Is(err, ErrMismatch) {
			t.Errorf("%s: err = %v, want ErrMismatch", name, err)
		}
	}
	// Decoding base58 takes time quadratic in the length, so a long one is
	// refused before it.
	long := map[string]interface{}{"id": url, "digestMultibase": "z" + strings.Repeat("2", 4096)}
	if err := Of(document(long)).Check(url, nil); !errors.Is(err, ErrMismatch) || !strings.Contains(err.Error(), "longer than") {
		t.Errorf("4 KiB of base58: err = %v, want ErrMismatch for its length", err)
	}
	one := document()
	one["relatedResource"] = map[string]interface{}{"id": url}
	if err := Of(one).Check(url, nil); !errors.Is(err, ErrMismatch) {
		t.Error("a single object is not read")
	}
}
