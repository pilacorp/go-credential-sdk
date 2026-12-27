package credentialstatus

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
)

// v1.15.1 released Client as a type == works on, and two clients made with the
// options it had, on the same HTTP client, as equal.
func TestClient_Comparable(t *testing.T) {
	h := &http.Client{}
	assert.True(t, *NewClient(WithHTTPClient(h)) == *NewClient(WithHTTPClient(h)))
	assert.False(t, *NewClient(WithHTTPClient(h)) == *NewClient(WithHTTPClient(&http.Client{Timeout: 1})))
	assert.True(t, *NewClient() == *NewClient())
	// A client that holds a func compares too, and equals its own copy.
	verifies := NewClient(WithAcceptKey(didresolver.DefaultAcceptKey))
	cp := *verifies
	assert.True(t, cp == *verifies)
	assert.False(t, *verifies == *NewClient())
}

// An option applied to a copy of a client leaves the original as it was, and
// adds to what the copy had.
func TestClient_CopyHasItsOwnSettings(t *testing.T) {
	lists := []string{"list"}
	original := NewClient(WithMaxProofs(1), WithAcceptedListIssuers("issuer", lists...),
		WithKnownContexts("a"), WithKnownContexts("b"), WithKnownContexts("c"))
	lists[0] = "written since"
	cp, another := *original, *original
	WithMaxProofs(2)(&cp)
	WithKnownContexts("d")(&cp)
	WithKnownContexts("e")(&another)
	WithAcceptedListIssuers("issuer", "other")(&cp)
	WithAcceptedListIssuers("second", "third")(&cp)

	was, now := original.settings(), cp.settings()
	assert.Equal(t, 1, was.maxProofs)
	assert.Equal(t, []interface{}{"a", "b", "c"}, was.knownContexts)
	assert.Equal(t, 2, now.maxProofs)
	assert.Equal(t, []interface{}{"a", "b", "c", "d"}, now.knownContexts)
	assert.Equal(t, []interface{}{"a", "b", "c", "e"}, another.settings().knownContexts)

	for _, tc := range []struct {
		credentialIssuer, listIssuer string
		was, now                     bool
	}{
		{"issuer", "list", true, true},
		{"issuer", "other", false, true},
		{"second", "third", false, true},
		{"second", "list", false, false},
		{"issuer", "third", false, false},
		{"issuer", "written since", false, false},
	} {
		assert.Equal(t, tc.was, was.acceptedLists.names(tc.credentialIssuer, tc.listIssuer), "original: %+v", tc)
		assert.Equal(t, tc.now, now.acceptedLists.names(tc.credentialIssuer, tc.listIssuer), "copy: %+v", tc)
	}
}
