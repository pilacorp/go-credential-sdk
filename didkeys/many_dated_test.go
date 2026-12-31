package didkeys

import (
	"context"
	"fmt"
	"testing"
	"time"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
)

// A key is judged beside the dated entries of its own id, so entries of other ids add no time to it.
func TestAcceptReadsNoDatedEntryOfAnotherID(t *testing.T) {
	const did, keys = "did:example:123", 200
	past := time.Unix(0, 0)
	fastest := func(others int) time.Duration {
		doc := &verificationmethod.DIDDocument{ID: did}
		for i := range keys {
			doc.VerificationMethod = append(doc.VerificationMethod, verificationmethod.VerificationMethodEntry{ID: fmt.Sprintf("#key-%d", i)})
		}
		for i := range others {
			doc.VerificationMethod = append(doc.VerificationMethod, verificationmethod.VerificationMethodEntry{ID: fmt.Sprintf("#old-%d", i), Expires: &past})
		}
		best := time.Hour
		for range 10 {
			p := &providerResolver{cfg: Config{Provider: docProvider{doc}}}
			if _, err := p.Resolve(context.Background(), did); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			for i := range keys {
				if k := fmt.Sprintf("%s#key-%d", did, i); !p.accept(didresolver.KeyInfo{ID: k}) {
					t.Fatalf("%s is refused", k)
				}
			}
			best = min(best, time.Since(start))
		}
		return best
	}
	if few, many := fastest(10), fastest(4000); many > 5*few {
		t.Errorf("%d keys take %v beside 10 dated entries of other ids and %v beside 4000, want the same", keys, few, many)
	}
}
