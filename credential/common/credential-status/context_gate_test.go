package credentialstatus

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

type gateTransport struct{ urls []string }

func (g *gateTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	g.urls = append(g.urls, r.URL.String())
	return nil, fmt.Errorf("network access is forbidden: %s", r.URL)
}

type gateResolver struct {
	inner verificationmethod.ResolverProvider
	calls int
}

func (g *gateResolver) ResolveDocument(ctx context.Context, did string) (*verificationmethod.DIDDocument, error) {
	g.calls++
	return g.inner.ResolveDocument(ctx, did)
}

// Whoever serves a status list writes it. One that names a @context the
// verifier has not approved is refused before its issuer's DID is resolved or
// that context requested, as vc Verify refuses a credential (#240).
func TestVerifyStatusList_RefusesAnUnapprovedContextBeforeActingOnIt(t *testing.T) {
	const attacker = "https://attacker.example/ctx"
	contexts := &gateTransport{}
	processor.SetDocumentLoaderHTTPClient(&http.Client{Transport: contexts})
	t.Cleanup(func() { processor.SetDocumentLoaderHTTPClient(nil) })
	priv, keys := testKeyPair(t)

	foreign := map[string]interface{}{"@context": attacker, "id": "urn:x"}
	firstProof := func(list map[string]interface{}) map[string]interface{} {
		if proofs, ok := list["proof"].([]interface{}); ok {
			return proofs[0].(map[string]interface{})
		}
		return list["proof"].(map[string]interface{})
	}
	for name, edit := range map[string]func(list map[string]interface{}){
		"root": func(list map[string]interface{}) {
			list["@context"] = append(list["@context"].([]interface{}), attacker)
		},
		"body":              func(list map[string]interface{}) { list["evidence"] = foreign },
		"root proof":        func(list map[string]interface{}) { firstProof(list)["@context"] = attacker },
		"root proof member": func(list map[string]interface{}) { firstProof(list)["@included"] = foreign },
	} {
		t.Run(name, func(t *testing.T) {
			contexts.urls = nil
			list := signStatusListCredential(t, priv, testIssuerDID, "revocation", buildW3CEncodedList(t, nil))
			edit(list)
			resolver := &gateResolver{inner: keys}
			client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver))
			_, err := client.VerifyStatusList(serveStatusList(t, list).URL, "revocation", testIssuerDID)
			if !errors.Is(err, processor.ErrUnknownContext) || !errors.Is(err, ErrStatusVerification) || !strings.Contains(err.Error(), "vc.WithKnownContexts") {
				t.Errorf("err = %v, want ErrStatusVerification and ErrUnknownContext that name vc.WithKnownContexts", err)
			}
			if resolver.calls != 0 || len(contexts.urls) != 0 {
				t.Errorf("%d DIDs resolved, contexts requested %q, want none", resolver.calls, contexts.urls)
			}
		})
	}
}
