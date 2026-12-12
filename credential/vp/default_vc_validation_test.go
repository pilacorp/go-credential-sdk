package vp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// testVerifierAudience is the identity the verifier passes to
// WithExpectedDomain and the holder puts in aud with WithDomain.
const testVerifierAudience = "https://verifier.example"

// TC-B08: A VP with a tampered inner VC is rejected by default (no options).
// Before this change, inner VCs were only checked when WithVCValidation was
// passed explicitly.
func TestDefaultVCValidation_TamperedVCRejected(t *testing.T) {
	pres, resolver := vpWithSignedVC(t, func(vcMap map[string]interface{}) {
		vcMap["credentialSubject"].(map[string]interface{})["id"] = "did:example:tampered"
	})
	err := pres.Verify(WithResolver(resolver), WithVerifyProof())
	if err == nil {
		t.Fatal("expected a tampered credential to fail by default")
	}
	if !strings.Contains(err.Error(), "verify credential") {
		t.Errorf("unexpected error: %v (want it to mention verify credential)", err)
	}
}

// TC-B09: WithSkipVCValidation opts out of the default VC verification.
func TestWithSkipVCValidation_TamperedVCPasses(t *testing.T) {
	pres, resolver := vpWithSignedVC(t, func(vcMap map[string]interface{}) {
		vcMap["credentialSubject"].(map[string]interface{})["id"] = "did:example:tampered"
	})
	err := pres.Verify(WithResolver(resolver), WithVerifyProof(), WithSkipVCValidation())
	if err != nil {
		t.Fatalf("Verify with WithSkipVCValidation = %v, want nil", err)
	}
}

// Valid credentials still pass with the new default.
func TestDefaultVCValidation_ValidVCPasses(t *testing.T) {
	pres, resolver := vpWithSignedVC(t, nil)
	if err := pres.Verify(WithResolver(resolver), WithVerifyProof()); err != nil {
		t.Fatalf("expected valid VP to pass with default VC validation: %v", err)
	}
}

// countingResolver counts lookups per DID.
type countingResolver struct {
	inner vmpkg.ResolverProvider
	calls map[string]int
}

func (r *countingResolver) ResolveDocument(ctx context.Context, did string) (*vmpkg.DIDDocument, error) {
	r.calls[did]++
	return r.inner.ResolveDocument(ctx, did)
}

// The holder's proof is checked before the enclosed credentials, on the
// VC 1.1 JWT route as on the others: a presentation the holder's proof
// refuses resolves no credential issuer.
func TestVerify_HolderProofBeforeCredentials(t *testing.T) {
	const issuer = "did:example:order-issuer"
	const holder = "did:example:order-holder"
	issuerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issuerProv, _ := signer.NewP256Provider(issuerKey)
	holderProv, _ := signer.NewP256Provider(holderKey)
	signing := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(issuer, mustP256VM(t, issuer, "key-1", &issuerKey.PublicKey)),
		vmpkg.NewDIDDocument(holder, mustP256VM(t, holder, "key-1", &holderKey.PublicKey)),
	)
	cred, err := vc.ParseJSONCredential([]byte(`{"@context":["https://www.w3.org/ns/credentials/v2"],"id":"urn:uuid:order-1","type":["VerifiableCredential"],"issuer":"` + issuer + `","credentialSubject":{"id":"did:example:subject"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(issuerProv, vc.WithResolver(signing)); err != nil {
		t.Fatal(err)
	}
	pres, err := NewJWTPresentation(PresentationContents{
		Context:               []interface{}{"https://www.w3.org/2018/credentials/v1"},
		Types:                 []string{"VerifiablePresentation"},
		Holder:                holder,
		VerifiableCredentials: []vc.Credential{cred},
	}, WithResolver(signing), WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatal(err)
	}
	if err := pres.AddProofByProvider(holderProv, WithResolver(signing)); err != nil {
		t.Fatal(err)
	}

	// The verifier sees another key for the holder, so the holder's proof fails.
	verifying := &countingResolver{calls: map[string]int{}, inner: vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(issuer, mustP256VM(t, issuer, "key-1", &issuerKey.PublicKey)),
		vmpkg.NewDIDDocument(holder, mustP256VM(t, holder, "key-1", &otherKey.PublicKey)),
	)}
	if err := pres.Verify(WithResolver(verifying), WithVerifyProof(), WithExpectedDomain(testVerifierAudience)); err == nil {
		t.Fatal("a presentation signed with another key verified")
	}
	if n := verifying.calls[issuer]; n != 0 {
		t.Errorf("the credential issuer was resolved %d times before the holder's proof was refused", n)
	}
}

// The same on the vp+jwt route: the holder's proof first, so a presentation
// it refuses resolves no credential issuer.
func TestVerify_HolderProofBeforeCredentials_VPJWT(t *testing.T) {
	const issuer = "did:example:order-jose-issuer"
	const holder = "did:example:order-jose-holder"
	issuerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issuerProv, _ := signer.NewP256Provider(issuerKey)
	holderProv, _ := signer.NewP256Provider(holderKey)
	signing := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(issuer, mustP256VM(t, issuer, "key-1", &issuerKey.PublicKey)),
		vmpkg.NewDIDDocument(holder, mustP256VM(t, holder, "key-1", &holderKey.PublicKey)),
	)
	cred, err := vc.NewJOSECredential(vc.CredentialContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
		ID:      "urn:uuid:order-jose-1",
		Types:   []string{"VerifiableCredential"},
		Issuer:  issuer,
		Subject: []vc.Subject{{ID: "did:example:subject"}},
	}, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(signing))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(issuerProv); err != nil {
		t.Fatal(err)
	}
	pres, err := NewJOSEPresentation(PresentationContents{
		Context:               []interface{}{"https://www.w3.org/ns/credentials/v2"},
		Types:                 []string{"VerifiablePresentation"},
		Holder:                holder,
		VerifiableCredentials: []vc.Credential{cred},
	}, WithVerificationMethodKey("key-1"), WithResolver(signing), WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatal(err)
	}
	if err := pres.AddProofByProvider(holderProv); err != nil {
		t.Fatal(err)
	}

	verifying := &countingResolver{calls: map[string]int{}, inner: vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(issuer, mustP256VM(t, issuer, "key-1", &issuerKey.PublicKey)),
		vmpkg.NewDIDDocument(holder, mustP256VM(t, holder, "key-1", &otherKey.PublicKey)),
	)}
	if err := pres.Verify(WithResolver(verifying), WithExpectedDomain(testVerifierAudience)); err == nil {
		t.Fatal("a presentation signed with another key verified")
	}
	if n := verifying.calls[issuer]; n != 0 {
		t.Errorf("the credential issuer was resolved %d times before the holder's proof was refused", n)
	}
}

// WithMaxCredentials refuses a presentation holding more credentials than it
// allows on every route before any DID is resolved, the holder's included, and
// lets one at the cap through; it does nothing when the credentials are not
// verified.
func TestVerify_MaxCredentials(t *testing.T) {
	const issuer = "did:example:cap-issuer"
	const holder = "did:example:cap-holder"
	issuerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issuerProv, _ := signer.NewP256Provider(issuerKey)
	holderProv, _ := signer.NewP256Provider(holderKey)
	docs := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(issuer, mustP256VM(t, issuer, "key-1", &issuerKey.PublicKey)),
		vmpkg.NewDIDDocument(holder, mustP256VM(t, holder, "key-1", &holderKey.PublicKey)),
	)
	ldCreds := make([]vc.Credential, 3)
	joseCreds := make([]vc.Credential, 3)
	for i := range ldCreds {
		id := "urn:uuid:cap-" + string(rune('a'+i))
		cred, err := vc.ParseJSONCredential([]byte(`{"@context":["https://www.w3.org/ns/credentials/v2"],"id":"` + id + `","type":["VerifiableCredential"],"issuer":"` + issuer + `","credentialSubject":{"id":"did:example:subject"}}`))
		if err != nil {
			t.Fatal(err)
		}
		if err := cred.AddProofByProvider(issuerProv, vc.WithResolver(docs)); err != nil {
			t.Fatal(err)
		}
		ldCreds[i] = cred
		jc, err := vc.NewJOSECredential(vc.CredentialContents{
			Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
			ID:      id,
			Types:   []string{"VerifiableCredential"},
			Issuer:  issuer,
			Subject: []vc.Subject{{ID: "did:example:subject"}},
		}, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(docs))
		if err != nil {
			t.Fatal(err)
		}
		if err := jc.AddProofByProvider(issuerProv); err != nil {
			t.Fatal(err)
		}
		joseCreds[i] = jc
	}
	contents := func(creds []vc.Credential) PresentationContents {
		return PresentationContents{
			Context:               []interface{}{"https://www.w3.org/ns/credentials/v2"},
			Types:                 []string{"VerifiablePresentation"},
			Holder:                holder,
			VerifiableCredentials: creds,
		}
	}
	ld, err := NewJSONPresentation(contents(ldCreds), WithResolver(docs))
	if err != nil {
		t.Fatal(err)
	}
	if err := ld.AddProofByProvider(holderProv, WithResolver(docs)); err != nil {
		t.Fatal(err)
	}
	jwt11, err := NewJWTPresentation(vp11(contents(ldCreds)), WithResolver(docs), WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatal(err)
	}
	if err := jwt11.AddProofByProvider(holderProv, WithResolver(docs)); err != nil {
		t.Fatal(err)
	}
	jose, err := NewJOSEPresentation(contents(joseCreds), WithVerificationMethodKey("key-1"), WithResolver(docs), WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatal(err)
	}
	if err := jose.AddProofByProvider(holderProv); err != nil {
		t.Fatal(err)
	}

	type verifiable interface {
		Verify(...PresentationOpt) error
	}
	// Only the JWT-secured routes check aud; a JSON-LD proof binds a domain
	// only when the caller asks for one.
	for name, route := range map[string]struct {
		pres verifiable
		aud  []PresentationOpt
	}{
		"JSON-LD":    {ld, nil},
		"VC 1.1 JWT": {jwt11, []PresentationOpt{WithExpectedDomain(testVerifierAudience)}},
		"vp+jwt":     {jose, []PresentationOpt{WithExpectedDomain(testVerifierAudience)}},
	} {
		pres := route.pres
		verify := func(opts ...PresentationOpt) error {
			return pres.Verify(append(opts, route.aud...)...)
		}
		counting := &countingResolver{calls: map[string]int{}, inner: docs}
		err := verify(WithResolver(counting), WithMaxCredentials(2))
		if !errors.Is(err, ErrTooManyCredentials) {
			t.Errorf("%s: 3 credentials under WithMaxCredentials(2): err = %v, want ErrTooManyCredentials", name, err)
		}
		if len(counting.calls) != 0 {
			t.Errorf("%s: resolved %v before the count was refused", name, counting.calls)
		}
		if err := verify(WithResolver(docs), WithMaxCredentials(3)); err != nil {
			t.Errorf("%s: 3 credentials under WithMaxCredentials(3): %v", name, err)
		}
		if err := verify(WithResolver(docs), WithMaxCredentials(2), WithSkipVCValidation()); err != nil {
			t.Errorf("%s: WithMaxCredentials(2) with WithSkipVCValidation: %v", name, err)
		}
	}
}

// coseVPFixture builds a vp+cose presentation holding n vc+cose credentials,
// signed with issuerKey and holderKey, and returns it with those keys.
func coseVPFixture(t *testing.T, issuer, holder string, n int) (*COSEPresentation, *ecdsa.PrivateKey, *ecdsa.PrivateKey) {
	t.Helper()
	issuerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issuerProv, _ := signer.NewP256Provider(issuerKey)
	holderProv, _ := signer.NewP256Provider(holderKey)
	signing := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(issuer, mustP256VM(t, issuer, "key-1", &issuerKey.PublicKey)),
		vmpkg.NewDIDDocument(holder, mustP256VM(t, holder, "key-1", &holderKey.PublicKey)),
	)
	creds := make([]vc.Credential, n)
	for i := range creds {
		cred, err := vc.NewCOSECredential(vc.CredentialContents{
			Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
			ID:      "urn:uuid:cose-order-" + string(rune('a'+i)),
			Types:   []string{"VerifiableCredential"},
			Issuer:  issuer,
			Subject: []vc.Subject{{ID: "did:example:subject"}},
		}, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(signing))
		if err != nil {
			t.Fatal(err)
		}
		if err := cred.AddProofByProvider(issuerProv); err != nil {
			t.Fatal(err)
		}
		creds[i] = cred
	}
	pres, err := NewCOSEPresentation(PresentationContents{
		Context:               []interface{}{"https://www.w3.org/ns/credentials/v2"},
		Types:                 []string{"VerifiablePresentation"},
		Holder:                holder,
		VerifiableCredentials: creds,
	}, WithVerificationMethodKey("key-1"), WithResolver(signing), WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatal(err)
	}
	if err := pres.AddProofByProvider(holderProv); err != nil {
		t.Fatal(err)
	}
	return pres, issuerKey, holderKey
}

// Verify() checks the enclosed credentials on vp+cose as on every other
// route: a credential its issuer's key does not verify fails the presentation
// unless the caller passes WithSkipVCValidation.
func TestDefaultVCValidation_VPCOSE(t *testing.T) {
	const issuer, holder = "did:example:default-cose-issuer", "did:example:default-cose-holder"
	pres, _, holderKey := coseVPFixture(t, issuer, holder, 1)
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	verifying := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(issuer, mustP256VM(t, issuer, "key-1", &otherKey.PublicKey)),
		vmpkg.NewDIDDocument(holder, mustP256VM(t, holder, "key-1", &holderKey.PublicKey)),
	)
	err := pres.Verify(WithResolver(verifying), WithExpectedDomain(testVerifierAudience))
	if err == nil || !strings.Contains(err.Error(), "verify credentials") {
		t.Fatalf("credential signed with another key: Verify() = %v, want the credential refused", err)
	}
	if err := pres.Verify(WithResolver(verifying), WithSkipVCValidation(), WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("Verify(WithSkipVCValidation) = %v, want nil", err)
	}
}

// The same on the vp+cose route: the holder's proof first, so a presentation
// it refuses resolves no credential issuer.
func TestVerify_HolderProofBeforeCredentials_VPCOSE(t *testing.T) {
	const issuer, holder = "did:example:order-cose-issuer", "did:example:order-cose-holder"
	pres, issuerKey, _ := coseVPFixture(t, issuer, holder, 3)
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	verifying := &countingResolver{calls: map[string]int{}, inner: vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(issuer, mustP256VM(t, issuer, "key-1", &issuerKey.PublicKey)),
		vmpkg.NewDIDDocument(holder, mustP256VM(t, holder, "key-1", &otherKey.PublicKey)),
	)}
	if err := pres.Verify(WithResolver(verifying), WithVCValidation(), WithExpectedDomain(testVerifierAudience)); err == nil {
		t.Fatal("a presentation signed with another key verified")
	}
	if n := verifying.calls[issuer]; n != 0 {
		t.Errorf("the credential issuer was resolved %d times before the holder's proof was refused", n)
	}
}

// WithMaxCredentials on vp+cose, as TestVerify_MaxCredentials on the other
// routes: refused before any DID is resolved, one at the cap let through.
func TestVerify_MaxCredentials_VPCOSE(t *testing.T) {
	const issuer, holder = "did:example:cap-cose-issuer", "did:example:cap-cose-holder"
	pres, issuerKey, holderKey := coseVPFixture(t, issuer, holder, 3)
	docs := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(issuer, mustP256VM(t, issuer, "key-1", &issuerKey.PublicKey)),
		vmpkg.NewDIDDocument(holder, mustP256VM(t, holder, "key-1", &holderKey.PublicKey)),
	)
	counting := &countingResolver{calls: map[string]int{}, inner: docs}
	if err := pres.Verify(WithResolver(counting), WithMaxCredentials(2), WithExpectedDomain(testVerifierAudience)); !errors.Is(err, ErrTooManyCredentials) {
		t.Errorf("3 credentials under WithMaxCredentials(2): err = %v, want ErrTooManyCredentials", err)
	}
	if len(counting.calls) != 0 {
		t.Errorf("resolved %v before the count was refused", counting.calls)
	}
	if err := pres.Verify(WithResolver(docs), WithMaxCredentials(3), WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Errorf("3 credentials under WithMaxCredentials(3): %v", err)
	}
}
