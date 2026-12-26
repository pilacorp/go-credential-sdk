package vc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
)

// countingSigner records whether a call reached the signer.
type countingSigner struct{ calls int }

func (s *countingSigner) Sign([]byte) ([]byte, error) {
	s.calls++
	return nil, errors.New("signer reached")
}

// Every row of the option table, at each entry and format it lists: the call
// is refused with ErrOptionNotApplicable and a text naming the option, the
// call and the format, before anything is signed.
func TestCredentialOptionRefusedWhereItCannotApply(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const issuerDID = "did:example:opt-rules"
	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	prov := kbIssuerProvider(t, issuerPriv)
	signerSpy := &countingSigner{}
	attached := &dto.Proof{Signature: []byte("AAAA")}

	jsonLD := func() *vc.JSONCredential {
		c, err := vc.NewJSONCredential(kbContents(issuerDID))
		if err != nil {
			t.Fatalf("NewJSONCredential: %v", err)
		}
		return c
	}
	jwt11 := func() *vc.JWTCredential {
		c, err := vc.NewJWTCredential(vc11(kbContents(issuerDID)), vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
		if err != nil {
			t.Fatalf("NewJWTCredential: %v", err)
		}
		return c
	}
	jose := func() *vc.JOSECredential {
		c, err := vc.NewJOSECredential(kbContents(issuerDID), vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
		if err != nil {
			t.Fatalf("NewJOSECredential: %v", err)
		}
		return c
	}
	cose := func() *vc.COSECredential {
		c, err := vc.NewCOSECredential(kbContents(issuerDID), vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
		if err != nil {
			t.Fatalf("NewCOSECredential: %v", err)
		}
		return c
	}
	signedJWT11 := jwt11()
	if err := signedJWT11.AddProofByProvider(prov); err != nil {
		t.Fatalf("sign VC 1.1 JWT: %v", err)
	}
	signedCOSE := cose()
	if err := signedCOSE.AddProofByProvider(prov); err != nil {
		t.Fatalf("sign vc+cose: %v", err)
	}
	coseBytes, _ := signedCOSE.Serialize()
	signedJOSE := issueSDJWTWithCNF(t, issuerDID, issuerPriv, &holderPriv.PublicKey)

	sd := vc.WithSDSelectivePaths([]string{"credentialSubject.name"})
	kb := vc.WithKBJWT("verifier-1", "abc")
	cnf := vc.WithConfirmationKey(&holderPriv.PublicKey)
	vm := vc.WithVerificationMethodKey("key-1")
	aud := vc.WithExpectedAudience("did:example:verifier")
	build := func(f func(vc.CredentialContents, ...vc.CredentialOpt) error, opt vc.CredentialOpt) error {
		return f(kbContents(issuerDID), opt, vc.WithResolver(resolver))
	}
	newJSON := func(c vc.CredentialContents, o ...vc.CredentialOpt) error {
		_, err := vc.NewJSONCredential(c, o...)
		return err
	}
	newJWT := func(c vc.CredentialContents, o ...vc.CredentialOpt) error {
		_, err := vc.NewJWTCredential(vc11(c), o...)
		return err
	}
	newJOSE := func(c vc.CredentialContents, o ...vc.CredentialOpt) error {
		_, err := vc.NewJOSECredential(c, o...)
		return err
	}
	newCOSE := func(c vc.CredentialContents, o ...vc.CredentialOpt) error {
		_, err := vc.NewCOSECredential(c, o...)
		return err
	}
	parseCOSE := func(o ...vc.CredentialOpt) error {
		_, err := vc.ParseCOSECredential(coseBytes.([]byte), o...)
		return err
	}

	status := vc.WithCheckRevocation()
	legacy := vc.WithLegacyDocuments()
	known := vc.WithKnownContexts([]interface{}{"https://www.w3.org/ns/credentials/v2"})
	for _, tc := range []struct {
		want string // the refusal's text up to the reason
		err  error
	}{
		{"WithVerificationMethodKey cannot be used when signing a VCDM 1.1 JWT credential", jwt11().AddProofByProvider(signerSpy, vm)},
		{"WithVerificationMethodKey cannot be used when attaching a signature made outside the SDK to a VCDM 1.1 JWT credential", jwt11().AddCustomProof(attached, vm)},
		{"WithVerificationMethodKey cannot be used when signing a VC-JOSE-COSE credential", jose().AddProofByProvider(signerSpy, vm)},
		{"WithVerificationMethodKey cannot be used when attaching a signature made outside the SDK to a VC-JOSE-COSE credential", jose().AddCustomProof(attached, vm)},
		{"WithVerificationMethodKey cannot be used when attaching a signature made outside the SDK to a JSON-LD credential", jsonLD().AddCustomProof(attached, vm)},
		{"WithSD* cannot be used when building a JSON-LD credential", build(newJSON, sd)},
		{"WithSD* cannot be used when parsing or verifying a JSON-LD credential", jsonLD().Verify(sd)},
		{"WithSD* cannot be used when building a VCDM 1.1 JWT credential", build(newJWT, sd)},
		{"WithSD* cannot be used when signing a VC-JOSE-COSE credential", jose().AddProofByProvider(signerSpy, sd)},
		{"WithSD* cannot be used when attaching a signature made outside the SDK to a VC-JOSE-COSE credential", jose().AddCustomProof(attached, sd)},
		{"WithSD* cannot be used when parsing or verifying a VC-JOSE-COSE credential", signedJOSE.Verify(vc.WithResolver(resolver), sd)},
		{"WithSDHashAlgorithm cannot be used when building a VC-JOSE-COSE credential", build(newJOSE, vc.WithSDHashAlgorithm("sha-512"))},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when parsing or verifying a JSON-LD credential", jsonLD().Verify(kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when parsing or verifying a VCDM 1.1 JWT credential", signedJWT11.Verify(vc.WithResolver(resolver), kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when building a VC-JOSE-COSE credential", build(newJOSE, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when signing a VC-JOSE-COSE credential", jose().AddProofByProvider(signerSpy, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when attaching a signature made outside the SDK to a VC-JOSE-COSE credential", jose().AddCustomProof(attached, kb)},
		{"WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when parsing or verifying a VC-JOSE-COSE credential", signedJOSE.Verify(vc.WithResolver(resolver), vc.WithKBJWTMaxAge(time.Minute))},
		{"WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when parsing or verifying a VC-JOSE-COSE credential", signedJOSE.Verify(vc.WithResolver(resolver), vc.WithKBJWTClockSkew(time.Second))},
		{"WithConfirmationKey cannot be used when building a JSON-LD credential", build(newJSON, cnf)},
		{"WithConfirmationKey cannot be used when building a VCDM 1.1 JWT credential", build(newJWT, cnf)},
		{"WithConfirmationKey cannot be used when signing a VC-JOSE-COSE credential", jose().AddProofByProvider(signerSpy, cnf)},
		{"WithConfirmationKey cannot be used when attaching a signature made outside the SDK to a VC-JOSE-COSE credential", jose().AddCustomProof(attached, cnf)},
		{"WithConfirmationKey cannot be used when parsing or verifying a VC-JOSE-COSE credential", signedJOSE.Verify(vc.WithResolver(resolver), cnf)},
		{"WithVerificationMethodKey cannot be used when signing a COSE_Sign1 credential", cose().AddProofByProvider(signerSpy, vm)},
		{"WithVerificationMethodKey cannot be used when attaching a signature made outside the SDK to a COSE_Sign1 credential", cose().AddCustomProof(attached, vm)},
		{"WithSD* cannot be used when building a COSE_Sign1 credential", build(newCOSE, sd)},
		{"WithSD* cannot be used when signing a COSE_Sign1 credential", cose().AddProofByProvider(signerSpy, sd)},
		{"WithSD* cannot be used when parsing or verifying a COSE_Sign1 credential", signedCOSE.Verify(vc.WithResolver(resolver), sd)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when building a COSE_Sign1 credential", build(newCOSE, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when parsing or verifying a COSE_Sign1 credential", parseCOSE(vc.WithResolver(resolver), kb)},
		{"WithConfirmationKey cannot be used when building a COSE_Sign1 credential", build(newCOSE, cnf)},
		{"WithConfirmationKey cannot be used when parsing or verifying a COSE_Sign1 credential", signedCOSE.Verify(vc.WithResolver(resolver), cnf)},
		{"WithReplaceProof cannot be used when signing a JSON-LD credential", jsonLD().AddProofByProvider(signerSpy, vc.WithReplaceProof())},
		{"WithReplaceProof cannot be used when attaching a signature made outside the SDK to a JSON-LD credential", jsonLD().AddCustomProof(attached, vc.WithReplaceProof())},
		{"WithExpectedAudience cannot be used when building a JSON-LD credential", build(newJSON, aud)},
		{"WithExpectedAudience cannot be used when building a VCDM 1.1 JWT credential", build(newJWT, aud)},
		{"WithExpectedAudience cannot be used when building a VC-JOSE-COSE credential", build(newJOSE, aud)},
		{"WithExpectedAudience cannot be used when building a COSE_Sign1 credential", build(newCOSE, aud)},
		{"WithExpectedAudience cannot be used when signing a JSON-LD credential", jsonLD().AddProofByProvider(signerSpy, aud)},
		{"WithExpectedAudience cannot be used when signing a VCDM 1.1 JWT credential", jwt11().AddProofByProvider(signerSpy, aud)},
		{"WithExpectedAudience cannot be used when signing a VC-JOSE-COSE credential", jose().AddProofByProvider(signerSpy, aud)},
		{"WithExpectedAudience cannot be used when signing a COSE_Sign1 credential", cose().AddProofByProvider(signerSpy, aud)},
		{"WithExpectedAudience cannot be used when attaching a signature made outside the SDK to a JSON-LD credential", jsonLD().AddCustomProof(attached, aud)},
		{"WithExpectedAudience cannot be used when attaching a signature made outside the SDK to a VCDM 1.1 JWT credential", jwt11().AddCustomProof(attached, aud)},
		{"WithExpectedAudience cannot be used when attaching a signature made outside the SDK to a VC-JOSE-COSE credential", jose().AddCustomProof(attached, aud)},
		{"WithExpectedAudience cannot be used when attaching a signature made outside the SDK to a COSE_Sign1 credential", cose().AddCustomProof(attached, aud)},
		{"WithCheckRevocation cannot be used when building a JSON-LD credential", build(newJSON, status)},
		{"WithCheckRevocation cannot be used when building a VCDM 1.1 JWT credential", build(newJWT, status)},
		{"WithCheckRevocation cannot be used when building a VC-JOSE-COSE credential", build(newJOSE, status)},
		{"WithCheckRevocation cannot be used when building a COSE_Sign1 credential", build(newCOSE, status)},
		{"WithCheckRevocation cannot be used when signing a JSON-LD credential", jsonLD().AddProofByProvider(signerSpy, status)},
		{"WithCheckRevocation cannot be used when signing a VCDM 1.1 JWT credential", jwt11().AddProofByProvider(signerSpy, status)},
		{"WithCheckRevocation cannot be used when signing a VC-JOSE-COSE credential", jose().AddProofByProvider(signerSpy, status)},
		{"WithCheckRevocation cannot be used when signing a COSE_Sign1 credential", cose().AddProofByProvider(signerSpy, status)},
		{"WithCheckRevocation cannot be used when attaching a signature made outside the SDK to a JSON-LD credential", jsonLD().AddCustomProof(attached, status)},
		{"WithCheckRevocation cannot be used when attaching a signature made outside the SDK to a VCDM 1.1 JWT credential", jwt11().AddCustomProof(attached, status)},
		{"WithCheckRevocation cannot be used when attaching a signature made outside the SDK to a VC-JOSE-COSE credential", jose().AddCustomProof(attached, status)},
		{"WithCheckRevocation cannot be used when attaching a signature made outside the SDK to a COSE_Sign1 credential", cose().AddCustomProof(attached, status)},
		{"WithLegacyDocuments cannot be used when building a JSON-LD credential", build(newJSON, legacy)},
		{"WithLegacyDocuments cannot be used when building a VCDM 1.1 JWT credential", build(newJWT, legacy)},
		{"WithLegacyDocuments cannot be used when building a VC-JOSE-COSE credential", build(newJOSE, legacy)},
		{"WithLegacyDocuments cannot be used when building a COSE_Sign1 credential", build(newCOSE, legacy)},
		{"WithLegacyDocuments cannot be used when signing a JSON-LD credential", jsonLD().AddProofByProvider(signerSpy, legacy)},
		{"WithLegacyDocuments cannot be used when signing a VCDM 1.1 JWT credential", jwt11().AddProofByProvider(signerSpy, legacy)},
		{"WithLegacyDocuments cannot be used when signing a VC-JOSE-COSE credential", jose().AddProofByProvider(signerSpy, legacy)},
		{"WithLegacyDocuments cannot be used when signing a COSE_Sign1 credential", cose().AddProofByProvider(signerSpy, legacy)},
		{"WithLegacyDocuments cannot be used when attaching a signature made outside the SDK to a JSON-LD credential", jsonLD().AddCustomProof(attached, legacy)},
		{"WithLegacyDocuments cannot be used when attaching a signature made outside the SDK to a VCDM 1.1 JWT credential", jwt11().AddCustomProof(attached, legacy)},
		{"WithLegacyDocuments cannot be used when attaching a signature made outside the SDK to a VC-JOSE-COSE credential", jose().AddCustomProof(attached, legacy)},
		{"WithLegacyDocuments cannot be used when attaching a signature made outside the SDK to a COSE_Sign1 credential", cose().AddCustomProof(attached, legacy)},
		{"WithKnownContexts cannot be used when building a JSON-LD credential", build(newJSON, known)},
		{"WithKnownContexts cannot be used when building a VCDM 1.1 JWT credential", build(newJWT, known)},
		{"WithKnownContexts cannot be used when building a VC-JOSE-COSE credential", build(newJOSE, known)},
		{"WithKnownContexts cannot be used when building a COSE_Sign1 credential", build(newCOSE, known)},
		{"WithKnownContexts cannot be used when signing a JSON-LD credential", jsonLD().AddProofByProvider(signerSpy, known)},
		{"WithKnownContexts cannot be used when signing a VCDM 1.1 JWT credential", jwt11().AddProofByProvider(signerSpy, known)},
		{"WithKnownContexts cannot be used when signing a VC-JOSE-COSE credential", jose().AddProofByProvider(signerSpy, known)},
		{"WithKnownContexts cannot be used when signing a COSE_Sign1 credential", cose().AddProofByProvider(signerSpy, known)},
		{"WithKnownContexts cannot be used when attaching a signature made outside the SDK to a JSON-LD credential", jsonLD().AddCustomProof(attached, known)},
		{"WithKnownContexts cannot be used when attaching a signature made outside the SDK to a VCDM 1.1 JWT credential", jwt11().AddCustomProof(attached, known)},
		{"WithKnownContexts cannot be used when attaching a signature made outside the SDK to a VC-JOSE-COSE credential", jose().AddCustomProof(attached, known)},
		{"WithKnownContexts cannot be used when attaching a signature made outside the SDK to a COSE_Sign1 credential", cose().AddCustomProof(attached, known)},
		{"WithSD* cannot be used when parsing or verifying a VCDM 1.1 JWT credential", signedJWT11.Verify(vc.WithResolver(resolver), sd)},
		{"WithSD* cannot be used when parsing or verifying a VCDM 1.1 JWT credential", signedJWT11.Verify(vc.WithResolver(resolver), vc.WithSDHashAlgorithm("sha-512"))},
		{"WithSD* cannot be used when signing a JSON-LD credential", jsonLD().AddProofByProvider(signerSpy, sd)},
		{"WithSD* cannot be used when signing a VCDM 1.1 JWT credential", jwt11().AddProofByProvider(signerSpy, sd)},
		{"WithSD* cannot be used when attaching a signature made outside the SDK to a JSON-LD credential", jsonLD().AddCustomProof(attached, sd)},
		{"WithSD* cannot be used when attaching a signature made outside the SDK to a VCDM 1.1 JWT credential", jwt11().AddCustomProof(attached, sd)},
		{"WithSD* cannot be used when attaching a signature made outside the SDK to a COSE_Sign1 credential", cose().AddCustomProof(attached, sd)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when building a JSON-LD credential", build(newJSON, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when building a VCDM 1.1 JWT credential", build(newJWT, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when signing a JSON-LD credential", jsonLD().AddProofByProvider(signerSpy, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when signing a VCDM 1.1 JWT credential", jwt11().AddProofByProvider(signerSpy, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when signing a COSE_Sign1 credential", cose().AddProofByProvider(signerSpy, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when attaching a signature made outside the SDK to a JSON-LD credential", jsonLD().AddCustomProof(attached, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when attaching a signature made outside the SDK to a VCDM 1.1 JWT credential", jwt11().AddCustomProof(attached, kb)},
		{"WithKBJWT, WithKBJWTMaxAge or WithKBJWTClockSkew cannot be used when attaching a signature made outside the SDK to a COSE_Sign1 credential", cose().AddCustomProof(attached, kb)},
		{"WithConfirmationKey cannot be used when signing a JSON-LD credential", jsonLD().AddProofByProvider(signerSpy, cnf)},
		{"WithConfirmationKey cannot be used when signing a VCDM 1.1 JWT credential", jwt11().AddProofByProvider(signerSpy, cnf)},
		{"WithConfirmationKey cannot be used when signing a COSE_Sign1 credential", cose().AddProofByProvider(signerSpy, cnf)},
		{"WithConfirmationKey cannot be used when attaching a signature made outside the SDK to a JSON-LD credential", jsonLD().AddCustomProof(attached, cnf)},
		{"WithConfirmationKey cannot be used when attaching a signature made outside the SDK to a VCDM 1.1 JWT credential", jwt11().AddCustomProof(attached, cnf)},
		{"WithConfirmationKey cannot be used when attaching a signature made outside the SDK to a COSE_Sign1 credential", cose().AddCustomProof(attached, cnf)},
		{"WithConfirmationKey cannot be used when parsing or verifying a JSON-LD credential", jsonLD().Verify(cnf)},
		{"WithConfirmationKey cannot be used when parsing or verifying a VCDM 1.1 JWT credential", signedJWT11.Verify(vc.WithResolver(resolver), cnf)},
	} {
		if !errors.Is(tc.err, vc.ErrOptionNotApplicable) || !strings.HasPrefix(tc.err.Error(), tc.want+": ") {
			t.Errorf("want %q, got %v", tc.want, tc.err)
		}
	}
	if signerSpy.calls != 0 {
		t.Errorf("the signer ran %d time(s) before a refusal", signerSpy.calls)
	}
	// The SD refusal on another format also names the format to use.
	if err := build(newJWT, sd); !errors.Is(err, vc.ErrSDJWTRequiresJOSE) {
		t.Errorf("WithSD* on a VCDM 1.1 JWT: err = %v, want ErrSDJWTRequiresJOSE too", err)
	}
	// A verifier has nothing to build, so the text tells it to drop the option.
	for _, err := range []error{jsonLD().Verify(sd), signedJWT11.Verify(vc.WithResolver(resolver), sd)} {
		if !errors.Is(err, vc.ErrSDJWTRequiresJOSE) || !strings.HasSuffix(err.Error(), "; drop them") {
			t.Errorf("WithSD* at Verify on JSON-LD or VCDM 1.1 JWT: err = %v, want ErrSDJWTRequiresJOSE ending in \"; drop them\"", err)
		}
	}
}

// A KB-JWT the verifier asked for and did not get is refused with
// ErrKeyBinding, on a vc+sd-jwt without one and on a vc+jwt.
func TestCredentialKeyBindingRefusalsWrapErrKeyBinding(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const issuerDID = "did:example:kb-sentinel"
	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	cred := issueSDJWTWithCNF(t, issuerDID, issuerPriv, &holderPriv.PublicKey)

	plain, _ := cred.Serialize()
	if _, err := vc.ParseJOSECredential(plain.(string), vc.WithResolver(resolver), vc.WithKBJWT("verifier-1", "abc")); !errors.Is(err, vc.ErrKeyBinding) {
		t.Errorf("missing KB-JWT: err = %v, want ErrKeyBinding", err)
	}

	// The presenter picks vc+jwt, so a verifier that asked for key binding
	// gets the key-binding refusal, not a refusal of its own options.
	jwsCred, err := vc.NewJOSECredential(kbContents(issuerDID), vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("NewJOSECredential: %v", err)
	}
	if err := jwsCred.AddProofByProvider(kbIssuerProvider(t, issuerPriv)); err != nil {
		t.Fatalf("sign vc+jwt: %v", err)
	}
	jwsToken, _ := jwsCred.Serialize()
	_, err = vc.ParseCredential([]byte(jwsToken.(string)), vc.WithResolver(resolver), vc.WithKBJWT("verifier-1", "abc"))
	if !errors.Is(err, vc.ErrKeyBinding) || errors.Is(err, vc.ErrOptionNotApplicable) {
		t.Errorf("vc+jwt with WithKBJWT: err = %v, want ErrKeyBinding and not ErrOptionNotApplicable", err)
	}
}

// Hash covers the token as carried, without its KB-JWT: adding a KB-JWT
// leaves it unchanged, while fewer or reordered disclosures make another
// token with another hash.
func TestCredentialHashLeavesOutKBJWT(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const issuerDID = "did:example:kb-hash"
	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	cred, err := vc.NewJOSECredential(kbContents(issuerDID),
		vc.WithSDSelectivePaths([]string{"credentialSubject.name", "credentialSubject.bloodType"}),
		vc.WithConfirmationKey(&holderPriv.PublicKey),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("NewJOSECredential: %v", err)
	}
	if err := cred.AddProofByProvider(kbIssuerProvider(t, issuerPriv), vc.WithResolver(resolver)); err != nil {
		t.Fatalf("sign: %v", err)
	}
	all := kbDisclosures(t, cred)
	if len(all) != 2 {
		t.Fatalf("got %d disclosures, want 2", len(all))
	}
	holderSigner, _ := jws.PrivateKeySigner(holderPriv)
	hashes := func(selected []string) (plain, withKB string) {
		t.Helper()
		p, err := cred.Present(selected)
		if err != nil {
			t.Fatalf("Present: %v", err)
		}
		k, err := cred.PresentWithKBJWT(context.Background(), selected, holderSigner, "verifier-1", "abc")
		if err != nil {
			t.Fatalf("PresentWithKBJWT: %v", err)
		}
		if plain, err = p.Hash(); err != nil {
			t.Fatalf("Hash: %v", err)
		}
		if withKB, err = k.Hash(); err != nil {
			t.Fatalf("Hash with KB-JWT: %v", err)
		}
		return plain, withKB
	}
	issued, err := cred.Hash()
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}

	for _, tc := range []struct {
		name     string
		selected []string
		isIssued bool
	}{
		{"every disclosure in issued order", all, true},
		{"every disclosure reordered", []string{all[1], all[0]}, false},
		{"one disclosure", all[:1], false},
	} {
		plain, withKB := hashes(tc.selected)
		if withKB != plain {
			t.Errorf("%s: hash with KB-JWT %s, without %s", tc.name, withKB, plain)
		}
		if (plain == issued) != tc.isIssued {
			t.Errorf("%s: hash equals the issued hash = %v, want %v", tc.name, plain == issued, tc.isIssued)
		}
	}
}

// WithSDHashAlgorithm is refused only where nothing would carry _sd_alg: with
// decoys or a holder key the credential is a vc+sd-jwt and the hash is used.
func TestCredentialSDHashAlgorithmWithSomethingToHash(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const issuerDID = "did:example:opt-sdalg"
	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	for name, opt := range map[string]vc.CredentialOpt{
		"decoys":     vc.WithSDDecoyDigests([]vc.Decoy{{Path: "credentialSubject", Count: 1}}),
		"holder key": vc.WithConfirmationKey(&holderPriv.PublicKey),
	} {
		cred, err := vc.NewJOSECredential(kbContents(issuerDID), opt, vc.WithSDHashAlgorithm("sha-512"),
			vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := cred.ExtractField("_sd_alg"); got != "sha-512" {
			t.Errorf("%s: _sd_alg = %v, want sha-512", name, got)
		}
	}
}

// A key binding policy that cannot be applied is the caller's mistake, not
// the token's: it is refused, and never as ErrKeyBinding, which reports a
// token.
func TestCredentialKeyBindingBadPolicyIsNotATokenRefusal(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const issuerDID = "did:example:kb-bad-policy"
	resolver := kbIssuerResolver(t, issuerDID, issuerPriv)
	cred := issueSDJWTWithCNF(t, issuerDID, issuerPriv, &holderPriv.PublicKey)
	token, _ := cred.Serialize()

	for name, tc := range map[string]struct {
		opts []vc.CredentialOpt
		want string
	}{
		"empty audience":      {[]vc.CredentialOpt{vc.WithKBJWT("", "n")}, "WithKBJWT needs a non-empty audience and nonce"},
		"empty nonce":         {[]vc.CredentialOpt{vc.WithKBJWT("v", "")}, "WithKBJWT needs a non-empty audience and nonce"},
		"negative max age":    {[]vc.CredentialOpt{vc.WithKBJWT("v", "n"), vc.WithKBJWTMaxAge(-time.Second)}, "WithKBJWTMaxAge cannot be negative"},
		"negative clock skew": {[]vc.CredentialOpt{vc.WithKBJWT("v", "n"), vc.WithKBJWTClockSkew(-time.Second)}, "WithKBJWTClockSkew cannot be negative"},
	} {
		t.Run(name, func(t *testing.T) {
			opts := append([]vc.CredentialOpt{vc.WithResolver(resolver)}, tc.opts...)
			for call, run := range map[string]func() error{
				"parse":  func() error { _, err := vc.ParseJOSECredential(token.(string), opts...); return err },
				"verify": func() error { return cred.Verify(opts...) },
			} {
				err := run()
				if err == nil || !strings.Contains(err.Error(), tc.want) || errors.Is(err, vc.ErrKeyBinding) {
					t.Errorf("%s: err = %v, want %q and not ErrKeyBinding", call, err, tc.want)
				}
			}
		})
	}
}

// A credential secured as a token has one signature and names no proof purpose.
// Verify refuses a verifier's pin and any purpose but the one it always checks,
// instead of passing without them; on JSON-LD both go on being checked.
func TestCredentialProofPinAndPurpose(t *testing.T) {
	const issuerDID = "did:example:pin-purpose"
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	resolver := vc.WithResolver(kbIssuerResolver(t, issuerDID, issuerPriv))
	key := vc.WithVerificationMethodKey("key-1")
	type signable interface {
		vc.Credential
		AddProofByProvider(signer.SignerProvider, ...vc.CredentialOpt) error
	}
	pin := func(fragment string) vc.CredentialOpt {
		return vc.WithProofVerificationMethod(issuerDID + "#" + fragment)
	}
	for name, build := range map[string]func() (signable, error){
		"JSON-LD":    func() (signable, error) { return vc.NewJSONCredential(kbContents(issuerDID)) },
		"VC 1.1 JWT": func() (signable, error) { return vc.NewJWTCredential(vc11(kbContents(issuerDID)), key, resolver) },
		"vc+jwt":     func() (signable, error) { return vc.NewJOSECredential(kbContents(issuerDID), key, resolver) },
		"vc+sd-jwt": func() (signable, error) {
			return vc.NewJOSECredential(kbContents(issuerDID), key, resolver, vc.WithSDSelectivePaths([]string{"credentialSubject.name"}))
		},
		"vc+cose": func() (signable, error) { return vc.NewCOSECredential(kbContents(issuerDID), key, resolver) },
	} {
		t.Run(name, func(t *testing.T) {
			c, err := build()
			if err != nil {
				t.Fatal(err)
			}
			sign := []vc.CredentialOpt{resolver}
			if name == "JSON-LD" {
				sign = append(sign, key)
			}
			if err := c.AddProofByProvider(kbIssuerProvider(t, issuerPriv), sign...); err != nil {
				t.Fatal(err)
			}
			for _, purpose := range []string{"", "assertionMethod"} {
				if err := c.Verify(resolver, vc.WithExpectedProofPurpose(purpose)); err != nil {
					t.Errorf("purpose %q: %v", purpose, err)
				}
			}
			token := name != "JSON-LD"
			err = c.Verify(resolver, vc.WithExpectedProofPurpose("authentication"))
			if !errors.Is(err, jsonmap.ErrProofPurposeMismatch) || errors.Is(err, vc.ErrOptionNotApplicable) != token {
				t.Errorf("purpose authentication: %v, want ErrProofPurposeMismatch, and ErrOptionNotApplicable: %v", err, token)
			}
			if err := c.Verify(resolver, pin("key-9")); err == nil || errors.Is(err, vc.ErrOptionNotApplicable) != token {
				t.Errorf("pin to another key: %v, want a refusal, ErrOptionNotApplicable: %v", err, token)
			}
			if err := c.Verify(resolver, pin("key-1")); (err != nil) != token || errors.Is(err, vc.ErrOptionNotApplicable) != token {
				t.Errorf("pin to the signing key: %v, want ErrOptionNotApplicable: %v", err, token)
			}
		})
	}
}

// Without a proof check a Parse function reads neither the pinned proof nor the
// expected purpose, so it refuses them instead of returning as if they held.
func TestParseCredential_ProofExpectationsNeedTheProofCheck(t *testing.T) {
	const did = "did:example:parse-unchecked"
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keys, prov := kbIssuerResolver(t, did, priv), kbIssuerProvider(t, priv)
	key, resolver := vc.WithVerificationMethodKey("key-1"), vc.WithResolver(keys)
	type signable interface {
		vc.Credential
		AddProofByProvider(signer.SignerProvider, ...vc.CredentialOpt) error
	}
	sign := func(c signable, err error, opts ...vc.CredentialOpt) vc.Credential {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddProofByProvider(prov, append(opts, resolver)...); err != nil {
			t.Fatal(err)
		}
		return c
	}
	signed := map[string]vc.Credential{}
	ld, err := vc.NewJSONCredential(kbContents(did))
	signed["JSON-LD"] = sign(ld, err, key)
	jwt11, err := vc.NewJWTCredential(vc11(kbContents(did)), key, resolver)
	signed["VC 1.1 JWT"] = sign(jwt11, err)
	jose, err := vc.NewJOSECredential(kbContents(did), key, resolver)
	signed["vc+jwt"] = sign(jose, err)
	sd, err := vc.NewJOSECredential(kbContents(did), key, resolver, vc.WithSDSelectivePaths([]string{"credentialSubject.name"}))
	signed["vc+sd-jwt"] = sign(sd, err)
	cose, err := vc.NewCOSECredential(kbContents(did), key, resolver)
	signed["vc+cose"] = sign(cose, err)
	pin, purpose := vc.WithProofVerificationMethod(did+"#key-1"), vc.WithExpectedProofPurpose("assertionMethod")
	for name, s := range signed {
		t.Run(name, func(t *testing.T) {
			out, err := s.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			var raw []byte
			switch out := out.(type) {
			case string:
				raw = []byte(out)
			case []byte:
				raw = out
			default:
				if raw, err = json.Marshal(out); err != nil {
					t.Fatal(err)
				}
			}
			parse := func(opts ...vc.CredentialOpt) error {
				_, err := vc.ParseCredential(raw, append(opts, resolver)...)
				return err
			}
			dates := vc.WithCheckExpiration()
			for option, err := range map[string]error{
				"pin": parse(pin), "purpose": parse(purpose), "purpose with the dates": parse(purpose, dates),
			} {
				if !errors.Is(err, vc.ErrOptionNotApplicable) {
					t.Errorf("%s: %v, want ErrOptionNotApplicable", option, err)
				}
			}
			accepted := map[string]error{
				"nothing": parse(), "the signing key": parse(vc.WithVerificationMethodKey("key-1")),
				"an empty pin and purpose":     parse(vc.WithProofVerificationMethod(""), vc.WithExpectedProofPurpose("")),
				"purpose with the proof check": parse(purpose, vc.WithVerifyProof()),
			}
			// A token refuses the pin in any call, with a reason of its own.
			if name == "JSON-LD" {
				for option, err := range map[string]error{"WithProofVerificationMethod": parse(pin), "WithExpectedProofPurpose": parse(purpose)} {
					if err == nil || !strings.HasPrefix(err.Error(), option+" ") || !strings.Contains(err.Error(), "pass WithVerifyProof") {
						t.Errorf("%v, want a text naming %s and WithVerifyProof", err, option)
					}
				}
				accepted["pin with the proof check"] = parse(pin, vc.WithVerifyProof())
				accepted["pin with the dates"] = parse(pin, dates)
			}
			for option, err := range accepted {
				if err != nil {
					t.Errorf("%s: %v", option, err)
				}
			}
		})
	}
}
