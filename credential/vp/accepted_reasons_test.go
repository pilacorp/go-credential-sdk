package vp_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// A revoked key verifies nothing (CID 1.0 §2.2), the holder's or an issuer's.
// vp.WithAcceptRevokedKeys accepts a reason for both, vp.WithAcceptKey
// gives both a rule, and the vc options in WithVCValidation speak for the issuers
// alone, in place of the presentation's.
func TestVerify_RevokedKeysAndAcceptedReasons(t *testing.T) {
	const holder, issuer = "did:example:retired-holder", "did:example:retired-issuer"
	holderDocs, holderProv := joseVPFixture(t, holder)
	issuerDocs, issuerProv := joseVPFixture(t, issuer)
	documentOf := func(from vmpkg.ResolverProvider, did, reason string) *vmpkg.DIDDocument {
		doc, err := from.ResolveDocument(t.Context(), did)
		if err != nil {
			t.Fatal(err)
		}
		m := doc.VerificationMethod[0]
		if reason != "in force" {
			past := time.Now().Add(-time.Hour)
			m.Revoked, m.RevocationReason = &past, reason
		}
		return vmpkg.NewDIDDocument(did, m)
	}

	cred, err := vc.NewJOSECredential(joseVPCredentialContents(issuer), vc.WithVerificationMethodKey("key-1"), vc.WithResolver(issuerDocs))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(issuerProv); err != nil {
		t.Fatal(err)
	}
	contents := joseVPContents(holder)
	contents.VerifiableCredentials = []vc.Credential{cred}
	sign := []vp.PresentationOpt{vp.WithVerificationMethodKey("key-1"), vp.WithResolver(holderDocs)}
	jsonPres, err := vp.NewJSONPresentation(contents)
	if err != nil {
		t.Fatal(err)
	}
	if err := jsonPres.AddProofByProvider(holderProv, sign...); err != nil {
		t.Fatal(err)
	}
	josePres, err := vp.NewJOSEPresentation(contents, sign...)
	if err != nil {
		t.Fatal(err)
	}
	if err := josePres.AddProofByProvider(holderProv); err != nil {
		t.Fatal(err)
	}
	cosePres, err := vp.NewCOSEPresentation(contents, sign...)
	if err != nil {
		t.Fatal(err)
	}
	if err := cosePres.AddProofByProvider(holderProv); err != nil {
		t.Fatal(err)
	}
	v1 := contents
	v1.Context, v1.VerifiableCredentials = []interface{}{"https://www.w3.org/2018/credentials/v1"}, nil
	jwtPres, err := vp.NewJWTPresentation(v1, sign...)
	if err != nil {
		t.Fatal(err)
	}
	if err := jwtPres.AddProofByProvider(holderProv); err != nil {
		t.Fatal(err)
	}

	const inForce, superseded, compromised = "in force", vmpkg.ReasonSuperseded, vmpkg.ReasonKeyCompromise
	both := vp.WithAcceptRevokedKeys(superseded)
	issuers := vp.WithVCValidation(vc.WithAcceptRevokedKeys(superseded))
	holdersKey := vp.WithAcceptKey(func(k didresolver.KeyInfo) bool { return strings.HasPrefix(k.ID, holder+"#") })
	everyKey := vp.WithAcceptKey(func(didresolver.KeyInfo) bool { return true })
	issuersByRule := vp.WithVCValidation(vc.WithAcceptKey(func(k didresolver.KeyInfo) bool { return strings.HasPrefix(k.ID, issuer+"#") }))
	theDefault := vp.WithAcceptKey(didresolver.DefaultAcceptKey)
	issuersByDefault := vp.WithVCValidation(vc.WithAcceptKey(didresolver.DefaultAcceptKey))
	presentations := map[string]vp.Presentation{"JSON": jsonPres, "vp+jwt": josePres, "vp+cose": cosePres, "VP 1.1 JWT": jwtPres}
	for _, tc := range []struct {
		name           string
		holder, issuer string
		opts           []vp.PresentationOpt
		want           string // whose key is refused: "", "holder" or "issuer"
	}{
		{"nothing revoked", inForce, inForce, nil, ""},
		{"holder", superseded, inForce, nil, "holder"},
		{"holder, accepted", superseded, inForce, []vp.PresentationOpt{both}, ""},
		{"holder, accepted for issuers alone", superseded, inForce, []vp.PresentationOpt{issuers}, "holder"},
		{"issuer", inForce, superseded, nil, "issuer"},
		{"issuer, accepted", inForce, superseded, []vp.PresentationOpt{both}, ""},
		{"issuer, accepted for issuers alone", inForce, superseded, []vp.PresentationOpt{issuers}, ""},
		{"issuer compromised, superseded accepted", inForce, compromised, []vp.PresentationOpt{both}, "issuer"},
		{"holder with no reason, superseded accepted", "", inForce, []vp.PresentationOpt{both}, "holder"},
		{"no reason, rule that accepts every key", "", "", []vp.PresentationOpt{everyKey}, ""},
		{"no reason, rule for the holder's key", "", "", []vp.PresentationOpt{holdersKey}, "issuer"},
		{"no reason, rules for the holder and for the issuers", "", "", []vp.PresentationOpt{holdersKey, issuersByRule}, ""},
		{"no reason, rule for the issuers alone", "", "", []vp.PresentationOpt{issuersByRule}, "holder"},
		{"holder, the default as the rule", superseded, inForce, []vp.PresentationOpt{theDefault}, "holder"},
		{"issuer, the default as the rule", inForce, superseded, []vp.PresentationOpt{theDefault}, "issuer"},
		{"both, every key but the default for the issuers", superseded, superseded, []vp.PresentationOpt{everyKey, issuersByDefault}, "issuer"},
		{"issuer with no reason, the vc reasons replace the rule", inForce, "", []vp.PresentationOpt{everyKey, issuers}, "issuer"},
	} {
		resolver := vmpkg.NewStaticResolver(documentOf(holderDocs, holder, tc.holder), documentOf(issuerDocs, issuer, tc.issuer))
		opts := append([]vp.PresentationOpt{vp.WithResolver(resolver), vp.WithVCValidation()}, tc.opts...)
		for format, pres := range presentations {
			if format == "VP 1.1 JWT" && tc.want == "issuer" {
				continue // it carries no credential here
			}
			err := pres.Verify(opts...)
			if (tc.want == "") != (err == nil) || err != nil && (!errors.Is(err, vmpkg.ErrKeyRevoked) || strings.Contains(err.Error(), "credential at index 0") != (tc.want == "issuer")) {
				t.Errorf("%s, %s: err = %v, want %q refused", format, tc.name, err, tc.want)
			}
		}
	}

	// Refused before a DID is read: this resolver knows none.
	for _, reasons := range [][]string{nil, {""}, {compromised}, {superseded, compromised}} {
		for format, pres := range presentations {
			if err := pres.Verify(vp.WithResolver(vmpkg.NewStaticResolver()), vp.WithAcceptRevokedKeys(reasons...)); !errors.Is(err, jose.ErrInvalidArgument) {
				t.Errorf("%s, %q: err = %v, want jose.ErrInvalidArgument", format, reasons, err)
			}
		}
	}
}

// The reasons are those given when the option is made.
func TestWithAcceptRevokedKeys_KeepsItsOwnCopy(t *testing.T) {
	const holder = "did:example:retired-holder"
	docs, prov := joseVPFixture(t, holder)
	pres, err := vp.NewJSONPresentation(joseVPContents(holder))
	if err != nil {
		t.Fatal(err)
	}
	if err := pres.AddProofByProvider(prov, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(docs)); err != nil {
		t.Fatal(err)
	}
	doc, err := docs.ResolveDocument(t.Context(), holder)
	if err != nil {
		t.Fatal(err)
	}
	past, m := time.Now().Add(-time.Hour), doc.VerificationMethod[0]
	m.Revoked, m.RevocationReason = &past, vmpkg.ReasonSuperseded
	resolver := vp.WithResolver(vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(holder, m)))

	reasons := []string{vmpkg.ReasonSuperseded}
	opt := vp.WithAcceptRevokedKeys(reasons...)
	reasons[0] = "cessationOfOperation"
	if err := pres.Verify(resolver, opt); err != nil {
		t.Error(err)
	}
}
