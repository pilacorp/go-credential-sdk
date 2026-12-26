package vc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// signedInEveryFormat returns a credential of did as each format carries it,
// signed while its key was in force, and that key's method.
func signedInEveryFormat(t *testing.T, did string) (map[string][]byte, vmpkg.VerificationMethodEntry) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	method := mustP256VM(t, did, "key-1", &priv.PublicKey)
	opts := []vc.CredentialOpt{vc.WithResolver(vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, method))), vc.WithVerificationMethodKey("key-1")}
	contents := func(ctx string) vc.CredentialContents {
		return vc.CredentialContents{
			Context: []interface{}{ctx}, Types: []string{"VerifiableCredential"}, Issuer: did,
			ValidFrom: time.Now().Add(-72 * time.Hour), Subject: []vc.Subject{{ID: "did:example:subject"}},
		}
	}
	const v1, v2 = "https://www.w3.org/2018/credentials/v1", "https://www.w3.org/ns/credentials/v2"

	out := map[string][]byte{}
	keep := func(name string, cred vc.Credential, err error, sign func() error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := sign(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out[name] = wireBytes(t, cred)
	}
	j, err := vc.NewJSONCredential(contents(v2))
	keep("JSON", j, err, func() error { return j.AddProofByProvider(prov, opts...) })
	jwt, err := vc.NewJWTCredential(contents(v1), opts...)
	keep("VC 1.1 JWT", jwt, err, func() error { return jwt.AddProofByProvider(prov) })
	jo, err := vc.NewJOSECredential(contents(v2), opts...)
	keep("vc+jwt", jo, err, func() error { return jo.AddProofByProvider(prov) })
	co, err := vc.NewCOSECredential(contents(v2), opts...)
	keep("vc+cose", co, err, func() error { return co.AddProofByProvider(prov) })
	return out, method
}

// A revoked key verifies nothing (CID 1.0 §2.2) in any format, by Verify and by
// ParseCredential with WithVerifyProof; the verifier's options name the reasons
// it still accepts, until the key expires, or give a rule of its own, which
// decides over expires too.
func TestVerify_RevokedKeyAndAcceptedReasons(t *testing.T) {
	const did = "did:example:accepted-reasons"
	docs, method := signedInEveryFormat(t, did)
	past, future := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	superseded := vc.WithAcceptRevokedKeys(vmpkg.ReasonSuperseded)
	// The example of WithAcceptKey: one method revoked with no reason.
	unexplained := vc.WithAcceptKey(func(k didresolver.KeyInfo) bool {
		if k.ID == did+"#key-1" && k.RevocationReason == "" {
			k.Revoked = time.Time{}
		}
		return didresolver.DefaultAcceptKey(k)
	})
	answers := func(accept bool) vc.CredentialOpt {
		return vc.WithAcceptKey(func(didresolver.KeyInfo) bool { return accept })
	}

	for _, tc := range []struct {
		name             string
		revoked, expires *time.Time
		reason           string
		opts             []vc.CredentialOpt
		accepted         bool
		expired          bool // the refusal says so
	}{
		{"in force", nil, nil, "", nil, true, false},
		{"revoked later", &future, nil, vmpkg.ReasonSuperseded, nil, true, false},
		{"no reason", &past, nil, "", nil, false, false},
		{"no reason, superseded accepted", &past, nil, "", []vc.CredentialOpt{superseded}, false, false},
		{"keyCompromise, superseded accepted", &past, nil, vmpkg.ReasonKeyCompromise, []vc.CredentialOpt{superseded}, false, false},
		{"superseded", &past, nil, vmpkg.ReasonSuperseded, nil, false, false},
		{"superseded, legacy documents", &past, nil, vmpkg.ReasonSuperseded, []vc.CredentialOpt{vc.WithLegacyDocuments()}, false, false},
		{"superseded, accepted", &past, nil, vmpkg.ReasonSuperseded, []vc.CredentialOpt{superseded}, true, false},
		{"superseded, another reason accepted", &past, nil, vmpkg.ReasonSuperseded, []vc.CredentialOpt{vc.WithAcceptRevokedKeys("cessationOfOperation")}, false, false},
		{"two calls add up", &past, nil, vmpkg.ReasonSuperseded, []vc.CredentialOpt{superseded, vc.WithAcceptRevokedKeys("cessationOfOperation")}, true, false},
		{"superseded, accepted, expires later", &past, &future, vmpkg.ReasonSuperseded, []vc.CredentialOpt{superseded}, true, false},
		{"superseded, accepted, expired", &past, &past, vmpkg.ReasonSuperseded, []vc.CredentialOpt{superseded}, false, true},

		{"no reason, own rule", &past, nil, "", []vc.CredentialOpt{unexplained}, true, false},
		{"no reason, own rule, expired", &past, &past, "", []vc.CredentialOpt{unexplained}, false, true},
		{"keyCompromise, own rule for no reason", &past, nil, vmpkg.ReasonKeyCompromise, []vc.CredentialOpt{unexplained}, false, false},
		{"superseded, own rule for no reason", &past, nil, vmpkg.ReasonSuperseded, []vc.CredentialOpt{unexplained}, false, false},
		{"superseded, the default as own rule", &past, nil, vmpkg.ReasonSuperseded, []vc.CredentialOpt{vc.WithAcceptKey(didresolver.DefaultAcceptKey)}, false, false},
		{"own rule that accepts every key", &past, &past, vmpkg.ReasonKeyCompromise, []vc.CredentialOpt{answers(true)}, true, false},
		{"own rule, then nil", &past, nil, "", []vc.CredentialOpt{unexplained, vc.WithAcceptKey(nil)}, true, false},
		{"own rule after the reasons", &past, nil, vmpkg.ReasonSuperseded, []vc.CredentialOpt{superseded, answers(false)}, false, false},
		{"reasons after the own rule", &past, nil, "", []vc.CredentialOpt{answers(true), superseded}, false, false},
	} {
		m := method
		m.Revoked, m.Expires, m.RevocationReason = tc.revoked, tc.expires, tc.reason
		opts := append([]vc.CredentialOpt{vc.WithResolver(vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, m)))}, tc.opts...)
		for format, raw := range docs {
			parsed, err := vc.ParseCredential(raw)
			if err != nil {
				t.Fatalf("%s: %v", format, err)
			}
			_, atParse := vc.ParseCredential(raw, append(opts, vc.WithVerifyProof())...)
			for route, err := range map[string]error{"Verify": parsed.Verify(opts...), "ParseCredential": atParse} {
				if tc.accepted != (err == nil) || !tc.accepted && (!errors.Is(err, vmpkg.ErrKeyRevoked) || strings.Contains(err.Error(), "expired at") != tc.expired) {
					t.Errorf("%s, %s, %s: err = %v", format, tc.name, route, err)
				}
			}
		}
	}
}

// A reason no verifier may accept is refused before a DID is resolved.
func TestWithAcceptRevokedKeys_RefusesWhatNoVerifierMayAccept(t *testing.T) {
	docs, _ := signedInEveryFormat(t, "did:example:refused-reasons")
	for _, reasons := range [][]string{nil, {""}, {vmpkg.ReasonKeyCompromise}, {vmpkg.ReasonSuperseded, vmpkg.ReasonKeyCompromise}} {
		for format, raw := range docs {
			parsed, err := vc.ParseCredential(raw)
			if err != nil {
				t.Fatalf("%s: %v", format, err)
			}
			// refusingResolver fails the test when it is asked.
			if err := parsed.Verify(vc.WithResolver(refusingResolver{t}), vc.WithAcceptRevokedKeys(reasons...)); !errors.Is(err, jose.ErrInvalidArgument) {
				t.Errorf("%s, %q: err = %v, want jose.ErrInvalidArgument", format, reasons, err)
			}
		}
	}
}

// A signature the key did not make is refused as one, whatever the document says
// of the key, and never reaches the verifier's rule.
func TestWithAcceptKey_AskedOnceTheSignatureHolds(t *testing.T) {
	const did = "did:example:accepted-reasons"
	docs, _ := signedInEveryFormat(t, did)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	method := mustP256VM(t, did, "key-1", &other.PublicKey)
	method.Revoked = &past
	resolver := vc.WithResolver(vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, method)))
	for format, raw := range docs {
		t.Run(format, func(t *testing.T) {
			asked := 0
			cred, err := vc.ParseCredential(raw)
			if err != nil {
				t.Fatal(err)
			}
			err = cred.Verify(resolver, vc.WithAcceptKey(func(didresolver.KeyInfo) bool { asked++; return true }))
			if err == nil || asked != 0 {
				t.Errorf("err = %v after asking %d times, want a refusal and no question", err, asked)
			}
			if err := cred.Verify(resolver); err == nil || errors.Is(err, vmpkg.ErrKeyRevoked) {
				t.Errorf("default: err = %v, want the signature refused, not the key", err)
			}
		})
	}
}

// The reasons are those given when the option is made.
func TestWithAcceptRevokedKeys_KeepsItsOwnCopy(t *testing.T) {
	const did = "did:example:accepted-reasons"
	docs, method := signedInEveryFormat(t, did)
	past := time.Now().Add(-time.Hour)
	method.Revoked, method.RevocationReason = &past, vmpkg.ReasonSuperseded
	reasons := []string{vmpkg.ReasonSuperseded}
	opt := vc.WithAcceptRevokedKeys(reasons...)
	reasons[0] = "cessationOfOperation"
	cred, err := vc.ParseCredential(docs["JSON"])
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.Verify(vc.WithResolver(vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, method))), opt); err != nil {
		t.Error(err)
	}
}
