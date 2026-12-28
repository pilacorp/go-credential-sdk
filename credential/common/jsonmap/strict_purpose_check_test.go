package jsonmap

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
)

// A good signature is not a licence: every suite whose proof names its key ends
// on signerkey.RequireAllowedKey, whose own table is in that package, with the
// reasons the verifier accepts. Here a key signs, the signature is left as it
// is, and only the DID document changes.
func TestEverySuite_RefusesAKeyThatMayNotSign(t *testing.T) {
	const did = "did:example:allowed"
	for name, suite := range everySuite(t, did) {
		t.Run(name, func(t *testing.T) {
			m := testCredential()
			if err := suite.sign(&m); err != nil {
				t.Fatal(err)
			}
			verify := func(change func(doc *verificationmethod.DIDDocument), opts ...ProofVerifyOpt) error {
				doc := verificationmethod.NewDIDDocument(did, suite.vm)
				change(doc)
				opts = append(opts, suite.opts...)
				ok, err := m.VerifyProof(verificationmethod.NewStaticResolver(doc), "", opts...)
				if ok != (err == nil) {
					t.Errorf("ok = %v with err = %v", ok, err)
				}
				return err
			}
			revokedFor := func(reason string) func(*verificationmethod.DIDDocument) {
				return func(doc *verificationmethod.DIDDocument) {
					revoked := time.Now().Add(-time.Hour)
					doc.VerificationMethod[0].Revoked, doc.VerificationMethod[0].RevocationReason = &revoked, reason
				}
			}
			accepts := WithAcceptKey(only(verificationmethod.ReasonSuperseded))

			if err := verify(func(*verificationmethod.DIDDocument) {}); err != nil {
				t.Fatalf("a listed key in use is refused, the test would prove nothing: %v", err)
			}
			if err := verify(func(doc *verificationmethod.DIDDocument) {
				doc.Authentication, doc.AssertionMethod = doc.AssertionMethod, nil
			}, accepts); !errors.Is(err, verificationmethod.ErrMethodNotFound) {
				t.Errorf("a key listed for authentication only: err = %v, want ErrMethodNotFound", err)
			}
			for _, reason := range []string{"", verificationmethod.ReasonKeyCompromise, verificationmethod.ReasonSuperseded} {
				if err := verify(revokedFor(reason)); !errors.Is(err, verificationmethod.ErrKeyRevoked) {
					t.Errorf("a key revoked as %q: err = %v, want ErrKeyRevoked", reason, err)
				}
			}
			if err := verify(revokedFor(verificationmethod.ReasonSuperseded), accepts); err != nil {
				t.Errorf("a superseded key the verifier accepts: %v", err)
			}
			if err := verify(revokedFor(verificationmethod.ReasonKeyCompromise), accepts); !errors.Is(err, verificationmethod.ErrKeyRevoked) {
				t.Errorf("a compromised key the verifier's rule refuses: err = %v, want ErrKeyRevoked", err)
			}
			if err := verify(revokedFor(verificationmethod.ReasonSuperseded), accepts, WithAcceptKey(nil)); !errors.Is(err, verificationmethod.ErrKeyRevoked) {
				t.Errorf("nil after a rule: err = %v, want the default", err)
			}
		})
	}
}

// only is a verifier's rule that accepts a key in force, or revoked for reason.
func only(reason string) didresolver.AcceptKeyFunc {
	return func(k didresolver.KeyInfo) bool { return k.Revoked.IsZero() || k.RevocationReason == reason }
}

// A suiteCase signs a credential in one suite with key-1 of a DID.
type suiteCase struct {
	sign func(m *JSONMap) error
	vm   verificationmethod.VerificationMethodEntry
	opts []ProofVerifyOpt // what verifying it needs
	// signsOptions says whether the signature covers the proof options.
	signsOptions bool
}

// everySuite is every proof whose key the proof names, old forms included.
func everySuite(t *testing.T, did string) map[string]suiteCase {
	t.Helper()
	sp, pub := p256Signer(t)
	k1, k1VM := secp256k1Signer(t, did)
	p256VM, err := verificationmethod.NewP256VM(did, "key-1", pub)
	if err != nil {
		t.Fatal(err)
	}

	return map[string]suiteCase{
		"ecdsa-rdfc-2019": {
			signsOptions: true,
			sign:         func(m *JSONMap) error { return m.AddECDSAProof(sp, did+"#key-1", "assertionMethod") },
			vm:           p256VM,
		},
		"ecdsa-rdfc-2019, hex of SDK v1.10.0 and earlier": {
			sign: func(m *JSONMap) error { return addLegacyHexProof(m, k1, did+"#key-1", "assertionMethod") },
			vm:   k1VM,
		},
		"ecdsa-sd-2023": {
			signsOptions: true,
			sign: func(m *JSONMap) error {
				if err := m.AddECDSASDBaseProof(sp, did+"#key-1", "assertionMethod", []string{"/issuer"}); err != nil {
					return err
				}
				derived, err := m.DeriveECDSASD([]string{"/credentialSubject"})
				*m = derived
				return err
			},
			vm: p256VM,
		},
		"EcdsaSecp256k1Signature2019": {
			signsOptions: true,
			sign:         func(m *JSONMap) error { return m.AddEcdsaSecp256k1Proof(k1, did+"#key-1", "assertionMethod") },
			vm:           k1VM,
		},
		"JsonWebSignature2020": {
			signsOptions: true,
			sign:         func(m *JSONMap) error { return m.AddJWSProof(sp, did+"#key-1", "assertionMethod") },
			vm:           p256VM,
		},
		"JsonWebSignature2020 of SDK v1.15.1 and earlier": {
			sign: func(m *JSONMap) error { return addLegacyJWSProof(m, sp, did+"#key-1") },
			vm:   p256VM,
			opts: []ProofVerifyOpt{func(c *proofVerifyConfig) { c.legacyForm = true }},
		},
	}
}

// WithCheckSignedChallenge refuses the suites whose signature covers the document
// alone, and no other. What each covers is shown by adding a challenge to the
// signed proof: where the signature covers the options, the proof no longer holds.
func TestEverySuite_SignedChallenge(t *testing.T) {
	const did = "did:example:challenged"
	for name, suite := range everySuite(t, did) {
		t.Run(name, func(t *testing.T) {
			m := testCredential()
			if err := suite.sign(&m); err != nil {
				t.Fatal(err)
			}
			resolver := verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(did, suite.vm))
			verify := func(opts ...ProofVerifyOpt) error {
				ok, err := m.VerifyProof(resolver, "", append(opts, suite.opts...)...)
				if err == nil && !ok {
					err = errSignatureMismatch
				}
				return err
			}

			if err := verify(); err != nil {
				t.Fatalf("as signed: %v", err)
			}
			if err := verify(WithCheckSignedChallenge()); errors.Is(err, ErrChallengeUnsigned) == suite.signsOptions || suite.signsOptions && err != nil {
				t.Errorf("as signed, WithCheckSignedChallenge: err = %v, want ErrChallengeUnsigned: %v", err, !suite.signsOptions)
			}

			m.getFirstProof().(map[string]interface{})["challenge"] = "written by a holder"
			if err := verify(); (err == nil) == suite.signsOptions {
				t.Errorf("a challenge added: err = %v, want it refused: %v", err, suite.signsOptions)
			}
			if err := verify(WithCheckSignedChallenge()); err == nil || errors.Is(err, ErrChallengeUnsigned) == suite.signsOptions {
				t.Errorf("a challenge added, WithCheckSignedChallenge: err = %v, want ErrChallengeUnsigned: %v", err, !suite.signsOptions)
			}
		})
	}
}

// secp256k1Signer returns a signer and its method, did#key-1.
func secp256k1Signer(t *testing.T, did string) (signer.SignerProvider, verificationmethod.VerificationMethodEntry) {
	t.Helper()
	priv, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sp, err := signer.NewDefaultProvider(hex.EncodeToString(ethcrypto.FromECDSA(priv)))
	if err != nil {
		t.Fatal(err)
	}
	return sp, verificationmethod.NewSecp256k1VM(did, "key-1", hex.EncodeToString(ethcrypto.CompressPubkey(&priv.PublicKey)))
}

// addLegacyHexProof signs m as SDK v1.10.0 and earlier did: the body alone, in
// hex. AddCustomProof refuses such a proof, so it is set on m directly.
func addLegacyHexProof(m *JSONMap, sp signer.SignerProvider, vmURL, purpose string) error {
	digest, err := m.LegacyHexCanonicalize()
	if err != nil {
		return err
	}
	sig, err := sp.Sign(digest)
	if err != nil {
		return err
	}
	(*m)["proof"] = map[string]interface{}{
		"type":               DataIntegrityProof,
		"cryptosuite":        ECDSARDFC2019,
		"created":            "2024-01-01T00:00:00Z",
		"verificationMethod": vmURL,
		"proofPurpose":       purpose,
		"proofValue":         hex.EncodeToString(sig),
	}
	return nil
}

// addLegacyJWSProof signs m as verifyLegacyJWSProof says the old SDK did.
func addLegacyJWSProof(m *JSONMap, sp signer.SignerProvider, vmURL string) error {
	header, err := encodeDetachedJWSHeader("ES256")
	if err != nil {
		return err
	}
	payload, err := new(digestCache).legacyHexCanonicalize(m)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(jwsSigningInput(header, payload))
	sig, err := sp.Sign(digest[:])
	if err != nil {
		return err
	}
	return m.AddCustomProof(&dto.Proof{
		Type:               JsonWebSignature2020,
		Created:            "2024-01-01T00:00:00Z",
		VerificationMethod: vmURL,
		ProofPurpose:       "assertionMethod",
		JWS:                header + ".." + base64.RawURLEncoding.EncodeToString(sig),
	})
}

// A verificationMethod that names no key of a DID document is refused before
// anything is resolved.
func TestVerifyProof_NamesNoKey(t *testing.T) {
	sp, pub := testKeyPair(t)
	for _, vmURL := range []string{"did:example:issuer", "", "#key-1", "https://issuer.example/keys#1"} {
		m := testCredential()
		attachSignedECDSAProof(t, &m, sp, &dto.Proof{
			Type:               DataIntegrityProof,
			VerificationMethod: "did:example:issuer#key-1",
			ProofPurpose:       "assertionMethod",
			Cryptosuite:        ECDSARDFC2019,
		})
		m.getFirstProof().(map[string]interface{})["verificationMethod"] = vmURL
		resolver := &countingResolver{inner: issuerResolver(t, pub)}
		if _, err := (&m).VerifyProof(resolver, ""); !errors.Is(err, verificationmethod.ErrMethodNotFound) || resolver.count != 0 {
			t.Errorf("%q: err = %v after %d resolutions, want ErrMethodNotFound after none", vmURL, err, resolver.count)
		}
	}
}

// A non-string created (number, object, array) goes into proof.Extra and must
// be refused.
func TestVerifyProof_RefusesNonStringCreated(t *testing.T) {
	sp, pub := testKeyPair(t)
	for _, created := range []interface{}{42, map[string]interface{}{"v": 1}, []interface{}{"a"}} {
		m := testCredential()
		proof := &dto.Proof{
			Type:               DataIntegrityProof,
			Created:            "2024-01-01T00:00:00Z",
			VerificationMethod: "did:example:issuer#key-1",
			ProofPurpose:       "assertionMethod",
			Cryptosuite:        ECDSARDFC2019,
		}
		attachSignedECDSAProof(t, &m, sp, proof)

		// Tamper with the proof's created field after signing: set a non-string
		// value that the decoder puts into Extra.
		rawProof := m.getFirstProof().(map[string]interface{})
		rawProof["created"] = created
		m["proof"] = rawProof

		ok, err := (&m).VerifyProof(issuerResolver(t, pub), "")
		if err == nil && ok {
			t.Errorf("created=%T: verified, want refusal", created)
		}
		if err == nil || !strings.Contains(err.Error(), "proof.created") {
			t.Errorf("created=%T: err = %v, want a proof.created error", created, err)
		}
	}
}

// VC Data Integrity 1.0 §2.1 lets a processor consume a date without a time zone.
// The SDK does for created and not for expires. A caller attaching a proof with
// WithVerifyProof gets the same answer.
func TestProofDatesWithoutATimeZone(t *testing.T) {
	sp, pub := testKeyPair(t)
	for name, tc := range map[string]struct{ created, expires, refused string }{
		"created": {created: "2026-01-01T00:00:00"},
		"expires": {created: "2026-01-01T00:00:00Z", expires: "2999-01-01T00:00:00", refused: "invalid proof.expires"},
	} {
		t.Run(name, func(t *testing.T) {
			m := testCredential()
			proof := &dto.Proof{
				Type:               DataIntegrityProof,
				Created:            tc.created,
				VerificationMethod: "did:example:issuer#key-1",
				ProofPurpose:       "assertionMethod",
				Cryptosuite:        ECDSARDFC2019,
			}
			attachSignedECDSAProof(t, &m, sp, proof)
			if tc.expires != "" { // AddCustomProof refuses it
				proof.Expires = tc.expires
				proofObject(t, m)["expires"] = tc.expires
			}
			check := func(entry string, err error) {
				if tc.refused == "" && err != nil || tc.refused != "" && (err == nil || !strings.Contains(err.Error(), tc.refused)) {
					t.Errorf("%s: err = %v, want %q", entry, err, tc.refused)
				}
			}
			for _, targetVM := range []string{"", "did:example:issuer#key-1"} {
				ok, err := m.VerifyProof(issuerResolver(t, pub), targetVM)
				if ok != (err == nil) {
					t.Errorf("ok = %v with err = %v", ok, err)
				}
				check("VerifyProof", err)
			}
			delete(m, "proof")
			check("VerifyDetachedProof", m.VerifyDetachedProof(issuerResolver(t, pub), proof))
		})
	}
}

// A null reads as absent, so a proof signed without the member would verify with
// it added.
func TestVerifyProof_RefusesAProofDateThatIsNoDateTime(t *testing.T) {
	sp, pub := testKeyPair(t)
	resolver := &countingResolver{inner: issuerResolver(t, pub)}
	for _, name := range []string{"created", "expires"} {
		for _, value := range []interface{}{nil, "", "yesterday", "2026-01-01", 42, []interface{}{"2026-01-01T00:00:00Z"}} {
			m := testCredential()
			attachSignedECDSAProof(t, &m, sp, &dto.Proof{
				Type:               DataIntegrityProof,
				VerificationMethod: "did:example:issuer#key-1",
				ProofPurpose:       "assertionMethod",
				Cryptosuite:        ECDSARDFC2019,
			})
			if ok, err := (&m).VerifyProof(issuerResolver(t, pub), ""); err != nil || !ok {
				t.Fatalf("a proof with no dates is refused, the test would prove nothing: %v, %v", ok, err)
			}
			m.getFirstProof().(map[string]interface{})[name] = value
			for _, targetVM := range []string{"", "did:example:issuer#key-1"} {
				_, err := (&m).VerifyProof(issuerResolver(t, pub), targetVM)
				if err == nil || !strings.Contains(err.Error(), "invalid proof."+name) {
					t.Errorf("%s=%#v, targetVM %q: err = %v, want it refused", name, value, targetVM, err)
				}
			}

			// A bad date on the second proof is found before the first one's DID is
			// resolved, and on a proof checked before it is attached.
			first := m.getFirstProof().(map[string]interface{})
			good := maps.Clone(first)
			delete(good, name)
			set := maps.Clone(m)
			set["proof"] = []interface{}{good, first}
			if _, err := (&set).VerifyProof(resolver, ""); err == nil || !strings.Contains(err.Error(), "proof 1") || resolver.count != 0 {
				t.Errorf("%s=%#v on the second proof: err = %v after %d resolutions, want proof 1 refused after none", name, value, err, resolver.count)
			}
		}
	}
}
