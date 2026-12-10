package jsonmap

import (
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

// strictPurposeCheck is what separates "this signature is valid" from "this key
// was allowed to make it". Every JSON-LD verifier in the package ends on it —
// ecdsa-rdfc-2019, ecdsa-sd-2023, JsonWebSignature2020 and
// EcdsaSecp256k1Signature2019 — and so does the JWT one. A key listed only
// under authentication must not be able to issue a credential, and a revoked
// key must stop working on the terms its revocation reason sets.
//
// The table drives the function directly so every branch is reachable without
// signing anything; the two tests below it prove one verifier is actually
// wired to it.

const (
	purposeDID = "did:example:purpose"
	purposeVM  = purposeDID + "#key-1"
)

func mustTime(t *testing.T, value string) *time.Time {
	t.Helper()

	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		t.Fatalf("fixture timestamp %q: %v", value, err)
	}

	return &parsed
}

func TestStrictPurposeCheck(t *testing.T) {
	for _, tc := range []struct {
		name            string
		assertionMethod []string
		authentication  []string
		revoked         string
		expires         string
		reason          string
		proofPurpose    string
		wantErr         string
	}{
		{
			name:            "a key granted the purpose it claims",
			assertionMethod: []string{"#key-1"},
			proofPurpose:    "assertionMethod",
		},
		{
			// The relationship check accepts either spelling, as a DID document may
			// write the relationship as a fragment or as the full URL.
			name:            "the same grant written as a full URL",
			assertionMethod: []string{purposeVM},
			proofPurpose:    "assertionMethod",
		},
		{
			name:           "a login key may not issue a credential",
			authentication: []string{"#key-1"},
			proofPurpose:   "assertionMethod",
			wantErr:        "is not granted purpose \"assertionMethod\"",
		},
		{
			name:            "an issuing key may not authenticate",
			assertionMethod: []string{"#key-1"},
			proofPurpose:    "authentication",
			wantErr:         "is not granted purpose \"authentication\"",
		},
		{
			// capabilityInvocation and capabilityDelegation are deliberately
			// not modelled; an unknown purpose is refused rather than waved
			// through on an empty relationship array.
			name:            "a purpose this SDK does not model",
			assertionMethod: []string{"#key-1"},
			proofPurpose:    "capabilityInvocation",
			wantErr:         "unsupported purpose \"capabilityInvocation\"",
		},
		{
			name:            "expired VM is refused",
			assertionMethod: []string{"#key-1"},
			expires:         "2020-01-01T00:00:00Z",
			proofPurpose:    "assertionMethod",
			wantErr:         "expired at",
		},
		{
			name:            "VM not yet expired is accepted",
			assertionMethod: []string{"#key-1"},
			expires:         "2099-01-01T00:00:00Z",
			proofPurpose:    "assertionMethod",
		},
		{
			// The case that matters most for the people already holding
			// credentials: retiring a key must not invalidate what it signed
			// while it was live.
			name:            "revoked as superseded",
			assertionMethod: []string{"#key-1"},
			revoked:         "2026-06-01T00:00:00Z",
			reason:          verificationmethod.ReasonSuperseded,
			proofPurpose:    "assertionMethod",
		},
		{
			// CID 1.0 §2.2: a key revoked with no reason verifies no proof at
			// or after its revoked time.
			name:            "revoked with no reason",
			assertionMethod: []string{"#key-1"},
			revoked:         "2026-06-01T00:00:00Z",
			proofPurpose:    "assertionMethod",
			wantErr:         "was revoked at 2026-06-01T00:00:00Z",
		},
		{
			// A compromised key is assumed to have been in the wrong hands
			// before anyone noticed, so the signing time proves nothing.
			name:            "keyCompromise invalidates even earlier signatures",
			assertionMethod: []string{"#key-1"},
			revoked:         "2026-06-01T00:00:00Z",
			reason:          verificationmethod.ReasonKeyCompromise,
			proofPurpose:    "assertionMethod",
			wantErr:         `was revoked at 2026-06-01T00:00:00Z as "keyCompromise"`,
		},
		{
			// CID 1.0 §2.2: revoked holds the time of revocation; a reason
			// with no time does not revoke the key.
			name:            "keyCompromise with no revoked time",
			assertionMethod: []string{"#key-1"},
			reason:          verificationmethod.ReasonKeyCompromise,
			proofPurpose:    "assertionMethod",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vm := verificationmethod.VerificationMethodEntry{
				ID:               purposeVM,
				Type:             "EcdsaSecp256k1VerificationKey2019",
				Controller:       purposeDID,
				RevocationReason: tc.reason,
			}
			if tc.revoked != "" {
				vm.Revoked = mustTime(t, tc.revoked)
			}
			if tc.expires != "" {
				vm.Expires = mustTime(t, tc.expires)
			}
			doc := &verificationmethod.DIDDocument{
				ID:                 purposeDID,
				VerificationMethod: []verificationmethod.VerificationMethodEntry{vm},
				AssertionMethod:    tc.assertionMethod,
				Authentication:     tc.authentication,
			}

			err := strictPurposeCheck(doc, &vm, tc.proofPurpose)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("a proof that should be accepted was refused: %v", err)
				}

				return
			}
			if err == nil {
				t.Fatalf("accepted, want an error mentioning %q", tc.wantErr)
			}
			if tc.revoked != "" || tc.reason == verificationmethod.ReasonKeyCompromise {
				if !errors.Is(err, verificationmethod.ErrKeyRevoked) {
					t.Fatalf("err = %v, want one wrapping verificationmethod.ErrKeyRevoked", err)
				}
			}
			// The error names the field and the value once (#199 review).
			if n := strings.Count(err.Error(), tc.wantErr); n != 1 {
				t.Fatalf("err = %v, want %q exactly once, got %d", err, tc.wantErr, n)
			}
		})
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

// VC Data Integrity 1.0 §2.1: created and expires, when present, MUST be a
// dateTimeStamp. A caller attaching a proof with WithVerifyProof learns it there.
func TestVerifyDetachedProof_RefusesADateThatIsNoDateTimeStamp(t *testing.T) {
	sp, pub := testKeyPair(t)
	m := testCredential()
	proof := &dto.Proof{
		Type:               DataIntegrityProof,
		Created:            "2026-01-01T00:00:00", // no time zone
		VerificationMethod: "did:example:issuer#key-1",
		ProofPurpose:       "assertionMethod",
		Cryptosuite:        ECDSARDFC2019,
	}
	attachSignedECDSAProof(t, &m, sp, proof)
	delete(m, "proof")
	if err := (&m).VerifyDetachedProof(issuerResolver(t, pub), proof); err == nil || !strings.Contains(err.Error(), "invalid proof.created") {
		t.Errorf("err = %v, want proof.created refused", err)
	}
}

// The decoder drops null and "", so a proof signed without the member would
// verify with it added.
func TestVerifyProof_RefusesAProofDateThatIsNoDateTimeStamp(t *testing.T) {
	sp, pub := testKeyPair(t)
	resolver := &countingResolver{inner: issuerResolver(t, pub)}
	for _, name := range []string{"created", "expires", "Expires"} {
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
				if err == nil || !strings.Contains(err.Error(), "invalid proof."+strings.ToLower(name)) {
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
