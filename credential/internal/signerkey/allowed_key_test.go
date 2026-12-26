package signerkey

import (
	"errors"
	"strings"
	"testing"
	"time"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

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

// RequireAllowedKey is what separates "this signature is valid" from "this key
// was allowed to make it": every verifier ends on it. A key listed only under
// authentication must not issue a credential, and a revoked key must stop
// working on the terms its revocation reason sets.
func TestRequireAllowedKey(t *testing.T) {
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

			err := RequireAllowedKey(doc, &vm, tc.proofPurpose)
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
