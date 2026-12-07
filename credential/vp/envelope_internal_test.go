package vp

import (
	"strings"
	"testing"
)

// A vp+jwt holds its envelopes to the same VCDM 2.0 §4.13 MUSTs as a JSON
// presentation, through vcdm.OpenEnvelope.
func TestRequireEnvelopedCredentials_AppliesTheEnvelopeMUSTs(t *testing.T) {
	// Header {"alg":"ES256","typ":"vc+jwt"}: OpenEnvelope also matches typ.
	const token = "eyJhbGciOiJFUzI1NiIsInR5cCI6InZjK2p3dCJ9.e30.c2ln"
	for _, tc := range []struct {
		name  string
		entry map[string]interface{}
		wants string
	}{
		{name: "well formed", entry: map[string]interface{}{
			"@context": "https://www.w3.org/ns/credentials/v2", "type": "EnvelopedVerifiableCredential",
			"id": "data:application/vc+jwt," + token}},
		{name: "no @context", entry: map[string]interface{}{
			"type": "EnvelopedVerifiableCredential", "id": "data:application/vc+jwt," + token}, wants: "@context"},
		{name: "id not a data: URL", entry: map[string]interface{}{
			"@context": "https://www.w3.org/ns/credentials/v2", "type": "EnvelopedVerifiableCredential",
			"id": "https://example.com/credential"}, wants: "data: URL"},
		// Spec E4's accepted forms, on the vp+jwt route as on the JSON one.
		{name: "prefix in another case", entry: map[string]interface{}{
			"@context": "https://www.w3.org/ns/credentials/v2", "type": "EnvelopedVerifiableCredential",
			"id": "DATA:Application/VC+JWT," + token}},
		{name: "v2 after another context", entry: map[string]interface{}{
			"@context": []interface{}{"https://example.org/ctx", "https://www.w3.org/ns/credentials/v2"},
			"type":     "EnvelopedVerifiableCredential", "id": "data:application/vc+jwt," + token}},
		{name: "empty token", entry: map[string]interface{}{
			"@context": "https://www.w3.org/ns/credentials/v2", "type": "EnvelopedVerifiableCredential",
			"id": "data:application/vc+jwt,"}, wants: "data: URL"},
		// Spec E4's other two rows, on the vp+jwt route.
		{name: "v1 @context", entry: map[string]interface{}{
			"@context": "https://www.w3.org/2018/credentials/v1", "type": "EnvelopedVerifiableCredential",
			"id": "data:application/vc+jwt," + token}, wants: "@context"},
		{name: "media type jwt", entry: map[string]interface{}{
			"@context": "https://www.w3.org/ns/credentials/v2", "type": "EnvelopedVerifiableCredential",
			"id": "data:application/jwt," + token}, wants: "data: URL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := requireEnvelopedCredentials(PresentationData{"verifiableCredential": []interface{}{tc.entry}}, TypeVPJWT)
			if tc.wants == "" {
				if err != nil {
					t.Fatalf("a well-formed envelope was refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wants) {
				t.Fatalf("err = %v, want one mentioning %q", err, tc.wants)
			}
		})
	}
}
