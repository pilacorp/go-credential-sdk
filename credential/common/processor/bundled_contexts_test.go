package processor

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// bundledDigests holds the SHA-256 of each bundled context as published. Those
// above the blank line are printed in the specification named; the others were
// computed from the file its publisher served on 2026-12-24.
var bundledDigests = map[string]string{
	// VC Data Model 2.0 §B.1.
	"https://www.w3.org/ns/credentials/v2": "59955ced6697d61e03f2b2556febe5308ab16842846f5b586d7f1f7adec92734",
	// VC Data Integrity 1.0 §2.4 prints these three.
	"https://w3id.org/security/data-integrity/v2": "67f21e6e33a6c14e5ccfd2fc7865f7474fb71a04af7e94136cb399dfac8ae8f4",
	"https://w3id.org/security/multikey/v1":       "ba2c182de2d92f7e47184bcca8fcf0beaee6d3986c527bf664c195bbc7c58597",
	"https://w3id.org/security/jwk/v1":            "0f14b62f6071aafe00df265770ea0c7508e118247d79b7d861a406d2aa00bece",
	// Controlled Identifiers 1.0 §4.2.
	"https://www.w3.org/ns/cid/v1": "ea216ecc1cb02cd39b693dba2250141e270ba0bf95890be107dd9a9e8e43de85",
	// Bitstring Status List 1.0 §5.2.
	"https://www.w3.org/ns/credentials/status/v1": "fda5add353231e6a6884a46b12e6c75464281900cb348284d9c360f62381d9f7",
	// VC Data Model 1.1 §B.1.
	"https://www.w3.org/2018/credentials/v1": "ab4ddd9a531758807a79a5b450510d61ae8d147eab966cc9a200c07095b0cdcc",
	// VC Data Model 2.0 §5.3, Example 26, as a digestMultibase.
	"https://www.w3.org/ns/credentials/examples/v2": "57393fbc69d6efb9b9b5dc9cb6b9880b0944360abfe2eaf459c9e58cf2279d7c",

	"https://www.w3.org/2018/credentials/v1.jsonld":        "ab4ddd9a531758807a79a5b450510d61ae8d147eab966cc9a200c07095b0cdcc",
	"https://www.w3.org/ns/credentials/undefined-terms/v2": "82dab514ba44eb18f5d1b0f638c5e140c6a556fbfb5089601bdc0fa5eb8b2581",
	"https://w3id.org/security/v1":                         "abaf97e107d1925503c433dcaf3ffd2831697cacc1ed2a293e1bc8030d5bcb47",
	"https://w3id.org/security/v2":                         "611bd81151d5efe53ec9aed78f5a813e577287bc9451ee26d6879b1b8b46bc3b",
	"https://w3id.org/security/suites/secp256k1-2019/v1":   "8452efdde151151539b78d240f55cee7d9cc985bf078123ce310aa7ae04763b4",
	"https://w3id.org/security/suites/jws-2020/v1":         "d648e05ddc6577827ca2bfd5e931f53e9ebc6e52a57a8da81df4ec8c46ffcd1e",
}

// A verifier compares relatedResource digests with these bytes, so they must be
// the published ones and not the same JSON written another way.
func TestBundledContexts_HoldThePublishedBytes(t *testing.T) {
	if len(wellKnownContexts) != len(bundledDigests) {
		t.Errorf("%d contexts bundled, %d digests listed", len(wellKnownContexts), len(bundledDigests))
	}
	for url, want := range bundledDigests {
		sum := sha256.Sum256(wellKnownContexts[url])
		if got := hex.EncodeToString(sum[:]); got != want {
			t.Errorf("%s: SHA-256 %s, want %s", url, got, want)
		}
	}
}

// The four contexts Data Integrity §2.4, Controlled Identifiers §4.2 and
// Bitstring Status List §5.2 require an implementation to hold.
func TestBundledContexts_RequiredByTheStandards(t *testing.T) {
	for _, url := range []string{
		"https://w3id.org/security/multikey/v1", "https://w3id.org/security/jwk/v1",
		"https://www.w3.org/ns/cid/v1", "https://www.w3.org/ns/credentials/status/v1",
	} {
		if err := ValidateContext([]interface{}{"https://www.w3.org/ns/credentials/v2", url}, nil); err != nil {
			t.Errorf("%s does not pass the gate: %v", url, err)
		}
		doc := map[string]interface{}{"@context": url, "@id": "urn:x", "@type": "urn:t"}
		if _, err := ExpandJSONLD(doc); err != nil {
			t.Errorf("%s does not load: %v", url, err)
		}
		// jsonmap adds a suite context unless one of its lists says a bundled
		// context defines the suite; one of these four that did would need an
		// entry there.
		for _, suite := range []string{"EcdsaSecp256k1Signature2019", "JsonWebSignature2020"} {
			if strings.Contains(string(wellKnownContexts[url]), `"`+suite+`"`) {
				t.Errorf("%s defines %s", url, suite)
			}
		}
	}
}
