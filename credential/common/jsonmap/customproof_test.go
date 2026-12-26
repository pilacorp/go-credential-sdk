package jsonmap

import (
	"bytes"
	"crypto/sha256"
	"reflect"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

// Another implementation may sign a member the typed fields of dto.Proof cannot
// hold. Data Integrity 1.0 §4.4 covers it by the signature, so without it no
// verifier can check the proof.
func TestAddCustomProof_KeepsEveryMember(t *testing.T) {
	for name, value := range map[string]interface{}{
		"challenge": "", "nonce": "", "domain": []interface{}{}, "previousProof": nil, "created": nil, "x": "",
	} {
		m := testCredential()
		p := &dto.Proof{Type: DataIntegrityProof, Cryptosuite: ECDSARDFC2019, ProofValue: "z1", Extra: map[string]interface{}{name: value}}
		if err := m.AddCustomProof(p); err != nil {
			t.Fatal(err)
		}
		if got, ok := proofObject(t, m)[name]; !ok || !reflect.DeepEqual(got, value) {
			t.Errorf("%s: attached %#v (present: %v), want %#v", name, got, ok, value)
		}
	}
}

// The configuration in N-Quads, written by hand from the security vocabulary.
func TestProofHashData_CoversAnEmptyMember(t *testing.T) {
	const config = `_:c14n0 <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://w3id.org/security#DataIntegrityProof> .
_:c14n0 <https://w3id.org/security#challenge> "" .
_:c14n0 <https://w3id.org/security#cryptosuite> "ecdsa-rdfc-2019"^^<https://w3id.org/security#cryptosuiteString> .
`
	m := testCredential()
	m["@context"] = []interface{}{"https://www.w3.org/ns/credentials/v2"}
	docHash := make([]byte, sha256.Size)
	got, err := m.ProofHashData(docHash, &dto.Proof{Type: DataIntegrityProof, Cryptosuite: ECDSARDFC2019, Extra: map[string]interface{}{"challenge": ""}})
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte(config))
	if !bytes.Equal(got, append(want[:], docHash...)) {
		t.Errorf("hash data %x, want %x and the document digest", got, want)
	}
}

func TestCustomProofThatCannotBeUsedIsRefused(t *testing.T) {
	resolver := verificationmethod.NewStaticResolver()
	for name, tt := range map[string]struct {
		call func(m *JSONMap) error
		want string
	}{
		"attach, a signature only": {func(m *JSONMap) error { return m.AddCustomProof(&dto.Proof{Signature: []byte{1}}) }, "no type"},
		"attach, an empty type": {func(m *JSONMap) error {
			return m.AddCustomProof(&dto.Proof{Extra: map[string]interface{}{"type": ""}})
		}, "no type"},
		"digest, no proof": {func(m *JSONMap) error {
			_, err := m.ProofHashData(make([]byte, sha256.Size), nil)
			return err
		}, "proof is nil"},
		// Data Integrity 1.0 §2.1: created, when present, is a dateTimeStamp.
		"check, an empty created in Extra": {func(m *JSONMap) error {
			return m.VerifyDetachedProof(resolver, &dto.Proof{Type: DataIntegrityProof, Cryptosuite: ECDSARDFC2019, ProofValue: "z1",
				VerificationMethod: "did:example:o#key-1", ProofPurpose: "assertionMethod", Extra: map[string]interface{}{"created": ""}})
		}, "created"},
		"sign, a nil RSA signer": {func(m *JSONMap) error {
			return m.AddJWSProof((*signer.RSAProvider)(nil), "did:example:o#key-1", "assertionMethod")
		}, "algorithm"},
	} {
		m := testCredential()
		if err := tt.call(&m); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
		if m["proof"] != nil {
			t.Errorf("%s: a proof was attached", name)
		}
	}
}

// A proof cannot be added to a document that is not there.
func TestAddProofToANilDocumentIsAnError(t *testing.T) {
	sp, _ := p256Signer(t)
	const vm, purpose = "did:example:o#key-1", "assertionMethod"
	for name, add := range map[string]func(m *JSONMap) error{
		"AddCustomProof":         func(m *JSONMap) error { return m.AddCustomProof(&dto.Proof{Type: DataIntegrityProof}) },
		"AddECDSAProof":          func(m *JSONMap) error { return m.AddECDSAProof(sp, vm, purpose) },
		"AddECDSASDBaseProof":    func(m *JSONMap) error { return m.AddECDSASDBaseProof(sp, vm, purpose, nil) },
		"AddJWSProof":            func(m *JSONMap) error { return m.AddJWSProof(sp, vm, purpose) },
		"AddEcdsaSecp256k1Proof": func(m *JSONMap) error { return m.AddEcdsaSecp256k1Proof(sp, vm, purpose) },
	} {
		var m JSONMap
		if err := add(&m); err == nil || !strings.Contains(err.Error(), "JSONMap is nil") {
			t.Errorf("%s: %v, want an error that names the document", name, err)
		}
	}
}
