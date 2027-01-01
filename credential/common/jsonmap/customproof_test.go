package jsonmap

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

// Another implementation may sign a member the typed fields of dto.Proof cannot
// hold. Data Integrity 1.0 §4.4 covers it by the signature, so without it no
// verifier can check the proof.
func TestAddCustomProof_KeepsEveryMember(t *testing.T) {
	for name, value := range map[string]interface{}{
		"challenge": "", "nonce": "", "domain": []interface{}{}, "previousProof": nil, "x": "",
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

// VC-DI-ECDSA §3.2.5: a created that is no date-time is an error when the proof
// configuration is built. A date VerifyProof refuses, or one without the time zone
// that VC-DI §2.1 asks for, gives no digest to sign, and a proof signed over a
// digest that was given verifies.
func TestProofHashData_RefusesADateNobodyMayWrite(t *testing.T) {
	sp, pub := testKeyPair(t)
	const invalid, unsupported = "invalid proof.%s", "unsupported proof.%s"
	for _, tc := range []struct {
		value            interface{}
		created, expires string // the refusal, "" when the date is signed
	}{
		{"2999-01-01T00:00:00Z", "", ""},
		{"2999-01-01T00:00:00+07:00", "", ""},
		{"2999-01-01T00:00:00", invalid, invalid}, // no time zone
		{"2999-01-01", invalid, invalid},
		{"yesterday", invalid, invalid},
		{"", invalid, invalid},
		{nil, invalid, invalid},
		{42, invalid, invalid},
		{"10000-01-01T00:00:00Z", unsupported, unsupported},
	} {
		for name, refused := range map[string]string{"created": tc.created, "expires": tc.expires} {
			m := testCredential()
			m.ensureDataIntegrityContext()
			docHash, err := m.DocumentDigest()
			if err != nil {
				t.Fatal(err)
			}
			proof := &dto.Proof{
				Type:               DataIntegrityProof,
				Cryptosuite:        ECDSARDFC2019,
				VerificationMethod: "did:example:issuer#key-1",
				ProofPurpose:       "assertionMethod",
				Extra:              map[string]interface{}{name: tc.value},
			}
			hashData, err := m.ProofHashData(docHash, proof)
			if refused != "" {
				if want := fmt.Sprintf(refused, name); err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("%s %#v: err = %v, want %q", name, tc.value, err, want)
				}
				if year := strings.HasPrefix(refused, "unsupported"); errors.Is(err, vcdm.ErrUnsupportedYear) != year {
					t.Errorf("%s %#v: err = %v, wraps ErrUnsupportedYear: want %v", name, tc.value, err, year)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s %#v: %v", name, tc.value, err)
				continue
			}
			digest := sha256.Sum256(hashData)
			sig, err := sp.Sign(digest[:])
			if err != nil {
				t.Fatal(err)
			}
			proof.ProofValue = verificationmethod.EncodeMultibaseKey(sig)
			if err := m.AddCustomProof(proof); err != nil {
				t.Fatal(err)
			}
			if ok, err := m.VerifyProof(issuerResolver(t, pub), ""); err != nil || !ok {
				t.Errorf("%s %#v: signed, but verify = %v, %v", name, tc.value, ok, err)
			}
		}
	}

	// The typed fields are read as the members of Extra are.
	m := testCredential()
	for name, proof := range map[string]*dto.Proof{
		"created": {Type: DataIntegrityProof, Cryptosuite: ECDSARDFC2019, Created: "yesterday"},
		"expires": {Type: DataIntegrityProof, Cryptosuite: ECDSARDFC2019, Expires: "tomorrow"},
	} {
		if _, err := m.ProofHashData(make([]byte, sha256.Size), proof); err == nil || !strings.Contains(err.Error(), "invalid proof."+name) {
			t.Errorf("typed %s: err = %v, want it refused", name, err)
		}
	}
}

// A proof whose dates VerifyProof refuses is not attached. One whose created has
// no time zone is: VC-DI §2.1 lets a processor read it, and VerifyProof does.
func TestAddCustomProof_RefusesTheDatesVerifyRefuses(t *testing.T) {
	for _, tc := range []struct {
		proof dto.Proof
		want  string // "" when it is attached
	}{
		{dto.Proof{Created: "yesterday"}, "invalid proof.created"},
		{dto.Proof{Created: "2026-01-01"}, "invalid proof.created"},
		{dto.Proof{Extra: map[string]interface{}{"created": nil}}, "invalid proof.created"},
		{dto.Proof{Extra: map[string]interface{}{"created": ""}}, "invalid proof.created"},
		{dto.Proof{Created: "10000-01-01T00:00:00Z"}, "unsupported proof.created"},
		{dto.Proof{Expires: "2999-01-01T00:00:00"}, "invalid proof.expires"},
		{dto.Proof{}, ""},
		{dto.Proof{Created: "2026-01-01T00:00:00Z", Expires: "2999-01-01T00:00:00Z"}, ""},
		{dto.Proof{Created: "2026-01-01T00:00:00"}, ""},
		{dto.Proof{Type: "JwtProof2020", Created: "yesterday"}, ""},
	} {
		m := testCredential()
		if tc.proof.Type == "" {
			tc.proof.Type = DataIntegrityProof
		}
		err := m.AddCustomProof(&tc.proof)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%+v: err = %v, want %q", tc.proof, err, tc.want)
		}
		if attached := m["proof"] != nil; attached != (tc.want == "") {
			t.Errorf("%+v: attached: %v", tc.proof, attached)
		}
	}
}

// The signature member an older proof carries is left out of what is signed, for
// a type given in Extra too.
func TestProofHashData_ReadsATypeInExtra(t *testing.T) {
	m := testCredential()
	m["@context"] = []interface{}{"https://www.w3.org/2018/credentials/v1", "https://w3id.org/security/suites/jws-2020/v1"}
	docHash := make([]byte, sha256.Size)
	typed := dto.Proof{Type: JsonWebSignature2020, JWS: "e30..AA", VerificationMethod: "did:example:issuer#key-1"}
	want, err := m.ProofHashData(docHash, &typed)
	if err != nil {
		t.Fatal(err)
	}
	inExtra := typed
	inExtra.Type, inExtra.Extra = "", map[string]interface{}{"type": JsonWebSignature2020}
	if got, err := m.ProofHashData(docHash, &inExtra); err != nil || !bytes.Equal(got, want) {
		t.Errorf("hash data %x, %v, want %x as with the typed field", got, err, want)
	}
}

// JSON-LD drops a null in a list, so a signature would not cover the list as the
// caller wrote it, and "" in its place is a value the caller did not write.
func TestProofHashData_RefusesANullInAList(t *testing.T) {
	m := testCredential()
	m["@context"] = []interface{}{"https://www.w3.org/ns/credentials/v2"}
	for name, value := range map[string]string{"domain": "d.example", "previousProof": "urn:example:first"} {
		for _, list := range [][]interface{}{{value}, {value, "urn:example:second"}, {value, nil}, {nil}} {
			_, err := m.ProofHashData(make([]byte, sha256.Size), &dto.Proof{Type: DataIntegrityProof, Cryptosuite: ECDSARDFC2019,
				VerificationMethod: "did:example:issuer#key-1", Extra: map[string]interface{}{name: list}})
			if refused := err != nil && strings.Contains(err.Error(), "proof."+name); refused != slices.Contains(list, nil) || !refused && err != nil {
				t.Errorf("%s %v: err = %v", name, list, err)
			}
		}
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
		// Data Integrity 1.0 §2.1: type is a string.
		"attach, a type in a list": {func(m *JSONMap) error {
			return m.AddCustomProof(&dto.Proof{Cryptosuite: ECDSARDFC2019, ProofValue: "z1",
				Extra: map[string]interface{}{"type": []interface{}{DataIntegrityProof}}})
		}, "type must be a string"},
		"check, a type in a list": {func(m *JSONMap) error {
			return m.VerifyDetachedProof(resolver, &dto.Proof{Cryptosuite: ECDSARDFC2019, ProofValue: "z1",
				Extra: map[string]interface{}{"type": []interface{}{DataIntegrityProof}}})
		}, "type must be a string"},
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
