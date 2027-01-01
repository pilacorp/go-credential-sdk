package ecdsasd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	commoncrypto "github.com/pilacorp/go-credential-sdk/credential/common/crypto"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

const testProofContext = "https://w3id.org/security/data-integrity/v2"

// testProofConfig returns a complete proof configuration: the proof options
// plus the securing document's @context, as CreateBaseProof expects it.
func testProofConfig(context interface{}) map[string]interface{} {
	return map[string]interface{}{
		"@context":           context,
		"type":               "DataIntegrityProof",
		"cryptosuite":        Cryptosuite,
		"created":            "2024-01-01T00:00:00Z",
		"verificationMethod": "did:example:issuer#key-1",
		"proofPurpose":       "assertionMethod",
	}
}

// TestHashProofConfig_RejectsConfigThatCanonicalizesToNothing is a regression
// test. hashProofConfig used to canonicalize through the string-coercing
// CanonicalizeDocument, which returns an empty N-Quads set with no error when
// the @context does not define the proof terms. It then hashed sha256(""),
// leaving proofPurpose, verificationMethod, created and cryptosuite entirely
// unbound from the signature: an attacker could rewrite them and the proof
// still verified. Canonicalize fails instead.
func TestHashProofConfig_RejectsConfigThatCanonicalizesToNothing(t *testing.T) {
	emptyHash := sha256.Sum256(nil)

	for _, tc := range []struct {
		name    string
		context interface{}
	}{
		{"no context", nil},
		{"context defining unrelated terms", map[string]interface{}{"name": "https://schema.org/name"}},
		{"context defining nothing", map[string]interface{}{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testProofConfig(tc.context)
			if tc.context == nil {
				delete(cfg, "@context")
			}

			got, err := hashProofConfig(cfg, processor.JSONLDOptions{})
			if err == nil {
				t.Fatalf("expected an error, got hash %x", got)
			}
			if !strings.Contains(err.Error(), "hash proof config") {
				t.Fatalf("error = %q, want it wrapped by hashProofConfig", err)
			}
			if got != nil {
				t.Fatalf("expected no hash alongside the error, got %x", got)
			}
			if len(got) == len(emptyHash) && [32]byte(got) == emptyHash {
				t.Fatal("hashProofConfig returned sha256(\"\")")
			}
		})
	}
}

// TestHashProofConfig_BindsEveryProofOption: changing any option in the config
// must change the hash, or that option is not covered by the signature.
func TestHashProofConfig_BindsEveryProofOption(t *testing.T) {
	base, err := hashProofConfig(testProofConfig(testProofContext), processor.JSONLDOptions{})
	if err != nil {
		t.Fatalf("hashProofConfig: %v", err)
	}

	for field, tampered := range map[string]string{
		"proofPurpose":       "authentication",
		"verificationMethod": "did:evil:attacker#key-9",
		"created":            "2030-06-06T00:00:00Z",
	} {
		t.Run(field, func(t *testing.T) {
			cfg := testProofConfig(testProofContext)
			cfg[field] = tampered
			got, err := hashProofConfig(cfg, processor.JSONLDOptions{})
			if err != nil {
				t.Fatalf("hashProofConfig: %v", err)
			}
			if string(got) == string(base) {
				t.Fatalf("changing %q did not change the proof hash; it is not bound to the signature", field)
			}
		})
	}
}

// TestHashProofConfig_DoesNotMutateCaller: hashing must leave the caller's
// configuration and its nested @context untouched.
func TestHashProofConfig_DoesNotMutateCaller(t *testing.T) {
	nested := map[string]interface{}{"@vocab": "https://example.org/v#"}
	cfg := testProofConfig([]interface{}{testProofContext, nested})
	before := fmt.Sprint(cfg)

	if _, err := hashProofConfig(cfg, processor.JSONLDOptions{}); err != nil {
		t.Fatalf("hashProofConfig: %v", err)
	}

	if got := fmt.Sprint(cfg); got != before {
		t.Errorf("proof config was mutated\n got: %s\nwant: %s", got, before)
	}
	if _, ok := nested["@vocab"]; !ok || len(nested) != 1 {
		t.Errorf("nested @context object was mutated: %v", nested)
	}
}

// TestEphemeralKey_SignStatementLowS asserts the per-statement ecdsa-sd-2023
// signatures are low-S normalized, matching the issuer-side P256Provider.
func TestEphemeralKey_SignStatementLowS(t *testing.T) {
	eph, err := newEphemeralKey()
	if err != nil {
		t.Fatal(err)
	}
	half := new(big.Int).Rsh(elliptic.P256().Params().N, 1)
	for i := 0; i < 500; i++ {
		stmt := fmt.Sprintf("<urn:s%d> <urn:p> \"o\" .", i)
		sig, err := eph.signStatement(stmt)
		if err != nil {
			t.Fatal(err)
		}
		if len(sig) != 64 {
			t.Fatalf("sig len = %d, want 64", len(sig))
		}
		s := new(big.Int).SetBytes(sig[32:])
		if s.Cmp(half) > 0 {
			t.Fatalf("iteration %d: high-S statement signature: s=%x", i, s)
		}
		digest := sha256.Sum256([]byte(stmt))
		if !commoncrypto.VerifyP256(&eph.priv.PublicKey, digest[:], sig) {
			t.Fatalf("iteration %d: signature does not verify", i)
		}
	}
}

// TestVerifyP256_AcceptsHighS locks in lenient verification for the
// ecdsa-sd-2023 verify path (FIPS 186-5 §6.4.2 accepts any s in [1, n-1]).
func TestVerifyP256_AcceptsHighS(t *testing.T) {
	eph, err := newEphemeralKey()
	if err != nil {
		t.Fatal(err)
	}
	stmt := "<urn:s> <urn:p> \"o\" ."
	sig, err := eph.signStatement(stmt)
	if err != nil {
		t.Fatal(err)
	}
	n := elliptic.P256().Params().N
	s := new(big.Int).SetBytes(sig[32:])
	highS := new(big.Int).Sub(n, s)
	flipped := make([]byte, 64)
	copy(flipped[:32], sig[:32])
	highS.FillBytes(flipped[32:])

	digest := sha256.Sum256([]byte(stmt))
	pub := &eph.priv.PublicKey
	if !commoncrypto.VerifyP256(pub, digest[:], flipped) {
		t.Fatal("VerifyP256 must accept high-S signatures")
	}
	if !commoncrypto.VerifyECDSA(pub, digest[:], flipped) {
		t.Fatal("VerifyECDSA must accept high-S signatures")
	}
}

// highSSigner signs with a real key and hands back the high-S twin of each
// signature as 64-byte r||s, as a Vault or KMS signer that does not normalize may.
type highSSigner struct {
	inner signer.SignerProvider
	n     *big.Int
}

func (h highSSigner) Sign(digest []byte) ([]byte, error) {
	sig, err := h.inner.Sign(digest)
	if err != nil {
		return nil, err
	}
	sig = append([]byte{}, sig[:64]...)
	s := new(big.Int).SetBytes(sig[32:])
	if s.Cmp(new(big.Int).Rsh(h.n, 1)) <= 0 {
		new(big.Int).Sub(h.n, s).FillBytes(sig[32:])
	}
	return sig, nil
}

// #99 item 14: the base signature is written low-S whatever the signer hands
// back, folded with the issuer key's own curve. The verifier also reads base
// proofs signed on secp256k1, so folding one with the P-256 order would break
// it: the proof must still verify against the key.
func TestCreateBaseProof_WritesLowSBaseSignature(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256Signer, err := signer.NewP256Provider(p256)
	if err != nil {
		t.Fatal(err)
	}
	k1, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	k1Signer, err := signer.NewDefaultProvider(hex.EncodeToString(ethcrypto.FromECDSA(k1)))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		inner signer.SignerProvider
		pub   *ecdsa.PublicKey
	}{
		{"P-256", p256Signer, &p256.PublicKey},
		{"secp256k1", k1Signer, &k1.PublicKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := tc.pub.Curve.Params().N
			cred := w3cCred(t)
			for i := 0; i < 5; i++ {
				pv, err := createBaseProof(cred, w3cProofConfig(w3cLoadExpected(t), cred["@context"]), []string{"/issuer"}, highSSigner{inner: tc.inner, n: n}, tc.pub, w3cJSONLD)
				if err != nil {
					t.Fatalf("createBaseProof: %v", err)
				}
				base, err := parseBaseProofValue(pv)
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				if new(big.Int).SetBytes(base.BaseSignature[32:]).Cmp(new(big.Int).Rsh(n, 1)) > 0 {
					t.Fatal("base signature is high-S")
				}
			}
		})
	}
}

// A base or derived proof value attached from outside the SDK carries its base
// signature low-S after lowSProofValue, and keeps every other component.
func TestLowSProofValue_FoldsBaseSignature(t *testing.T) {
	n := elliptic.P256().Params().N
	high := make([]byte, 64)
	high[31] = 1
	new(big.Int).Sub(n, big.NewInt(1)).FillBytes(high[32:])

	base, err := serializeBaseProofValue(&specBaseProof{
		BaseSignature: high, PublicKey: []byte{1}, HMACKey: []byte{2}, Signatures: [][]byte{high}, MandatoryPointers: []string{"/issuer"},
	})
	if err != nil {
		t.Fatal(err)
	}
	derived, err := serializeDisclosureProofValue(&specDerivedProof{
		BaseSignature: high, PublicKey: []byte{1}, Signatures: [][]byte{high}, LabelMap: map[string]string{}, MandatoryIndexes: []int{0},
	})
	if err != nil {
		t.Fatal(err)
	}

	bp, err := parseBaseProofValue(lowSProofValue(base, elliptic.P256()))
	if err != nil {
		t.Fatal(err)
	}
	if s := new(big.Int).SetBytes(bp.BaseSignature[32:]); s.Cmp(big.NewInt(1)) != 0 || bp.MandatoryPointers[0] != "/issuer" {
		t.Fatalf("base: s = %s, pointers %v", s, bp.MandatoryPointers)
	}
	if s := new(big.Int).SetBytes(bp.Signatures[0][32:]); s.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("base: statement signature s = %s, want 1", s)
	}
	// Without the issuer's curve the base signature is kept as given; the
	// statement signatures, always P-256, are still folded.
	kept, err := parseBaseProofValue(lowSProofValue(base, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(kept.BaseSignature, high) || new(big.Int).SetBytes(kept.Signatures[0][32:]).Cmp(big.NewInt(1)) != 0 {
		t.Fatal("nil curve: base signature changed or statement signature not folded")
	}
	dp, err := parseDisclosureProofValue(lowSProofValue(derived, elliptic.P256()))
	if err != nil {
		t.Fatal(err)
	}
	if s := new(big.Int).SetBytes(dp.BaseSignature[32:]); s.Cmp(big.NewInt(1)) != 0 || len(dp.MandatoryIndexes) != 1 {
		t.Fatalf("derived: s = %s, indexes %v", s, dp.MandatoryIndexes)
	}
	if s := new(big.Int).SetBytes(dp.Signatures[0][32:]); s.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("derived: statement signature s = %s, want 1", s)
	}
	if got := lowSProofValue("not a proof value", elliptic.P256()); got != "not a proof value" {
		t.Fatalf("an unreadable value changed: %q", got)
	}
}

// The issuer key is read for its curve before the signature is folded, so a
// key without a curve or point is refused, not dereferenced.
// Verifying against a key without curve or point says the key is broken, not
// that the signature is wrong.
func TestVerify_IssuerKeyWithoutCurveOrPoint(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := signer.NewP256Provider(p256)
	if err != nil {
		t.Fatal(err)
	}
	cred := w3cCred(t)
	cfg := w3cProofConfig(w3cLoadExpected(t), cred["@context"])
	base, err := CreateBaseProofWithOptions(cred, cfg, []string{"/issuer"}, prov, nil, w3cJSONLD)
	if err != nil {
		t.Fatal(err)
	}
	// A nil key is a missing argument, not a key that is not a point.
	if err := VerifyBaseProof(cred, cfg, base, nil, w3cJSONLD); err == nil || errors.Is(err, verificationmethod.ErrKeyNotPoint) {
		t.Errorf("nil: VerifyBaseProof err = %v, want a nil-key error", err)
	}
	if err := VerifyProof(cred, cfg, base, nil, w3cJSONLD); err == nil || errors.Is(err, verificationmethod.ErrKeyNotPoint) {
		t.Errorf("nil: VerifyProof err = %v, want a nil-key error", err)
	}
	for name, key := range map[string]*ecdsa.PublicKey{
		"zero value": {},
		"no Y":       {Curve: elliptic.P256(), X: p256.X},
	} {
		if err := VerifyBaseProof(cred, cfg, base, key, w3cJSONLD); !errors.Is(err, verificationmethod.ErrKeyNotPoint) {
			t.Errorf("%s: VerifyBaseProof err = %v, want ErrKeyNotPoint", name, err)
		}
		if err := VerifyProof(cred, cfg, base, key, w3cJSONLD); !errors.Is(err, verificationmethod.ErrKeyNotPoint) {
			t.Errorf("%s: VerifyProof err = %v, want ErrKeyNotPoint", name, err)
		}
	}
}

// VC-DI-ECDSA §3.6.4: a created that is no date-time is an error when the proof
// configuration is built, so before the issuer's key is used. VC-DI §2.1: it
// states its time zone, and may be left out.
func TestCreateBaseProof_RefusesAProofDateThatIsNoDateTime(t *testing.T) {
	doc := map[string]interface{}{
		"@context": "https://www.w3.org/ns/credentials/v2",
		"type":     "VerifiableCredential",
		"issuer":   "https://example.org/issuer",
	}
	config := func(name string, value interface{}) map[string]interface{} {
		cfg := w3cProofConfig(w3cLoadExpected(t), doc["@context"])
		cfg[name] = value
		return cfg
	}
	for _, tc := range []struct {
		name  string
		value interface{}
		want  string
	}{
		{"created", "yesterday", "invalid proof.created"},
		{"created", "2026-01-01", "invalid proof.created"},
		{"created", "2026-01-01T00:00:00", "invalid proof.created"},
		{"created", "", "invalid proof.created"},
		{"created", nil, "invalid proof.created"},
		{"created", "10000-01-01T00:00:00Z", "unsupported proof.created"},
		{"expires", "tomorrow", "invalid proof.expires"},
		{"expires", "2999-01-01T00:00:00", "invalid proof.expires"},
	} {
		_, err := CreateBaseProof(doc, config(tc.name, tc.value), nil, unreachableSigner{})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s %#v: err = %v, want %q before the key is used", tc.name, tc.value, err, tc.want)
		}
		if year := strings.HasPrefix(tc.want, "unsupported"); errors.Is(err, vcdm.ErrUnsupportedYear) != year {
			t.Errorf("%s %#v: err = %v, wraps ErrUnsupportedYear: want %v", tc.name, tc.value, err, year)
		}
	}

	issuerSigner, issuerPub := w3cIssuer(t)
	noDate := config("created", "")
	delete(noDate, "created")
	for name, cfg := range map[string]map[string]interface{}{
		"created":    config("created", "2026-01-01T00:00:00+07:00"),
		"no created": noDate,
	} {
		value, err := CreateBaseProof(doc, cfg, nil, issuerSigner)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err := VerifyBaseProof(doc, cfg, value, issuerPub); err != nil {
			t.Errorf("%s: verify: %v", name, err)
		}
	}
}

func TestCreateBaseProof_IssuerKeyWithoutCurveOrPoint(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := signer.NewP256Provider(p256)
	if err != nil {
		t.Fatal(err)
	}
	cred := w3cCred(t)
	for name, key := range map[string]*ecdsa.PublicKey{
		"zero value": {},
		"no Y":       {Curve: elliptic.P256(), X: p256.X},
	} {
		if _, err := CreateBaseProofWithOptions(cred, w3cProofConfig(w3cLoadExpected(t), cred["@context"]), []string{"/issuer"}, prov, key, w3cJSONLD); !errors.Is(err, verificationmethod.ErrKeyNotPoint) {
			t.Errorf("%s: err = %v, want ErrKeyNotPoint", name, err)
		}
	}
}
