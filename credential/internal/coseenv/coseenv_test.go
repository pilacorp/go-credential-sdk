package coseenv

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"runtime"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/fxamacker/cbor/v2"

	"github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/signerkey"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
)

type signFunc func(digest []byte) ([]byte, error)

func (f signFunc) Sign(digest []byte) ([]byte, error) { return f(digest) }

var testProfile = Profile{Kind: "credential", MediaType: "vc+cose", ContentType: "application/vc", Purpose: signerkey.AssertionMethod}

// rs signs digest with k as 64-byte r||s, with s forced high when high is
// set, the form a signer that does not normalize may return.
func rs(t *testing.T, k *ecdsa.PrivateKey, digest []byte, high bool) []byte {
	t.Helper()
	r, s, err := ecdsa.Sign(rand.Reader, k, digest)
	if err != nil {
		t.Fatal(err)
	}
	n := k.Curve.Params().N
	if high == (s.Cmp(new(big.Int).Rsh(n, 1)) <= 0) {
		s = new(big.Int).Sub(n, s)
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out
}

// Seal accepts a signature by the rules every JOSE signing path applies
// (signerkey.Accept): a trailing recovery id is trimmed, s is folded low, and
// a signature that does not verify against the bound key, a signature of
// another size, or a key that is not bound is refused before the message is
// handed out.
func TestSealAcceptsAsTheJOSEPaths(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	secp, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	p256Key := jwt.SigningKey{ID: "did:example:x#key-1", Alg: "ES256", PublicKey: &p256.PublicKey}
	secpKey := jwt.SigningKey{ID: "did:example:x#key-1", Alg: "ES256K", PublicKey: &secp.PublicKey}
	payload := []byte(`{"issuer":"did:example:x"}`)

	cases := []struct {
		name    string
		key     jwt.SigningKey
		sign    signFunc
		wantErr string
	}{
		{"right key, high-S", p256Key, func(d []byte) ([]byte, error) { return rs(t, p256, d, true), nil }, ""},
		{"secp256k1 r||s||v", secpKey, func(d []byte) ([]byte, error) { return crypto.Sign(d, secp) }, ""},
		{"another key", p256Key, func(d []byte) ([]byte, error) { return rs(t, other, d, false), nil }, "does not verify against verification method"},
		{"72 bytes (DER)", p256Key, func([]byte) ([]byte, error) { return make([]byte, 72), nil }, "got 72 bytes: the signer returned another format, not a COSE signature"},
		{"no key bound", jwt.SigningKey{ID: "did:example:x#key-1", Alg: "ES256"}, func(d []byte) ([]byte, error) { return rs(t, p256, d, false), nil }, "no verification method is bound"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var returned []byte
			sign := func(d []byte) ([]byte, error) {
				sig, err := tc.sign(d)
				returned = sig
				return sig, err
			}
			msg, err := testProfile.Seal(payload, tc.key, signFunc(sign))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			var tagged struct {
				_           struct{} `cbor:",toarray"`
				Protected   []byte
				Unprotected cbor.RawMessage
				Payload     []byte
				Signature   []byte
			}
			var tag cbor.RawTag
			if err := cbor.Unmarshal(msg.Bytes(), &tag); err != nil || tag.Number != 18 {
				t.Fatalf("Seal returned no COSE_Sign1: %v", err)
			}
			if err := cbor.Unmarshal(tag.Content, &tagged); err != nil {
				t.Fatal(err)
			}
			sig := tagged.Signature
			n := tc.key.PublicKey.Curve.Params().N
			if len(sig) != 64 || !bytes.Equal(sig[:32], returned[:32]) ||
				new(big.Int).SetBytes(sig[32:]).Cmp(new(big.Int).Rsh(n, 1)) > 0 {
				t.Fatalf("signature carried = %x, want r||s of the signer's r with s folded low", sig)
			}
		})
	}
}

// signRaw builds a vc+cose COSE_Sign1 under the protected header prot with
// the unprotected map {4: unprotKid} when unprotKid is set, signed by k.
func signRaw(t *testing.T, k *ecdsa.PrivateKey, prot map[int]interface{}, unprotKid string, payload []byte) []byte {
	t.Helper()
	protBytes, err := cbor.Marshal(prot)
	if err != nil {
		t.Fatal(err)
	}
	tbs, err := cbor.Marshal([]interface{}{"Signature1", protBytes, []byte{}, payload})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(tbs)
	unprot := map[int]interface{}{}
	if unprotKid != "" {
		unprot[4] = []byte(unprotKid)
	}
	msg, err := cbor.Marshal(cbor.Tag{Number: 18, Content: []interface{}{protBytes, unprot, payload, rs(t, k, digest[:], false)}})
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// RFC 9052 §3.1 allows kid in either bucket; VC-JOSE-COSE §4.1.1 asks only
// for it in "the COSE Header". A message whose kid is unprotected verifies:
// the kid is a hint, and the key it names is still taken from the issuer's
// document under assertionMethod. When both buckets carry a kid, the
// protected one is used.
func TestVerify_KidInEitherBucket(t *testing.T) {
	const did = "did:example:issuer"
	right, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	wrong, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	vm1, err := verificationmethod.NewP256VM(did, "key-1", &right.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	vm2, err := verificationmethod.NewP256VM(did, "key-2", &wrong.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	resolver := verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(did, vm1, vm2))
	payload := []byte(`{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],"issuer":"did:example:issuer"}`)
	prot := func(kid string) map[int]interface{} {
		h := map[int]interface{}{1: -7, 16: "application/vc+cose"}
		if kid != "" {
			h[4] = []byte(kid)
		}
		return h
	}
	cases := []struct {
		name               string
		protKid, unprotKid string
		wantErr            string
	}{
		{"protected kid", did + "#key-1", "", ""},
		{"unprotected kid", "", did + "#key-1", ""},
		{"both, protected right", did + "#key-1", did + "#key-2", ""},
		{"both, protected wrong", did + "#key-2", did + "#key-1", "signature verification failed"},
		{"no kid", "", "", "no kid in either header bucket"},
	}
	for _, tc := range cases {
		msg := signRaw(t, right, prot(tc.protKid), tc.unprotKid, payload)
		m, err := testProfile.Open(msg)
		if err != nil {
			t.Fatalf("%s: Open: %v", tc.name, err)
		}
		err = m.Verify(resolver, nil)
		if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: Verify err = %v, want %q", tc.name, err, tc.wantErr)
		}
	}
}

// Open reads typ by cose.TypIs: the full media type in any case, parameters
// ignored. A bare "vc+cose", which a JWS typ may be, is no COSE media type,
// and a message without typ is refused although RFC 9596 §2 makes typ
// OPTIONAL: the SDK requires it on purpose.
func TestOpen_TypRule(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	payload := []byte(`{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],"issuer":"did:example:issuer"}`)
	for _, tc := range []struct {
		name string
		typ  interface{} // nil: no typ
		ok   bool
	}{
		{"exact", "application/vc+cose", true},
		{"upper case", "APPLICATION/VC+COSE", true},
		{"parameter", "application/vc+cose; charset=utf-8", true},
		{"parameter without space", "application/vc+cose;x=y", true},
		{"bare subtype", "vc+cose", false},
		{"vp+cose", "application/vp+cose", false},
		{"leading space", " application/vc+cose", false},
		{"trailing space", "application/vc+cose ", false},
		{"space before a parameter", "application/vc+cose ;x=y", true},
		{"suffix", "application/vc+cose+x", false},
		{"no typ", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prot := map[int]interface{}{1: -7, 4: []byte("did:example:issuer#key-1")}
			if tc.typ != nil {
				prot[16] = tc.typ
			}
			_, err := testProfile.Open(signRaw(t, k, prot, "", payload))
			if tc.ok && err != nil {
				t.Fatalf("Open: %v", err)
			}
			if !tc.ok && (err == nil || !strings.Contains(err.Error(), "invalid COSE typ")) {
				t.Fatalf("err = %v, want the typ refusal", err)
			}
		})
	}
	// A CoAP Content-Format number names no vc+cose media type.
	t.Run("uint typ", func(t *testing.T) {
		prot := map[int]interface{}{1: -7, 4: []byte("did:example:issuer#key-1"), 16: 30}
		if _, err := testProfile.Open(signRaw(t, k, prot, "", payload)); err == nil || !strings.Contains(err.Error(), "invalid COSE typ") {
			t.Fatalf("err = %v, want the uint typ refusal", err)
		}
	})
}

// Open refuses input its parser refuses before copying it: a message whose
// protected header is over the bound costs no copy of its payload.
func TestOpen_RefusedInputIsNotCopied(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	payload := bytes.Repeat([]byte(" "), 8<<20)
	payload[0], payload[len(payload)-1] = '{', '}'
	prot := map[int]interface{}{1: -7, 16: "application/vc+cose", 100: strings.Repeat("a", jws.MaxHeaderBytes)}
	msg := signRaw(t, k, prot, "", payload)

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := testProfile.Open(msg)
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "over the") {
		t.Fatalf("err = %v, want the header bound refusal", err)
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > uint64(len(msg))/2 {
		t.Fatalf("Open allocated %d bytes refusing a %d-byte message", n, len(msg))
	}
}
