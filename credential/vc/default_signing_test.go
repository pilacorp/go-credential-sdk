package vc_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/mr-tron/base58"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

const defaultDID = "did:example:default-signing"

// defaultKeys holds one scalar as a secp256k1 and as a P-256 key, the way
// authen-service derives them.
type defaultKeys struct {
	k1, p256       *ecdsa.PublicKey
	k1Prov, p2Prov signer.SignerProvider
}

func newDefaultKeys(t *testing.T) defaultKeys {
	t.Helper()
	scalar := strings.Repeat("07", 32)
	k1, err := crypto.HexToECDSA(scalar)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := hex.DecodeString(scalar)
	p256, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		t.Fatal(err)
	}
	k1Prov, err := signer.NewDefaultProvider(scalar)
	if err != nil {
		t.Fatal(err)
	}
	p2Prov, err := signer.NewP256Provider(p256)
	if err != nil {
		t.Fatal(err)
	}
	return defaultKeys{&k1.PublicKey, &p256.PublicKey, k1Prov, p2Prov}
}

func (k defaultKeys) hexVM(fragment string) vmpkg.VerificationMethodEntry {
	return vmpkg.NewSecp256k1VM(defaultDID, fragment, hex.EncodeToString(crypto.FromECDSAPub(k.k1)))
}

func (k defaultKeys) p256VM(t *testing.T, fragment string) vmpkg.VerificationMethodEntry {
	t.Helper()
	vm, err := vmpkg.NewP256MultikeyVM(defaultDID, fragment, k.p256)
	if err != nil {
		t.Fatal(err)
	}
	return vm
}

func (k defaultKeys) jwkVM(fragment string) vmpkg.VerificationMethodEntry {
	point := crypto.FromECDSAPub(k.k1)
	return vmpkg.VerificationMethodEntry{
		ID: defaultDID + "#" + fragment, Type: "JsonWebKey", Controller: defaultDID,
		PublicKeyJwk: &vmpkg.JWK{
			Kty: "EC", Crv: "secp256k1",
			X: base64.RawURLEncoding.EncodeToString(point[1:33]),
			Y: base64.RawURLEncoding.EncodeToString(point[33:]),
		},
	}
}

func p256JWK(fragment string, pub *ecdsa.PublicKey) vmpkg.VerificationMethodEntry {
	enc := base64.RawURLEncoding
	return vmpkg.VerificationMethodEntry{
		ID: defaultDID + "#" + fragment, Type: "JsonWebKey", Controller: defaultDID,
		PublicKeyJwk: &vmpkg.JWK{
			Kty: "EC", Crv: "P-256",
			X: enc.EncodeToString(pub.X.FillBytes(make([]byte, 32))),
			Y: enc.EncodeToString(pub.Y.FillBytes(make([]byte, 32))),
		},
	}
}

// d0 lists one secp256k1 key as hex and as a JsonWebKey, with a P-256 Multikey
// between them.
func (k defaultKeys) d0(t *testing.T) *vmpkg.StaticResolver {
	t.Helper()
	return vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(defaultDID, k.hexVM("key-1"), k.p256VM(t, "key-2"), k.jwkVM("key-3")))
}

// signDefault signs one credential in format and returns it verified, written out.
func signDefault(format string, prov signer.SignerProvider, resolver vmpkg.ResolverProvider, opts ...vc.CredentialOpt) (string, error) {
	contents := vc.CredentialContents{
		Context:   []interface{}{"https://www.w3.org/ns/credentials/v2"},
		Types:     []string{"VerifiableCredential"},
		Issuer:    defaultDID,
		ValidFrom: time.Now().Add(-time.Hour),
		Subject:   []vc.Subject{{ID: "did:example:subject"}},
	}
	opts = append(opts, vc.WithResolver(resolver))
	var cred interface {
		vc.Credential
		AddProofByProvider(signer.SignerProvider, ...vc.CredentialOpt) error
	}
	var err error
	switch format {
	case "vc+jwt", "vc+sd-jwt":
		if format == "vc+sd-jwt" {
			contents.Context = append(contents.Context, examplesV2)
			contents.Subject[0].CustomFields = map[string]interface{}{"name": "v"}
			opts = append(opts, vc.WithSDSelectivePaths([]string{"credentialSubject.name"}))
		}
		cred, err = vc.NewJOSECredential(contents, opts...)
		opts = nil
	case "vc+cose":
		cred, err = vc.NewCOSECredential(contents, opts...)
		opts = nil
	case "VC-JWT 1.1":
		contents.Context = []interface{}{"https://www.w3.org/2018/credentials/v1"}
		cred, err = vc.NewJWTCredential(contents, opts...)
		opts = nil
	case "JSON-LD":
		cred, err = vc.NewJSONCredential(contents)
	case "ecdsa-sd-2023":
		sd, sdErr := vc.NewECDSASDCredential(contents)
		if sdErr != nil {
			return "", sdErr
		}
		if err := sd.AddProofByProvider(prov, []string{"/issuer"}, opts...); err != nil {
			return "", err
		}
		derived, dErr := sd.Derive([]string{"/credentialSubject"})
		if dErr != nil {
			return "", dErr
		}
		return written(derived.Serialize, derived.Verify, resolver)
	default:
		return "", fmt.Errorf("unknown format %q", format)
	}
	if err != nil {
		return "", err
	}
	if err := cred.AddProofByProvider(prov, opts...); err != nil {
		return "", err
	}
	return written(cred.Serialize, cred.Verify, resolver)
}

func written(serialize func() (any, error), verify func(...vc.CredentialOpt) error, resolver vmpkg.ResolverProvider) (string, error) {
	if err := verify(vc.WithResolver(resolver)); err != nil {
		return "", fmt.Errorf("verify: %w", err)
	}
	out, err := serialize()
	if err != nil {
		return "", err
	}
	switch v := out.(type) {
	case string:
		return v, nil
	case []byte:
		return string(v), nil
	}
	raw, err := json.Marshal(out)
	return string(raw), err
}

var methodURL = regexp.MustCompile(regexp.QuoteMeta(defaultDID) + `#[a-z]+-[0-9]+`)

// signedWith returns the fragment of the method a written credential names, and
// the JOSE alg when it has one.
func signedWith(out string) (fragment, alg string) {
	if header, _, isJWT := strings.Cut(out, "."); isJWT {
		if raw, err := base64.RawURLEncoding.DecodeString(header); err == nil {
			var h struct{ Alg string }
			_ = json.Unmarshal(raw, &h)
			out, alg = string(raw), h.Alg
		}
	}
	return strings.TrimPrefix(methodURL.FindString(out), defaultDID), alg
}

func TestUnpinnedSigningMethod(t *testing.T) {
	keys := newDefaultKeys(t)
	twoKeys := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(defaultDID, keys.hexVM("key-1"), keys.p256VM(t, "key-2")))

	for format, want := range map[string]string{
		"vc+jwt": "#key-3", "vc+sd-jwt": "#key-3", "vc+cose": "#key-3",
		"VC-JWT 1.1": "#key-2", "JSON-LD": "#key-2", "ecdsa-sd-2023": "#key-2",
	} {
		t.Run(format, func(t *testing.T) {
			prov, wantAlg := keys.p2Prov, "ES256"
			if want == "#key-3" {
				prov, wantAlg = keys.k1Prov, "ES256K"
			}
			out, err := signDefault(format, prov, keys.d0(t))
			if err != nil {
				t.Fatalf("with a JsonWebKey: %v", err)
			}
			if got, alg := signedWith(out); got != want || alg != "" && alg != wantAlg {
				t.Errorf("with a JsonWebKey: signed with %s %s, want %s %s", got, alg, want, wantAlg)
			}

			out, err = signDefault(format, keys.p2Prov, twoKeys)
			if err != nil {
				t.Fatalf("without a JsonWebKey: %v", err)
			}
			if got, _ := signedWith(out); got != "#key-2" {
				t.Errorf("without a JsonWebKey: signed with %s, want #key-2", got)
			}
		})
	}
}

// The method picked is a JsonWebKey in both kinds of format: a new key published
// only as one, and a key whose other form is retired.
func TestUnpinnedSigningWithAJsonWebKeyEverywhere(t *testing.T) {
	keys := newDefaultKeys(t)
	newKey, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), []byte(strings.Repeat("\x09", 32)))
	if err != nil {
		t.Fatal(err)
	}
	newProv, err := signer.NewP256Provider(newKey)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-time.Hour)
	retired := func(vm vmpkg.VerificationMethodEntry) vmpkg.VerificationMethodEntry {
		vm.Revoked, vm.RevocationReason = &at, vmpkg.ReasonSuperseded
		return vm
	}

	for name, tc := range map[string]struct {
		doc            *vmpkg.DIDDocument
		prov           signer.SignerProvider
		want, wantJOSE string // method and JOSE alg
	}{
		"new P-256 key": {vmpkg.NewDIDDocument(defaultDID, keys.hexVM("key-1"), keys.p256VM(t, "key-2"), keys.jwkVM("key-3"),
			p256JWK("key-4", &newKey.PublicKey)), newProv, "#key-4", "ES256"},
		"other forms retired": {vmpkg.NewDIDDocument(defaultDID, retired(keys.hexVM("key-1")), retired(keys.p256VM(t, "key-2")),
			keys.jwkVM("key-3")), keys.k1Prov, "#key-3", "ES256K"},
	} {
		for _, format := range []string{"vc+jwt", "JSON-LD"} {
			t.Run(name+", "+format, func(t *testing.T) {
				out, err := signDefault(format, tc.prov, vmpkg.NewStaticResolver(tc.doc))
				if err != nil {
					t.Fatal(err)
				}
				if got, alg := signedWith(out); got != tc.want || format == "vc+jwt" && alg != tc.wantJOSE {
					t.Errorf("signed with %s %q, want %s %s", got, alg, tc.want, tc.wantJOSE)
				}
			})
		}
	}
}

func TestPinnedSigningMethodIsKept(t *testing.T) {
	keys := newDefaultKeys(t)
	for _, tc := range []struct {
		format, pin string
		prov        signer.SignerProvider
	}{
		{"vc+jwt", "key-1", keys.k1Prov}, {"vc+jwt", "key-2", keys.p2Prov}, {"JSON-LD", "key-3", keys.k1Prov},
	} {
		out, err := signDefault(tc.format, tc.prov, keys.d0(t), vc.WithVerificationMethodKey(tc.pin))
		if err != nil {
			t.Errorf("%s pinned to %s: %v", tc.format, tc.pin, err)
			continue
		}
		if got, _ := signedWith(out); got != "#"+tc.pin {
			t.Errorf("%s pinned to %s: signed with %s", tc.format, tc.pin, got)
		}
	}

	revoked := keys.hexVM("key-1")
	at := time.Now().Add(-time.Hour)
	revoked.Revoked = &at
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(defaultDID, revoked, keys.p256VM(t, "key-2"), keys.jwkVM("key-3")))
	if _, err := signDefault("vc+jwt", keys.k1Prov, resolver, vc.WithVerificationMethodKey("key-1")); !errors.Is(err, vmpkg.ErrKeyRevoked) {
		t.Errorf("pinned to a revoked method: got %v, want ErrKeyRevoked", err)
	}
}

func TestUnpinnedSigningRefusals(t *testing.T) {
	keys := newDefaultKeys(t)
	document := func(vms ...vmpkg.VerificationMethodEntry) vmpkg.ResolverProvider {
		return vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(defaultDID, vms...))
	}
	ed25519VM := func(fragment string) vmpkg.VerificationMethodEntry {
		pub := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
		return vmpkg.VerificationMethodEntry{ID: defaultDID + "#" + fragment, Type: "Multikey", Controller: defaultDID,
			PublicKeyMultibase: "z" + base58.Encode(append([]byte{0xed, 0x01}, pub...))}
	}
	refuse := func(format string, prov signer.SignerProvider, resolver vmpkg.ResolverProvider, is error, text string) {
		t.Helper()
		_, err := signDefault(format, prov, resolver)
		if err == nil || is != nil && !errors.Is(err, is) || !strings.Contains(err.Error(), text) {
			t.Errorf("%s: got %v, want %v with %q", format, err, is, text)
		}
	}

	refuse("vc+jwt", keys.p2Prov, keys.d0(t), nil, "#key-3")                                                      // the signer holds another key
	refuse("vc+jwt", keys.p2Prov, document(ed25519VM("key-1"), ed25519VM("key-2")), nil, "unrecognized key type") // nothing can sign

	// ecdsa-sd-2023 takes the JSON-LD choice and needs P-256.
	k2 := vmpkg.NewSecp256k1VM(defaultDID, "key-4", "02"+hex.EncodeToString(crypto.S256().Params().Gx.Bytes()))
	refuse("ecdsa-sd-2023", keys.p2Prov, document(keys.hexVM("key-1"), keys.p256VM(t, "key-2"), keys.jwkVM("key-3"), k2), nil, "unsupported key kind secp256k1")

	lost := keys.hexVM("key-1")
	lost.RevocationReason = vmpkg.ReasonKeyCompromise
	unlisted := vmpkg.NewDIDDocument(defaultDID, keys.hexVM("key-1"))
	unlisted.AssertionMethod = nil
	for _, format := range []string{"vc+jwt", "JSON-LD"} {
		refuse(format, keys.k1Prov, document(lost), vmpkg.ErrKeyRevoked, "key-1")
		refuse(format, keys.k1Prov, vmpkg.NewStaticResolver(unlisted), vmpkg.ErrMethodNotFound, "")
	}
}
