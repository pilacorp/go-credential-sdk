package vc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	jwtpkg "github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/sdjwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/common/util"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// The disclosure list is outside the signature, so the signature says nothing
// about how many disclosures arrived or whether they belong. RFC 9901 does: a
// disclosure no digest references is refused (§7.1 step 5), and so is one sent
// twice (§4). Before the fix both verified.
func TestJOSECredential_DisclosureListIntegrity(t *testing.T) {
	const did = "did:example:sd-integrity"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen p256: %v", err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &priv.PublicKey)))
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	contents := joseContents(did)
	contents.Subject = []vc.Subject{{ID: "did:example:subject", CustomFields: map[string]interface{}{
		"name": "Alice", "bloodType": "O-",
	}}}
	cred, err := vc.NewJOSECredential(contents,
		vc.WithSDSelectivePaths([]string{"credentialSubject.bloodType"}),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new sd-jwt credential: %v", err)
	}
	if err := cred.AddProofByProvider(prov, vc.WithResolver(resolver)); err != nil {
		t.Fatalf("sign: %v", err)
	}
	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	token, ok := serialized.(string)
	if !ok {
		t.Fatalf("serialized credential is %T, want string", serialized)
	}
	cut := strings.IndexByte(token, '~')
	if cut < 0 {
		t.Fatal("the fixture is not an SD-JWT")
	}
	base, real := token[:cut], strings.Trim(token[cut:], "~")

	fakeArr, err := json.Marshal([]interface{}{"c2FsdA", "bloodType", "A+"})
	if err != nil {
		t.Fatalf("marshal fake disclosure: %v", err)
	}
	fake := base64.RawURLEncoding.EncodeToString(fakeArr)

	kb := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"kb+jwt","alg":"ES256"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"nonce":"n","aud":"a"}`)) + ".c2ln"

	for _, tc := range []struct {
		name    string
		token   string
		wantErr string
	}{
		{name: "the token as issued", token: token},
		{name: "the holder reveals nothing", token: base + "~"},
		{
			name:    "a fabricated disclosure alone",
			token:   base + "~" + fake + "~",
			wantErr: "no digest references disclosure",
		},
		{
			name:    "a fabricated disclosure beside the real one",
			token:   base + "~" + real + "~" + fake + "~",
			wantErr: "no digest references disclosure",
		},
		{
			name:    "the real disclosure sent twice",
			token:   base + "~" + real + "~" + real + "~",
			wantErr: "given twice",
		},
		// RFC 9901 §7.3: without WithKBJWT a KB-JWT is not checked, even
		// one whose signature is garbage, and is no reason to refuse.
		{name: "a key binding JWT nobody asked to check", token: base + "~" + real + "~" + kb},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := vc.ParseCredential([]byte(tc.token), vc.WithResolver(resolver))
			if err == nil {
				err = parsed.Verify(vc.WithResolver(resolver))
			}
			if tc.wantErr != "" {
				if err == nil {
					h, _ := parsed.Hash()
					t.Fatalf("accepted; it would have hashed to %s", h)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want one mentioning %q", err, tc.wantErr)
				}

				return
			}
			if err != nil {
				t.Fatalf("a well-formed token was refused: %v", err)
			}
			if err := parsed.Verify(vc.WithResolver(resolver)); err != nil {
				t.Fatalf("verify: %v", err)
			}
		})
	}
}

// Reconstruct is also what removes the SD-JWT machinery — the _sd digest arrays
// and the root _sd_alg — so skipping it when no disclosure arrived left those in
// the document the caller reads. The digests then looked like credential
// properties: schema validation saw a field the schema does not know, and a
// consumer walking credentialSubject found an array of base64 hashes next to the
// real claims.
//
// Reaching it took no attacker. Present(nil) is the ordinary "reveal nothing"
// call.
func TestSDJWT_RevealingNothingStillFoldsOutTheDigests(t *testing.T) {
	const did = "did:example:sd-reveal-nothing"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen p256: %v", err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &priv.PublicKey)))
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	contents := func() vc.CredentialContents {
		c := joseContents(did)
		c.Subject = []vc.Subject{{ID: "did:example:subject", CustomFields: map[string]interface{}{
			"name": "Alice", "bloodType": "O-",
		}}}

		return c
	}

	for _, tc := range []struct {
		name  string
		build func() (vc.Credential, error)
	}{
		{
			name: "vc+sd-jwt",
			build: func() (vc.Credential, error) {
				c, err := vc.NewJOSECredential(contents(),
					vc.WithSDSelectivePaths([]string{"credentialSubject.bloodType"}),
					vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
				if err != nil {
					return nil, err
				}

				return c, c.AddProofByProvider(prov, vc.WithResolver(resolver))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issued, err := tc.build()
			if err != nil {
				t.Fatalf("issue: %v", err)
			}
			serialized, err := issued.Serialize()
			if err != nil {
				t.Fatalf("serialize: %v", err)
			}
			token, ok := serialized.(string)
			if !ok {
				t.Fatalf("serialized credential is %T, want string", serialized)
			}
			base := token[:strings.IndexByte(token, '~')]

			// A holder who reveals nothing sends the terminator alone (RFC 9901 §4);
			// a token without it is refused (TestJOSEStrict_SDJWTWithoutTildeRefused).
			for _, form := range []struct {
				name  string
				token string
			}{
				{"terminator only", base + "~"},
			} {
				t.Run(form.name, func(t *testing.T) {
					parsed, err := vc.ParseCredential([]byte(form.token), vc.WithResolver(resolver))
					if err != nil {
						t.Fatalf("parse: %v", err)
					}
					if err := parsed.Verify(vc.WithResolver(resolver)); err != nil {
						t.Fatalf("verify: %v", err)
					}

					var m map[string]interface{}
					raw, err := parsed.GetContents()
					if err != nil {
						t.Fatalf("contents: %v", err)
					}
					if err := json.Unmarshal(raw, &m); err != nil {
						t.Fatalf("unmarshal contents: %v", err)
					}
					if _, has := m["_sd_alg"]; has {
						t.Error("_sd_alg is SD-JWT machinery and must not reach the caller")
					}
					subject, ok := m["credentialSubject"].(map[string]interface{})
					if !ok {
						t.Fatalf("credentialSubject = %T, want an object", m["credentialSubject"])
					}
					if sd, has := subject["_sd"]; has {
						t.Errorf("credentialSubject carries _sd = %v; a digest array is not a claim", sd)
					}
					if _, has := subject["bloodType"]; has {
						t.Error("bloodType was withheld and must not be readable")
					}
					if subject["name"] != "Alice" {
						t.Errorf("credentialSubject = %v, want the fields that were never disclosable", subject)
					}
				})
			}
		})
	}
}

// A holder revealing nothing is still presenting an SD-JWT. Dropping the "~"
// made IsSDJWT say no, which is what skipped reconstruction above — and on the
// presentation side envelopeMediaType reads the token, so the envelope was
// labelled vc+jwt over a token whose own typ header said vc+sd-jwt. An outside
// verifier told vc+jwt parses it as plain JWS.
func TestSDJWT_PresentKeepsTheTokenAnSDJWT(t *testing.T) {
	const did = "did:example:sd-present-shape"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen p256: %v", err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &priv.PublicKey)))
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	contents := joseContents(did)
	contents.Subject = []vc.Subject{{ID: "did:example:subject", CustomFields: map[string]interface{}{
		"name": "Alice", "bloodType": "O-",
	}}}

	sd, err := vc.NewJOSECredential(contents,
		vc.WithSDSelectivePaths([]string{"credentialSubject.bloodType"}),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new sd-jwt credential: %v", err)
	}
	if err := sd.AddProofByProvider(prov, vc.WithResolver(resolver)); err != nil {
		t.Fatalf("sign: %v", err)
	}

	presented, err := sd.Present(nil)
	if err != nil {
		t.Fatalf("present nothing: %v", err)
	}
	serialized, err := presented.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	token, ok := serialized.(string)
	if !ok {
		t.Fatalf("serialized credential is %T, want string", serialized)
	}
	if !strings.HasSuffix(token, "~") {
		t.Errorf("token = %q, want the SD-JWT terminator even with nothing revealed", token)
	}
	typ, _ := joseHeader(t, presented)
	if typ != "vc+sd-jwt" {
		t.Errorf("typ = %q; the payload still holds digests, so the media type stands", typ)
	}

	// Nothing disclosable means no subset to choose. Said out loud, because
	// BuildSDJWTPresentation would otherwise hand back the same JWT under a
	// terminator it has not earned — different bytes, different Hash.
	plain, err := vc.NewJOSECredential(contents,
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new jose credential: %v", err)
	}
	if err := plain.AddProofByProvider(prov, vc.WithResolver(resolver)); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if _, err := plain.Present(nil); err == nil {
		t.Error("a credential with nothing disclosable was presented selectively")
	}
}

// Decoy digests pad the _sd array so a verifier cannot count how many claims
// were hidden. They carry no disclosure, so a token built from decoys alone has
// SD-JWT machinery in its payload and nothing after the signature.
//
// That made the two ends disagree once reconstruction was gated on the payload:
// the issuer read len(disclosures), called the token vc+jwt and left the "~"
// off, while the parser read _sd_alg, folded the digests out and put the "~"
// back. One credential, two byte forms, two Hash values — and Hash is used as a
// Merkle leaf. Both ends now ask the payload the same question.
func TestSDJWT_DecoysAloneStillMakeItAnSDJWT(t *testing.T) {
	const did = "did:example:sd-decoys-only"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen p256: %v", err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &priv.PublicKey)))
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	contents := joseContents(did)
	contents.Subject = []vc.Subject{{ID: "did:example:subject", CustomFields: map[string]interface{}{
		"name": "Alice",
	}}}

	cred, err := vc.NewJOSECredential(contents,
		vc.WithSDDecoyDigests([]vc.Decoy{{Path: "credentialSubject", Count: 2}}),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new decoy-only credential: %v", err)
	}
	if err := cred.AddProofByProvider(prov, vc.WithResolver(resolver)); err != nil {
		t.Fatalf("sign: %v", err)
	}

	if typ, _ := joseHeader(t, cred); typ != "vc+sd-jwt" {
		t.Errorf("typ = %q; the payload carries _sd, so a verifier must run SD-JWT processing", typ)
	}
	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	token, ok := serialized.(string)
	if !ok {
		t.Fatalf("serialized credential is %T, want string", serialized)
	}
	if !strings.HasSuffix(token, "~") {
		t.Errorf("token = %.40q..., want the SD-JWT terminator", token)
	}
	issuedHash, err := cred.Hash()
	if err != nil {
		t.Fatalf("hash: %v", err)
	}

	back, err := vc.ParseCredential([]byte(token), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if err := back.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("verify: %v", err)
	}
	roundTripped, err := back.Serialize()
	if err != nil {
		t.Fatalf("reserialize: %v", err)
	}
	if roundTripped != serialized {
		t.Error("a round trip changed the token's bytes")
	}
	backHash, err := back.Hash()
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if backHash != issuedHash {
		t.Errorf("Hash drifted across a round trip: %s -> %s", issuedHash, backHash)
	}

	// And the decoys are machinery, not claims: they must not reach the caller.
	var m map[string]interface{}
	raw, err := back.GetContents()
	if err != nil {
		t.Fatalf("contents: %v", err)
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal contents: %v", err)
	}
	if _, has := m["_sd_alg"]; has {
		t.Error("_sd_alg reached the caller")
	}
	subject, ok := m["credentialSubject"].(map[string]interface{})
	if !ok {
		t.Fatalf("credentialSubject = %T, want an object", m["credentialSubject"])
	}
	if sd, has := subject["_sd"]; has {
		t.Errorf("credentialSubject carries decoy digests %v", sd)
	}
	if subject["name"] != "Alice" {
		t.Errorf("credentialSubject = %v, want the real claim intact", subject)
	}
}

// signJOSEByHand signs payload under typ, so a test can present a token the
// builders would never produce — an SD-JWT from another implementation, or a
// header that disagrees with the bytes it labels.
func signJOSEByHand(t *testing.T, prov signer.SignerProvider, typ, kid string,
	payload map[string]interface{}) string {
	t.Helper()

	header, err := json.Marshal(map[string]interface{}{"typ": typ, "alg": "ES256", "kid": kid})
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(body)
	sig, err := jwtpkg.NewJWTSigner(prov).SignString(signingInput)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	return signingInput + "." + sig
}

// digestOf is the digest an _sd array carries for a disclosure, under the
// default hash algorithm.
func digestOf(disclosure string) string {
	sum := sha256.Sum256([]byte(disclosure))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// rawDisclosure builds the salted array a disclosure base64url-encodes.
func rawDisclosure(t *testing.T, salt, name string, value interface{}) string {
	t.Helper()

	b, err := json.Marshal([]interface{}{salt, name, value})
	if err != nil {
		t.Fatalf("marshal disclosure: %v", err)
	}

	return base64.RawURLEncoding.EncodeToString(b)
}

// _sd_alg says which hash an _sd array used. It does not say the token is an
// SD-JWT: RFC 9901 § 4.1.1 makes it OPTIONAL and defaults it to sha-256, so an
// SD-JWT from another implementation need not carry it. Reading it as the
// marker left such a token looking like a plain JWS — Reconstruct never ran, so
// the digests stayed in credentialSubject as though they were claims, Serialize
// dropped the disclosures and the terminator, and the claim the holder did send
// was gone after one round trip.
//
// What does say how a token was secured is the media type in the header and the
// combined format. Those are what this reads now.
func TestSDJWT_FormatIsReadFromTheMediaTypeNotFromSDAlg(t *testing.T) {
	const did = "did:example:sd-marker"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen p256: %v", err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &priv.PublicKey)))
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	disclosure := rawDisclosure(t, "c2FsdDAxc2FsdDAxc2FsdDAx", "bloodType", "O-")
	payload := func(withSDAlg bool) map[string]interface{} {
		m := map[string]interface{}{
			"@context":  []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
			"type":      []interface{}{"VerifiableCredential"},
			"issuer":    did,
			"validFrom": "2026-01-01T00:00:00Z",
			"credentialSubject": map[string]interface{}{
				"id": "did:example:subject", "name": "Alice",
				"_sd": []interface{}{digestOf(disclosure)},
			},
		}
		if withSDAlg {
			m["_sd_alg"] = "sha-256"
		}

		return m
	}

	t.Run("an SD-JWT with no _sd_alg is still an SD-JWT", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			typ     string
			suffix  string
			reveals bool
		}{
			{"disclosure sent", "vc+sd-jwt", "~" + disclosure + "~", true},
			{"nothing revealed", "vc+sd-jwt", "~", false},
			{"the application/ form of the media type", "application/vc+sd-jwt", "~" + disclosure + "~", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				token := signJOSEByHand(t, prov, tc.typ, did+"#key-1", payload(false)) + tc.suffix

				cred, err := vc.ParseCredential([]byte(token), vc.WithResolver(resolver))
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				if err := cred.Verify(vc.WithResolver(resolver)); err != nil {
					t.Fatalf("verify: %v", err)
				}

				subject, ok := cred.ExtractField("credentialSubject").(map[string]interface{})
				if !ok {
					t.Fatalf("credentialSubject = %T, want an object", cred.ExtractField("credentialSubject"))
				}
				if sd, has := subject["_sd"]; has {
					t.Errorf("credentialSubject carries _sd = %v; a digest array is not a claim", sd)
				}
				if tc.reveals && subject["bloodType"] != "O-" {
					t.Errorf("credentialSubject = %v, want the disclosed claim readable", subject)
				}
				if !tc.reveals {
					if _, has := subject["bloodType"]; has {
						t.Error("bloodType was withheld and must not be readable")
					}
				}

				// The token keeps its shape and its identity across a round trip.
				// Serialize used to drop the disclosures and the terminator, so a
				// holder forwarding what it received handed on less than it got.
				serialized, err := cred.Serialize()
				if err != nil {
					t.Fatalf("serialize: %v", err)
				}
				out, ok := serialized.(string)
				if !ok {
					t.Fatalf("serialized credential is %T, want string", serialized)
				}
				if !strings.HasSuffix(out, "~") {
					t.Errorf("token = %.40q..., want the SD-JWT terminator kept", out)
				}
				hash, err := cred.Hash()
				if err != nil {
					t.Fatalf("hash: %v", err)
				}

				back, err := vc.ParseCredential([]byte(out), vc.WithResolver(resolver))
				if err != nil {
					t.Fatalf("reparse: %v", err)
				}
				again, err := back.Serialize()
				if err != nil {
					t.Fatalf("reserialize: %v", err)
				}
				if again != serialized {
					t.Error("a round trip changed the token's bytes")
				}
				backHash, err := back.Hash()
				if err != nil {
					t.Fatalf("hash: %v", err)
				}
				if backHash != hash {
					t.Errorf("Hash drifted across a round trip: %s -> %s", hash, backHash)
				}
				backSubject, _ := back.ExtractField("credentialSubject").(map[string]interface{})
				if tc.reveals && backSubject["bloodType"] != "O-" {
					t.Errorf("the disclosed claim was lost on a round trip: %v", backSubject)
				}
			})
		}
	})

	// vc+jwt means plain JWS. Another verifier told that parses the token as
	// JWS and chokes on the disclosures after the signature, so accepting one
	// here left the two ends reading the same bytes differently.
	t.Run("vc+jwt must not carry the SD-JWT format", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			withAlg  bool
			suffix   string
			sdInBody bool
		}{
			{name: "disclosures after the signature", suffix: "~" + disclosure + "~", sdInBody: true},
			// _sd_alg or _sd in a vc+jwt payload are plain claims:
			// TestJOSEStrict_PlainVCJWTKeepsSDNamedClaims.
		} {
			t.Run(tc.name, func(t *testing.T) {
				token := signJOSEByHand(t, prov, vc.TypeVCJWT, did+"#key-1", payload(tc.withAlg)) + tc.suffix

				_, err := vc.ParseCredential([]byte(token), vc.WithResolver(resolver))
				if err == nil {
					t.Fatal("a vc+jwt carrying the SD-JWT format was accepted")
				}
				if !strings.Contains(err.Error(), "does not match the SD-JWT format") {
					t.Fatalf("err = %v, want one naming the mismatch", err)
				}
			})
		}
	})

	// A VC 1.1 token carries no selective disclosure any more (#100). The case
	// that matters is the last one: no "~" at all, only a digest and no _sd_alg.
	// It proves the refusal reads the digests in the payload, not _sd_alg and not
	// the tilde, because RFC 9901 § 4.1.1 lets a token leave _sd_alg out.
	t.Run("VC 1.1 with digests is refused", func(t *testing.T) {
		inner := map[string]interface{}{
			"@context":     []interface{}{"https://www.w3.org/2018/credentials/v1"},
			"type":         []interface{}{"VerifiableCredential"},
			"issuer":       did,
			"issuanceDate": "2026-01-01T00:00:00Z",
			"credentialSubject": map[string]interface{}{
				"id": "did:example:subject", "_sd": []interface{}{digestOf(disclosure)},
			},
		}
		for _, tc := range []struct {
			name   string
			suffix string
		}{
			{"disclosure sent, no _sd_alg", "~" + disclosure + "~"},
			{"nothing revealed, no _sd_alg", "~"},
			{"no combined form at all, no _sd_alg", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				token := signJOSEByHand(t, prov, "JWT", did+"#key-1",
					map[string]interface{}{"iss": did, "vc": inner}) + tc.suffix

				_, err := vc.ParseCredential([]byte(token), vc.WithResolver(resolver))
				if !errors.Is(err, vc.ErrSDJWTRequiresJOSE) {
					t.Fatalf("err = %v, want ErrSDJWTRequiresJOSE", err)
				}
			})
		}
	})
}

// revokedStatusListServer serves a BitstringStatusList whose bit at revokedAt
// is set, so a credential pointing there really is revoked.
func revokedStatusListServer(t *testing.T, revokedAt int) *httptest.Server {
	t.Helper()

	bits := make([]byte, 16)
	bits[revokedAt/8] |= 1 << (revokedAt % 8)
	encoded, err := util.CompressToBase64URL(bits)
	if err != nil {
		t.Fatalf("compress status list: %v", err)
	}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"credentialSubject": map[string]interface{}{
					"statusPurpose": "revocation", "encodedList": encoded,
				},
			},
		}); err != nil {
			t.Errorf("encode status list: %v", err)
		}
	}))
}

// Selective disclosure belongs to credentialSubject and nowhere else. Checking
// only the root of the payload for _sd missed the case that matters: _sd nested
// inside a top-level property is still _sd.
//
// An issuer that made every field of credentialStatus disclosable left a holder
// able to withhold all of them. Reconstruction then produced
// credentialStatus: {}, and checkRevocation reads an empty object as "this
// credential does not use revocation" and returns nil — so a revoked credential
// verified clean. The holder gave up nothing to do it: credentialSubject came
// back identical either way, so the credential still presented in full.
//
// Three steps that are each defensible on their own chain into that: the guard
// looked only at the root, Reconstruct deletes _sd once it has applied whatever
// disclosures arrived, and checkRevocation treats {} as absent. The one place
// that can still tell the difference is the guard, before Reconstruct removes
// the evidence — which is where the rule now lives.
func TestSDJWT_SecuredClaimsStayInTheSignedPayload(t *testing.T) {
	const (
		issuerDID = "did:example:sd-confine"
		revokedAt = 7
	)
	srv := revokedStatusListServer(t, revokedAt)
	defer srv.Close()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen p256: %v", err)
	}
	resolver := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(issuerDID, mustP256VM(t, issuerDID, "key-1", &priv.PublicKey)))
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	statusDisclosures := []string{
		rawDisclosure(t, "c2FsdDAwc2FsdDAwc2FsdDAw", "type", "BitstringStatusListEntry"),
		rawDisclosure(t, "c2FsdDExc2FsdDExc2FsdDEx", "statusListCredential", srv.URL+"/status/1"),
		rawDisclosure(t, "c2FsdDIyc2FsdDIyc2FsdDIy", "statusListIndex", strconv.Itoa(revokedAt)),
		rawDisclosure(t, "c2FsdDMzc2FsdDMzc2FsdDMz", "statusPurpose", "revocation"),
	}
	hiddenStatus := map[string]interface{}{"_sd": []interface{}{}}
	for _, d := range statusDisclosures {
		hiddenStatus["_sd"] = append(hiddenStatus["_sd"].([]interface{}), digestOf(d))
	}

	payload := func(extra map[string]interface{}) map[string]interface{} {
		m := map[string]interface{}{
			"@context":  []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
			"id":        "urn:uuid:sd-confine",
			"type":      []interface{}{"VerifiableCredential"},
			"issuer":    issuerDID,
			"validFrom": "2026-01-01T00:00:00Z",
			"credentialSubject": map[string]interface{}{
				"id": "did:example:subject", "name": "Alice",
			},
			"_sd_alg": "sha-256",
		}
		for k, v := range extra {
			m[k] = v
		}

		return m
	}
	withheld := rawDisclosure(t, "c2FsdDk5c2FsdDk5c2FsdDk5", "validUntil", "2020-01-01T00:00:00Z")

	// The credential this is all about: revoked, with the whole of
	// credentialStatus disclosable. It is refused whatever the holder sends,
	// because the issuer should never have signed it that way — and refusing
	// only the withholding holder would leave the same token one `~` away from
	// passing.
	t.Run("a revoked credential cannot hide its credentialStatus", func(t *testing.T) {
		base := signJOSEByHand(t, prov, vc.TypeVCSDJWT, issuerDID+"#key-1",
			payload(map[string]interface{}{"credentialStatus": hiddenStatus}))

		for _, tc := range []struct {
			name  string
			token string
		}{
			{"every disclosure sent", base + "~" + strings.Join(statusDisclosures, "~") + "~"},
			{"all four withheld", base + "~"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cred, err := vc.ParseCredential([]byte(tc.token), vc.WithResolver(resolver))
				if err != nil {
					if !strings.Contains(err.Error(), "not permitted inside \"credentialStatus\"") {
						t.Fatalf("err = %v, want one naming credentialStatus", err)
					}

					return
				}
				// Accepted. The only way that is not a bypass is if revocation
				// is still caught.
				verr := cred.Verify(vc.WithResolver(resolver), vc.WithCheckRevocation())
				if verr == nil {
					t.Fatalf("a revoked credential verified clean; credentialStatus = %v",
						cred.ExtractField("credentialStatus"))
				}
				if !strings.Contains(verr.Error(), "revoked") {
					t.Fatalf("err = %v, want the revocation to be reported", verr)
				}
			})
		}
	})

	// Inside a claim a verifier decides on, the machinery is refused at any
	// depth and in either shape.
	t.Run("SD machinery inside a secured claim is refused wherever it sits", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			extra map[string]interface{}
			wants string
		}{
			{
				name: "_sd two levels down",
				extra: map[string]interface{}{"credentialSchema": map[string]interface{}{
					"id": "https://example.org/s.json", "x": map[string]interface{}{"_sd": []interface{}{digestOf(withheld)}}}},
				wants: `not permitted inside "credentialSchema"`,
			},
			{
				name: "an array element placeholder",
				extra: map[string]interface{}{"type": []interface{}{"VerifiableCredential",
					map[string]interface{}{"...": digestOf(withheld)}}},
				wants: `not permitted inside "type"`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				token := signJOSEByHand(t, prov, vc.TypeVCSDJWT, issuerDID+"#key-1",
					payload(tc.extra)) + "~"

				_, err := vc.ParseCredential([]byte(token), vc.WithResolver(resolver))
				if err == nil || !strings.Contains(err.Error(), tc.wants) {
					t.Fatalf("err = %v, want one mentioning %q", err, tc.wants)
				}
			})
		}
	})

	// Elsewhere, the root included, claims may be concealed (RFC 9901 §4.2).
	// A withheld root digest may be a claim a check reads, so that check does
	// not run on its absence (RFC 9901 §9.7): here validUntil, already past.
	// The proof check reads exp, nbf and aud, so the token carries all three.
	t.Run("SD elsewhere is accepted; a withheld root claim stops the check that reads it", func(t *testing.T) {
		const audience = "https://verifier.example"
		times := map[string]interface{}{"nbf": float64(1767225600), "exp": float64(4102444800), "aud": audience}
		with := func(extra map[string]interface{}) map[string]interface{} {
			for k, v := range times {
				extra[k] = v
			}
			return payload(extra)
		}
		for _, tc := range []struct {
			name      string
			extra     map[string]interface{}
			rootHides bool
		}{
			{"_sd at the root", map[string]interface{}{"_sd": []interface{}{digestOf(withheld)}}, true},
			{"_sd inside a property", map[string]interface{}{"termsOfUse": map[string]interface{}{
				"type": "TrustFrameworkPolicy", "_sd": []interface{}{digestOf(withheld)}}}, false},
			{"an array element placeholder", map[string]interface{}{"evidence": []interface{}{
				map[string]interface{}{"type": "DocumentVerification"},
				map[string]interface{}{"...": digestOf(withheld)}}}, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				token := signJOSEByHand(t, prov, vc.TypeVCSDJWT, issuerDID+"#key-1", with(tc.extra)) + "~"
				cred, err := vc.ParseCredential([]byte(token), vc.WithResolver(resolver))
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				if err := cred.Verify(vc.WithResolver(resolver), vc.WithExpectedAudience(audience)); err != nil {
					t.Fatalf("verify: %v", err)
				}
				err = cred.Verify(vc.WithResolver(resolver), vc.WithExpectedAudience(audience), vc.WithCheckExpiration())
				if tc.rootHides && (err == nil || !strings.Contains(err.Error(), "lacks validUntil")) {
					t.Fatalf("expiration check: err = %v, want it refused on a withheld root claim", err)
				}
				if !tc.rootHides && err != nil {
					t.Fatalf("expiration check: %v", err)
				}
			})
		}

		// Sent, the same disclosure is refused for its name.
		token := signJOSEByHand(t, prov, vc.TypeVCSDJWT, issuerDID+"#key-1",
			with(map[string]interface{}{"_sd": []interface{}{digestOf(withheld)}})) + "~" + withheld + "~"
		if _, err := vc.ParseCredential([]byte(token), vc.WithResolver(resolver)); err == nil ||
			!strings.Contains(err.Error(), `"validUntil" was selectively disclosed`) {
			t.Fatalf("err = %v, want the disclosed validUntil refused", err)
		}

		// Without exp, nbf or aud, the proof check itself cannot rule them out.
		token = signJOSEByHand(t, prov, vc.TypeVCSDJWT, issuerDID+"#key-1",
			payload(map[string]interface{}{"_sd": []interface{}{digestOf(withheld)}})) + "~"
		cred, err := vc.ParseCredential([]byte(token), vc.WithResolver(resolver))
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if err := cred.Verify(vc.WithResolver(resolver)); err == nil || !strings.Contains(err.Error(), "lacks exp, nbf, aud") {
			t.Fatalf("verify: err = %v, want exp, nbf and aud named", err)
		}

		// Each check names what it reads: the 1.1 validity pair beside a
		// plain 2.0 pair, credentialStatus, credentialSchema. Each refusal
		// comes before any fetch.
		rooted := with(map[string]interface{}{"_sd": []interface{}{digestOf(withheld)}, "validUntil": "2100-01-01T00:00:00Z"})
		cred, err = vc.ParseCredential([]byte(signJOSEByHand(t, prov, vc.TypeVCSDJWT, issuerDID+"#key-1", rooted)+"~"), vc.WithResolver(resolver))
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		for name, tc := range map[string]struct {
			opt  vc.CredentialOpt
			want string
		}{
			"expiration": {vc.WithCheckExpiration(), "lacks issuanceDate, expirationDate"},
			"revocation": {vc.WithCheckRevocation(), "lacks credentialStatus"},
			"schema":     {vc.WithSchemaValidation(), "lacks credentialSchema"},
		} {
			if err := cred.Verify(vc.WithResolver(resolver), vc.WithExpectedAudience(audience), tc.opt); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: err = %v, want %q", name, err, tc.want)
			}
		}
	})

	// A disclosed top-level claim whose name folds to a secured one is read as
	// it by encoding/json, so it is refused like the claim itself; so is vc
	// (vc-jose-cose §1.1.2.1). Claim names are case-sensitive (RFC 7519 §4),
	// so VP is another claim and is accepted.
	discloseOne := func(name string) string {
		d := rawDisclosure(t, "c2FsdDc3c2FsdDc3c2FsdDc3", name, "did:example:victim")
		return signJOSEByHand(t, prov, vc.TypeVCSDJWT, issuerDID+"#key-1",
			payload(map[string]interface{}{"_sd": []interface{}{digestOf(d)}})) + "~" + d + "~"
	}
	t.Run("a disclosed claim named like a secured one is refused", func(t *testing.T) {
		for name, want := range map[string]string{
			"iſſuer": "only by case",
			"ISSUER": "only by case",
			"vc":     "carries a 'vc' claim",
			"vp":     "carries a 'vp' claim",
		} {
			if _, err := vc.ParseCredential([]byte(discloseOne(name)), vc.WithResolver(resolver)); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: err = %v, want %q", name, err, want)
			}
		}
	})
	t.Run("a disclosed VP is another claim and is accepted", func(t *testing.T) {
		if _, err := vc.ParseCredential([]byte(discloseOne("VP")), vc.WithResolver(resolver)); err != nil {
			t.Fatalf("err = %v, want nil", err)
		}
	})

	// And the thing the rule exists to allow still works.
	t.Run("the subject itself stays disclosable", func(t *testing.T) {
		bloodType := rawDisclosure(t, "c2FsZEJCc2FsZEJCc2FsZEJC", "bloodType", "O-")
		token := signJOSEByHand(t, prov, vc.TypeVCSDJWT, issuerDID+"#key-1",
			map[string]interface{}{
				"@context":  []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
				"type":      []interface{}{"VerifiableCredential"},
				"issuer":    issuerDID,
				"validFrom": "2026-01-01T00:00:00Z",
				"_sd_alg":   "sha-256",
				"credentialSubject": map[string]interface{}{
					"id": "did:example:subject", "name": "Alice",
					"_sd": []interface{}{digestOf(bloodType)}},
			}) + "~" + bloodType + "~"

		cred, err := vc.ParseCredential([]byte(token), vc.WithResolver(resolver))
		if err != nil {
			t.Fatalf("a disclosable subject claim was refused: %v", err)
		}
		if err := cred.Verify(vc.WithResolver(resolver)); err != nil {
			t.Fatalf("verify: %v", err)
		}
		subject, _ := cred.ExtractField("credentialSubject").(map[string]interface{})
		if subject["bloodType"] != "O-" {
			t.Errorf("credentialSubject = %v, want the disclosed claim readable", subject)
		}
	})
}

// WithSDDisclosures is the advanced path the README documents: the caller runs
// BuildDisclosures itself, carries the processed claims — digests and all — into
// the contents, and hands the matching disclosures to the builder.
//
// Refusing it outright broke a credential that signed and verified before. The
// reason given was that a disclosure made elsewhere cannot match a digest this
// payload holds, which is true only when the builder generated the digests from
// WithSDSelectivePaths; when the caller supplies both halves they do match. So
// the builder now validates instead of refusing, and Reconstruct is what
// answers the question, bringing the § 7.1 rules with it.
func TestSDJWT_PrebuiltDisclosuresAreValidatedNotRefused(t *testing.T) {
	const did = "did:example:sd-prebuilt"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen p256: %v", err)
	}
	resolver := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &priv.PublicKey)))
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	// The caller's own first half: digests for one subject claim.
	prebuild := func(t *testing.T) (map[string]interface{}, []string) {
		t.Helper()
		res, err := sdjwt.BuildDisclosures(sdjwt.BuildDisclosuresInput{
			VC: map[string]interface{}{"credentialSubject": map[string]interface{}{
				"id": "did:example:subject", "name": "Alice", "bloodType": "O-",
			}},
			SelectivePaths: []string{"credentialSubject.bloodType"},
		})
		if err != nil {
			t.Fatalf("build disclosures: %v", err)
		}
		processed, ok := res.ProcessedVC["credentialSubject"].(map[string]interface{})
		if !ok {
			t.Fatalf("processed subject is %T, want an object", res.ProcessedVC["credentialSubject"])
		}
		custom := map[string]interface{}{}
		for k, v := range processed {
			if k != "id" {
				custom[k] = v
			}
		}

		return custom, res.Disclosures
	}

	type builder struct {
		name  string
		build func(vc.CredentialContents, ...vc.CredentialOpt) (vc.Credential, error)
		ctx   []interface{}
	}
	builders := []builder{
		{
			name: "vc+sd-jwt",
			ctx:  []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
			build: func(c vc.CredentialContents, o ...vc.CredentialOpt) (vc.Credential, error) {
				return vc.NewJOSECredential(c, o...)
			},
		},
	}

	for _, b := range builders {
		t.Run(b.name, func(t *testing.T) {
			contents := func(custom map[string]interface{}) vc.CredentialContents {
				return vc.CredentialContents{
					Context:   b.ctx,
					ID:        "urn:uuid:sd-prebuilt",
					Issuer:    did,
					Types:     []string{"VerifiableCredential"},
					ValidFrom: time.Now().Add(-time.Hour),
					Subject:   []vc.Subject{{ID: "did:example:subject", CustomFields: custom}},
				}
			}

			t.Run("matching disclosures round-trip", func(t *testing.T) {
				custom, disclosures := prebuild(t)

				cred, err := b.build(contents(custom),
					vc.WithSDDisclosures(disclosures),
					vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
				if err != nil {
					t.Fatalf("a matching prebuilt disclosure was refused: %v", err)
				}
				signable, ok := cred.(interface {
					AddProofByProvider(signer.SignerProvider, ...vc.CredentialOpt) error
				})
				if !ok {
					t.Fatalf("credential is %T, want one that can be signed", cred)
				}
				if err := signable.AddProofByProvider(prov, vc.WithResolver(resolver)); err != nil {
					t.Fatalf("sign: %v", err)
				}

				serialized, err := cred.Serialize()
				if err != nil {
					t.Fatalf("serialize: %v", err)
				}
				token, ok := serialized.(string)
				if !ok {
					t.Fatalf("serialized credential is %T, want string", serialized)
				}
				// _sd_alg has to have been written, or the token comes out as a
				// plain JWT and the disclosures are dropped on the floor.
				if !strings.HasSuffix(token, "~") {
					t.Fatalf("token = %.40q..., want the disclosures and terminator kept", token)
				}

				back, err := vc.ParseCredential([]byte(token), vc.WithResolver(resolver))
				if err != nil {
					t.Fatalf("the SDK refused the token it just built: %v", err)
				}
				if err := back.Verify(vc.WithResolver(resolver)); err != nil {
					t.Fatalf("verify: %v", err)
				}
				subject, _ := back.ExtractField("credentialSubject").(map[string]interface{})
				if subject["bloodType"] != "O-" {
					t.Errorf("credentialSubject = %v, want the prebuilt claim reconstructed", subject)
				}
				if sd, has := subject["_sd"]; has {
					t.Errorf("credentialSubject carries _sd = %v", sd)
				}
			})

			// Validated, not trusted. Each of these is a § 7.1 rule, reached
			// through the builder rather than the parser.
			for _, tc := range []struct {
				name    string
				mangle  func(t *testing.T, custom map[string]interface{}, ds []string) []string
				wantErr string
			}{
				{
					name: "a disclosure matching no digest",
					mangle: func(t *testing.T, _ map[string]interface{}, ds []string) []string {
						return append(ds, rawDisclosure(t, "c2FsdFhYc2FsdFhYc2FsdFhY", "nickname", "Al"))
					},
					wantErr: "no digest references disclosure",
				},
				{
					name: "the same disclosure twice",
					mangle: func(_ *testing.T, _ map[string]interface{}, ds []string) []string {
						return append(ds, ds[0])
					},
					wantErr: "given twice",
				},
				{
					// RFC 9901 section 4.2.1: the claim name of a disclosure
					// must not be "_sd" or "..."; section 4.1.1 keeps
					// "_sd_alg" at the top level. The builder
					// refuses it by the rule the parser applies.
					name: "a disclosure named _sd",
					mangle: func(t *testing.T, custom map[string]interface{}, ds []string) []string {
						d := rawDisclosure(t, "c2FsdFlZc2FsdFlZc2FsdFlZ", "_sd", "x")
						sum := sha256.Sum256([]byte(d))
						sd, _ := custom["_sd"].([]interface{})
						custom["_sd"] = append(sd, base64.RawURLEncoding.EncodeToString(sum[:]))

						return append(ds, d)
					},
					wantErr: "is reserved",
				},
				{
					name: "a disclosure for a digest the caller never carried",
					mangle: func(t *testing.T, custom map[string]interface{}, ds []string) []string {
						delete(custom, "_sd")

						return ds
					},
					wantErr: "no digest references disclosure",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					custom, disclosures := prebuild(t)
					disclosures = tc.mangle(t, custom, disclosures)

					_, err := b.build(contents(custom),
						vc.WithSDDisclosures(disclosures),
						vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
					if err == nil {
						t.Fatal("an invalid prebuilt disclosure set was accepted")
					}
					if !strings.Contains(err.Error(), "invalid SD-JWT disclosures") {
						t.Fatalf("err = %v, want it reported as invalid disclosures", err)
					}
					if !strings.Contains(err.Error(), tc.wantErr) {
						t.Fatalf("err = %v, want one mentioning %q", err, tc.wantErr)
					}
				})
			}
		})
	}
}

// Present answers "which subset of the disclosures do I send", so its guard has
// to ask whether the credential is an SD-JWT at all — the question disclosable
// answers, and the one Serialize and the typ header already read.
//
// Asking len(disclosures) instead asked a different question and got a different
// answer. Two shapes are SD-JWTs with no disclosure left to list: one issued
// with decoy digests only, and one that came out of an earlier Present(nil).
// Both were refused, while Serialize still terminated them with "~" — the same
// object answering two ways depending on which method you called.
func TestSDJWT_PresentIsGatedOnDisclosableNotOnDisclosureCount(t *testing.T) {
	const did = "did:example:sd-present-gate"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen p256: %v", err)
	}
	resolver := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &priv.PublicKey)))
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	contents := func(ctx []interface{}) vc.CredentialContents {
		return vc.CredentialContents{
			Context:   ctx,
			ID:        "urn:uuid:sd-present-gate",
			Issuer:    did,
			Types:     []string{"VerifiableCredential"},
			ValidFrom: time.Now().Add(-time.Hour),
			Subject: []vc.Subject{{ID: "did:example:subject", CustomFields: map[string]interface{}{
				"name": "Alice", "bloodType": "O-",
			}}},
		}
	}

	type presenter interface {
		Present([]string) (vc.Credential, error)
	}
	type prover interface {
		AddProofByProvider(signer.SignerProvider, ...vc.CredentialOpt) error
	}

	for _, b := range []struct {
		name  string
		ctx   []interface{}
		build func(vc.CredentialContents, ...vc.CredentialOpt) (vc.Credential, error)
	}{
		{
			name: "vc+sd-jwt",
			ctx:  []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
			build: func(c vc.CredentialContents, o ...vc.CredentialOpt) (vc.Credential, error) {
				return vc.NewJOSECredential(c, o...)
			},
		},
	} {
		t.Run(b.name, func(t *testing.T) {
			issue := func(t *testing.T, opts ...vc.CredentialOpt) vc.Credential {
				t.Helper()
				cred, err := b.build(contents(b.ctx), append(opts,
					vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))...)
				if err != nil {
					t.Fatalf("issue: %v", err)
				}
				if err := cred.(prover).AddProofByProvider(prov, vc.WithResolver(resolver)); err != nil {
					t.Fatalf("sign: %v", err)
				}

				return cred
			}

			// presentable asserts the credential is an SD-JWT by its own
			// serialization and that Present agrees.
			presentable := func(t *testing.T, cred vc.Credential, label string) vc.Credential {
				t.Helper()
				serialized, err := cred.Serialize()
				if err != nil {
					t.Fatalf("%s: serialize: %v", label, err)
				}
				token, ok := serialized.(string)
				if !ok {
					t.Fatalf("%s: serialized credential is %T, want string", label, serialized)
				}
				if !strings.HasSuffix(token, "~") {
					t.Fatalf("%s: token = %.40q..., not an SD-JWT to begin with", label, token)
				}
				out, err := cred.(presenter).Present(nil)
				if err != nil {
					t.Fatalf("%s: Serialize terminates the token with \"~\" but Present refuses it: %v",
						label, err)
				}

				return out
			}

			t.Run("a credential carrying only decoy digests", func(t *testing.T) {
				cred := issue(t, vc.WithSDDecoyDigests([]vc.Decoy{{Path: "credentialSubject", Count: 2}}))
				presented := presentable(t, cred, "decoys only")

				if err := presented.Verify(vc.WithResolver(resolver)); err != nil {
					t.Fatalf("verify the presented token: %v", err)
				}
				subject, _ := presented.ExtractField("credentialSubject").(map[string]interface{})
				if sd, has := subject["_sd"]; has {
					t.Errorf("credentialSubject carries decoy digests %v", sd)
				}
				if subject["name"] != "Alice" {
					t.Errorf("credentialSubject = %v, want the real claims intact", subject)
				}
			})

			t.Run("Present chains after revealing nothing", func(t *testing.T) {
				cred := issue(t, vc.WithSDSelectivePaths([]string{"credentialSubject.bloodType"}))

				// First hop: the holder reveals nothing and forwards the token.
				first := presentable(t, cred, "first Present(nil)")
				// Second hop: the next holder forwards it again. There is still
				// nothing to reveal, and it is still an SD-JWT.
				second := presentable(t, first, "second Present(nil)")

				if err := second.Verify(vc.WithResolver(resolver)); err != nil {
					t.Fatalf("verify after two hops: %v", err)
				}
				subject, _ := second.ExtractField("credentialSubject").(map[string]interface{})
				if _, has := subject["bloodType"]; has {
					t.Error("bloodType was withheld and must not be readable")
				}
				if sd, has := subject["_sd"]; has {
					t.Errorf("credentialSubject carries _sd = %v", sd)
				}
			})

			// The guard still does its job: a credential with nothing
			// disclosable has no subset to choose.
			t.Run("a plain credential is still refused", func(t *testing.T) {
				cred := issue(t)
				if _, err := cred.(presenter).Present(nil); err == nil {
					t.Fatal("a credential with nothing disclosable was presented selectively")
				}
			})
		})
	}
}

// An issuer can make a claim disclosable and an element inside it disclosable
// too — WithSDSelectivePaths("credentialSubject.skills[1]",
// "credentialSubject.skills") — and the holder then has three choices, not two:
// reveal both, reveal the claim while keeping the element hidden, or reveal
// neither. The middle one is the point of nesting them.
//
// It stopped working when digests began being counted whether or not a
// disclosure came with them. processNode applied _sd first and then looped over
// the object, so a claim a disclosure had just inserted was walked twice; the
// first walk marked the nested placeholder and the second reported the same
// digest as referenced more than once. Present, ParseJOSECredential and
// ParseJWTCredential all refused a credential this SDK had just issued, and
// only when the holder withheld the inner element — revealing everything
// replaced the placeholder on the first walk, so no test saw it.
func TestSDJWT_NestedDisclosureKeepsItsWithheldElement(t *testing.T) {
	const did = "did:example:sd-nested"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen p256: %v", err)
	}
	resolver := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &priv.PublicKey)))
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	type prover interface {
		AddProofByProvider(signer.SignerProvider, ...vc.CredentialOpt) error
	}
	type presenter interface {
		Present([]string) (vc.Credential, error)
	}

	for _, b := range []struct {
		name  string
		ctx   []interface{}
		build func(vc.CredentialContents, ...vc.CredentialOpt) (vc.Credential, error)
	}{
		{
			name: "vc+sd-jwt",
			ctx:  []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
			build: func(c vc.CredentialContents, o ...vc.CredentialOpt) (vc.Credential, error) {
				return vc.NewJOSECredential(c, o...)
			},
		},
	} {
		t.Run(b.name, func(t *testing.T) {
			cred, err := b.build(vc.CredentialContents{
				Context:   b.ctx,
				ID:        "urn:uuid:sd-nested",
				Issuer:    did,
				Types:     []string{"VerifiableCredential"},
				ValidFrom: time.Now().Add(-time.Hour),
				Subject: []vc.Subject{{ID: "did:example:subject", CustomFields: map[string]interface{}{
					"skills": []interface{}{"go", "rust"},
				}}},
			},
				vc.WithSDSelectivePaths([]string{
					"credentialSubject.skills[1]", "credentialSubject.skills"}),
				vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
			if err != nil {
				t.Fatalf("issue: %v", err)
			}
			if err := cred.(prover).AddProofByProvider(prov, vc.WithResolver(resolver)); err != nil {
				t.Fatalf("sign: %v", err)
			}

			serialized, err := cred.Serialize()
			if err != nil {
				t.Fatalf("serialize: %v", err)
			}
			token, ok := serialized.(string)
			if !ok {
				t.Fatalf("serialized credential is %T, want string", serialized)
			}

			// Pick out the disclosure for skills itself; the other one is the
			// element inside it.
			var skillsOnly []string
			for _, d := range strings.Split(token, "~")[1:] {
				if d == "" {
					continue
				}
				raw, derr := base64.RawURLEncoding.DecodeString(d)
				if derr != nil {
					t.Fatalf("decode disclosure: %v", derr)
				}
				var arr []interface{}
				if json.Unmarshal(raw, &arr) == nil && len(arr) == 3 {
					if name, _ := arr[1].(string); name == "skills" {
						skillsOnly = append(skillsOnly, d)
					}
				}
			}
			if len(skillsOnly) != 1 {
				t.Fatalf("found %d disclosures named skills, want 1", len(skillsOnly))
			}

			presented, err := cred.(presenter).Present(skillsOnly)
			if err != nil {
				t.Fatalf("revealing skills while withholding skills[1] was refused: %v", err)
			}
			if err := presented.Verify(vc.WithResolver(resolver)); err != nil {
				t.Fatalf("verify: %v", err)
			}

			subject, ok := presented.ExtractField("credentialSubject").(map[string]interface{})
			if !ok {
				t.Fatalf("credentialSubject is %T, want an object", presented.ExtractField("credentialSubject"))
			}
			if _, leaked := subject["_sd"]; leaked {
				t.Errorf("credentialSubject carries _sd = %v", subject["_sd"])
			}
			skills, ok := subject["skills"].([]interface{})
			if !ok {
				t.Fatalf("skills is %T, want an array — the revealed claim should be back", subject["skills"])
			}
			// jose/sdjwt.Recreate removes undisclosed array elements (RFC 9901
			// section 7.1), so the array holds only the disclosed element.
			if len(skills) != 1 || skills[0] != "go" {
				t.Fatalf("skills = %v, want [go] with the withheld element removed", skills)
			}
		})
	}
}

// A "~" never appears in a valid JWT — base64url has no such character — so on
// the VC 1.1 path it can only mean the SD-JWT combined form, which that path no
// longer carries (#100). A plain JWT someone appended a "~" to used to parse as
// the plain JWT; it is refused now, while the plain JWT itself still parses and
// verifies unchanged.
func TestVC11_CombinedFormIsRefused(t *testing.T) {
	const did = "did:example:sd-legacy-tilde"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen p256: %v", err)
	}
	resolver := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &priv.PublicKey)))
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	cred, err := vc.NewJWTCredential(vc.CredentialContents{
		Context:   []interface{}{"https://www.w3.org/2018/credentials/v1"},
		ID:        "urn:uuid:sd-legacy-tilde",
		Issuer:    did,
		Types:     []string{"VerifiableCredential"},
		ValidFrom: time.Now().Add(-time.Hour),
		Subject:   []vc.Subject{{ID: "did:example:subject", CustomFields: map[string]interface{}{"name": "Alice"}}},
	}, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if err := cred.AddProofByProvider(prov, vc.WithResolver(resolver)); err != nil {
		t.Fatalf("sign: %v", err)
	}
	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	token, ok := serialized.(string)
	if !ok {
		t.Fatalf("serialized credential is %T, want string", serialized)
	}
	if strings.Contains(token, "~") {
		t.Fatalf("the fixture is not a plain JWT: %.40q...", token)
	}

	parsed, err := vc.ParseCredential([]byte(token), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("the plain JWT must still parse: %v", err)
	}
	if err := parsed.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("the plain JWT must still verify: %v", err)
	}

	for _, suffix := range []string{"~", "~~"} {
		t.Run("suffix "+strconv.Quote(suffix), func(t *testing.T) {
			_, err := vc.ParseCredential([]byte(token+suffix), vc.WithResolver(resolver))
			if !errors.Is(err, vc.ErrSDJWTRequiresJOSE) {
				t.Fatalf("err = %v, want ErrSDJWTRequiresJOSE", err)
			}
		})
	}
}

// A claim the caller concealed is in a disclosure and not in the contents, so
// the builder has to read it there: Verify holds the credential with the claim
// disclosed to the data model.
func TestSDJWT_PrebuiltDisclosuresHoldTheDataModel(t *testing.T) {
	const did = "did:example:sd-prebuilt-model"
	resolver, _, p256 := dualCurveDID(t, did)
	key, res := vc.WithVerificationMethodKey("key-2"), vc.WithResolver(resolver)
	for name, tc := range map[string]struct {
		claim   interface{}
		refused bool
	}{
		"a value the context defines": {"x", false},
		"a term no context defines":   {map[string]interface{}{"notDefined": 1}, true},
		"a malformed @context":        {map[string]interface{}{"@context": 5}, true},
		"a relative id":               {map[string]interface{}{"id": "relative"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			built, err := sdjwt.BuildDisclosures(sdjwt.BuildDisclosuresInput{
				VC:             map[string]interface{}{"credentialSubject": map[string]interface{}{"hidden": tc.claim, "shown": "1"}},
				SelectivePaths: []string{"credentialSubject.hidden"},
			})
			if err != nil {
				t.Fatal(err)
			}
			subject, ok := built.ProcessedVC["credentialSubject"].(map[string]interface{})
			if !ok {
				t.Fatalf("processed subject is %T", built.ProcessedVC["credentialSubject"])
			}
			cred, err := vc.NewJOSECredential(vc.CredentialContents{
				Context: []interface{}{"https://www.w3.org/ns/credentials/v2", map[string]interface{}{
					"hidden": "https://example.org/hidden", "shown": "https://example.org/shown",
				}},
				Issuer:  did,
				Types:   []string{"VerifiableCredential"},
				Subject: []vc.Subject{{ID: "did:example:subject", CustomFields: subject}},
			}, vc.WithSDDisclosures(built.Disclosures), key, res)
			if tc.refused {
				if !errors.Is(err, vc.ErrNonConformingDocument) {
					t.Fatalf("err = %v, want ErrNonConformingDocument at build", err)
				}
				if strings.Contains(err.Error(), "invalid SD-JWT disclosures") {
					t.Errorf("err = %v, want no blame on the disclosures, which match", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := cred.AddProofByProvider(p256, res); err != nil {
				t.Fatal(err)
			}
			if err := cred.Verify(res); err != nil {
				t.Errorf("verify: %v", err)
			}
		})
	}
}
