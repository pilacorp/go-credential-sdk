package vcdm

import (
	"encoding/base64"
	"runtime"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
)

func TestCutEnvelopedDataURL(t *testing.T) {
	for _, tc := range []struct {
		name      string
		id        string
		wantOK    bool
		wantMedia string
		wantToken string
	}{
		{
			name:      "vc+jwt",
			id:        "data:application/vc+jwt,eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0.c2ln",
			wantOK:    true,
			wantMedia: MediaTypeVCJWT,
			wantToken: "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0.c2ln",
		},
		{
			name:      "vc+sd-jwt",
			id:        "data:application/vc+sd-jwt,eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0.c2ln~disc1~",
			wantOK:    true,
			wantMedia: MediaTypeVCSDJWT,
			wantToken: "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0.c2ln~disc1~",
		},
		{
			name:      "mixed case prefix",
			id:        "DATA:Application/VC+JWT,eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0.c2ln",
			wantOK:    true,
			wantMedia: MediaTypeVCJWT,
			wantToken: "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0.c2ln",
		},
		{
			name:      "empty token",
			id:        "data:application/vc+jwt,",
			wantOK:    true,
			wantMedia: MediaTypeVCJWT,
			wantToken: "",
		},
		{
			name:   "other media type",
			id:     "data:application/jwt,eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0.c2ln",
			wantOK: false,
		},
		{
			name:   "no comma",
			id:     "data:application/vc+jwt",
			wantOK: false,
		},
		{
			name:   "plain URL",
			id:     "https://example.com/vc/1",
			wantOK: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mediaType, token, ok := CutEnvelopedDataURL(tc.id)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if mediaType != tc.wantMedia {
				t.Fatalf("mediaType = %q, want %q", mediaType, tc.wantMedia)
			}
			if token != tc.wantToken {
				t.Fatalf("token = %q, want %q", token, tc.wantToken)
			}
		})
	}
}

// A COSE_Sign1 token is binary, so its envelope is a base64 data: URL.
func TestCutEnvelopedDataURL_COSE(t *testing.T) {
	for _, id := range []string{"data:application/vc+cose;base64,AAEC", "DATA:Application/VC+COSE;BASE64,AAEC"} {
		mt, token, ok := CutEnvelopedDataURL(id)
		if !ok || mt != MediaTypeVCCOSE || token != "AAEC" {
			t.Fatalf("CutEnvelopedDataURL(%q) = %q, %q, %v", id, mt, token, ok)
		}
	}
	if _, _, ok := CutEnvelopedDataURL("data:application/vc+cose,AAEC"); ok {
		t.Fatal("a vc+cose data: URL without ;base64 was accepted")
	}
}

// The id a presentation writes is the one every reader cuts back.
func TestEnvelopedDataURL(t *testing.T) {
	for _, mt := range []string{MediaTypeVCJWT, MediaTypeVCSDJWT, MediaTypeVCCOSE} {
		id, ok := EnvelopedDataURL(mt, "AAEC")
		if !ok {
			t.Fatalf("EnvelopedDataURL(%q) refused", mt)
		}
		if gotMT, token, ok := CutEnvelopedDataURL(id); !ok || gotMT != mt || token != "AAEC" {
			t.Fatalf("CutEnvelopedDataURL(%q) = %q, %q, %v", id, gotMT, token, ok)
		}
	}
	if _, ok := EnvelopedDataURL("vp+cose", "AAEC"); ok {
		t.Fatal("EnvelopedDataURL wrote an id for a media type no reader opens")
	}
}

// VCDM 2.0 §4.13, as both the vp+jwt gate and vc.ParseCredential apply it.
func TestOpenEnvelope(t *testing.T) {
	seg := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	jwtTok := seg(`{"alg":"ES256","typ":"vc+jwt"}`) + "." + seg(`{}`) + ".c2ln"
	sdTok := seg(`{"alg":"ES256","typ":"vc+sd-jwt"}`) + "." + seg(`{}`) + ".c2ln~"
	entry := func(ctx interface{}, id string) map[string]interface{} {
		return map[string]interface{}{"@context": ctx, "type": TypeEnvelopedVC, "id": id}
	}
	for _, tc := range []struct {
		name    string
		entry   map[string]interface{}
		wantErr string
	}{
		{"vc+jwt", entry(ContextV2, "data:application/vc+jwt,"+jwtTok), ""},
		{"vc+sd-jwt", entry([]interface{}{ContextV2}, "data:application/vc+sd-jwt,"+sdTok), ""},
		{"no @context", entry(nil, "data:application/vc+jwt,"+jwtTok), "@context must include"},
		{"v1 @context", entry(ContextV1, "data:application/vc+jwt,"+jwtTok), "@context must include"},
		{"not a data: URL", entry(ContextV2, "https://example.com/vc/1"), "must be a data: URL"},
		{"a second id under another case", map[string]interface{}{"@context": ContextV2, "type": TypeEnvelopedVC, "id": "data:application/vc+jwt," + jwtTok, "Id": "data:application/vc+jwt,other"}, ""},
		{"only an Id", map[string]interface{}{"@context": ContextV2, "type": TypeEnvelopedVC, "Id": "data:application/vc+jwt," + jwtTok}, "must be a data: URL"},
		{"no token", entry(ContextV2, "data:application/vc+jwt,"), "no token"},
		{"vc+jwt token under vc+sd-jwt", entry(ContextV2, "data:application/vc+sd-jwt,"+jwtTok), "typ is not application/vc+sd-jwt"},
		{"vc+sd-jwt token under vc+jwt", entry(ContextV2, "data:application/vc+jwt,"+sdTok), "typ is not application/vc+jwt"},
		{"token without typ", entry(ContextV2, "data:application/vc+jwt,"+seg(`{"alg":"ES256"}`)+".e30.c2ln"), "typ is not"},
		{"a second type beside it", map[string]interface{}{"@context": ContextV2, "type": []interface{}{TypeEnvelopedVC, "Other"}, "id": "data:application/vc+jwt," + jwtTok}, "type must be"},
		{"type as a one-element array", map[string]interface{}{"@context": ContextV2, "type": []interface{}{TypeEnvelopedVC}, "id": "data:application/vc+jwt," + jwtTok}, ""},
		{"wrong type", map[string]interface{}{"@context": ContextV2, "type": "VerifiableCredential", "id": "data:application/vc+jwt," + jwtTok}, "type must be"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, token, err := OpenEnvelope(tc.entry)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if token != jwtTok && token != sdTok {
					t.Fatalf("token = %q, want the one id carries", token)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// OpenEnvelope holds a vc+cose envelope to the same rules as a JOSE one: one
// base64 spelling, a COSE_Sign1 token, and a typ naming the media type.
func TestOpenEnvelope_COSE(t *testing.T) {
	sign := func(typ string) string {
		prot := cose.Protected{Alg: -7, Typ: typ}
		raw, err := cose.Sign1(prot, []byte(`{}`), func([]byte) ([]byte, error) { return make([]byte, 64), nil })
		if err != nil {
			t.Fatalf("sign1: %v", err)
		}
		return base64.StdEncoding.EncodeToString(raw)
	}
	good := sign("application/vc+cose")
	entry := func(token string) map[string]interface{} {
		return map[string]interface{}{"@context": ContextV2, "type": TypeEnvelopedVC,
			"id": "data:application/vc+cose;base64," + token}
	}
	for _, tc := range []struct {
		name, token, wantErr string
	}{
		{"vc+cose", good, ""},
		{"typ without application/", sign("vc+cose"), "typ is not application/vc+cose"},
		{"typ in upper case with a parameter", sign("Application/VC+COSE; x=y"), ""},
		{"vp+cose token", sign("application/vp+cose"), "typ is not application/vc+cose"},
		{"no typ", sign(""), "typ is not application/vc+cose"},
		{"line break in the base64", good[:8] + "\n" + good[8:], "line break"},
		{"not base64", "!!!!", "base64"},
		{"a JWS under vc+cose", base64.StdEncoding.EncodeToString([]byte("eyJhbGciOiJFUzI1NiJ9.e30.c2ln")), "COSE_Sign1"},
		{"cut inside the protected header", good[:16], "COSE_Sign1"},
		{"indefinite-length protected bstr", indefiniteProtected(t, "application/vc+cose"), ""},
		{"indefinite-length protected bstr, vp+cose", indefiniteProtected(t, "application/vp+cose"), "typ is not application/vc+cose"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mediaType, _, err := OpenEnvelope(entry(tc.token))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if mediaType != MediaTypeVCCOSE {
					t.Fatalf("media type = %q, want %q", mediaType, MediaTypeVCCOSE)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// indefiniteProtected is the base64 of a COSE_Sign1 whose protected bstr is
// written in indefinite length, one chunk, with typ.
func indefiniteProtected(t *testing.T, typ string) string {
	t.Helper()
	raw, err := cose.Sign1(cose.Protected{Alg: -7, Typ: typ}, []byte(`{}`), func([]byte) ([]byte, error) { return make([]byte, 64), nil })
	if err != nil {
		t.Fatal(err)
	}
	// raw is d2 84 58 <n> <protected> ...: the protected map is 24 to 255
	// bytes, so its bstr head is two bytes. It becomes one chunk of an
	// indefinite-length bstr.
	if raw[2] != 0x58 {
		t.Fatalf("protected bstr head %#x, want 0x58", raw[2])
	}
	end := 4 + int(raw[3])
	out := append([]byte{0xd2, 0x84, 0x5f}, raw[2:end]...)
	out = append(append(out, 0xff), raw[end:]...)
	return base64.StdEncoding.EncodeToString(out)
}

// The typ is in the protected header, at the start of the message: opening a
// vc+cose envelope decodes that much of the base64, as a JWS envelope decodes
// only its header segment, so a large credential is decoded once, by its
// parser, not also here.
func TestOpenEnvelope_COSEDecodesOnlyTheHeader(t *testing.T) {
	raw, err := cose.Sign1(cose.Protected{Alg: -7, Typ: "application/vc+cose"}, make([]byte, 10<<20),
		func([]byte) ([]byte, error) { return make([]byte, 64), nil })
	if err != nil {
		t.Fatal(err)
	}
	entry := map[string]interface{}{"@context": ContextV2, "type": TypeEnvelopedVC,
		"id": "data:application/vc+cose;base64," + base64.StdEncoding.EncodeToString(raw)}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, _, err := OpenEnvelope(entry); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if n := after.TotalAlloc - before.TotalAlloc; n > 1<<20 {
		t.Fatalf("OpenEnvelope allocated %d bytes for a 10 MB credential, want only its header decoded", n)
	}
}
