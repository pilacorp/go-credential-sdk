package vcdm

import (
	"encoding/base64"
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
		{"no token", entry(ContextV2, "data:application/vc+jwt,"), "no token"},
		{"vc+jwt token under vc+sd-jwt", entry(ContextV2, "data:application/vc+sd-jwt,"+jwtTok), "typ is not application/vc+sd-jwt"},
		{"vc+sd-jwt token under vc+jwt", entry(ContextV2, "data:application/vc+jwt,"+sdTok), "typ is not application/vc+jwt"},
		{"token without typ", entry(ContextV2, "data:application/vc+jwt,"+seg(`{"alg":"ES256"}`)+".e30.c2ln"), "typ is not"},
		{"a second type beside it", map[string]interface{}{"@context": ContextV2, "type": []interface{}{TypeEnvelopedVC, "Other"}, "id": "data:application/vc+jwt," + jwtTok}, "type must be"},
		{"type as a one-element array", map[string]interface{}{"@context": ContextV2, "type": []interface{}{TypeEnvelopedVC}, "id": "data:application/vc+jwt," + jwtTok}, ""},
		{"wrong type", map[string]interface{}{"@context": ContextV2, "type": "VerifiableCredential", "id": "data:application/vc+jwt," + jwtTok}, "type must be"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := OpenEnvelope(tc.entry)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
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
		{"typ without application/", sign("vc+cose"), ""},
		{"vp+cose token", sign("application/vp+cose"), "typ is not application/vc+cose"},
		{"no typ", sign(""), "typ is not application/vc+cose"},
		{"line break in the base64", good[:8] + "\n" + good[8:], "line break"},
		{"not base64", "!!!!", "base64"},
		{"a JWS under vc+cose", base64.StdEncoding.EncodeToString([]byte("eyJhbGciOiJFUzI1NiJ9.e30.c2ln")), "COSE_Sign1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := OpenEnvelope(entry(tc.token))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}
