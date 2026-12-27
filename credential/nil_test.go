// Package credential_test holds what every package under credential owes a
// caller: a call that cannot be carried out answers with an error.
package credential_test

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	credentialstatus "github.com/pilacorp/go-credential-sdk/credential/common/credential-status"
	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vcanchor"
	"github.com/pilacorp/go-credential-sdk/credential/vccontract"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose"
)

type stubSigner struct{}

func (stubSigner) Sign([]byte) ([]byte, error) { return nil, errors.New("signed") }

// samples are arguments that pass the checks made before the one under test.
var samples = map[reflect.Type]any{
	reflect.TypeFor[string]():                              strings.Repeat("01", 32), // also a private key
	reflect.TypeFor[[]byte]():                              []byte("{}"),
	reflect.TypeFor[signer.SignerProvider]():               stubSigner{},
	reflect.TypeFor[verificationmethod.ResolverProvider](): verificationmethod.NewStaticResolver(),
	reflect.TypeFor[*dto.Proof]():                          &dto.Proof{Type: "DataIntegrityProof", Signature: []byte{1}},
	reflect.TypeFor[vc.CredentialData]():                   vc.CredentialData{},
}

// call calls fn, with its variadic argument, if any, a single nil, and returns
// its last result. A panic fails t.
func call(t *testing.T, name string, fn reflect.Value) error {
	t.Helper()
	return callWith(t, name, fn, nil)
}

// callWith is call with last, unless it is nil, as the variadic argument.
func callWith(t *testing.T, name string, fn reflect.Value, last any) (err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s panics: %v", name, r)
			err = nil
		}
	}()
	in := make([]reflect.Value, fn.Type().NumIn())
	for i := range in {
		at := fn.Type().In(i)
		if fn.Type().IsVariadic() && i == len(in)-1 {
			in[i] = reflect.Zero(at.Elem())
			if last != nil {
				in[i] = reflect.ValueOf(last)
			}
		} else if v, ok := samples[at]; ok {
			in[i] = reflect.ValueOf(v)
		} else {
			in[i] = reflect.Zero(at)
		}
	}
	out := fn.Call(in)
	err, _ = out[len(out)-1].Interface().(error)
	return err
}

func returnsError(m reflect.Type) bool {
	return m.NumOut() > 0 && m.Out(m.NumOut()-1) == reflect.TypeFor[error]()
}

// A nil receiver is what a caller holds who went on after New or Parse failed.
func TestNilReceiverIsAnError(t *testing.T) {
	const credential, presentation = "credential is nil", "presentation is nil"
	for _, tt := range []struct {
		recv any
		want string
		// skip names the methods whose answer does not depend on the receiver,
		// or that read nil as no data.
		skip []string
	}{
		{recv: (*vc.JSONCredential)(nil), want: credential},
		{recv: (*vc.JWTCredential)(nil), want: credential, skip: []string{"DecodedDisclosures", "Present"}},
		{recv: (*vc.JOSECredential)(nil), want: credential},
		{recv: (*vc.COSECredential)(nil), want: credential},
		{recv: (*vc.ECDSASDCredential)(nil), want: credential},
		{recv: &vc.ECDSASDCredential{}, want: credential},
		{recv: (*vp.JSONPresentation)(nil), want: presentation},
		{recv: (*vp.JWTPresentation)(nil), want: presentation},
		{recv: (*vp.JOSEPresentation)(nil), want: presentation},
		{recv: (*vp.COSEPresentation)(nil), want: presentation},
		{recv: (*jsonmap.JSONMap)(nil), want: " is nil", skip: []string{"ToMap", "CheckProofCount"}},
		{recv: (*jwt.JWTSigner)(nil), want: "signer cannot be nil"},
		{recv: (*jwt.JWTVerifier)(nil), want: "jwt verifier is nil"},
		{recv: (*signer.DefaultProvider)(nil), want: "private key is nil"},
		{recv: (*signer.P256Provider)(nil), want: "p256 signer is nil"},
		{recv: &signer.P256Provider{}, want: "p256 signer is nil"},
		{recv: (*signer.RSAProvider)(nil), want: "rsa signer is nil"},
		{recv: &signer.RSAProvider{}, want: "rsa signer is nil"},
		{recv: (*verificationmethod.HTTPResolver)(nil), want: "resolver is nil"},
		{recv: (*verificationmethod.StaticResolver)(nil), want: "resolver is nil"},
		{recv: (*verificationmethod.VerificationMethodEntry)(nil), want: "verification method is nil", skip: []string{"MarshalJSON", "UnmarshalJSON"}},
		{recv: (*credentialstatus.Client)(nil), want: "client is nil"},
		{recv: &credentialstatus.Client{}, want: "client is nil"},
		{recv: (*credentialstatus.StatusList)(nil), want: "status list is nil"},
		{recv: (*vcanchor.Batch)(nil), want: "batch is nil"},
		{recv: (*vcanchor.Manager)(nil), want: "store is required"},
		{recv: (*vccontract.CredentialRegistry)(nil), want: "registry is not initialized"},
	} {
		v := reflect.ValueOf(tt.recv)
		checked := 0
		for i := range v.NumMethod() {
			m := v.Type().Method(i)
			if !returnsError(m.Type) || slices.Contains(tt.skip, m.Name) {
				continue
			}
			checked++
			name := v.Type().String() + "." + m.Name
			if err := call(t, name, v.Method(i)); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("%s = %v, want %q", name, err, tt.want)
			}
		}
		if checked == 0 {
			t.Errorf("%T: no method was checked", tt.recv)
		}
	}
}

// A nil option panics when it is applied, and skipping it would drop a check
// the caller may believe it asked for.
func TestNilOptionIsAnError(t *testing.T) {
	entries := map[string]any{
		"vc.NewJSONCredential":               vc.NewJSONCredential,
		"vc.NewJWTCredential":                vc.NewJWTCredential,
		"vc.NewJOSECredential":               vc.NewJOSECredential,
		"vc.NewCOSECredential":               vc.NewCOSECredential,
		"vc.NewECDSASDCredential":            vc.NewECDSASDCredential,
		"vc.ParseCredential":                 vc.ParseCredential,
		"vc.ParseCredentialWithValidation":   vc.ParseCredentialWithValidation,
		"vc.ParseJSONCredential":             vc.ParseJSONCredential,
		"vc.ParseJWTCredential":              vc.ParseJWTCredential,
		"vc.ParseJOSECredential":             vc.ParseJOSECredential,
		"vc.ParseCOSECredential":             vc.ParseCOSECredential,
		"vc.ParseECDSASDCredential":          vc.ParseECDSASDCredential,
		"vc.ParseRenderMethods":              vc.ParseRenderMethods,
		"vp.NewJSONPresentation":             vp.NewJSONPresentation,
		"vp.NewJWTPresentation":              vp.NewJWTPresentation,
		"vp.NewJOSEPresentation":             vp.NewJOSEPresentation,
		"vp.NewCOSEPresentation":             vp.NewCOSEPresentation,
		"vp.ParsePresentation":               vp.ParsePresentation,
		"vp.ParsePresentationWithValidation": vp.ParsePresentationWithValidation,
		"vp.ParseJSONPresentation":           vp.ParseJSONPresentation,
		"vp.ParseJWTPresentation":            vp.ParseJWTPresentation,
		"vp.ParseJOSEPresentation":           vp.ParseJOSEPresentation,
		"vp.ParseCOSEPresentation":           vp.ParseCOSEPresentation,
		// These return no error, so the first call on what they made does.
		"verificationmethod.NewHTTPResolver": func(opt ...verificationmethod.Option) error {
			_, err := verificationmethod.NewHTTPResolver("https://did.example", opt...).ResolveDocument(t.Context(), "did:example:a")
			return err
		},
		"jwt.NewJWTVerifier": func(r verificationmethod.ResolverProvider, opt ...jwt.VerifierOption) error {
			return jwt.NewJWTVerifier(r, opt...).VerifyJWT("a.b.c")
		},
		"credentialstatus.NewClient": func(opt ...credentialstatus.Option) error {
			_, err := credentialstatus.NewClient(opt...).VerifyStatusList("https://status.example", "revocation", "did:example:a")
			return err
		},
		"credentialstatus.NewClient, unverified": func(opt ...credentialstatus.Option) error {
			_, err := credentialstatus.NewClient(opt...).FetchStatusListCredential("https://status.example")
			return err
		},
	}
	sd, err := vc.ParseECDSASDCredential([]byte(`{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],` +
		`"issuer":"did:example:a","credentialSubject":{"id":"did:example:b"}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, recv := range []any{
		sd, &vc.JSONCredential{}, &vc.JWTCredential{}, &vc.JOSECredential{}, &vc.COSECredential{},
		&vp.JSONPresentation{}, &vp.JWTPresentation{}, &vp.JOSEPresentation{}, &vp.COSEPresentation{},
		&jsonmap.JSONMap{},
	} {
		v := reflect.ValueOf(recv)
		for i := range v.NumMethod() {
			m := v.Type().Method(i)
			// The last argument decides: an option is a func, which a list of
			// limits or of claims to disclose is not.
			if !m.Type.IsVariadic() || m.Type.In(m.Type.NumIn()-1).Elem().Kind() != reflect.Func {
				continue
			}
			entries[v.Type().String()+"."+m.Name] = v.Method(i).Interface()
		}
	}
	for name, fn := range entries {
		err := call(t, name, reflect.ValueOf(fn))
		if !errors.Is(err, jose.ErrInvalidArgument) || !strings.Contains(err.Error(), "a nil ") {
			t.Errorf("%s with a nil option = %v, want one that says so", name, err)
		}
		// vp hands these on to vc, but only once it reads a credential.
		if in := reflect.TypeOf(fn); in.In(in.NumIn()-1) == reflect.TypeFor[[]vp.PresentationOpt]() {
			err := callWith(t, name, reflect.ValueOf(fn), vp.WithVCValidation(nil))
			if !errors.Is(err, jose.ErrInvalidArgument) || !strings.Contains(err.Error(), "WithVCValidation: ") {
				t.Errorf("%s with WithVCValidation(nil) = %v, want one that says so", name, err)
			}
		}
	}
}
