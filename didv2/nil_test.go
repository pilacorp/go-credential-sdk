package didv2_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pilacorp/go-credential-sdk/didv2"
	"github.com/pilacorp/go-credential-sdk/didv2/attribute"
	"github.com/pilacorp/go-credential-sdk/didv2/did"
	"github.com/pilacorp/go-credential-sdk/didv2/didcontract"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/signeraddr"
	"github.com/pilacorp/go-credential-sdk/didv2/issuer"
	"github.com/pilacorp/go-credential-sdk/didv2/signer"
	"github.com/pilacorp/go-credential-sdk/didv2/subdid"
)

// A nil or zero receiver is what a caller holds who went on after a
// constructor failed: it gets an error, not a panic.
func TestNilOrZeroReceiverIsAnError(t *testing.T) {
	for _, tt := range []struct {
		recv any
		want string
	}{
		{(*didv2.DIDGenerator)(nil), "not initialized"},
		{&didv2.DIDGenerator{}, "not initialized"},
		{(*didcontract.Contract)(nil), "not initialized"},
		{&didcontract.Contract{}, "not initialized"},
		{(*signer.DefaultProvider)(nil), "is nil"},
		{&signer.DefaultProvider{}, "is nil"},
		{(*attribute.Record)(nil), "is nil"},
		{(*subdid.Verifier)(nil), "verifier is nil"},
	} {
		v := reflect.ValueOf(tt.recv)
		checked := 0
		for i := range v.NumMethod() {
			m := v.Type().Method(i)
			if n := m.Type.NumOut(); n == 0 || m.Type.Out(n-1) != reflect.TypeFor[error]() {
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

// call calls fn with zero arguments and opts, and returns its last result.
func call(t *testing.T, name string, fn reflect.Value, opts ...any) (err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s panics: %v", name, r)
			err = nil
		}
	}()
	n := fn.Type().NumIn()
	if fn.Type().IsVariadic() {
		n--
	}
	in := make([]reflect.Value, n)
	for i := range in {
		in[i] = reflect.Zero(fn.Type().In(i))
	}
	for _, opt := range opts {
		in = append(in, reflect.ValueOf(opt))
	}
	out := fn.Call(in)
	err, _ = out[len(out)-1].Interface().(error)
	return err
}

func TestNilOptionOrArgumentIsAnError(t *testing.T) {
	key, err := did.GenerateECDSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	s, err := signer.NewDefaultProvider(key.GetPrivateKeyHex())
	if err != nil {
		t.Fatal(err)
	}
	// Nothing listens on the RPC address: the option is refused before a call.
	g, err := didv2.NewDIDGenerator(didv2.WithRPC("http://127.0.0.1:1"))
	if err != nil {
		t.Fatal(err)
	}
	type entry struct {
		call func() error
		want string
	}
	entries := map[string]entry{
		"NewDIDGenerator": {func() error { _, err := didv2.NewDIDGenerator(nil); return err }, "a nil DIDOption"},
		"GenerateSubDID": {func() error {
			_, err := subdid.GenerateSubDID("", "", "", did.DIDTypePeople, nil, s, s, nil)
			return err
		}, "a nil "},
		"HasRole": {func() error {
			_, err := didcontract.HasRole(t.Context(), nil, common.Address{}, [32]byte{}, common.Address{})
			return err
		}, "caller is required"},
		"SignPayload": {func() error {
			_, err := issuer.SignPayload(make([]byte, 32), nil)
			return err
		}, "signer is required"},
		"address of a nil signer": {func() error {
			_, err := signeraddr.Of("did signer", (*signer.DefaultProvider)(nil))
			return err
		}, "is not an Ethereum address"},
		"address of a zero signer": {func() error {
			_, err := signeraddr.Of("did signer", &signer.DefaultProvider{})
			return err
		}, "is not an Ethereum address"},
	}
	v := reflect.ValueOf(g)
	for i := range v.NumMethod() {
		m := v.Type().Method(i)
		if m.Type.IsVariadic() && m.Type.In(m.Type.NumIn()-1) == reflect.TypeFor[[]didv2.DIDOption]() {
			entries[m.Name] = entry{func() error { return call(t, m.Name, v.Method(i), didv2.DIDOption(nil)) }, "a nil DIDOption"}
		}
	}
	for name, tt := range entries {
		if err := tt.call(); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s = %v, want %q", name, err, tt.want)
		}
	}
}
