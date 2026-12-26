package did

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
)

func with(jwk map[string]any, k string, v any) map[string]any {
	out := maps.Clone(jwk)
	out[k] = v

	return out
}

func without(jwk map[string]any, k string) map[string]any {
	out := maps.Clone(jwk)
	delete(out, k)

	return out
}

// oneDocWithKey1 is the sample DID with only its secp256k1 key at #key-1.
func oneDocWithKey1() *DIDDocument {
	return GenerateDIDDocument(kHex, keysDID, "", keysDID, DIDTypePeople, nil)
}

func TestVMTypeFor_AcceptsPublicJWK(t *testing.T) {
	got, err := vmTypeFor(jsonWebKeyVM("#key-3", kJWK()))
	if err != nil {
		t.Fatalf("vmTypeFor: %v", err)
	}
	if got != jsonWebKeyVMType {
		t.Fatalf("type = %q, want %q", got, jsonWebKeyVMType)
	}

	if got, err := vmTypeFor(jsonWebKeyVM("#key-4", pJWK())); err != nil || got != jsonWebKeyVMType {
		t.Fatalf("P-256 JWK: type %q, err %v", got, err)
	}
}

// D0 with one change to its JWK. The numbers and x + p spellings were computed
// outside this package.
func TestValidate_RefusesAnyOtherJWK(t *testing.T) {
	const allowed = "want exactly kty, crv, alg, x, y"

	jwk := kJWK()
	cases := map[string]struct {
		jwk  map[string]any
		want string
	}{
		"no kty":                     {without(jwk, "kty"), "no kty"},
		"no crv":                     {without(jwk, "crv"), "no crv"},
		"no alg":                     {without(jwk, "alg"), "no alg"},
		"no x":                       {without(jwk, "x"), "no x"},
		"no y":                       {without(jwk, "y"), "no y"},
		"X for x":                    {with(without(jwk, "x"), "X", kX), "no x"},
		"kid":                        {with(jwk, "kid", "x"), allowed},
		"use":                        {with(jwk, "use", "sig"), allowed},
		"alg of the other curve":     {with(jwk, "alg", "ES256"), "want ES256K"},
		"alg in lower case":          {with(jwk, "alg", "es256k"), "want ES256K"},
		"alg of secp256k1 on P-256":  {with(pJWK(), "alg", "ES256K"), "want ES256"},
		"kty in lower case":          {with(jwk, "kty", "ec"), `kty "ec"`},
		"crv P-384":                  {with(jwk, "crv", "P-384"), `crv "P-384"`},
		"x a number":                 {with(jwk, "x", 42.0), "x must be a string"},
		"alg null":                   {with(jwk, "alg", nil), "alg must be a string"},
		"x padded":                   {with(jwk, "x", kX+"="), "publicKeyJwk x:"},
		"x in standard base64":       {with(jwk, "x", strings.ReplaceAll(kX, "-", "+")), "publicKeyJwk x:"},
		"x with a line break added":  {with(jwk, "x", kX[:20]+"\n"+kX[20:]), "publicKeyJwk x:"},
		"x with a line break inside": {with(jwk, "x", kX[:20]+"\n"+kX[21:]), "publicKeyJwk x:"},
		"y with a trailing bit":      {with(jwk, "y", kY[:42]+"R"), "publicKeyJwk y:"},
		"x of 31 bytes":              {with(jwk, "x", kX[:42]), "publicKeyJwk x:"},
		"x of another point":         {with(jwk, "x", kY), "not a point on secp256k1"},
		"secp256k1 point as P-256":   {with(with(jwk, "crv", "P-256"), "alg", "ES256"), "not a point on P-256"},
		"secp256k1 x plus the prime": {with(with(jwk, "x", kSmallXPlusP), "y", kSmallY), "not a point on secp256k1"},
		"P-256 x plus the prime":     {with(with(pJWK(), "x", pSmallXPlusP), "y", pSmallY), "not a point on P-256"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			doc := d0()
			doc.VerificationMethod[2].PublicKeyJwk = tc.jwk
			if err := doc.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Validate = %v, want an error with %q", err, tc.want)
			}
		})
	}

	t.Run("the points with a small x", func(t *testing.T) {
		doc := d0()
		doc.VerificationMethod = append(doc.VerificationMethod,
			jsonWebKeyVM("#key-4", with(with(jwk, "x", kSmallX), "y", kSmallY)),
			jsonWebKeyVM("#key-5", with(with(pJWK(), "x", pSmallX), "y", pSmallY)))
		if err := doc.Validate(); err != nil {
			t.Error(err)
		}
	})
}

// Points whose x is small enough that x plus the field prime fits 32 bytes.
const (
	kSmallX      = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"
	kSmallXPlusP = "_____________________________________v___DA"
	kSmallY      = "QhjyCubGRrNj22hgWCL7FCZMqNJYf91vvHUNWH52p-4"
	pSmallX      = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAU"
	pSmallXPlusP = "_____wAAAAEAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAQ"
	pSmallY      = "RZJDuapYGAb-kTvOmYF63hHKUDxk2aPFM0FcCDJI-8w"
)

func TestValidate_RefusesAPrivateJWKWithoutPrintingIt(t *testing.T) {
	doc := d0()
	doc.VerificationMethod[2].PublicKeyJwk["d"] = "SECRET"

	err := doc.Validate()
	if err == nil || !strings.Contains(err.Error(), "private key") {
		t.Fatalf("Validate = %v, want a private key error", err)
	}
	if strings.Contains(err.Error(), "SECRET") {
		t.Errorf("the error prints the private key: %v", err)
	}
}

func TestValidate_JWKBesideAnotherField(t *testing.T) {
	doc := d0()
	doc.VerificationMethod[2].PublicKeyHex = kHex

	err := doc.Validate()
	if err == nil || !strings.Contains(err.Error(), "publicKeyHex") || !strings.Contains(err.Error(), "publicKeyJwk") {
		t.Fatalf("Validate = %v, want an error that names both fields", err)
	}
}

func TestValidate_OneJWKMethodPerKey(t *testing.T) {
	if err := d0().Validate(); err != nil {
		t.Fatalf("one key as hex and JWK: %v", err)
	}

	doc := d0()
	doc.VerificationMethod = append(doc.VerificationMethod, jsonWebKeyVM("#key-4", kJWK()))
	if err := doc.Validate(); err == nil || !strings.Contains(err.Error(), "#key-3") || !strings.Contains(err.Error(), "#key-4") {
		t.Fatalf("Validate = %v, want an error that names both methods", err)
	}
}

func TestPublicKeyJwk(t *testing.T) {
	for crv, want := range map[string]map[string]any{"secp256k1": kJWK(), "P-256": pJWK()} {
		got, err := PublicKeyJwk(crv, want["x"].(string), want["y"].(string))
		if err != nil || !maps.Equal(got, want) {
			t.Errorf("PublicKeyJwk(%s) = %v, %v, want %v", crv, got, err, want)
		}
	}

	if got, err := PublicKeyJwk("P-384", kX, kY); got != nil || err == nil || !strings.Contains(err.Error(), `"P-384"`) {
		t.Errorf("PublicKeyJwk(P-384) = %v, %v, want no key and an error that names the curve", got, err)
	}
}

// One key may sit at #key-1 as hex and at #key-3 as JWK, but not twice as JWK.
func TestAddVerificationMethod_JWKBesideHexOnce(t *testing.T) {
	doc := oneDocWithKey1()
	if doc == nil {
		t.Fatal("GenerateDIDDocument returned nil")
	}

	id, err := doc.AddVerificationMethod(VerificationMethod{Id: "#key-3", PublicKeyJwk: kJWK()}, nil)
	if err != nil {
		t.Fatalf("add JWK beside the hex key: %v", err)
	}
	if id != keysDID+"#key-3" {
		t.Fatalf("id = %q", id)
	}
	if got := doc.FindVerificationMethod(id).Type; got != jsonWebKeyVMType {
		t.Fatalf("type defaulted to %q, want %q", got, jsonWebKeyVMType)
	}

	// Same point, members in another order: still the same key.
	again := map[string]any{"y": kY, "x": kX, "crv": "secp256k1", "alg": "ES256K", "kty": "EC"}
	_, err = doc.AddVerificationMethod(VerificationMethod{Id: "#key-4", PublicKeyJwk: again}, nil)
	if err == nil || !strings.Contains(err.Error(), `same public key already exists: "`+keysDID+`#key-3"`) {
		t.Fatalf("second JWK of the same key: got %v", err)
	}
}

func TestAddVerificationMethod_JWKPublishesCIDContext(t *testing.T) {
	doc := oneDocWithKey1()
	for _, c := range doc.Context {
		if c == cidContext {
			t.Fatalf("precondition: a hex-only document has no CID context: %v", doc.Context)
		}
	}

	if _, err := doc.AddVerificationMethod(VerificationMethod{Id: "#key-3", PublicKeyJwk: kJWK()}, nil); err != nil {
		t.Fatalf("AddVerificationMethod: %v", err)
	}

	n := 0
	for _, c := range doc.Context {
		if c == cidContext {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("CID context appears %d times in %v, want once", n, doc.Context)
	}
}

func TestNewSecp256k1JsonWebKeyVM_SampleKey(t *testing.T) {
	for name, keyHex := range map[string]string{
		"compressed":    kHex,
		"0x compressed": "0x" + kHex,
		"uncompressed":  "04" + kXY,
	} {
		t.Run(name, func(t *testing.T) {
			vm, err := NewSecp256k1JsonWebKeyVM(keysDID, "#key-3", keyHex)
			if err != nil {
				t.Fatalf("NewSecp256k1JsonWebKeyVM: %v", err)
			}

			want := VerificationMethod{
				Id: keysDID + "#key-3", Type: "JsonWebKey", Controller: keysDID,
				PublicKeyJwk: kJWK(),
			}
			gotJSON, _ := json.Marshal(vm)
			wantJSON, _ := json.Marshal(want)
			if string(gotJSON) != string(wantJSON) {
				t.Fatalf("got  %s\nwant %s", gotJSON, wantJSON)
			}
		})
	}
}

// RFC 7518 §6.2.1.2: x and y are the full coordinate length, leading zeros kept.
func TestNewSecp256k1JsonWebKeyVM_KeepsLeadingZeros(t *testing.T) {
	// The compressed point with x = 1.
	vm, err := NewSecp256k1JsonWebKeyVM(keysDID, "#key-3", "02"+strings.Repeat("00", 31)+"01")
	if err != nil {
		t.Fatalf("NewSecp256k1JsonWebKeyVM: %v", err)
	}
	if want := with(with(kJWK(), "x", kSmallX), "y", kSmallY); !maps.Equal(vm.PublicKeyJwk, want) {
		t.Errorf("JWK %v, want %v", vm.PublicKeyJwk, want)
	}
	if _, err := vmTypeFor(vm); err != nil {
		t.Fatalf("the VM it builds must pass vmTypeFor: %v", err)
	}
}

func TestNewSecp256k1JsonWebKeyVM_RejectsBadHex(t *testing.T) {
	for _, bad := range []string{"", "0x1234", "zz", strings.Repeat("00", 33)} {
		if _, err := NewSecp256k1JsonWebKeyVM(keysDID, "#key-3", bad); err == nil {
			t.Errorf("expected an error for %q", bad)
		}
	}
}

// A document holding #key-1 hex, #key-2 Multikey and #key-3 JWK of one scalar.
func TestGenerateDIDDocument_WithJsonWebKeyVM(t *testing.T) {
	kp, err := GenerateDualCurveKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	id := kp.GetDID("did:nda:testnet")

	p256VM, err := NewP256MultikeyVM(id, "#key-2", kp.P256PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := NewSecp256k1JsonWebKeyVM(id, "#key-3", kp.GetPublicKeyHex())
	if err != nil {
		t.Fatal(err)
	}

	doc := GenerateDIDDocument(kp.GetPublicKeyHex(), id, "", id, DIDTypePeople, nil, NewSpec(p256VM), NewSpec(jwk))
	if doc == nil {
		t.Fatal("GenerateDIDDocument returned nil")
	}
	if err := doc.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	key3 := doc.FindVerificationMethod("#key-3")
	if key3 == nil || key3.Type != jsonWebKeyVMType || key3.PublicKeyHex != "" {
		t.Fatalf("#key-3 = %+v", key3)
	}
	if keyOf(*key3) != keyOf(*doc.FindVerificationMethod("#key-1")) {
		t.Fatal("#key-3 does not hold the point of #key-1")
	}
	for _, kid := range []string{"#key-1", "#key-2", "#key-3"} {
		if !slices.Contains(doc.Authentication, id+kid) || !slices.Contains(doc.AssertionMethod, id+kid) {
			t.Errorf("%s missing from a relationship array", kid)
		}
	}
	if !strings.Contains(strings.Join(doc.Context, " "), cidContext) {
		t.Errorf("CID context missing: %v", doc.Context)
	}
}

func TestGenerateDIDDocument_JWKAloneAddsCIDContext(t *testing.T) {
	jwk, err := NewSecp256k1JsonWebKeyVM(keysDID, "#key-3", kHex)
	if err != nil {
		t.Fatal(err)
	}

	doc := GenerateDIDDocument(kHex, keysDID, "", keysDID, DIDTypePeople, nil, NewSpec(jwk))
	if doc == nil {
		t.Fatal("GenerateDIDDocument returned nil")
	}
	if got, want := strings.Join(doc.Context, " "),
		"https://www.w3.org/ns/did/v1 https://w3id.org/security/v1 "+cidContext; got != want {
		t.Fatalf("@context = %q, want %q", got, want)
	}
}

// A document read back from JSON (a registrar, the chain) carries the JWK as
// map[string]any with string values, and must still validate.
func TestValidate_JWKRoundTripsThroughJSON(t *testing.T) {
	jwk, err := NewSecp256k1JsonWebKeyVM(keysDID, "#key-3", kHex)
	if err != nil {
		t.Fatal(err)
	}
	doc := GenerateDIDDocument(kHex, keysDID, "", keysDID, DIDTypePeople, nil, NewSpec(jwk))

	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"publicKeyJwk":{"alg":"ES256K","crv":"secp256k1","kty":"EC","x":"`+kX+`","y":"`+kY+`"}`) {
		t.Fatalf("JWK not serialized with sorted members: %s", raw)
	}

	var back DIDDocument
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if err := back.Validate(); err != nil {
		t.Fatalf("Validate after a JSON round trip: %v", err)
	}
}
