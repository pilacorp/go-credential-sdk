package didv2

import (
	"testing"

	"github.com/pilacorp/go-credential-sdk/didv2/did"
)

// WithDIDConfig copies field by field: a field missing there is dropped silently on
// the GenerateDIDTX path.
func TestWithDIDConfig_CarriesExtraVMs(t *testing.T) {
	src := &DIDConfig{
		Method:   DefaultMethod,
		ExtraVMs: []did.VerificationMethodSpec{did.NewSpec(did.NewSecp256k1VM("did:nda:0xabc", "#key-2", "0x03"))},
	}

	var dst DIDConfig
	WithDIDConfig(src)(&dst)

	if len(dst.ExtraVMs) != 1 {
		t.Fatalf("ExtraVMs dropped by WithDIDConfig: %+v", dst.ExtraVMs)
	}
	if dst.ExtraVMs[0].VM.Id != "did:nda:0xabc#key-2" {
		t.Fatalf("unexpected verification method: %+v", dst.ExtraVMs[0].VM)
	}
}

func TestWithVerificationMethods_Appends(t *testing.T) {
	var cfg DIDConfig

	WithVerificationMethods(did.NewSpec(did.NewSecp256k1VM("did:nda:0xabc", "#key-2", "0x03")))(&cfg)
	WithVerificationMethods(did.NewSpec(did.NewSecp256k1VM("did:nda:0xabc", "#key-3", "0x04")))(&cfg)

	if len(cfg.ExtraVMs) != 2 {
		t.Fatalf("expected 2 specs, got %d", len(cfg.ExtraVMs))
	}
}

// The P-256 VM is opt-in, under the current name of the option and the released
// one, and WithDIDConfig carries the flag.
func TestP256Multikey_OptIn(t *testing.T) {
	for name, option := range map[string]func() DIDOption{
		"WithP256Multikey":           WithP256Multikey,
		"WithP256VerificationMethod": WithP256VerificationMethod,
	} {
		var cfg DIDConfig
		if cfg.EnableP256VM {
			t.Fatal("EnableP256VM must default to false")
		}

		option()(&cfg)
		if !cfg.EnableP256VM {
			t.Fatalf("%s did not set the flag", name)
		}

		var dst DIDConfig
		WithDIDConfig(&cfg)(&dst)
		if !dst.EnableP256VM {
			t.Fatal("EnableP256VM dropped by WithDIDConfig")
		}
	}
}

// The JsonWebKey VM is opt-in, and WithDIDConfig carries the flag.
func TestSecp256k1JWK_OptIn(t *testing.T) {
	var cfg DIDConfig
	if cfg.EnableSecp256k1JWK {
		t.Fatal("EnableSecp256k1JWK must default to false")
	}

	WithSecp256k1JWK()(&cfg)
	if !cfg.EnableSecp256k1JWK {
		t.Fatal("WithSecp256k1JWK did not set the flag")
	}

	var dst DIDConfig
	WithDIDConfig(&cfg)(&dst)
	if !dst.EnableSecp256k1JWK {
		t.Fatal("EnableSecp256k1JWK dropped by WithDIDConfig")
	}
}
