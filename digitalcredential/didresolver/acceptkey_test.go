package didresolver

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/digitalcredential/issuerkey"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// keysWith runs Keys on the JSON of v at the fixed time, with accept as AcceptKey.
func keysWith(t *testing.T, v any, accept AcceptKeyFunc) ([]issuerkey.PublicKey, error) {
	t.Helper()
	return keysAt(t, v, now, accept)
}

// The rule of CID §2.2: a key verifies before its revoked and expires times and
// not at or after them, whatever reason the revocation states.
func TestDefaultAcceptKey(t *testing.T) {
	at := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	before, after := at.Add(-time.Second), at.Add(time.Second)
	for name, tc := range map[string]struct {
		k    KeyInfo
		want bool
	}{
		"no time":                {KeyInfo{At: at}, true},
		"revoked later":          {KeyInfo{At: at, Revoked: after}, true},
		"revoked at":             {KeyInfo{At: at, Revoked: at}, false},
		"revoked before":         {KeyInfo{At: at, Revoked: before}, false},
		"expires later":          {KeyInfo{At: at, Expires: after}, true},
		"expires at":             {KeyInfo{At: at, Expires: at}, false},
		"expires before":         {KeyInfo{At: at, Expires: before}, false},
		"revoked later, expired": {KeyInfo{At: at, Revoked: after, Expires: before}, false},
		"superseded, revoked":    {KeyInfo{At: at, Revoked: before, RevocationReason: "superseded"}, false},
		"superseded, later":      {KeyInfo{At: at, Revoked: after, RevocationReason: "superseded"}, true},
		"superseded, revoked at": {KeyInfo{At: at, Revoked: at, RevocationReason: "superseded"}, false},
		"superseded, expired":    {KeyInfo{At: at, Revoked: before, Expires: before, RevocationReason: "superseded"}, false},
		"compromised, revoked":   {KeyInfo{At: at, Revoked: before, RevocationReason: "keyCompromise"}, false},
		"no reason, revoked":     {KeyInfo{At: at, Revoked: before}, false},
		"other reason, revoked":  {KeyInfo{At: at, Revoked: before, RevocationReason: "cessationOfOperation"}, false},
		"other reason, expired":  {KeyInfo{At: at, Revoked: before, Expires: before, RevocationReason: "cessationOfOperation"}, false},
	} {
		if got := DefaultAcceptKey(tc.k); got != tc.want {
			t.Errorf("%s: DefaultAcceptKey = %v; want %v", name, got, tc.want)
		}
	}
}

// A verifier names the reasons it accepts a revoked key for, until the key
// expires; any other revoked key stays refused.
//
// credential/common/verification-method's TestUsableToVerifyAt holds the same
// rows for the root module: change them when the root's go.mod moves to a
// version of this module that has another rule.
func TestAcceptRevokedKeys(t *testing.T) {
	at := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	past, future := at.Add(-time.Hour), at.Add(time.Hour)
	var none time.Time
	accept, err := AcceptRevokedKeys("superseded", "cessationOfOperation")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name             string
		revoked, expires time.Time
		reason           string
		byDefault        bool
		accepted         bool
	}{
		{"no revoked time", none, none, "", true, true},
		{"superseded, no revoked time", none, none, "superseded", true, true},
		{"keyCompromise, no revoked time", none, none, "keyCompromise", true, true},

		{"no reason, revoked later", future, none, "", true, true},
		{"superseded, revoked later", future, none, "superseded", true, true},
		{"keyCompromise, revoked later", future, none, "keyCompromise", true, true},

		{"no reason, revoked now", at, none, "", false, false},
		{"superseded, revoked now", at, none, "superseded", false, true},
		{"keyCompromise, revoked now", at, none, "keyCompromise", false, false},

		{"no reason, revoked earlier", past, none, "", false, false},
		{"superseded, revoked earlier", past, none, "superseded", false, true},
		{"cessationOfOperation, revoked earlier", past, none, "cessationOfOperation", false, true},
		{"a reason not accepted, revoked earlier", past, none, "affiliationChanged", false, false},
		{"an accepted reason spelled otherwise", past, none, "Superseded", false, false},
		{"keyCompromise, revoked earlier", past, none, "keyCompromise", false, false},

		{"superseded, revoked earlier, expires later", past, future, "superseded", false, true},
		{"superseded, revoked earlier, expires now", past, at, "superseded", false, false},
		{"superseded, revoked earlier, expired", past, past, "superseded", false, false},
		{"superseded, revoked later, expired", future, past, "superseded", false, false},
		{"no reason, revoked earlier, expired", past, past, "", false, false},

		{"expires now", none, at, "", false, false},
		{"expires later", none, future, "", true, true},
	} {
		k := KeyInfo{Revoked: tc.revoked, Expires: tc.expires, RevocationReason: tc.reason, At: at}
		if got := DefaultAcceptKey(k); got != tc.byDefault {
			t.Errorf("%s: DefaultAcceptKey = %v; want %v", tc.name, got, tc.byDefault)
		}
		if got := accept(k); got != tc.accepted {
			t.Errorf("%s: AcceptRevokedKeys = %v; want %v", tc.name, got, tc.accepted)
		}
	}
}

// A list that could let in a key that may be in other hands gives no function.
func TestAcceptRevokedKeysRefusesAReasonNoVerifierMayAccept(t *testing.T) {
	for _, bad := range [][]string{nil, {""}, {"keyCompromise"}, {"superseded", ""}, {"superseded", "keyCompromise"}} {
		if accept, err := AcceptRevokedKeys(bad...); accept != nil || !errors.Is(err, jose.ErrInvalidArgument) {
			t.Errorf("%q: function returned %v, err = %v; want none and ErrInvalidArgument", bad, accept != nil, err)
		}
	}
}

// The function keeps the reasons it was given: changing the caller's slice
// later changes nothing.
func TestAcceptRevokedKeysKeepsItsOwnCopy(t *testing.T) {
	reasons := []string{"superseded"}
	accept, err := AcceptRevokedKeys(reasons...)
	if err != nil {
		t.Fatal(err)
	}
	reasons[0] = "keyCompromise"
	k := KeyInfo{Revoked: now.Add(-time.Hour), At: now, RevocationReason: "keyCompromise"}
	if accept(k) {
		t.Error("a compromised key was accepted")
	}
	if k.RevocationReason = "superseded"; !accept(k) {
		t.Error("a superseded key was refused")
	}
}

// AcceptKey is given what the document says, for keys in force as well, and
// its answer alone decides.
func TestAcceptKeyIsGivenWhatTheDocumentSays(t *testing.T) {
	past := now.Add(-time.Hour)
	later := now.Add(time.Hour)
	for name, tc := range map[string]struct {
		vm   map[string]any
		want KeyInfo
	}{
		"in force": {
			multikeyVM(),
			KeyInfo{ID: vmID, At: now},
		},
		"revoked later": {
			multikeyVM("revoked", later.Format(time.RFC3339)),
			KeyInfo{ID: vmID, Revoked: later, At: now},
		},
		"revoked with a reason": {
			multikeyVM("revoked", past.Format(time.RFC3339), "revocationReason", "superseded"),
			KeyInfo{ID: vmID, Revoked: past, RevocationReason: "superseded", At: now},
		},
		"expired": {
			multikeyVM("expires", past.Format(time.RFC3339)),
			KeyInfo{ID: vmID, Expires: past, At: now},
		},
		"revoked, expiry still ahead": {
			multikeyVM("revoked", past.Format(time.RFC3339), "expires", later.Format(time.RFC3339), "revocationReason", "keyCompromise"),
			KeyInfo{ID: vmID, Revoked: past, Expires: later, RevocationReason: "keyCompromise", At: now},
		},
	} {
		for _, accept := range []bool{true, false} {
			var got []KeyInfo
			keys, err := keysWith(t, document([]any{tc.vm}, []any{vmID}), func(k KeyInfo) bool {
				got = append(got, k)
				return accept
			})
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			if len(got) != 1 || got[0] != tc.want {
				t.Errorf("%s: AcceptKey got %+v; want one call with %+v", name, got, tc.want)
			}
			if (len(keys) == 1) != accept {
				t.Errorf("%s: AcceptKey returned %v but Keys returned %d keys", name, accept, len(keys))
			}
		}
	}
}

// Without AcceptKey, Keys applies DefaultAcceptKey to what the document says.
func TestKeysUsesDefaultAcceptKeyWithoutAcceptKey(t *testing.T) {
	past := now.Add(-time.Hour).Format(time.RFC3339)
	for name, tc := range map[string]struct {
		vm   map[string]any
		want int
	}{
		"in force":             {multikeyVM(), 1},
		"revoked superseded":   {multikeyVM("revoked", past, "revocationReason", "superseded"), 0},
		"superseded, expired":  {multikeyVM("revoked", past, "expires", past, "revocationReason", "superseded"), 0},
		"revoked other reason": {multikeyVM("revoked", past, "revocationReason", "cessationOfOperation"), 0},
		"revoked later":        {multikeyVM("revoked", now.Add(time.Hour).Format(time.RFC3339), "revocationReason", "superseded"), 1},
		"revoked compromised":  {multikeyVM("revoked", past, "revocationReason", "keyCompromise"), 0},
		"revoked, no reason":   {multikeyVM("revoked", past), 0},
		"expired":              {multikeyVM("expires", past), 0},
		"revoked at year one":  {multikeyVM("revoked", "0001-01-01T00:00:00Z"), 0},
		"expires at year one":  {multikeyVM("expires", "0001-01-01T00:00:00Z"), 0},
	} {
		if keys, err := keysWith(t, document([]any{tc.vm}, []any{vmID}), nil); err != nil || len(keys) != tc.want {
			t.Errorf("%s: keys = %d, err = %v; want %d", name, len(keys), err, tc.want)
		}
	}
}

// A method Keys cannot use never reaches AcceptKey, so it cannot bring back a
// key the document does not offer.
func TestAcceptKeyIsNotCalledForAKeyKeysCannotUse(t *testing.T) {
	other := "did:example:999"
	for name, doc := range map[string]map[string]any{
		"revoked at year one":    document([]any{multikeyVM("revoked", "0001-01-01T00:00:00Z")}, []any{vmID}),
		"expires at year one":    document([]any{multikeyVM("expires", "0001-01-01T00:00:00Z")}, []any{vmID}),
		"another controller":     document([]any{multikeyVM("controller", other)}, []any{vmID}),
		"another document":       document([]any{multikeyVM("id", other+"#k")}, []any{other + "#k"}),
		"not in assertionMethod": document([]any{multikeyVM()}, nil),
		"no key it can read":     document([]any{multikeyVM("publicKeyMultibase", "zBAD")}, []any{vmID}),
	} {
		calls := 0
		keys, err := keysWith(t, doc, func(KeyInfo) bool { calls++; return true })
		if err != nil || calls != 0 || len(keys) != 0 {
			t.Errorf("%s: calls = %d, keys = %d, err = %v; want no call and no key", name, calls, len(keys), err)
		}
	}
}

// Each method is judged on its own: after a rotation the new key verifies, and
// the old one beside it when the verifier accepts superseded; a compromised one
// never does.
func TestAcceptKeyJudgesEachMethod(t *testing.T) {
	past := now.Add(-time.Hour).Format(time.RFC3339)
	old := multikeyVM("id", "#old", "revoked", past, "revocationReason", "superseded")
	stolen := multikeyVM("id", "#stolen", "revoked", past, "revocationReason", "keyCompromise")
	fresh := multikeyVM("id", "#new")
	superseded, err := AcceptRevokedKeys("superseded")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		accept AcceptKeyFunc
		want   []string
	}{
		"default":             {nil, []string{testDID + "#new"}},
		"superseded accepted": {superseded, []string{testDID + "#old", testDID + "#new"}},
	} {
		keys, err := keysWith(t, document([]any{old, stolen, fresh}, []any{"#old", "#stolen", "#new"}), tc.accept)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, k := range keys {
			got = append(got, k.KID)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: KIDs = %v; want %v", name, got, tc.want)
		}
	}
}

// A method listed twice is judged once, whatever AcceptKey answers.
func TestAcceptKeyIsCalledOncePerMethod(t *testing.T) {
	for _, accept := range []bool{true, false} {
		calls := 0
		keys, err := keysWith(t, document([]any{multikeyVM()}, []any{vmID, "#k"}), func(KeyInfo) bool {
			calls++
			return accept
		})
		if err != nil || calls != 1 || (len(keys) == 1) != accept {
			t.Errorf("accept %v: calls = %d, keys = %d, err = %v; want 1 call", accept, calls, len(keys), err)
		}
	}
}

// CID 1.0 §1.3 and §3.3: a method whose members are not in the form §2.2 sets
// makes the document non-conforming, so no key of it verifies, and AcceptKey
// is never asked. A good method beside it does not save the document.
func TestKeysRefusesADocumentWithANonConformingMethod(t *testing.T) {
	past := now.Add(-time.Hour).Format(time.RFC3339)
	for name, bad := range map[string]map[string]any{
		"revoked not a time":       multikeyVM("id", "#bad", "revoked", "soon"),
		"revoked empty":            multikeyVM("id", "#bad", "revoked", ""),
		"revoked null":             multikeyVM("id", "#bad", "revoked", nil),
		"revoked, expires garbled": multikeyVM("id", "#bad", "revoked", past, "expires", "soon"),
		"expires not a string":     multikeyVM("id", "#bad", "expires", 1),
		"controller null":          multikeyVM("id", "#bad", "controller", nil),
		"no type":                  without(multikeyVM("id", "#bad"), "type"),
		"no controller":            without(multikeyVM("id", "#bad"), "controller"),
		"controller an array":      multikeyVM("id", "#bad", "controller", []any{testDID}),
		"type not a string":        multikeyVM("id", "#bad", "type", 1),
		"reason not a string":      multikeyVM("id", "#bad", "revoked", past, "revocationReason", 5),
		"JWK not a map":            without(multikeyVM("id", "#bad", "publicKeyJwk", "x"), "publicKeyMultibase"),
		"JWK kty not a string":     without(multikeyVM("id", "#bad", "publicKeyJwk", map[string]any{"kty": 1}), "publicKeyMultibase"),
		"two materials":            multikeyVM("id", "#bad", "publicKeyHex", "02aa"),
		"Multikey and JWK":         multikeyVM("id", "#bad", "publicKeyJwk", map[string]any{"kty": "EC"}),
		"expires one-digit hour":   multikeyVM("id", "#bad", "expires", "2099-01-01T0:00:00Z"),
		"expires comma fraction":   multikeyVM("id", "#bad", "expires", "2099-01-01T00:00:00,5Z"),
		"expires zone +15:00":      multikeyVM("id", "#bad", "expires", "2099-01-01T00:00:00+15:00"),
		"expires lower-case t":     multikeyVM("id", "#bad", "expires", "2099-01-01t00:00:00Z"),
	} {
		for where, doc := range map[string]map[string]any{
			"listed":   document([]any{bad, multikeyVM()}, []any{vmID}),
			"embedded": document([]any{multikeyVM()}, []any{bad, vmID}),
		} {
			calls := 0
			keys, err := keysWith(t, doc, func(KeyInfo) bool { calls++; return true })
			if !errors.Is(err, issuerkey.ErrNoUsableKey) || calls != 0 || len(keys) != 0 {
				t.Errorf("%s, %s: calls = %d, keys = %d, err = %v; want ErrNoUsableKey", name, where, calls, len(keys), err)
			}
		}
	}
}

func without(vm map[string]any, name string) map[string]any {
	delete(vm, name)
	return vm
}

// CID 1.0 §2.2 and §2.3 make each list a set, and DID Resolution §4 makes
// each metadata a structure: null or another type refuses the response.
func TestKeysRefusesNullSetsAndNonObjectMetadata(t *testing.T) {
	for name, doc := range map[string]map[string]any{
		"verificationMethod null":     {"id": testDID, "verificationMethod": nil, "assertionMethod": []any{vmID}},
		"assertionMethod null":        {"id": testDID, "verificationMethod": []any{multikeyVM()}, "assertionMethod": nil},
		"authentication null":         {"id": testDID, "verificationMethod": []any{multikeyVM()}, "assertionMethod": []any{vmID}, "authentication": nil},
		"didDocumentMetadata string":  {"id": testDID, "verificationMethod": []any{multikeyVM()}, "assertionMethod": []any{vmID}, "didDocumentMetadata": "x"},
		"didResolutionMetadata array": {"didDocument": document([]any{multikeyVM()}, []any{vmID}), "didResolutionMetadata": []any{}},
	} {
		if keys, err := keysWith(t, doc, nil); !errors.Is(err, issuerkey.ErrNoUsableKey) || len(keys) != 0 {
			t.Errorf("%s: keys = %d, err = %v; want ErrNoUsableKey", name, len(keys), err)
		}
	}
}

// Within one list, a reference and an embedded method of one id, or two
// embedded ones, must be the same method; an equal copy, its id relative or
// absolute, is no conflict.
func TestKeysRefusesTwoMethodsOfOneIdInOneList(t *testing.T) {
	revoked := multikeyVM("revoked", "2020-01-01T00:00:00Z", "revocationReason", "keyCompromise")
	for name, doc := range map[string]map[string]any{
		"reference and different copy":    document([]any{revoked}, []any{vmID, multikeyVM()}),
		"different copy and reference":    document([]any{revoked}, []any{multikeyVM(), vmID}),
		"two different embedded":          document(nil, []any{multikeyVM(), revoked}),
		"two different in authentication": {"id": testDID, "verificationMethod": []any{revoked}, "authentication": []any{vmID, multikeyVM()}, "assertionMethod": []any{vmID}},
	} {
		if keys, err := keysWith(t, doc, nil); !errors.Is(err, issuerkey.ErrNoUsableKey) || len(keys) != 0 {
			t.Errorf("%s: keys = %d, err = %v; want ErrNoUsableKey", name, len(keys), err)
		}
	}
	for name, same := range map[string]map[string]any{
		"an equal embedded copy":     document([]any{multikeyVM()}, []any{vmID, multikeyVM()}),
		"an equal copy, relative id": document([]any{multikeyVM("id", "#k")}, []any{vmID, multikeyVM()}),
	} {
		if keys, err := keysWith(t, same, nil); err != nil || len(keys) != 1 {
			t.Errorf("%s: keys = %d, err = %v; want the key", name, len(keys), err)
		}
	}
}

// The id of the document itself names no key (RFC 3986 §5.2.2 for ""), so two different methods with it, however each
// writes it, say nothing about another key.
func TestKeysReadsADocumentThatRepeatsItsOwnID(t *testing.T) {
	ids := []string{"", testDID, "//example:123"}
	for _, first := range ids {
		for _, second := range ids {
			own := []any{multikeyVM("id", first), multikeyVM("id", second, "revoked", "2020-01-01T00:00:00Z")}
			for name, doc := range map[string]map[string]any{
				"listed":     document(append([]any{multikeyVM()}, own...), []any{first, vmID}),
				"embedded":   document([]any{multikeyVM()}, append(own, vmID)),
				"referenced": document([]any{multikeyVM(), own[0]}, []any{second, own[1], vmID}),
			} {
				keys, err := keysWith(t, doc, nil)
				if err != nil || len(keys) != 1 || keys[0].KID != vmID {
					t.Errorf("%s as %q and %q: keys = %v, err = %v; want %s alone", name, first, second, keys, err, vmID)
				}
			}
		}
	}
}

// The instants are Unix times by the Julian day number of the proleptic Gregorian calendar.
func TestParseDateTimeStamp(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	host := time.Local
	time.Local = berlin // the instants are the same on a host whose clock changes
	t.Cleanup(func() { time.Local = host })
	for in, want := range map[string]int64{
		"2020-01-01T07:00:00+07:00":  1577836800,
		"2020-01-01T24:00:00Z":       1577923200,
		"9999-12-31T24:00:00.0Z":     253402300800,
		"10000-01-01T00:00:00Z":      253402300800,
		"10000-01-01T00:00:00+14:00": 253402250400,
		"10096-02-29T00:00:00Z":      256436928000,
		"12000-02-29T24:00:00-05:30": 316521408600,
		"2024-03-31T24:00:00+01:00":  1711926000, // the clock changes in Berlin that day
		"2024-10-27T24:00:00+02:00":  1730066400,
		"12024-10-27T24:00:00+02:00": 317299586400,
		"-0044-03-15T00:00:00Z":      -63549360000,
		"-0044-03-15T00:00:00+01:00": -63549363600,
		"0000-02-29T00:00:00Z":       -62162121600,
		"-0004-02-29T12:00:00Z":      -62288308800,
		"-0000-01-01T00:00:00Z":      -62167219200,
		"999999999-12-31T23:59:59Z":  31556889832780799,
		"-999999999-01-01T00:00:00Z": -31557014135596800,
	} {
		if got, err := ParseDateTimeStamp(in); err != nil || got.Unix() != want {
			t.Errorf("%q = %d, err = %v; want %d", in, got.Unix(), err, want)
		}
	}
	for _, in := range []string{
		"10001-02-29T00:00:00Z",
		"10100-02-29T00:00:00Z",
		"-0001-02-29T00:00:00Z",
		"2020-02-30T24:00:00Z",
		"1000000000-01-01T00:00:00Z",
		"-1000000000-01-01T00:00:00Z",
		"123456789012345678901234567890-01-01T00:00:00Z",
		"02020-01-01T00:00:00Z",
		"2020-01-01T24:00:01Z",
		"10000-01-01T00:00:00",
		"2020-01-01",
		"",
		"-",
		"+2020-01-01T00:00:00Z",
	} {
		if got, err := ParseDateTimeStamp(in); err == nil {
			t.Errorf("%q was read as %v", in, got)
		}
	}
}
