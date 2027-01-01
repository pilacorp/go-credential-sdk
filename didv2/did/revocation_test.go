package did

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// D0 has K at #key-1 (hex) and #key-3 (JWK); see d0. mixed sets the state of
// those two methods, a nil time meaning valid.
type state struct {
	reason string
	at     *time.Time
}

func mixed(key1, key3 state) *DIDDocument {
	doc := d0()
	doc.VerificationMethod[0].Revoked, doc.VerificationMethod[0].RevocationReason = key1.at, key1.reason
	doc.VerificationMethod[2].Revoked, doc.VerificationMethod[2].RevocationReason = key3.at, key3.reason

	return doc
}

func at(t time.Time) *time.Time { return &t }

func TestRevoke_EveryFormOfAValidKey(t *testing.T) {
	for _, kid := range []string{"#key-1", keysDID + "#key-3"} {
		for _, reason := range []string{"superseded", "keyCompromise"} {
			t.Run(kid+" "+reason, func(t *testing.T) {
				doc := d0()
				if err := doc.RevokeVerificationMethod(kid, reason, t2); err != nil {
					t.Fatal(err)
				}
				wantRevoked(t, doc, "#key-1", reason, t2)
				wantRevoked(t, doc, "#key-3", reason, t2)
				wantValid(t, doc, "#key-2")
				if len(doc.Authentication) != 3 || len(doc.AssertionMethod) != 3 {
					t.Errorf("a revoked method left a relationship: %v, %v", doc.Authentication, doc.AssertionMethod)
				}
			})
		}
	}
}

// Each method has its own copy of the time, so editing one leaves the other.
func TestRevoke_FormsDoNotShareTheTimeValue(t *testing.T) {
	doc := d0()
	if err := doc.RevokeVerificationMethod("#key-1", "superseded", t2); err != nil {
		t.Fatal(err)
	}
	*doc.FindVerificationMethod("#key-1").Revoked = t3
	wantRevoked(t, doc, "#key-3", "superseded", t2)
}

func TestRevoke_KeyWithARevokedForm(t *testing.T) {
	fourth := func(s state) *DIDDocument {
		doc := mixed(s, state{})
		doc.VerificationMethod = append(doc.VerificationMethod, hexVM("#key-4", "04"+kXY))
		return doc
	}
	valid := state{}
	threeRevoked := fourth(state{"superseded", at(t3)})
	threeRevoked.VerificationMethod[2].Revoked, threeRevoked.VerificationMethod[2].RevocationReason = at(t2), "superseded"
	threeRevoked.VerificationMethod[3].Revoked, threeRevoked.VerificationMethod[3].RevocationReason = at(t1), "keyCompromise"
	cases := []struct {
		name   string
		doc    *DIDDocument
		reason string // given with t2
		want   string
		wantAt time.Time
	}{
		{"soft on one revoked form", mixed(state{"superseded", at(t1)}, valid), "superseded", "superseded", t1},
		{"soft on one revoked form, four methods", fourth(state{"superseded", at(t1)}), "superseded", "superseded", t1},
		{"four methods, none revoked", fourth(valid), "superseded", "superseded", t2},
		{"soft: the hard reason of one form with the earlier time of the other",
			mixed(state{"superseded", at(t1)}, state{"keyCompromise", at(t3)}), "superseded", "keyCompromise", t1},
		{"soft: the earlier of two soft forms wins",
			mixed(state{"cessationOfOperation", at(t3)}, state{"superseded", at(t1)}), "superseded", "superseded", t1},
		{"soft: the earlier of two hard forms wins",
			mixed(state{"keyCompromise", at(t3)}, state{"keyCompromise", at(t1)}), "superseded", "keyCompromise", t1},
		{"soft: at one time the reason that sorts first wins",
			mixed(state{"superseded", at(t1)}, state{"affiliationChanged", at(t1)}), "superseded", "affiliationChanged", t1},
		{"soft: a reason spelled otherwise is soft",
			mixed(state{"KeyCompromise", at(t3)}, state{"superseded", at(t1)}), "superseded", "superseded", t1},
		{"soft: no reason is harder than a soft one",
			mixed(state{"", at(t3)}, state{"superseded", at(t1)}), "superseded", "", t1},
		{"soft: no reason is harder than a soft one, at one time",
			mixed(state{"superseded", at(t1)}, state{"", at(t1)}), "superseded", "", t1},
		{"soft: keyCompromise is harder than no reason",
			mixed(state{"", at(t1)}, state{"keyCompromise", at(t3)}), "superseded", "keyCompromise", t1},
		{"soft: the time and the reason of the last of three revoked forms",
			threeRevoked, "superseded", "keyCompromise", t1},
		{"a reason without a time is no revocation",
			mixed(state{"superseded", at(t1)}, state{"keyCompromise", nil}), "superseded", "superseded", t1},
		{"the same reason without a time is no revocation",
			mixed(state{"superseded", at(t1)}, state{"superseded", nil}), "superseded", "superseded", t1},
		{"hard: a reason without a time is no revocation",
			mixed(state{"superseded", at(t1)}, state{"keyCompromise", nil}), "keyCompromise", "keyCompromise", t1},
		{"hard keeps the earliest time, also of a soft form",
			mixed(state{"superseded", at(t1)}, state{"keyCompromise", at(t3)}), "keyCompromise", "keyCompromise", t1},
		{"hard keeps the earliest time of soft forms",
			mixed(state{"superseded", at(t3)}, state{"superseded", at(t1)}), "keyCompromise", "keyCompromise", t1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, kid := range []string{"#key-1", "#key-3"} {
				doc := *tc.doc
				doc.VerificationMethod = slices.Clone(tc.doc.VerificationMethod)
				if err := doc.RevokeVerificationMethod(kid, tc.reason, t2); err != nil {
					t.Fatalf("revoke %s: %v", kid, err)
				}
				for _, vm := range doc.VerificationMethod {
					if vm.Id != keysDID+"#key-2" {
						wantRevoked(t, &doc, vm.Id, tc.want, tc.wantAt)
					}
				}
				wantValid(t, &doc, "#key-2")
			}
		})
	}
}

// A key compromised while its revocation is still ahead must not verify until
// then.
func TestRevoke_KeyCompromiseAndATimeStillAhead(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	past, ahead := now.Add(-time.Hour), now.Add(30*24*time.Hour)
	cases := []struct {
		name       string
		key1, key3 state
		at, want   time.Time
	}{
		{"both soft, past", state{"superseded", &past}, state{"superseded", &past}, now, past},
		{"both soft, ahead", state{"superseded", &ahead}, state{"superseded", &ahead}, now, now},
		{"both hard, ahead", state{"keyCompromise", &ahead}, state{"keyCompromise", &ahead}, now, now},
		{"one hard, ahead, the other valid", state{}, state{"keyCompromise", &ahead}, now, now},
		{"never later", state{"superseded", &ahead}, state{"superseded", &ahead}, ahead.Add(time.Hour), ahead},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := mixed(tc.key1, tc.key3)
			if err := doc.RevokeVerificationMethod("#key-1", "keyCompromise", tc.at); err != nil {
				t.Fatal(err)
			}
			wantRevoked(t, doc, "#key-1", "keyCompromise", tc.want)
			wantRevoked(t, doc, "#key-3", "keyCompromise", tc.want)
		})
	}
}

// A form revoked with no reason, which the verifiers refuse from its time on, is
// not opened again by a soft form with another time.
func TestRevoke_AFormWithNoReasonStaysRefused(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	yesterday, twoDaysAgo, ahead := now.AddDate(0, 0, -1), now.AddDate(0, 0, -2), now.AddDate(0, 0, 30)

	doc := mixed(state{"", &yesterday}, state{"superseded", &twoDaysAgo})
	if err := doc.RevokeVerificationMethod("#key-1", "superseded", now); err != nil {
		t.Fatal(err)
	}
	wantRevoked(t, doc, "#key-1", "", twoDaysAgo)
	wantRevoked(t, doc, "#key-3", "", twoDaysAgo)

	doc = mixed(state{"", &yesterday}, state{"keyCompromise", &ahead})
	if err := doc.RevokeVerificationMethod("#key-1", "superseded", now); err != nil {
		t.Fatal(err)
	}
	wantRevoked(t, doc, "#key-1", "keyCompromise", yesterday)
	wantRevoked(t, doc, "#key-3", "keyCompromise", yesterday)
}

// Whatever the two forms had, a revoke call puts no time off, and a form the
// verifiers refused at some instant is still refused at it.
func TestRevoke_NeverWeakensAForm(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ahead := now.AddDate(0, 0, 30)
	instants := []time.Time{t1, t2, t3, now, now.AddDate(0, 0, 31)}

	states := []state{{}}
	for _, when := range []*time.Time{&t1, &t3, &ahead} {
		for _, reason := range []string{"superseded", "keyCompromise", ""} {
			states = append(states, state{reason, when})
		}
	}
	// The rule of the most lenient verifier, one that accepts every reason
	// digitalcredential/issuerkey/didresolver.AcceptRevokedKeys takes.
	refusedAt := func(vm VerificationMethod, instant time.Time) bool {
		return vm.Revoked != nil && !instant.Before(*vm.Revoked) &&
			(vm.RevocationReason == "keyCompromise" || vm.RevocationReason == "")
	}

	for _, key1 := range states {
		for _, key3 := range states {
			for _, reason := range []string{"superseded", "keyCompromise"} {
				was, doc := mixed(key1, key3), mixed(key1, key3)
				if err := doc.RevokeVerificationMethod("#key-1", reason, t2); err != nil {
					if !errors.Is(err, ErrAlreadyRevoked) {
						t.Fatal(err)
					}
					continue
				}
				for i, vm := range doc.VerificationMethod {
					old := was.VerificationMethod[i]
					if old.Revoked != nil && vm.Revoked.After(*old.Revoked) {
						t.Errorf("%v, %v, revoke as %s: %s put off from %v to %v", key1, key3, reason, vm.Id, old.Revoked, vm.Revoked)
					}
					for _, instant := range instants {
						if refusedAt(old, instant) && !refusedAt(vm, instant) {
							t.Errorf("%v, %v, revoke as %s: %s was refused at %v and is accepted now", key1, key3, reason, vm.Id, instant)
						}
					}
				}
			}
		}
	}
}

// One instant has one spelling, so one document hash: UTC, whole seconds.
func TestRevokedTimeIsWrittenInOneForm(t *testing.T) {
	given := time.Date(2026, 12, 20, 10, 0, 0, 900_000_000, time.FixedZone("", 7*60*60))
	calls := map[string]func(*DIDDocument, time.Time) error{
		"revoke": func(doc *DIDDocument, when time.Time) error {
			return doc.RevokeVerificationMethod("#key-1", "superseded", when)
		},
		"rotate": func(doc *DIDDocument, when time.Time) error {
			_, err := doc.RotateVerificationMethod("#key-1", VerificationMethod{PublicKeyHex: otherHex}, "", when)
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			doc := docWith(hexVM("#key-1", kHex))
			if err := call(doc, given); err != nil {
				t.Fatal(err)
			}
			if got := snapshot(t, doc); !strings.Contains(got, `"revoked":"2026-12-20T03:00:00Z"`) {
				t.Errorf("want revoked 2026-12-20T03:00:00Z in %s", got)
			}

			before := time.Now().Truncate(time.Second)
			doc = docWith(hexVM("#key-1", kHex))
			if err := call(doc, time.Time{}); err != nil {
				t.Fatal(err)
			}
			at := doc.FindVerificationMethod("#key-1").Revoked
			if at.Location() != time.UTC || at.Nanosecond() != 0 || at.Before(before) || at.After(time.Now()) {
				t.Errorf("the zero time gives %v, want now in UTC and whole seconds", at)
			}
		})
	}

	t.Run("a time the document has is kept", func(t *testing.T) {
		doc := mixed(state{"superseded", &given}, state{})
		if err := doc.RevokeVerificationMethod("#key-1", "superseded", t3); err != nil {
			t.Fatal(err)
		}
		wantRevoked(t, doc, "#key-1", "superseded", given)
		wantRevoked(t, doc, "#key-3", "superseded", given)
	})
}

// A method passed in with a revocation gets the same form, and the zero time
// stays the zero time.
func TestRevokedTimeOfAPassedMethodIsWrittenInOneForm(t *testing.T) {
	calls := map[string]func(VerificationMethod) (*DIDDocument, error){
		"add": func(vm VerificationMethod) (*DIDDocument, error) {
			doc := docWith(hexVM("#key-1", kHex))
			_, err := doc.AddVerificationMethod(vm, nil)
			return doc, err
		},
		"rotate": func(vm VerificationMethod) (*DIDDocument, error) {
			doc := docWith(hexVM("#key-1", kHex))
			_, err := doc.RotateVerificationMethod("#key-1", vm, "", t1)
			return doc, err
		},
		"spec": func(vm VerificationMethod) (*DIDDocument, error) {
			vms, _, _, err := NewVerificationMethods(NewSpec(vm))
			return docWith(vms...), err
		},
	}
	plus7 := time.FixedZone("", 7*60*60)
	times := map[string]struct {
		given time.Time
		want  string
	}{
		"offset and fraction": {time.Date(2026, 1, 2, 8, 2, 3, 500_000_000, plus7), "2026-01-02T01:02:03Z"},
		"zero":                {time.Time{}, "0001-01-01T00:00:00Z"},
		"zero with an offset": {time.Date(1, 1, 1, 7, 0, 0, 0, plus7), "0001-01-01T00:00:00Z"},
	}
	for callName, call := range calls {
		for timeName, tc := range times {
			t.Run(callName+"/"+timeName, func(t *testing.T) {
				at := tc.given
				doc, err := call(VerificationMethod{
					Id: keysDID + "#key-2", Type: "EcdsaSecp256k1VerificationKey2019", Controller: keysDID,
					PublicKeyHex: otherHex, Revoked: &at, RevocationReason: "superseded",
				})
				if err != nil {
					t.Fatal(err)
				}
				if at != tc.given {
					t.Errorf("the caller's time became %v, want %v", at, tc.given)
				}
				at = t3
				if got := doc.FindVerificationMethod("#key-2").Revoked.Format(time.RFC3339Nano); got != tc.want {
					t.Errorf("revoked %s, want %s", got, tc.want)
				}
			})
		}
	}
}

func TestRevoke_NothingToChange(t *testing.T) {
	cases := []struct{ was, reason string }{
		{"superseded", "superseded"}, {"superseded", "cessationOfOperation"},
		{"keyCompromise", "superseded"}, {"keyCompromise", "keyCompromise"},
	}
	for _, tc := range cases {
		t.Run(tc.was+" then "+tc.reason, func(t *testing.T) {
			doc := mixed(state{tc.was, at(t1)}, state{tc.was, at(t1)})
			err := wantRefused(t, doc, func() error { return doc.RevokeVerificationMethod("#key-1", tc.reason, t2) })
			if !errors.Is(err, ErrAlreadyRevoked) {
				t.Errorf("error %q does not wrap ErrAlreadyRevoked", err)
			}
		})
	}
}

func TestRotate_RevokesEveryFormAndKeepsEveryPurpose(t *testing.T) {
	doc := d0()
	doc.Authentication = []string{keysDID + "#key-1"}
	doc.AssertionMethod = []string{keysDID + "#key-3"}

	id, err := doc.RotateVerificationMethod("#key-1", VerificationMethod{PublicKeyHex: otherHex}, "", t2)
	if err != nil {
		t.Fatal(err)
	}
	wantRevoked(t, doc, "#key-1", "superseded", t2)
	wantRevoked(t, doc, "#key-3", "superseded", t2)
	wantValid(t, doc, "#key-2")
	wantValid(t, doc, id)
	if !slices.Contains(doc.Authentication, id) || !slices.Contains(doc.AssertionMethod, id) {
		t.Errorf("%s has not both purposes: %v, %v", id, doc.Authentication, doc.AssertionMethod)
	}
	if len(doc.VerificationMethod) != 4 {
		t.Errorf("%d methods, want the three and the new one", len(doc.VerificationMethod))
	}
}

// A document from elsewhere can write a method id or a reference as a fragment.
func TestRotate_KeepsPurposesListedByFragment(t *testing.T) {
	doc := docWith(hexVM("#key-1", kHex), jsonWebKeyVM("#key-3", kJWK()))
	doc.VerificationMethod[1].Id = "#key-3"
	doc.Authentication = []string{"#key-1"}
	doc.AssertionMethod = []string{keysDID + "#key-3"}

	id, err := doc.RotateVerificationMethod("#key-1", VerificationMethod{PublicKeyHex: otherHex}, "", t2)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(doc.Authentication, id) || !slices.Contains(doc.AssertionMethod, id) {
		t.Errorf("%s has not both purposes: %v, %v", id, doc.Authentication, doc.AssertionMethod)
	}
}

func TestRotate_RefusesTheSameKeyInAnyForm(t *testing.T) {
	for name, vm := range map[string]VerificationMethod{
		"uncompressed hex": {PublicKeyHex: "04" + kXY},
		"Multikey":         {PublicKeyMultibase: kMultikey},
		"JWK":              {PublicKeyJwk: kJWK()},
	} {
		t.Run(name, func(t *testing.T) {
			doc := docWith(hexVM("#key-1", kHex))
			err := wantRefused(t, doc, func() error {
				_, err := doc.RotateVerificationMethod("#key-1", vm, "superseded", t2)
				return err
			})
			if errors.Is(err, ErrAlreadyRevoked) {
				t.Errorf("error %q wraps ErrAlreadyRevoked", err)
			}
		})
	}
}

func TestRotate_RefusesAKeyWithARevokedForm(t *testing.T) {
	doc := mixed(state{}, state{"superseded", at(t1)})
	err := wantRefused(t, doc, func() error {
		_, err := doc.RotateVerificationMethod("#key-1", VerificationMethod{PublicKeyHex: otherHex}, "", t2)
		return err
	})
	if !errors.Is(err, ErrAlreadyRevoked) {
		t.Errorf("error %q does not wrap ErrAlreadyRevoked", err)
	}
}

func TestAddPurposes_RefusesAKeyWithARevokedForm(t *testing.T) {
	doc := mixed(state{"superseded", at(t1)}, state{})
	doc.Authentication = nil
	if err := doc.Validate(); err != nil {
		t.Fatalf("Validate does not judge revocations: %v", err)
	}
	err := wantRefused(t, doc, func() error { return doc.AddVerificationMethodPurposes("#key-3", bothPurposes) })
	if errors.Is(err, ErrAlreadyRevoked) {
		t.Errorf("error %q wraps ErrAlreadyRevoked", err)
	}
}

// A JWK that gives no point, in a document from elsewhere, is a key of its own:
// each operation judges that method alone.
func TestOperations_OnAMethodWithNoReadableKey(t *testing.T) {
	bad := kJWK()
	bad["y"] = kX
	valid := func() *DIDDocument { return docWith(jsonWebKeyVM("#key-1", bad), jsonWebKeyVM("#key-2", bad)) }

	doc := valid()
	if err := doc.AddVerificationMethodPurposes("#key-1", bothPurposes); err != nil {
		t.Errorf("grant: %v", err)
	}
	if _, err := doc.RotateVerificationMethod("#key-1", VerificationMethod{PublicKeyHex: otherHex}, "", t1); err != nil {
		t.Errorf("rotate: %v", err)
	}
	wantRevoked(t, doc, "#key-1", "superseded", t1)
	wantValid(t, doc, "#key-2")

	err := wantRefused(t, doc, func() error { return doc.AddVerificationMethodPurposes("#key-1", bothPurposes) })
	if errors.Is(err, ErrAlreadyRevoked) {
		t.Errorf("grant on a revoked method: %q wraps ErrAlreadyRevoked", err)
	}
	for name, call := range map[string]func() error{
		"rotate": func() error {
			_, err := doc.RotateVerificationMethod("#key-1", VerificationMethod{PublicKeyMultibase: pMultikey}, "", t2)
			return err
		},
		"revoke": func() error { return doc.RevokeVerificationMethod("#key-1", "superseded", t2) },
	} {
		if err := wantRefused(t, doc, call); !errors.Is(err, ErrAlreadyRevoked) {
			t.Errorf("%s on a revoked method: %v, want ErrAlreadyRevoked", name, err)
		}
	}
}
