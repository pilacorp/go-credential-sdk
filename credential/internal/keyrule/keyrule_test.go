package keyrule

import (
	"errors"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// What the options of one call leave, asked about a key revoked an hour ago.
func TestRule(t *testing.T) {
	type opt = func(*Rule)
	reasons := func(rs ...string) opt { return func(r *Rule) { r.AddReasons(rs...) } }
	own := func(answer bool) opt {
		return func(r *Rule) { r.UseAcceptKey(func(didresolver.KeyInfo) bool { return answer }) }
	}
	null := func(r *Rule) { r.UseAcceptKey(nil) }
	const superseded, cessation, compromised = "superseded", "cessationOfOperation", "keyCompromise"
	all := []string{superseded, cessation, "Superseded", "", compromised}

	for name, tc := range map[string]struct {
		opts     []opt
		accepted []string // of all
		isDef    bool
		refused  bool
	}{
		"nothing":                       {nil, nil, true, false},
		"nil":                           {[]opt{null}, nil, true, false},
		"one reason":                    {[]opt{reasons(superseded)}, []string{superseded}, false, false},
		"calls add reasons":             {[]opt{reasons(superseded), reasons(cessation)}, []string{superseded, cessation}, false, false},
		"own rule":                      {[]opt{own(true)}, all, false, false},
		"own rule, then nil":            {[]opt{own(true), null}, all, false, false},
		"reasons, then nil":             {[]opt{reasons(superseded), null}, []string{superseded}, false, false},
		"two own rules":                 {[]opt{own(true), own(false)}, nil, false, false},
		"reasons, then own rule":        {[]opt{reasons(superseded), own(false)}, nil, false, false},
		"own rule, then reasons":        {[]opt{own(true), reasons(superseded)}, []string{superseded}, false, false},
		"reasons before a rule are out": {[]opt{reasons(superseded), own(true), reasons(cessation)}, []string{cessation}, false, false},

		"no reason":                      {[]opt{reasons()}, nil, true, true},
		"empty reason":                   {[]opt{reasons("")}, nil, true, true},
		"keyCompromise":                  {[]opt{reasons(compromised)}, nil, true, true},
		"keyCompromise with another":     {[]opt{reasons(superseded, compromised)}, nil, true, true},
		"a refused call stays refused":   {[]opt{reasons(""), own(true)}, all, false, true},
		"a refused call beside a reason": {[]opt{reasons(superseded), reasons()}, []string{superseded}, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			var r Rule
			for _, o := range tc.opts {
				o(&r)
			}
			if err := r.Err(); errors.Is(err, jose.ErrInvalidArgument) != tc.refused || (err != nil) != tc.refused {
				t.Fatalf("Err = %v, want refused: %v", err, tc.refused)
			}
			if set := !tc.isDef || tc.refused; r.IsSet() != set {
				t.Errorf("IsSet = %v, want %v", r.IsSet(), set)
			}
			accept := r.AcceptKey()
			if (accept == nil) != tc.isDef {
				t.Fatalf("AcceptKey is nil: %v, want %v", accept == nil, tc.isDef)
			}
			if accept == nil {
				return
			}
			now := time.Now()
			want := map[string]bool{}
			for _, reason := range tc.accepted {
				want[reason] = true
			}
			for _, reason := range all {
				if got := accept(didresolver.KeyInfo{Revoked: now.Add(-time.Hour), RevocationReason: reason, At: now}); got != want[reason] {
					t.Errorf("revoked as %q: accepted %v, want %v", reason, got, want[reason])
				}
			}
		})
	}

	// The short form leaves expires as it is, and a key in force alone.
	var r Rule
	r.AddReasons(superseded)
	now := time.Now()
	for _, tc := range []struct {
		k    didresolver.KeyInfo
		want bool
	}{
		{didresolver.KeyInfo{At: now}, true},
		{didresolver.KeyInfo{At: now, Revoked: now.Add(time.Hour), RevocationReason: cessation}, true},
		{didresolver.KeyInfo{At: now, Revoked: now, RevocationReason: superseded, Expires: now.Add(time.Hour)}, true},
		{didresolver.KeyInfo{At: now, Revoked: now, RevocationReason: superseded, Expires: now}, false},
		{didresolver.KeyInfo{At: now, Expires: now}, false},
	} {
		if got := r.AcceptKey()(tc.k); got != tc.want {
			t.Errorf("%+v: accepted %v, want %v", tc.k, got, tc.want)
		}
	}
}

// Rules copied from one value do not write into each other's reasons.
func TestRule_CopiesAreApart(t *testing.T) {
	var base Rule
	base.AddReasons("a", "b", "c")
	base.AddReasons("d")
	one, two := base, base
	one.AddReasons("one")
	two.AddReasons("two")
	now := time.Now()
	if !one.AcceptKey()(didresolver.KeyInfo{Revoked: now, RevocationReason: "one", At: now}) {
		t.Error("the reason of one copy was replaced by the other's")
	}
}
