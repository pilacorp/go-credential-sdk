// Package jwtutiltest compares a JWT the SDK builds with a pinned fixture when
// the only claim allowed to differ is iat, which states the build time
// (RFC 7519 §4.1.6) and so changes on every build.
package jwtutiltest

import (
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// iatMember matches the iat member as encoding/json writes an integer claim,
// with the comma that separates it from its neighbour. A quote inside a JSON
// string is escaped, so `"iat":` unescaped can only be a member name.
var iatMember = regexp.MustCompile(`,"iat":(-?[0-9]+)|"iat":(-?[0-9]+),?`)

// SameButIAT fails t unless got and want, each a compact JWT or its
// header.payload signing input, have the same header and the same payload
// bytes once iat is taken out of both, and got states exactly one iat within
// [notBefore, notAfter] (Unix seconds). A signature segment is not compared:
// it signs the iat, so it cannot match the fixture's.
func SameButIAT(t testing.TB, got, want string, notBefore, notAfter int64) {
	t.Helper()
	gotHeader, gotPayload := split(t, "got", got)
	wantHeader, wantPayload := split(t, "want", want)
	if gotHeader != wantHeader {
		t.Fatalf("header differs:\n got %s\nwant %s", gotHeader, wantHeader)
	}
	gotRest, iats := withoutIAT(t, gotPayload)
	if len(iats) != 1 {
		t.Fatalf("got states iat %d times, want once: %s", len(iats), gotPayload)
	}
	if iats[0] < notBefore || iats[0] > notAfter {
		t.Fatalf("iat = %d, want the build time in [%d, %d]", iats[0], notBefore, notAfter)
	}
	wantRest, _ := withoutIAT(t, wantPayload)
	if gotRest != wantRest {
		t.Fatalf("payload differs beyond iat:\n got %s\nwant %s", gotRest, wantRest)
	}
}

func split(t testing.TB, name, jwt string) (header, payload string) {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 2 && len(parts) != 3 {
		t.Fatalf("%s has %d segments, want header.payload or a compact JWS", name, len(parts))
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("%s payload: %v", name, err)
	}
	return parts[0], string(b)
}

func withoutIAT(t testing.TB, payload string) (string, []int64) {
	t.Helper()
	var iats []int64
	rest := iatMember.ReplaceAllStringFunc(payload, func(m string) string {
		sub := iatMember.FindStringSubmatch(m)
		v := sub[1] + sub[2]
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			t.Fatalf("iat %s: %v", v, err)
		}
		iats = append(iats, n)
		return ""
	})
	return rest, iats
}
