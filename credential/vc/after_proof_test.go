package vc_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/util"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	josejwt "github.com/pilacorp/go-credential-sdk/jose/jwt"
)

const afterProofListURL = "https://lists.invalid/after-proof"

// statusTransport answers every status list request with list, or fails when
// there is none, and counts them.
type statusTransport struct {
	list  []byte
	calls int
}

func (s *statusTransport) RoundTrip(*http.Request) (*http.Response, error) {
	s.calls++
	if s.list == nil {
		return nil, errors.New("no list")
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(s.list)))}, nil
}

func (s *statusTransport) opt() vc.CredentialOpt {
	return vc.WithStatusListHTTPClient(&http.Client{Transport: s})
}

func afterProofStatus() map[string]interface{} {
	return map[string]interface{}{
		"id": afterProofListURL + "#3", "type": "BitstringStatusListEntry", "statusPurpose": "revocation",
		"statusListIndex": "3", "statusListCredential": afterProofListURL,
	}
}

// afterProofForms signs a document in each form that has a proof step of its
// own.
func afterProofForms(t *testing.T) (vc.CredentialOpt, map[string]func(*testing.T, map[string]interface{}) vc.Credential) {
	is := newDigestIssuer(t)
	return is.resolver, map[string]func(*testing.T, map[string]interface{}) vc.Credential{
		"JSON-LD": is.sign["ecdsa-rdfc-2019"],
		"vc+jwt":  is.sign["vc+jwt"],
		"vc+cose": is.sign["vc+cose"],
		"VC 1.1 JWT": func(t *testing.T, doc map[string]interface{}) vc.Credential {
			doc["@context"], doc["issuer"] = []interface{}{"https://www.w3.org/2018/credentials/v1"}, expiryTestDID
			doc["issuanceDate"], doc["expirationDate"] = doc["validFrom"], doc["validUntil"]
			delete(doc, "validFrom")
			delete(doc, "validUntil")
			token, _ := signExpiryJWT(t, map[string]interface{}{"iss": expiryTestDID, "vc": doc})
			cred, err := vc.ParseJWTCredential(token)
			if err != nil {
				t.Fatal(err)
			}
			return cred
		},
	}
}

// One credential can be refused for several reasons, and every form names the
// same one: the schema, then the status, then the dates.
func TestVerify_OrderOfTheChecksAfterTheProof(t *testing.T) {
	resolver, forms := afterProofForms(t)
	for name, sign := range forms {
		for _, tc := range []struct {
			want     string
			schema   string
			status   bool // whether a list that cannot be read is named
			requests int
		}{
			{want: "credential verification failed: validate credential: ", schema: `{"required":["absent"]}`, status: true},
			{want: "credential verification failed: check revocation: ", schema: `{}`, status: true, requests: 1},
			{want: "failed to check expiration: credential is expired", schema: `{}`},
		} {
			t.Run(name+"/"+tc.want, func(t *testing.T) {
				doc := digestDoc()
				doc["validUntil"] = "2025-02-01T00:00:00Z"
				doc["credentialSchema"] = map[string]interface{}{"id": schemaRootURL, "type": "JsonSchema"}
				if tc.status {
					doc["credentialStatus"] = afterProofStatus()
				}
				lists := &statusTransport{}
				err := sign(t, doc).Verify(resolver, vc.WithCheckExpiration(), vc.WithCheckRevocation(), lists.opt(),
					vc.WithSchemaValidation(), vc.WithSchemaLoader(func(string) ([]byte, error) { return []byte(tc.schema), nil }))
				if err == nil || !strings.HasPrefix(err.Error(), tc.want) || lists.calls != tc.requests {
					t.Errorf("err = %v after %d status list requests, want %q after %d", err, lists.calls, tc.want, tc.requests)
				}
			})
		}
	}
}

// The status list is at a URL the credential names, so a parse that does not
// check the proof does not ask for it.
func TestParse_RevocationNeedsTheProof(t *testing.T) {
	_, forms := afterProofForms(t)
	for name, sign := range forms {
		t.Run(name, func(t *testing.T) {
			doc := digestDoc()
			doc["credentialStatus"] = afterProofStatus()
			raw, err := sign(t, doc).Serialize()
			if err != nil {
				t.Fatal(err)
			}
			var signed []byte
			switch v := raw.(type) {
			case string:
				signed = []byte(v)
			case []byte:
				signed = v
			default:
				if signed, err = json.Marshal(v); err != nil {
					t.Fatal(err)
				}
			}
			lists := &statusTransport{}
			_, err = vc.ParseCredential(signed, vc.WithCheckRevocation(), lists.opt())
			if err == nil || !strings.Contains(err.Error(), "WithCheckRevocation requires WithVerifyProof") || lists.calls != 0 {
				t.Errorf("err = %v after %d status list requests, want the missing WithVerifyProof and none", err, lists.calls)
			}
		})
	}
}

// VC Data Model v1.1 (W3C REC 2022-03-03) §6.3.1: iss sets the issuer, so the
// status list of a VC 1.1 JWT with no issuer in its vc is held to iss.
func TestVerify_JWT11StatusListIssuedByIss(t *testing.T) {
	priv, keys := loaderKey(t)
	prov := kbIssuerProvider(t, priv)
	encoded, err := util.CompressToBase64URL(make([]byte, 16384))
	if err != nil {
		t.Fatal(err)
	}
	list := jsonmap.JSONMap{
		"@context":          []interface{}{contextV2},
		"type":              []interface{}{"VerifiableCredential", "BitstringStatusListCredential"},
		"issuer":            loaderDID,
		"credentialSubject": map[string]interface{}{"type": "BitstringStatusList", "statusPurpose": "revocation", "encodedList": "u" + encoded},
	}
	if err := list.AddECDSAProof(prov, loaderDID+"#key-1", "assertionMethod"); err != nil {
		t.Fatal(err)
	}
	served, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := vc.ParseJWTCredential(signJOSEByHand(t, prov, "JWT", loaderDID+"#key-1", map[string]interface{}{
		"iss": loaderDID,
		"vc": map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
			"type":              []interface{}{"VerifiableCredential"},
			"issuanceDate":      "2025-01-01T00:00:00Z",
			"credentialSubject": map[string]interface{}{"id": "did:example:holder"},
			"credentialStatus":  afterProofStatus(),
		},
	}))
	if err != nil {
		t.Fatal(err)
	}
	lists := &statusTransport{list: served}
	if err := cred.Verify(vc.WithResolver(keys), vc.WithCheckRevocation(), lists.opt()); err != nil || lists.calls != 1 {
		t.Errorf("err = %v after %d status list requests, want none and 1", err, lists.calls)
	}
}

// Without a proof check WithCheckExpiration reads the exp of the JWT itself,
// with the caller's leeway, and says so when it cannot read the proof that
// holds it.
func TestParse_TokenTimesWithoutAProofCheck(t *testing.T) {
	token, _ := signExpiryJWT(t, map[string]interface{}{
		"iss": expiryTestDID,
		"exp": time.Now().Add(-time.Minute).Unix(),
		"vc": map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
			"type":              []interface{}{"VerifiableCredential"},
			"issuanceDate":      "2025-01-01T00:00:00Z",
			"credentialSubject": map[string]interface{}{"id": "did:example:holder"},
		},
	})
	if _, err := vc.ParseJWTCredential(token, vc.WithCheckExpiration(), vc.WithLeeway(5*time.Minute)); err != nil {
		t.Errorf("within the leeway: %v", err)
	}
	if _, err := vc.ParseJWTCredential(token, vc.WithCheckExpiration()); !errors.Is(err, josejwt.ErrExpired) {
		t.Errorf("no leeway: err = %v, want %v", err, josejwt.ErrExpired)
	}

	doc := digestDoc()
	doc["proof"] = 5
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vc.ParseJSONCredential(raw, vc.WithCheckExpiration()); err == nil || !strings.Contains(err.Error(), "invalid proof format") {
		t.Errorf("proof 5: err = %v, want the proof's format refused", err)
	}
}

// Without a proof check, WithCheckExpiration reads exp and nbf from the JWT of
// a JwtProof2020 proof, with the caller's leeway, and only from the proof the
// caller names, when it names one.
func TestParse_JwtProof2020TimesWithoutAProofCheck(t *testing.T) {
	segment := func(v map[string]interface{}) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	proof := func(vm, claim string, fromNow time.Duration) interface{} {
		return map[string]interface{}{
			"type":               "JwtProof2020",
			"verificationMethod": vm,
			"jwt": segment(map[string]interface{}{"alg": "ES256K", "typ": "JWT"}) + "." +
				segment(map[string]interface{}{claim: time.Now().Add(fromNow).Unix()}) + ".c2ln",
		}
	}
	const valid, refused = "did:example:signer#valid", "did:example:signer#refused"
	aMinuteAgo := proof(refused, "exp", -time.Minute)
	both := []interface{}{proof(valid, "exp", time.Hour), aMinuteAgo}
	for name, tc := range map[string]struct {
		proof interface{}
		opts  []vc.CredentialOpt
		want  error
	}{
		"expired":                   {aMinuteAgo, nil, josejwt.ErrExpired},
		"expired within the leeway": {aMinuteAgo, []vc.CredentialOpt{vc.WithLeeway(5 * time.Minute)}, nil},
		"not yet valid":             {proof(refused, "nbf", time.Minute), nil, josejwt.ErrNotYetValid},
		"one of two expired":        {both, nil, josejwt.ErrExpired},
		"the valid one named":       {both, []vc.CredentialOpt{vc.WithProofVerificationMethod(valid)}, nil},
		"the expired one named":     {both, []vc.CredentialOpt{vc.WithProofVerificationMethod(refused)}, josejwt.ErrExpired},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]interface{}{
				"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
				"type":              []interface{}{"VerifiableCredential"},
				"issuer":            "did:example:signer",
				"issuanceDate":      "2025-01-01T00:00:00Z",
				"credentialSubject": map[string]interface{}{"id": "did:example:holder"},
				"proof":             tc.proof,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := vc.ParseJSONCredential(raw, append(tc.opts, vc.WithCheckExpiration())...); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			// A mistyped method must not leave the dates unread.
			_, err = vc.ParseJSONCredential(raw, vc.WithCheckExpiration(), vc.WithProofVerificationMethod("did:example:signer#none"))
			if err == nil || !strings.Contains(err.Error(), `no proof found for verification method "did:example:signer#none"`) {
				t.Errorf("a method no proof names: err = %v, want it named", err)
			}
		})
	}
}
