package credentialstatus

import (
	"errors"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/diproof"
)

// checkSigned holds the values read from a list's JSON to the statements its proof
// signs. checkListForm refuses most lists whose JSON says something else before it
// runs, so the statements are given here directly.
func TestCheckSigned(t *testing.T) {
	const (
		list    = "<https://status.example/1> "
		subject = "<https://status.example/1#list> "
		cred    = "<https://www.w3.org/2018/credentials#"
		status  = "<https://www.w3.org/ns/credentials/status#"
		time    = "^^<http://www.w3.org/2001/XMLSchema#dateTime> .\n"
	)
	base := []string{
		list + "<http://www.w3.org/1999/02/22-rdf-syntax-ns#type> " + cred + "VerifiableCredential> .\n",
		list + cred + "credentialSubject> " + subject + ".\n",
	}
	read := statusListView{issuerDID: "did:example:a", purposes: purposeSet{revocation: true}}
	read.subject.EncodedList = "uAA"
	for name, c := range map[string]struct {
		more []string
		want error
	}{
		"the same values": {[]string{
			list + cred + "issuer> <did:example:a> .\n",
			list + cred + `validFrom> "2020-01-01T00:00:00Z"` + time,
			subject + status + `encodedList> "uAA"^^<https://w3id.org/security#multibase> .` + "\n",
			subject + status + `statusPurpose> "revocation" .` + "\n",
		}, nil},
		"nothing the JSON is held to": {nil, nil},
		"an end date in the past":     {[]string{list + cred + `validUntil> "2020-01-01T00:00:00Z"` + time}, ErrStatusVerification},
		"another issuer":              {[]string{list + cred + "issuer> <did:example:b> .\n"}, processor.ErrNotCompactedForm},
		"a second subject":            {[]string{list + cred + "credentialSubject> <urn:other> .\n"}, processor.ErrNotCompactedForm},
		"another bitstring":           {[]string{subject + status + `encodedList> "uBB" .` + "\n"}, processor.ErrNotCompactedForm},
		"another purpose":             {[]string{subject + status + `statusPurpose> "suspension" .` + "\n"}, processor.ErrNotCompactedForm},
		"one more purpose": {[]string{subject + status + `statusPurpose> "revocation" .` + "\n",
			subject + status + `statusPurpose> "suspension" .` + "\n"}, processor.ErrNotCompactedForm},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := read.checkSigned(append(base[:2:2], c.more...), jsonmap.JSONMap{"id": "https://status.example/1"})
			if (err == nil) != (c.want == nil) {
				t.Fatalf("checkSigned() = %v, want %v", err, c.want)
			}
			if errors.Is(c.want, processor.ErrNotCompactedForm) && !errors.Is(err, c.want) {
				t.Fatalf("checkSigned() = %v, want %v", err, c.want)
			}
		})
	}
	if signed, err := read.checkSigned(nil, nil); err != nil || signed != (*diproof.Node)(nil) {
		t.Fatalf("a proof over no statements: %v, %v", signed, err)
	}
}
