// Package diproof reads the dates a Data Integrity proof states about itself,
// created and expires (VC Data Integrity 1.0 §2.1), as package jwtproof reads
// the JWT of a JwtProof2020 proof. A JwtProof2020 proof is skipped: no
// standard defines the two members for it.
package diproof

import (
	"fmt"
	"maps"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/jose/jwt"
)

// Normalize returns p as its JSON object reads: a member the caller put in Extra
// under the name of a typed field moves to that field. dto.Proof.ToMap writes
// both out alike, so a check that read only the typed fields would let through
// in Extra what it refuses in them. Every entry that takes a caller's Data
// Integrity proof calls it first.
//
// No member is lost: one a typed field cannot hold, such as a "" or a null, which
// another signer may have signed, stays in Extra. Only the form of a list of one
// domain or previousProof changes, to the string, which signs the same.
func Normalize(p dto.Proof) dto.Proof {
	members := p.ToMap()
	out := keepLost(dto.ProofFromMap(members), members, func(interface{}) bool { return true })
	out.Signature = p.Signature
	return out
}

// FromDocument reads a proof received in a document. A typed field cannot say
// that a "" was there, so such a member stays in Extra: the signature covers the
// whole proof without proofValue (VC DI ECDSA 1.0 §3.2.2 step 2, §3.5.9 step 1).
// A null reads as absent, as it does in JSON-LD.
func FromDocument(members map[string]interface{}) dto.Proof {
	return keepLost(dto.ProofFromMap(members), members, func(value interface{}) bool { return value == "" })
}

// WithoutEmptyMembers returns p without each "" in Extra that a typed field would
// have lost, and whether it had one.
func WithoutEmptyMembers(p dto.Proof) (dto.Proof, bool) {
	extra := maps.Clone(p.Extra)
	maps.DeleteFunc(extra, func(name string, value interface{}) bool {
		return value == "" && len(dto.ProofFromMap(map[string]interface{}{name: ""}).ToMap()) == 0
	})
	if len(extra) == len(p.Extra) {
		return p, false
	}
	p.Extra = extra
	return p, true
}

// keepLost puts into the Extra of p, read from members, the members that p does
// not write out and keep accepts.
func keepLost(p dto.Proof, members map[string]interface{}, keep func(value interface{}) bool) dto.Proof {
	written := p.ToMap()
	for name, value := range members {
		if _, ok := written[name]; ok || !keep(value) {
			continue
		}
		if p.Extra == nil {
			p.Extra = map[string]interface{}{}
		}
		p.Extra[name] = value
	}
	return p
}

// CheckDates refuses a proof whose created or expires is there and is not a
// date-time with a year from 0000 to 9999, null and "" included. raw is the
// proof as received: the decoder of dto.Proof drops null and "".
//
// §2.1 requires an XML Schema dateTimeStamp of both, and §1.3 an error for a
// proof that breaks it. Holding JsonWebSignature2020 and
// EcdsaSecp256k1Signature2019 proofs to that form is this SDK's own rule, since
// the texts of the two suites ask for less: the first an ISO 8601 date string of
// created (its §3.3.1 and §5), the second no form. On every type, refusing null
// and a year outside 0000 to 9999 is this SDK's own rule too.
//
// §2.1 lets a processor consume a value written without a time zone, and has it
// read as UTC. created is consumed so, since nothing is decided by it. Refusing
// such an expires is this SDK's own rule: a signer east of UTC that wrote its
// local time would have the proof accepted for up to 14 hours after the end it
// meant.
func CheckDates(proofType string, raw map[string]interface{}) error {
	if proofType == jwtproof.ProofType {
		return nil
	}
	for _, name := range []string{"created", "expires"} {
		v, present := raw[name]
		if !present {
			continue
		}
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("invalid proof.%s: it must be a date-time string, such as 2026-01-01T00:00:00Z", name)
		}
		if _, err := parseDate(name, s); err != nil {
			return err
		}
	}
	return nil
}

// CheckExpires refuses, with jwt.ErrExpired, proofs of which one is at or past
// its expires, at the current time less leeway: §2.1, expires "specifies when
// the proof expires". It bounds the proof, not the document, so it is for a
// document whose proofs verified. A created in the future is not refused, as
// a JWT's iat is not. It reads the typed field: a proof the caller built goes
// through Normalize first.
func CheckExpires(proofs []dto.Proof, leeway time.Duration) error {
	for i := range proofs {
		stated := proofs[i].Expires
		if proofs[i].Type == jwtproof.ProofType || stated == "" {
			continue
		}
		expires, err := parseDate("expires", stated)
		if err != nil {
			return err
		}
		if !time.Now().Add(-leeway).Before(expires) {
			return fmt.Errorf("the proof expired at its proof.expires, %s: %w", errtext.Clip(stated), jwt.ErrExpired)
		}
	}
	return nil
}

func parseDate(name, s string) (time.Time, error) {
	read := vcdm.ParseDateTimeStamp
	if name == "created" {
		read = vcdm.ParseDateTime // CheckDates says why
	}
	t, err := read(s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid proof.%s timestamp %q: %w", name, errtext.Clip(s), err)
	}
	return t, nil
}
