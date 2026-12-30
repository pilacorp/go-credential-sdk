// Package coseenv reads and builds the COSE_Sign1 messages of W3C
// vc-jose-cose for the credential (vc+cose, §3.3.1) and presentation
// (vp+cose, §3.3.2) paths, so both apply one copy of the COSE, claim and
// signer-key rules. Each path passes a Profile, then checks the document on
// its own.
package coseenv

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"fmt"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/joseenv"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/signerkey"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
)

// Profile is what differs between the credential and the presentation path.
type Profile struct {
	// Kind names what the message secures in error texts: "credential" or
	// "presentation".
	Kind string
	// MediaType is what typ names, without "application/": vc+cose or vp+cose.
	MediaType string
	// ContentType is the content type (label 3) of the payload:
	// application/vc or application/vp.
	ContentType string
	// Purpose is the relationship the signer's key is taken from.
	Purpose signerkey.Purpose
}

// Message is a COSE_Sign1 message of a profile: its bytes and what was read
// from them. Without bytes it is a document not signed yet (Unsigned): its
// payload and the decode of it, which Seal signs later.
type Message struct {
	profile Profile
	raw     []byte // the message as signed; nil until signed
	payload []byte // the payload signed, or to be signed
	// claims is the payload decoded, once. The SDK's checks read it; a
	// caller gets only copies of its values (Field), never the decode itself.
	claims map[string]interface{}
	// registered holds iss, exp, nbf and iat of the protected CWT Claims
	// header under their JWT names, the only place a COSE message states
	// them (registeredClaims).
	registered map[string]interface{}
	msg        *cose.Message // parse of raw, a view of it
}

// Open parses data as a message of p and decodes its payload, a JSON
// object read by the rules jose/jws.Verify reads a JWT payload by (no
// duplicate member, valid UTF-8, bounded depth). It checks no signature.
//
// The message keeps a copy of data, and every value it keeps and every check
// reads comes from that copy. Only the parse that bounds the work (CBOR
// well-formedness, the header sizes and shapes) runs on data before the copy,
// so input it refuses, an oversized header included, costs no copy; a wrong
// typ or a payload refused as JSON or by its claims is refused after it. The
// payload is decoded once: the checks read that decode (Document) and a
// caller reads copies of its values (Field).
func (p Profile) Open(data []byte) (Message, error) {
	if !cose.IsCOSESign1(data) {
		return Message{}, fmt.Errorf("input is not a COSE_Sign1 message")
	}
	if _, err := cose.Parse1(data); err != nil {
		return Message{}, fmt.Errorf("failed to parse COSE_Sign1: %w", err)
	}
	// data belongs to the caller. This re-parses bytes already accepted, so
	// the message owns what it holds and reads.
	raw := bytes.Clone(data)
	msg, err := cose.Parse1(raw)
	if err != nil {
		return Message{}, fmt.Errorf("failed to parse COSE_Sign1: %w", err)
	}
	// typ is required on purpose. RFC 9596 §2 makes it OPTIONAL and
	// VC-JOSE-COSE §3.3.1 and §3.3.2 say it SHOULD be the media type; the SDK
	// requires it so a vc+cose is never read as a vp+cose, or the reverse.
	if !cose.TypIs(msg.Protected.Typ, "application/"+p.MediaType) {
		return Message{}, fmt.Errorf("invalid COSE typ for %s: got %.64q, want %q",
			p.Kind, msg.Protected.Typ, "application/"+p.MediaType)
	}
	claims, err := jwtutil.DecodeJSONObject(msg.Payload)
	if err != nil {
		return Message{}, fmt.Errorf("COSE payload is not valid JSON: %w", err)
	}
	// vc-jose-cose §1.1.2.1 forbids vc and vp in a JWT Claims Set only. The
	// SDK refuses them in a COSE payload too: signerkey reads the signer from a
	// nested vc or vp object, so one here could name a signer other than issuer.
	if err := joseenv.RefuseVCVPClaims(claims); err != nil {
		return Message{}, err
	}
	return Message{profile: p, raw: raw, payload: msg.Payload, msg: msg, claims: claims, registered: registeredClaims(msg)}, nil
}

// registeredClaims returns the protected CWT Claims (RFC 9597 §2) the SDK
// reads, under the JWT names RFC 8392 §3.1 gives them the meaning of: iss,
// aud (as an array), exp, nbf, iat. VC-JOSE-COSE §3.3.3: "When the iat and/or exp CWT claims
// are present, they represent the issuance and expiration time of the
// signature". The payload is the document alone: a member of the same name
// there is document data, never read as one of these.
func registeredClaims(msg *cose.Message) map[string]interface{} {
	c := msg.Protected.Claims
	if c == nil {
		return map[string]interface{}{}
	}
	r := make(map[string]interface{}, 5)
	if c.HasIss {
		r["iss"] = c.Iss
	}
	if c.HasAud {
		aud := make([]interface{}, len(c.Aud))
		for i, a := range c.Aud {
			aud[i] = a
		}
		r["aud"] = aud
	}
	for name, d := range map[string]cose.NumericDate{"exp": c.Exp, "nbf": c.Nbf, "iat": c.Iat} {
		if d.Present() {
			r[name] = d.Value()
		}
	}
	return r
}

// protected is the protected header of a message of p (vc-jose-cose
// §3.3.1, §3.3.2): the key's algorithm and ID, content type and typ, and the
// signing time as iat in CWT Claims (RFC 9597 §2, VC-JOSE-COSE §3.3.3).
// Seal signs the payload it is given and adds no claim to it.
func (p Profile) protected(alg int, kid string, signedAt time.Time) cose.Protected {
	return cose.Protected{
		Alg:         alg,
		ContentType: p.ContentType,
		Kid:         kid,
		Claims:      &cose.CWTClaims{Iat: cose.IntDate(signedAt.Unix())},
		Typ:         "application/" + p.MediaType,
	}
}

// Placeholder is a message of p for kid and payload under ES256, with a zero
// signature of the final size. A builder parses it back before resolving the
// signer's key, so a payload or header the parser refuses is refused before
// any DID is resolved. It is not the message Seal signs: that one carries the
// alg and kid of the key resolved after this check.
func (p Profile) Placeholder(kid string, payload []byte) ([]byte, error) {
	msg, err := cose.Placeholder(p.protected(cose.AlgES256, kid, time.Now()), payload)
	if err != nil {
		return nil, fmt.Errorf("COSE_Sign1 encoding failed: %w", err)
	}
	return msg, nil
}

// Seal signs payload under key with sp. The signature sp returns goes through
// signerkey.Accept, as on the JOSE paths: trimmed and folded to its one form,
// then checked against key before the message is handed out. Like Open, it
// decodes the signed payload once, so a builder holds what was signed and
// nothing the caller built.
func (p Profile) Seal(payload []byte, key jwt.SigningKey, sp signer.SignerProvider) (Message, error) {
	alg, err := cose.COSEAlgForJOSE(key.Alg)
	if err != nil {
		return Message{}, err
	}
	raw, err := cose.Sign1(p.protected(alg, key.ID, time.Now()), payload, func(digest []byte) ([]byte, error) {
		sig, err := sp.Sign(digest)
		if err != nil {
			return nil, err
		}
		return signerkey.Accept("COSE", key.PublicKey, sig, func(sig []byte) error {
			if err := cose.VerifyDigest(key.PublicKey, digest, sig); err != nil {
				return fmt.Errorf("the signature does not verify against verification method %q: %w",
					errtext.Clip(key.ID), err)
			}
			return nil
		})
	})
	if err != nil {
		return Message{}, fmt.Errorf("COSE_Sign1 signing failed: %w", err)
	}
	msg, err := cose.Parse1(raw)
	if err != nil {
		return Message{}, fmt.Errorf("the SDK cannot parse back this %s: %w", p.Kind, err)
	}
	// Decoded from the signed message, as Open does, so the checks and the
	// caller read what the signature covers whichever of the two made it.
	claims, err := jwtutil.DecodeJSONObject(msg.Payload)
	if err != nil {
		return Message{}, fmt.Errorf("the SDK cannot parse back this %s: %w", p.Kind, err)
	}
	return Message{profile: p, raw: raw, payload: msg.Payload, msg: msg, claims: claims, registered: registeredClaims(msg)}, nil
}

// Unsigned is m's payload and its decode without the message, for a builder
// that parsed a placeholder (Placeholder) and signs the payload later with
// Seal. Its checks read the payload to be signed, never the builder's map.
func (m Message) Unsigned() Message {
	return Message{profile: m.profile, payload: m.payload, claims: m.claims}
}

// Bytes is the message as signed. It is the Message's own slice: a caller
// that hands it out copies it first.
func (m Message) Bytes() []byte { return m.raw }

// Payload is the payload signed, or to be signed when m is Unsigned. It is
// the Message's own slice: a caller that hands it out copies it first.
func (m Message) Payload() []byte { return m.payload }

// Document is the payload as the SDK's checks read it, for the readers'
// checks of the document (status, validity, challenge, credentials). It is
// the Message's own decode: the SDK reads it and never hands it to a caller.
func (m Message) Document() map[string]interface{} { return m.claims }

// Field returns a copy of the payload value at path, member names joined by
// dots, or nil when a member on the way is missing or not an object. It walks
// the decode the checks read and copies only the value found, so a caller
// that changes it changes nothing else, and pays for that value alone.
func (m Message) Field(path string) interface{} {
	if m.claims == nil {
		return nil
	}
	var current interface{} = m.claims
	for _, name := range strings.Split(path, ".") {
		obj, ok := current.(map[string]interface{})
		if !ok {
			return nil
		}
		if current, ok = obj[name]; !ok {
			return nil
		}
	}
	return copyJSON(current)
}

// copyJSON copies a decoded JSON value: objects and arrays are copied all the
// way down; strings, numbers (float64 or json.Number), booleans and nil
// cannot be changed in place and are returned as they are.
func copyJSON(v interface{}) interface{} {
	switch t := v.(type) {
	case map[string]interface{}:
		c := make(map[string]interface{}, len(t))
		for k, e := range t {
			c[k] = copyJSON(e)
		}
		return c
	case []interface{}:
		c := make([]interface{}, len(t))
		for i, e := range t {
			c[i] = copyJSON(e)
		}
		return c
	}
	return v
}

// Signed reports whether m holds a message.
func (m Message) Signed() bool { return len(m.raw) > 0 }

// Verify checks the signature with the key the payload's signer binds under
// the profile's purpose: the signer's document lists the method the message's
// kid names (cose.Message.Kid: protected, else unprotected), and that method must
// still allow it (signerkey.Verify), accept being its Signed.AcceptKey. A
// presentation that names no signer is signed by the document its protected kid
// names, never of an unprotected one. A payload whose type names
// the other kind, or both, is refused as on the JWT route.
func (m Message) Verify(resolver verificationmethod.ResolverProvider, accept didresolver.AcceptKeyFunc) error {
	if !m.Signed() {
		return fmt.Errorf("%s is not signed", m.profile.Kind)
	}
	prot := m.msg.Protected
	kid := m.msg.Kid()
	if kid == "" {
		return fmt.Errorf("COSE message has no kid in either header bucket")
	}
	// Refuse an algorithm the SDK does not verify with before resolving any
	// DID, as the JWT route does.
	if _, err := cose.JOSEAlgForCOSE(prot.Alg); err != nil {
		return err
	}
	body := m.claims
	// The kind is read from type alone: Open refused a vc or vp claim.
	carried, err := signerkey.FromType("COSE", body)
	if err != nil {
		return err
	}
	purpose, err := signerkey.Settle(m.profile.Purpose, fmt.Sprintf("COSE typ %q", prot.Typ), carried)
	if err != nil {
		return err
	}
	signed := signerkey.Signed{Format: "COSE", Claims: body, Registered: m.registered, Header: map[string]interface{}{"kid": prot.Kid},
		TokenKey: true, Purpose: purpose, Kid: kid, AcceptKey: accept}
	return signerkey.Verify(context.Background(), resolver, signed, func(publicKey *ecdsa.PublicKey, alg string) error {
		coseAlg, err := cose.COSEAlgForJOSE(alg)
		if err != nil {
			return err
		}
		return m.msg.Verify(publicKey, []int{coseAlg})
	})
}

// CheckSignatureTime enforces exp and nbf of the protected CWT Claims by the
// rules vc+jwt applies to its exp and nbf (jwtutil.CheckTimeClaims), leeway
// included: they bound the signature (VC-JOSE-COSE §3.3.3), not the
// document's validFrom and validUntil.
func (m Message) CheckSignatureTime(leeway time.Duration) error {
	return jwtutil.CheckTimeClaims(m.registered, leeway)
}

// Registered returns the protected CWT Claims by their JWT names, as the
// checks above read them. The map is the message's own: read it, do not
// change it.
func (m Message) Registered() map[string]interface{} {
	return m.registered
}

// CheckAudience enforces aud of the protected CWT Claims, which RFC 8392
// §3.1.3 gives the processing rules of a JWT's, by
// jwtutil.CheckExpectedAudience: audience is the verifier's identity, given by
// vc.WithExpectedAudience, and an absent aud passes.
func (m Message) CheckAudience(audience string) error {
	return jwtutil.CheckExpectedAudience(m.registered, audience)
}
