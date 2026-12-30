package vc

import (
	"errors"
	"fmt"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/internal/legacydoc"
	"github.com/pilacorp/go-credential-sdk/credential/internal/nquads"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

// This file holds WithLegacyDocuments and the checks it lifts on a credential
// an older release issued. Code elsewhere reads the option only through
// acceptsLegacyDocuments, so removing this file makes the compiler name every
// call site left to simplify; the legacyDocuments field of credentialOptions
// is then deleted by hand.

// WithLegacyDocuments makes Verify accept the credentials SDK releases before
// the conformance check signed: a document that breaks a MUST of its data
// model (VC Data Model 2.0 §4 to §6, VC Data Model 1.1 §4 to §6), such as a
// VC 1.1 JWT under the 2.0 context, an id that is no URL, or a
// credentialSchema without a type. Without it Verify refuses such a document
// with ErrNonConformingDocument, as VC Data Model 2.0 §1.3 and 1.1 §1.4 require. The
// dates, the status and the other checks run either way, except that the
// digests the credential states in relatedResource (VC Data Model 2.0 §5.3) are
// not checked: a context, schema or status list that differs from its digest is
// accepted. Those a status list states for its own contexts still are. The
// signature check changes only as the two paragraphs below say. Do not rely on
// the status of a JSON-LD credential under this option, whatever the suite of
// its proof (see WithCheckRevocation). It can accept a document that nobody signed as a whole.
//
// On a JSON-LD credential whose every proof has the hex proofValue of SDK
// v1.10.0 and earlier it also verifies what v1.14.0 verified, once its
// @context is bundled or approved (WithKnownContexts): a type without
// VerifiableCredential (a missing or empty type is still refused), a proof
// that does not verify over the standard canonical form checked again over
// the lossy one, and no ErrNotCompactedForm.
// The members that form drops are then unsigned: anyone holding the credential
// can add or change them. That form keeps only what the @context defines: under
// the bare VC 2.0 or 1.1 context it drops every credentialSubject member the
// context does not define, and when the type lacks VerifiableCredential it
// drops issuer, the dates and credentialSubject too, so only the id and type
// are signed. That form does not cover how a name is spelled either, so anyone
// holding any such credential can bring it there: write its type, issuer, dates
// and credentialSubject as full IRIs and add others under the plain names. So
// under this option the proof vouches for no subject, date, status (one hidden
// so leaves WithCheckRevocation nothing to check) or member of issuer beside
// its id, and only for this much of the id: it is a DID whose document lists
// the signing key, since verificationMethod is unsigned as well. LegacyHash can
// stay the same through all this. It also loses what the form of the next
// paragraph loses, and an IRI of another scheme with // that does not parse as
// a URL, such as ipfs://x/a%zz. It writes 30 and "30" alike outside an @json
// term, so whether such a value was a number is unsigned; that holds on a hex
// proof without this option too. Read such values only from a source the issuer
// vouches for, and have the issuer re-issue such credentials. A type whose JSON
// names VerifiablePresentation is refused, but by the same respelling anyone
// holding a presentation with a hex proof can write its type as the full IRI,
// and holder and verifiableCredential in the equivalent expanded form (full IRI
// keys, the holder as an object with an id, the credentials inside @graph), add
// a credentialSubject and an issuer naming the holder's own DID, and set
// proofPurpose to assertionMethod. Verify then passes with the holder's key, as
// a credential issued by the holder, or by any DID whose document lists that
// key; with WithIssuerMatchNotRequired, by any DID at all. Require the type you
// expect, and an issuer you trust.
//
// On a credential whose @context is bundled or approved, an
// EcdsaSecp256k1Signature2019 or multibase ecdsa-rdfc-2019 proof that does not
// verify over the standard canonical form is checked again over the form
// v1.11.0 to v1.15.1 signed. That form writes
// an error text in place of an @json array, null or string (except a string
// holding a JSON object or array that JCS accepts, which is signed in that
// form), and drops an http(s) IRI the old URL check rejects (2,083 characters or
// more, a space, an invalid host), a statusListCredential included, and a value
// whose language tag is not well-formed; such a value is then unsigned too. A
// JsonWebSignature2020 proof that does not verify is checked again as v1.8.0
// to v1.15.1 made it: over the digest of the lossy canonical form without the
// proof options, with the RS and PS algorithms too and a PSS salt of any
// length; its proof options (created, proofPurpose and the rest), what that
// form drops and whether a value outside an @json term was a number are then
// unsigned. One with a term, a type or a relative id no context defines stays
// refused. A proof of any suite with a challenge, nonce, id, jws, cryptosuite or
// proofValue of "" that nobody signed is checked again without it, as v1.15.1
// and earlier read it.
// None of these checks reaches a status list's own proof: WithCheckRevocation refuses
// a list signed that way, so have the list made again and signed.
//
// The old forms (the hex path and the second check above) run
// piprate/json-gold v0.7.0, whose time grows with the square of the values one
// property holds, so they refuse a credential of more than
// 10,000 values whatever WithJSONLDLimits says; such a
// credential verifies only over the standard form. MaxScopedContextUses does not
// bound this: set it, MaxPathBytes and a lower MaxValues when you use the option on
// credentials from issuers you do not control.
//
// On a VC 1.1 JWT it also accepts a type without VerifiableCredential, or no
// type at all (releases up to v1.10.0 could issue one without), as v1.15.1
// and earlier did; a type naming a presentation is still refused. The JWT
// signature covers the whole payload, so nothing goes unsigned.
//
// "Bundled or approved" holds for every @context in the credential, as
// WithKnownContexts says, with or without this option. Under it the spellings
// credentials/v2.jsonld and credentials/examples/v2.jsonld, which v1.15.1 and
// earlier bundled and w3.org does not serve, count as bundled and load
// offline. A signature over a form that holds no statement is refused with
// ErrEmptyCanonicalForm, as without the option: it would fit every such
// credential.
//
// It applies to Verify, and to a Parse function that verifies
// (WithVerifyProof). Parsing alone needs no option: it reads the same
// credentials with and without this one, so Hash and LegacyHash need none
// either. A build or a sign refuses it: the SDK signs conforming documents
// only. Pass it while the issuers you accept still hold credentials issued
// before they moved.
//
// It serves only documents of SDK v1.15.1 and earlier, and is removed in a
// later minor release, together with what only it uses.
func WithLegacyDocuments() CredentialOpt {
	return func(c *credentialOptions) {
		c.legacyDocuments = true
	}
}

func (o *credentialOptions) acceptsLegacyDocuments() bool { return o.legacyDocuments }

// liftsLegacyHex reports whether WithLegacyDocuments lifts what v1.14.0 did
// not check for m: only when every proof is a legacy hex one, so a holder
// cannot strip the issuer's multibase proof of its checks by adding one.
func liftsLegacyHex(o *credentialOptions, m CredentialData) bool {
	return o.acceptsLegacyDocuments() && legacydoc.OnlyLegacyHexProofs((*jsonmap.JSONMap)(&m))
}

// ErrEmptyCanonicalForm is returned, wrapped, when the form a call signs or
// hashes holds no statement: nothing in it expands under its @context. A
// signature or hash of that form would commit to nothing and be the same for
// every such credential. Verify, Hash and LegacyHash each refuse it for their
// own form, with or without WithLegacyDocuments. The form LegacyHash hashes
// is the old engine's, which keeps an undefined type as a relative IRI where
// the standard engine drops it, so it refuses less often than Hash.
var ErrEmptyCanonicalForm = nquads.ErrEmpty

// explainEmptyCanonicalForm adds to the error of a credential with nothing to
// hash the cause it has when an older release issued it: the 1.1 and 2.0
// credential contexts define issuer, credentialSubject and the dates only
// under the VerifiableCredential type, so a type without it leaves nothing to
// expand. Hash cannot give a value, and LegacyHash gives the one those
// releases stored. Under any other first context the type is not the cause.
func explainEmptyCanonicalForm(m CredentialData, err error) error {
	if !errors.Is(err, nquads.ErrEmpty) || hasType(m["type"], "VerifiableCredential") {
		return err
	}
	if first := vcdm.FirstContext(m["@context"]); first != vcdm.ContextV1 && first != vcdm.ContextV2 {
		return err
	}
	return fmt.Errorf("%w: its type lacks VerifiableCredential, and the credential contexts define issuer, credentialSubject and the dates only under that type; have the issuer re-issue it, or use LegacyHash for a credential issued by SDK v1.15.1 or earlier", err)
}
