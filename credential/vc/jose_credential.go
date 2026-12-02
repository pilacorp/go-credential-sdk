package vc

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/sdjwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/internal/joseenv"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/kbjwt"
	"github.com/pilacorp/go-credential-sdk/credential/internal/sdclaims"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/jose/jwk"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
	josesdjwt "github.com/pilacorp/go-credential-sdk/jose/sdjwt"
	"golang.org/x/sync/errgroup"
)

// JOSECredential implements W3C VC 2.0 Securing Verifiable Credentials using JOSE (vc-jose-cose).
// In vc-jose-cose, the unsecured Verifiable Credential is the unencoded JWS payload (flat,
// without the legacy "vc" wrapper claim), and the header carries typ: "vc+jwt".
type JOSECredential struct {
	tok         joseenv.Token  // the token as signed, or to be signed
	payloadData CredentialData // Unsecured VC as CredentialData, disclosures put back
	signingKey  jwt.SigningKey // Verification method the header names; zero for a parsed credential
}

// securedClaims are the payload properties a verifier decides on, none of
// which a vc+sd-jwt may conceal, in part or whole, or take from a disclosure
// (sdclaims): what the credential is, who issued it, when it is valid, where
// to look up revocation and which schema it follows. Both spellings of the
// validity window are listed, whichever one a payload uses. The sources ask
// issuers not to conceal them (a SHOULD and a MUST over lists that are not
// closed); refusing a credential that does is this SDK's policy as a
// verifier. Concealed, they let a holder change the verdict: a hidden issuer
// let an attacker sign under its own key and name the victim, a withheld
// expirationDate or credentialStatus made an expired or revoked credential
// verify, and a credentialStatus whose members were all disclosable
// reconstructed to {}, read as "no revocation".
var securedClaims = slices.Concat(sdclaims.VCJOSECOSEClaims, sdclaims.SecurityCriticalClaims, []string{
	"issuer", "validFrom", "validUntil", "issuanceDate", "expirationDate",
})

// credentialProfile is what joseenv needs to read a vc-jose-cose credential.
var credentialProfile = joseenv.Profile{
	TypeName:     "JOSECredential",
	PlainTyp:     TypeVCJWT,
	SDTyp:        TypeVCSDJWT,
	SignedClaims: securedClaims,
}

var _ Credential = (*JOSECredential)(nil)

// NewJOSECredential creates a new Verifiable Credential secured with JOSE per W3C vc-jose-cose.
func NewJOSECredential(vcc CredentialContents, opts ...CredentialOpt) (*JOSECredential, error) {
	// The vc+jwt media type names version 2, so the document has to be one.
	// Defaulting an empty context is a convenience; quietly signing a v1
	// document under a v2 label is not, so that case is refused instead.
	if len(vcc.Context) == 0 {
		vcc.Context = []interface{}{credentialsV2Context}
	} else if err := requireV2Context(vcc.Context); err != nil {
		return nil, err
	}

	m, err := serializeCredentialContents(&vcc)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize credential contents: %w", err)
	}

	vcMap := normalizeCredentialData(m)
	options := getOptions(opts...)

	// The same check ParseJOSECredential runs, so the two ends cannot disagree
	// about what a vc+jwt is. serializeCredentialContents already refuses a
	// missing type, issuer or credentialSubject, which left one gap: a type that
	// exists but does not name VerifiableCredential — ["AlumniCredential"] alone,
	// or ["VerifiablePresentation"] — signed here and then refused by the
	// verifier. Running the whole function rather than only the part that gap
	// needs is the point: one function, both ends.
	if err := requireJOSECredential(CredentialData(vcMap)); err != nil {
		return nil, err
	}

	// Selective disclosure replaces the named fields with digests and returns the
	// values separately, for the holder to send or withhold. Only fields inside
	// credentialSubject may be hidden: everything at the top level is metadata a
	// verifier decides on, and ParseJOSECredential refuses a payload whose root
	// carries _sd for exactly that reason.
	result, err := sdjwt.BuildDisclosures(sdjwt.BuildDisclosuresInput{
		VC:             vcMap,
		SelectivePaths: options.sdSelectivePaths,
		HashAlgorithm:  options.sdAlg,
		Decoys:         options.sdDecoys,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to build SD-JWT disclosures: %w", err)
	}
	vcMap = result.ProcessedVC

	// WithSDDisclosures carries disclosures the caller built itself, against
	// digests the caller put in the document — the advanced path the README
	// documents. Refusing it outright was wrong: the reason given, that a
	// disclosure made elsewhere cannot match a digest this payload holds, is
	// true only when the builder generated the digests from
	// WithSDSelectivePaths. When the caller supplied both halves they do match,
	// and a credential that signed and verified before stopped building at all.
	//
	// So the question asked here is the one that actually matters — do these
	// disclosures match the digests in this payload — and Reconstruct answers it
	// by doing the work. It brings the § 7.1 rules with it: a disclosure that
	// matches nothing, the same one twice, a digest referenced twice.
	disclosures := joseenv.NonEmpty(append(result.Disclosures, options.sdDisclosures...))

	// _sd_alg marks the payload as an SD-JWT further down, and BuildDisclosures
	// writes it only for paths and decoys it generated itself. Two inputs make
	// an SD-JWT without that: prebuilt disclosures, whose digests the caller put
	// in the subject, and a holder binding, since cnf.jwk is only of use with a
	// KB-JWT and a KB-JWT only rides on an SD-JWT (RFC 9901 §4), the one with no
	// Disclosures included. Defaulted rather than demanded: §4.1.1 makes the
	// claim optional and sha-256 the default.
	if len(options.sdDisclosures) > 0 || options.bindHolder {
		if _, ok := vcMap["_sd_alg"]; !ok {
			vcMap["_sd_alg"] = cmp.Or(options.sdAlg, sdjwt.DefaultHashAlgorithm)
		}
	}

	// Read from the payload, which is the same question ParseJOSECredential asks
	// of the same bytes. Deriving it from len(disclosures) instead made the two
	// ends disagree about decoys-only credentials — BuildDisclosures writes
	// _sd_alg and the decoy digests but returns no disclosure, so the issuer
	// labelled the token vc+jwt and left the "~" off while the parser, reading
	// _sd_alg, folded the digests out and put the "~" back. Same credential, two
	// byte forms, two Hash values.
	_, disclosable := vcMap["_sd_alg"]

	// Per W3C vc-jose-cose Section 1.1.2.1:
	// "The JWT Claim Names vc and vp MUST NOT be present in any JWT Claims Set that
	// comprises a verifiable credential or a verifiable presentation."
	delete(vcMap, "vc")
	delete(vcMap, "vp")

	// Without iat the verifier has no signing time to compare a soft revocation
	// against, and would have to guess one from validFrom — a different fact.
	jwtutil.SetIssuedAt(vcMap, time.Now())

	// RFC 9901 §4.1.2 / RFC 7800 §3.2: when the issuer supplies a holder key,
	// put it in cnf.jwk so a verifier can require a Key Binding JWT signed by
	// this key.
	if options.bindHolder {
		if options.confirmationKey == nil {
			return nil, fmt.Errorf("WithConfirmationKey needs the holder's public key, got nil")
		}
		cnfJWK, err := jwk.FromPublicKey(options.confirmationKey)
		if err != nil {
			return nil, fmt.Errorf("WithConfirmationKey: %w", err)
		}
		vcMap["cnf"] = map[string]interface{}{"jwk": cnfJWK}
	}

	payloadData := CredentialData(vcMap)

	// The parser's rules (which claims may be concealed; RFC 9901 §7.1: the
	// disclosures matching the digests)
	// run on the bytes that will be signed, whatever Go types the caller's
	// contents held. A first run with a provisional header refuses a bad
	// configuration before the DID is resolved, which may cost a network call.
	draft, err := assembleJOSECredential(vcMap, payloadData, disclosures, disclosable,
		jwt.SigningKey{ID: options.verificationMethodKey, Alg: jwt.AlgES256})
	if err != nil {
		return nil, err
	}
	if err := draft.checkParsable(); err != nil {
		return nil, err
	}
	if disclosable {
		if err := requireNoRootDigests(vcMap); err != nil {
			return nil, err
		}
	}

	// Resolve the verification method the header will name, and keep it: every
	// signing path checks the signature it is handed against this key before
	// attaching it, so a signature made by another key fails here rather than at
	// whoever receives the credential.
	signingKey, err := jwt.ResolveSigningKey(context.Background(), vcc.Issuer,
		"assertionMethod", options.verificationMethodKey, options.resolver)
	if err != nil {
		return nil, err
	}

	// Again with the real header. Only alg and kid changed, and no parse
	// rule reads them, so the header bound is checked again and, for an
	// SD-JWT, the size jose/sdjwt.Split caps, which the kid's length moves.
	e, err := assembleJOSECredential(vcMap, payloadData, disclosures, disclosable, signingKey)
	if err != nil {
		return nil, err
	}
	if err := e.tok.CheckSplittable(); err != nil {
		return nil, fmt.Errorf("invalid SD-JWT disclosures: the SDK cannot parse back this credential: %w", err)
	}
	return e, e.executeOptions(opts...)
}

// assembleJOSECredential writes the header for key and the payload.
//
// typ names the securing mechanism, so it follows the payload rather than
// being fixed: vc-jose-cose (W3C REC 2026-10-13) §3.1.1 says typ SHOULD be
// vc+jwt when securing with JOSE, and §3.2.1 that it SHOULD be vc+sd-jwt when
// securing with SD-JWT. A verifier routes on this, and one
// told vc+jwt parses the token as plain JWS and chokes on the disclosures
// trailing the signature. Decoy digests count: they carry no disclosure, but
// a verifier still has to run SD-JWT processing to fold them out.
// jwt.purposeFromTyp has to recognise whichever value lands here.
func assembleJOSECredential(vcMap map[string]interface{}, payloadData CredentialData, disclosures []string, disclosable bool, key jwt.SigningKey) (*JOSECredential, error) {
	tok, err := joseenv.Assemble(credentialProfile, key.Alg, key.ID, vcMap, disclosable, disclosures)
	if err != nil {
		return nil, err
	}
	return &JOSECredential{tok: tok, payloadData: payloadData, signingKey: key}, nil
}

// ParseJOSECredential parses a W3C vc-jose-cose (vc+jwt) token.
func ParseJOSECredential(rawJWT string, opts ...CredentialOpt) (*JOSECredential, error) {
	tok, claims, err := joseenv.Open(rawJWT, credentialProfile)
	if err != nil {
		return nil, err
	}
	// A signature proves who produced these bytes, not that the bytes are a
	// credential. The typ header already promised one, so hold the payload to
	// that promise here — otherwise a v1 document, a presentation, or a payload
	// with no @context at all verifies to nil and is handed back as a VC.
	if err := requireJOSECredential(CredentialData(claims)); err != nil {
		return nil, err
	}
	// A KB-JWT is kept for Verify(WithKBJWT); executeOptions refuses it
	// unless the caller asks for one (RFC 9901 §4, §7.2, §7.3).
	e := &JOSECredential{tok: tok, payloadData: CredentialData(claims)}
	return e, e.executeOptions(opts...)
}

// The media types vc-jose-cose gives a secured credential, named by the typ
// header and by the data: URL of an EnvelopedVerifiableCredential. Which one
// applies depends on the securing mechanism: JWS gives vc+jwt, SD-JWT gives
// vc+sd-jwt.
const (
	TypeVCJWT       = vcdm.MediaTypeVCJWT
	TypeVCSDJWT     = vcdm.MediaTypeVCSDJWT
	TypeEnvelopedVC = vcdm.TypeEnvelopedVC
)

// TypeJOSE is what GetType reports for a credential secured with vc-jose-cose.
// Consumers branch on this value, so it is exported rather than left as a
// literal they have to spell correctly on both sides of a version bump.
const TypeJOSE = "JOSE"

// isJOSECredentialTyp reports whether typ names a credential secured the way
// vc-jose-cose defines: the routers ask the same Profile that Open checks.
//
// jwt.purposeFromTyp has to recognise every value accepted here, or a token this
// function routes would have its kind decided by its own payload. Adding one
// means adding it there.
func isJOSECredentialTyp(typ string) bool {
	return credentialProfile.Accepts(typ)
}

// Deprecated: prefer AddProofByProvider with a signer provider; this legacy signing helper may be removed in a future release.
func (j *JOSECredential) AddProof(priv string, opts ...CredentialOpt) error {
	defaultSigner, err := signer.NewDefaultProvider(priv)
	if err != nil {
		return fmt.Errorf("failed to create default signer: %w", err)
	}
	return j.AddProofByProvider(defaultSigner, opts...)
}

func (j *JOSECredential) AddProofByProvider(signerProvider signer.SignerProvider, opts ...CredentialOpt) error {
	if signerProvider == nil {
		return fmt.Errorf("signer provider cannot be nil")
	}

	o := getOptions(opts...)
	if err := rejectBuildTimeOptions(o); err != nil {
		return err
	}
	if err := refuseOverwrite(j.tok.Signature, o); err != nil {
		return err
	}
	if err := j.executeOptions(signingOptions(opts)...); err != nil {
		return err
	}

	// Sign checks the 64-byte r||s shape and verifies the signature against
	// the key the header names, so a signer that does not hold that key fails
	// here instead of at the verifier.
	signature, err := j.signingKey.Sign(j.tok.SigningInput, signerProvider)
	if err != nil {
		return err
	}
	j.tok.Signature = signature

	return nil
}

// GetSigningInput returns the bytes a signature must cover: base64url(header) +
// "." + base64url(payload). Pair it with AddCustomProof to sign outside the SDK,
// where the key cannot leave an HSM or a wallet. Not deprecated — this is the
// only path for a key the process never holds.
func (j *JOSECredential) GetSigningInput() ([]byte, error) {
	return []byte(j.tok.SigningInput), nil
}

// AddCustomProof attaches a signature produced outside the SDK over
// GetSigningInput. Not deprecated, for the same reason: an HSM signs, the SDK
// attaches.
//
// A high-S signature is attached as its low-S twin (s replaced by n-s): both
// verify, and one form keeps one Hash().
func (j *JOSECredential) AddCustomProof(proof *dto.Proof, opts ...CredentialOpt) error {
	if proof == nil {
		return fmt.Errorf("proof cannot be nil")
	}
	if len(proof.Signature) == 0 {
		return fmt.Errorf("proof signature cannot be empty")
	}

	o := getOptions(opts...)
	if err := rejectBuildTimeOptions(o); err != nil {
		return err
	}
	if err := refuseOverwrite(j.tok.Signature, o); err != nil {
		return err
	}
	if err := j.executeOptions(signingOptions(opts)...); err != nil {
		return err
	}

	// The same check AddProofByProvider runs. A signature produced outside the
	// SDK — an HSM, a wallet — is still a signature by some key over some data,
	// and this is where it is held to being the right key over this input.
	signature, err := j.signingKey.Accept(j.tok.SigningInput, proof.Signature)
	if err != nil {
		return err
	}
	j.tok.Signature = signature

	return nil
}

func (j *JOSECredential) Verify(opts ...CredentialOpt) error {
	opts = append(opts, WithVerifyProof())
	return j.executeOptions(opts...)
}

// Serialize returns the token to hand to someone else: the issuer-signed JWT,
// and for an SD-JWT the disclosures this holder is willing to reveal, each after
// a "~", then the KB-JWT if any (RFC 9901 §4).
func (j *JOSECredential) Serialize() (any, error) {
	return j.tok.String(), nil
}

// DecodedDisclosures reports which fields this token still discloses, decoded
// from the salted arrays that travel after the signature.
func (j *JOSECredential) DecodedDisclosures() ([]sdjwt.DecodedDisclosure, error) {
	return sdjwt.DecodeDisclosures(j.tok.Disclosures)
}

// Present returns the same credential carrying only selectedDisclosures, which
// is how a holder reveals a subset. A disclosure nested in a concealed claim
// needs that claim's disclosure selected too: RFC 9901 §7.2 has the Holder
// check that each selected disclosure's digest is in the Issuer-signed JWT
// or in another selected disclosure (presentation step 2); Present refuses the
// selection and names what to add, rather than revealing it unasked.
// The refusal is a *ParentDisclosureError, which matches
// ErrParentDisclosureNotSelected; its Missing field lists every disclosure
// the selection lacks, each chain innermost first, so presenting again with
// them added passes this check.
// The issuer-signed JWT is untouched, so the signature still verifies; what
// changes is how much of the payload can be reconstructed from it.
func (j *JOSECredential) Present(selectedDisclosures []string) (Credential, error) {
	// The concrete nil of a failed parse must not reach the caller as a
	// non-nil Credential (#99 item 8).
	presented, err := j.present(selectedDisclosures)
	if err != nil {
		return nil, err
	}
	return presented, nil
}

func (j *JOSECredential) present(selectedDisclosures []string) (*JOSECredential, error) {
	if j.tok.Signature == "" {
		return nil, fmt.Errorf("cannot present an unsigned credential")
	}
	// Nothing was made disclosable, so there is no subset to choose and the
	// token is already everything the holder has. Read from tok.SD, the same
	// field Serialize and the typ header read: a credential carrying only
	// decoy digests, and one that came out of an earlier Present(nil), are
	// SD-JWTs with no disclosure left to list.
	if !j.tok.SD {
		return nil, fmt.Errorf("credential carries no disclosures; nothing to present selectively")
	}
	first, missing, err := j.tok.MissingParents(selectedDisclosures)
	if err != nil {
		return nil, err
	}
	if len(missing) > 0 {
		return nil, &ParentDisclosureError{Disclosure: first, Missing: missing}
	}
	return ParseJOSECredential(j.tok.Select(selectedDisclosures).String())
}

// PresentWithKBJWT creates a selective-disclosure presentation of this
// credential with a Key Binding JWT attached (RFC 9901 §4.3). It selects as
// Present does, then signs a KB-JWT with kbSigner, which must hold the private
// key the credential's cnf.jwk names. audience is the verifier the presentation
// is for, nonce is the value the verifier gave for this transaction. sd_hash
// uses the credential's _sd_alg (RFC 9901 §4.3.1). The returned credential
// serializes as an SD-JWT+KB; a verifier parses it with WithKBJWT.
//
// The holder key is read from the signed payload, the key the verifier will
// check against, so a credential without cnf.jwk or a signer for another key
// is refused here rather than by the verifier.
func (j *JOSECredential) PresentWithKBJWT(
	ctx context.Context,
	selectedDisclosures []string,
	kbSigner jws.Signer,
	audience, nonce string,
) (*JOSECredential, error) {
	if kbSigner == nil {
		return nil, fmt.Errorf("KB-JWT signer cannot be nil")
	}
	if audience == "" || nonce == "" {
		return nil, fmt.Errorf("audience and nonce are required for KB-JWT")
	}
	presented, err := j.present(selectedDisclosures)
	if err != nil {
		return nil, err
	}
	bound, err := presented.tok.KeyBinding()
	if err != nil {
		return nil, fmt.Errorf("failed to create KB-JWT: %w", err)
	}
	holderKey, sdHash, err := kbjwt.Binding(bound.Signed, bound.SDJWT)
	if err != nil {
		return nil, fmt.Errorf("failed to create KB-JWT: %w", err)
	}
	// NewKBJWT checks the signature against holderKey, so a signer for a key
	// other than cnf.jwk fails here.
	kbToken, err := josesdjwt.NewKBJWT(ctx, kbSigner, holderKey, josesdjwt.KBClaims{
		Audience: audience,
		Nonce:    nonce,
		IssuedAt: time.Now(),
		SDHash:   sdHash,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create KB-JWT: %w", err)
	}
	presented.tok.KBJWT = kbToken
	return presented, nil
}

func (j *JOSECredential) Hash() (string, error) {
	if j.tok.Signature == "" {
		return "", fmt.Errorf("credential must be signed before hashing")
	}
	return j.tok.Hash(), nil
}

func (j *JOSECredential) GetContents() ([]byte, error) {
	return (*jsonmap.JSONMap)(&j.payloadData).ToJSON()
}

func (j *JOSECredential) GetType() string {
	return TypeJOSE
}

func (j *JOSECredential) ExtractField(path string) any {
	if j.payloadData == nil {
		return nil
	}
	return extractFieldFromMap(j.payloadData, path)
}

func (j *JOSECredential) executeOptions(opts ...CredentialOpt) error {
	options := getOptions(opts...)

	// RFC 9901 §7.3 step 1: whether Key Binding is checked is the verifier's
	// policy, WithKBJWT, never whether the token carries a KB-JWT. Without it
	// the SDK takes the verifier to expect an SD-JWT, whose final component is
	// empty (§4), and refuses the KB-JWT rather than accept it unchecked; §7.3
	// would allow accepting it, so this is SDK policy. Parsing alone does not
	// verify: a parsed token keeps its KB-JWT for Verify(WithKBJWT).
	if options.isVerifyProof || options.kb.Required {
		if err := options.kb.Admit(j.tok.KBJWT); err != nil {
			return fmt.Errorf("credential verification failed: %w", err)
		}
	}

	if options.isCheckRevocation && !options.isVerifyProof {
		return fmt.Errorf("credential verification failed: WithCheckRevocation requires WithVerifyProof — the credential's proof must be verified before fetching its status list")
	}
	if err := j.requireClaimsNotWithheld(options); err != nil {
		return fmt.Errorf("credential verification failed: %w", err)
	}

	g := &errgroup.Group{}

	if options.isValidateSchema {
		g.Go(func() error {
			if err := validateCredential(j.payloadData, options); err != nil {
				return fmt.Errorf("validate credential: %w", err)
			}
			return nil
		})
	}

	if options.isVerifyProof {
		g.Go(func() error {
			if j.tok.Signature == "" {
				return fmt.Errorf("credential is not signed")
			}
			// The JWS alone: the disclosures and KB-JWT are outside the
			// signature, and fed to a JWS verifier they fail as base64 (#78).
			verifier := jwt.NewJWTVerifier(options.resolver)
			if err := verifier.VerifyJWT(j.tok.JWS()); err != nil {
				return fmt.Errorf("verify proof: %w", err)
			}
			// exp and nbf bound the signature, not the credential, so they
			// belong to this check and not to the optional expiry check on the
			// document's dates (vcdm.CheckValidity).
			if err := jwtutil.CheckTimeClaims(j.payloadData, options.leeway); err != nil {
				return fmt.Errorf("verify proof: %w", err)
			}
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return fmt.Errorf("credential verification failed: %w", err)
	}

	// KB-JWT verification, after the issuer JWT is verified, as RFC 9901 §7.3
	// step 5 specifies.
	if options.kb.Required {
		bound, err := j.tok.KeyBinding()
		if err == nil {
			err = options.kb.Verify(bound)
		}
		if err != nil {
			return fmt.Errorf("credential verification failed: %w", err)
		}
	}

	// Revocation check runs after the proof is verified: an unsigned or
	// forged credential must not trigger a GET to the statusListCredential
	// URL the attacker chose.
	if options.isCheckRevocation {
		if err := checkRevocation(j.payloadData, options); err != nil {
			return fmt.Errorf("credential verification failed: check revocation: %w", err)
		}
	}

	if options.isCheckExpiration {
		if err := checkExpiration(j.payloadData, options.leeway); err != nil {
			return fmt.Errorf("failed to check expiration: %w", err)
		}
	}

	return nil
}

// checkParsable refuses, before anything is signed, a credential that
// ParseJOSECredential would refuse once signed: it parses the finished token
// with a placeholder signature. Accept takes only a 64-byte signature, so the
// placeholder of its encoded length gives the token its final size, and the
// parser's limits (1 MiB and 1000 disclosures for an SD-JWT, nesting depth)
// apply as they will.
func (j *JOSECredential) checkParsable() error {
	if _, err := ParseJOSECredential(j.tok.Placeholder()); err != nil {
		if j.tok.SD {
			return fmt.Errorf("invalid SD-JWT disclosures: the SDK cannot parse back this credential: %w", err)
		}
		return fmt.Errorf("the SDK cannot parse back this credential: %w", err)
	}
	return nil
}

// requireNoRootDigests refuses to sign a vc+sd-jwt with a concealed
// top-level claim or root decoys. This builder writes no exp or nbf, so with
// root decoys, or once a holder withholds a top-level disclosure, Verify
// cannot rule out a withheld exp or nbf and refuses the credential
// (requireClaimsNotWithheld). Root concealment arises only in tokens from
// other issuers.
func requireNoRootDigests(payload map[string]interface{}) error {
	if _, ok := payload["_sd"]; ok {
		return fmt.Errorf("a top-level claim or decoy is concealed, and this builder writes no exp or nbf: " +
			"with root decoys, or once a holder withholds a top-level disclosure, the credential fails Verify (RFC 9901 §9.7); " +
			"conceal claims below the top level instead")
	}
	return nil
}

// requireClaimsNotWithheld refuses a vc+sd-jwt that lacks a claim a check
// about to run reads, while the payload root holds digests with no
// disclosure: one of them may be that claim, withheld by the holder, and a
// verifier cannot tell (RFC 9901 §9.7: verifiers "need to operate as though
// security-critical claims might be selectively disclosable"). The proof
// check reads exp and nbf, WithCheckExpiration both validity pairs
// (vcdm.ValidityPairs),
// WithCheckRevocation credentialStatus, WithSchemaValidation credentialSchema.
// A credential carrying them, or with every root digest disclosed, passes.
func (j *JOSECredential) requireClaimsNotWithheld(o *credentialOptions) error {
	if !j.tok.SD {
		return nil
	}
	var read []string
	if o.isVerifyProof {
		read = append(read, "exp", "nbf")
	}
	if o.isCheckExpiration {
		for _, pair := range vcdm.ValidityPairs {
			read = append(read, pair[0], pair[1])
		}
	}
	if o.isCheckRevocation {
		read = append(read, "credentialStatus")
	}
	if o.isValidateSchema {
		read = append(read, "credentialSchema")
	}
	payload, err := j.tok.Signed()
	if err != nil {
		return err
	}
	if _, ok := payload["_sd"]; !ok {
		return nil // nothing at the root is concealed
	}
	// Disclosed, these claims were refused at parse, so the signed payload
	// is where they are or are not.
	var missing []string
	for _, c := range read {
		if _, ok := payload[c]; !ok {
			missing = append(missing, c)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	r, err := j.tok.Recreate()
	if err != nil {
		return err
	}
	if n := r.Issued().HiddenFields; n > 0 {
		return fmt.Errorf("the credential lacks %s while %d top-level claim(s) are concealed and not disclosed; "+
			"any of them may be one of those, so the checks that read them cannot run (RFC 9901 §9.7): "+
			"present the credential with its top-level disclosures",
			strings.Join(missing, ", "), n)
	}
	return nil
}

// ErrParentDisclosureNotSelected is what a *ParentDisclosureError unwraps to.
var ErrParentDisclosureNotSelected = errors.New("a selected disclosure is inside a concealed claim whose disclosure is not selected")

// ParentDisclosureError is Present's refusal of a selection that holds
// disclosures without the disclosures of the concealed claims they are nested
// in. Disclosure is the first such selected disclosure. Missing lists every
// disclosure the selection lacks, as encoded disclosures, without repeats:
// Disclosure's chain first, innermost first, then those of later selected
// disclosures. An application can show the holder what adding them reveals
// and present again.
type ParentDisclosureError struct {
	Disclosure string
	Missing    []string
}

func (e *ParentDisclosureError) Error() string {
	labels := make([]string, len(e.Missing))
	for i, m := range e.Missing {
		labels[i] = disclosureLabel(m)
	}
	return fmt.Sprintf("disclosure %s is inside a concealed claim that is not selected; select %d more disclosure(s), %s, which reveals their other members",
		disclosureLabel(e.Disclosure), len(e.Missing), strings.Join(labels, ", "))
}

// Unwrap returns ErrParentDisclosureNotSelected, for errors.Is.
func (e *ParentDisclosureError) Unwrap() error { return ErrParentDisclosureNotSelected }

// disclosureLabel names the claim of an encoded disclosure for an error text.
func disclosureLabel(encoded string) string {
	d, err := josesdjwt.ParseDisclosure(encoded)
	switch {
	case err != nil:
		return "(unreadable)"
	case d.ArrayElement:
		return "(an array element)"
	}
	return fmt.Sprintf("%.64q", d.Name)
}
