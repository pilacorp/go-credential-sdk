// Package-level re-exports of didcore, so the move is one import
// rewrite for callers and each rule keeps one home. Functions are
// wrappers, not variables: a variable would let any package in the
// binary replace a key check at run time.
//
// Generated from the exported names of this package at the revision the
// move started from; do not edit by hand.
package verificationmethod

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"time"

	"github.com/pilacorp/go-credential-sdk/didcore"
)

type (
	AcceptKeyFunc           = didcore.AcceptKeyFunc
	Answer                  = didcore.Answer
	Config                  = didcore.Config
	DIDDocument             = didcore.DIDDocument
	DIDResolver             = didcore.DIDResolver
	Faults                  = didcore.Faults
	JWK                     = didcore.JWK
	KeyInfo                 = didcore.KeyInfo
	KeyKind                 = didcore.KeyKind
	PublicKey               = didcore.PublicKey
	Resolution              = didcore.Resolution
	ResolverProvider        = didcore.ResolverProvider
	StaticResolver          = didcore.StaticResolver
	VerificationMethodEntry = didcore.VerificationMethodEntry
)

const (
	AnswerDeactivated   = didcore.AnswerDeactivated
	AnswerDocument      = didcore.AnswerDocument
	AnswerNone          = didcore.AnswerNone
	AnswerNotFound      = didcore.AnswerNotFound
	AnswerRefused       = didcore.AnswerRefused
	KeyP256             = didcore.KeyP256
	KeyRSA              = didcore.KeyRSA
	KeySecp256k1        = didcore.KeySecp256k1
	ReasonKeyCompromise = didcore.ReasonKeyCompromise
	ReasonSuperseded    = didcore.ReasonSuperseded
)

var (
	ErrDIDNotFound     = didcore.ErrDIDNotFound
	ErrDIDNotSupported = didcore.ErrDIDNotSupported
	ErrInvalidDocument = didcore.ErrInvalidDocument
	ErrKeyNotPoint     = didcore.ErrKeyNotPoint
	ErrKeyRevoked      = didcore.ErrKeyRevoked
	ErrMethodNotFound  = didcore.ErrMethodNotFound
)

// AcceptRevokedKeys calls didcore.AcceptRevokedKeys.
func AcceptRevokedKeys(reasons ...string) (didcore.AcceptKeyFunc, error) {
	return didcore.AcceptRevokedKeys(reasons...)
}

// AnswerError calls didcore.AnswerError.
func AnswerError(f didcore.Faults, a didcore.Answer, said string) error {
	return didcore.AnswerError(f, a, said)
}

// AssertionKeys calls didcore.AssertionKeys.
func AssertionKeys(f didcore.Faults, doc map[string]any, did string, now time.Time, accept didcore.AcceptKeyFunc) ([]didcore.PublicKey, error) {
	return didcore.AssertionKeys(f, doc, did, now, accept)
}

// CheckDocument calls didcore.CheckDocument.
func CheckDocument(doc map[string]any, did string) error { return didcore.CheckDocument(doc, did) }

// CheckMethod calls didcore.CheckMethod.
func CheckMethod(vm map[string]any) error { return didcore.CheckMethod(vm) }

// DIDFromVerificationMethodURL calls didcore.DIDFromVerificationMethodURL.
func DIDFromVerificationMethodURL(verificationMethodURL string) (string, error) {
	return didcore.DIDFromVerificationMethodURL(verificationMethodURL)
}

// DecodeMultibase calls didcore.DecodeMultibase.
func DecodeMultibase(s string, maxBytes int) ([]byte, error) {
	return didcore.DecodeMultibase(s, maxBytes)
}

// DecodeMultibaseKey calls didcore.DecodeMultibaseKey.
func DecodeMultibaseKey(s string) ([]byte, error) { return didcore.DecodeMultibaseKey(s) }

// DecodeP256PrivMultibase calls didcore.DecodeP256PrivMultibase.
func DecodeP256PrivMultibase(s string) (*ecdsa.PrivateKey, error) {
	return didcore.DecodeP256PrivMultibase(s)
}

// DefaultAcceptKey calls didcore.DefaultAcceptKey.
func DefaultAcceptKey(k didcore.KeyInfo) bool { return didcore.DefaultAcceptKey(k) }

// ECPubFromJWK calls didcore.ECPubFromJWK.
func ECPubFromJWK(jwk *didcore.JWK) (*ecdsa.PublicKey, error) { return didcore.ECPubFromJWK(jwk) }

// ECPubFromMultibase calls didcore.ECPubFromMultibase.
func ECPubFromMultibase(s string) (*ecdsa.PublicKey, error) { return didcore.ECPubFromMultibase(s) }

// ECPubFromMultikeyBytes calls didcore.ECPubFromMultikeyBytes.
func ECPubFromMultikeyBytes(raw []byte) (*ecdsa.PublicKey, error) {
	return didcore.ECPubFromMultikeyBytes(raw)
}

// ECPubFromVM calls didcore.ECPubFromVM.
func ECPubFromVM(vm *didcore.VerificationMethodEntry) (*ecdsa.PublicKey, error) {
	return didcore.ECPubFromVM(vm)
}

// EncodeMultibaseKey calls didcore.EncodeMultibaseKey.
func EncodeMultibaseKey(raw []byte) string { return didcore.EncodeMultibaseKey(raw) }

// EncodePubMultibase calls didcore.EncodePubMultibase.
func EncodePubMultibase(pub *ecdsa.PublicKey) (string, error) { return didcore.EncodePubMultibase(pub) }

// EnsureVMAuthorizedForPurpose calls didcore.EnsureVMAuthorizedForPurpose.
func EnsureVMAuthorizedForPurpose(doc *didcore.DIDDocument, vmID, purpose string) error {
	return didcore.EnsureVMAuthorizedForPurpose(doc, vmID, purpose)
}

// FindVerificationMethod calls didcore.FindVerificationMethod.
func FindVerificationMethod(doc *didcore.DIDDocument, verificationMethodURL string) (*didcore.VerificationMethodEntry, error) {
	return didcore.FindVerificationMethod(doc, verificationMethodURL)
}

// IsHardRevocationReason calls didcore.IsHardRevocationReason.
func IsHardRevocationReason(reason string) bool { return didcore.IsHardRevocationReason(reason) }

// IsPoint calls didcore.IsPoint.
func IsPoint(pub *ecdsa.PublicKey) bool { return didcore.IsPoint(pub) }

// MarshalUnescaped calls didcore.MarshalUnescaped.
func MarshalUnescaped(v any) ([]byte, error) { return didcore.MarshalUnescaped(v) }

// NewDIDDocument calls didcore.NewDIDDocument.
func NewDIDDocument(did string, vms ...VerificationMethodEntry) *didcore.DIDDocument {
	return didcore.NewDIDDocument(did, vms...)
}

// NewP256MultikeyVM calls didcore.NewP256MultikeyVM.
func NewP256MultikeyVM(did, fragment string, pub *ecdsa.PublicKey) (didcore.VerificationMethodEntry, error) {
	return didcore.NewP256MultikeyVM(did, fragment, pub)
}

// NewP256VM calls didcore.NewP256VM.
func NewP256VM(did, fragment string, pub *ecdsa.PublicKey) (didcore.VerificationMethodEntry, error) {
	return didcore.NewP256VM(did, fragment, pub)
}

// NewRSAVM calls didcore.NewRSAVM.
func NewRSAVM(did, fragment string, pub *rsa.PublicKey) didcore.VerificationMethodEntry {
	return didcore.NewRSAVM(did, fragment, pub)
}

// NewSecp256k1VM calls didcore.NewSecp256k1VM.
func NewSecp256k1VM(did, fragment, pubKeyHex string) didcore.VerificationMethodEntry {
	return didcore.NewSecp256k1VM(did, fragment, pubKeyHex)
}

// NewStaticResolver calls didcore.NewStaticResolver.
func NewStaticResolver(docs ...*didcore.DIDDocument) *didcore.StaticResolver {
	return didcore.NewStaticResolver(docs...)
}

// NormalizeVerificationMethodURL calls didcore.NormalizeVerificationMethodURL.
func NormalizeVerificationMethodURL(did, kid string) string {
	return didcore.NormalizeVerificationMethodURL(did, kid)
}

// P256PubKeyFromJWK calls didcore.P256PubKeyFromJWK.
func P256PubKeyFromJWK(jwk *didcore.JWK) (*ecdsa.PublicKey, error) {
	return didcore.P256PubKeyFromJWK(jwk)
}

// ParseDateTimeStamp calls didcore.ParseDateTimeStamp.
func ParseDateTimeStamp(s string) (time.Time, error) { return didcore.ParseDateTimeStamp(s) }

// ParseP256PrivateKey calls didcore.ParseP256PrivateKey.
func ParseP256PrivateKey(d []byte) (*ecdsa.PrivateKey, error) { return didcore.ParseP256PrivateKey(d) }

// ParseResolution calls didcore.ParseResolution.
func ParseResolution(f didcore.Faults, body []byte, did string) (map[string]any, error) {
	return didcore.ParseResolution(f, body, did)
}

// ParseUncompressed calls didcore.ParseUncompressed.
func ParseUncompressed(curve elliptic.Curve, point []byte) (*ecdsa.PublicKey, error) {
	return didcore.ParseUncompressed(curve, point)
}

// PubToMultikeyBytes calls didcore.PubToMultikeyBytes.
func PubToMultikeyBytes(pub *ecdsa.PublicKey) ([]byte, error) { return didcore.PubToMultikeyBytes(pub) }

// RSAPubKeyFromJWK calls didcore.RSAPubKeyFromJWK.
func RSAPubKeyFromJWK(jwk *didcore.JWK) (*rsa.PublicKey, error) { return didcore.RSAPubKeyFromJWK(jwk) }

// ReadResolution calls didcore.ReadResolution.
func ReadResolution(body []byte) (didcore.Resolution, error) { return didcore.ReadResolution(body) }

// RequireController calls didcore.RequireController.
func RequireController(doc *didcore.DIDDocument, vm *didcore.VerificationMethodEntry) error {
	return didcore.RequireController(doc, vm)
}

// RequireDocumentOf calls didcore.RequireDocumentOf.
func RequireDocumentOf(doc *didcore.DIDDocument, did string) error {
	return didcore.RequireDocumentOf(doc, did)
}

// ResolveJOSESigningVM calls didcore.ResolveJOSESigningVM.
func ResolveJOSESigningVM(ctx context.Context, did, purpose, pinnedKid string, resolver didcore.ResolverProvider) (*didcore.VerificationMethodEntry, string, error) {
	return didcore.ResolveJOSESigningVM(ctx, did, purpose, pinnedKid, resolver)
}

// ResolveSigningVM calls didcore.ResolveSigningVM.
func ResolveSigningVM(ctx context.Context, did, purpose, pinnedKid string, resolver didcore.ResolverProvider) (*didcore.VerificationMethodEntry, string, error) {
	return didcore.ResolveSigningVM(ctx, did, purpose, pinnedKid, resolver)
}

// ResolveVerificationMethodURLForKey calls didcore.ResolveVerificationMethodURLForKey.
func ResolveVerificationMethodURLForKey(ctx context.Context, did, purpose string, kind didcore.KeyKind, resolver didcore.ResolverProvider) (string, error) {
	return didcore.ResolveVerificationMethodURLForKey(ctx, did, purpose, kind, resolver)
}

// SamePublicKey calls didcore.SamePublicKey.
func SamePublicKey(a, b *ecdsa.PublicKey) bool { return didcore.SamePublicKey(a, b) }

// Secp256k1PubFromHex calls didcore.Secp256k1PubFromHex.
func Secp256k1PubFromHex(h string) (*ecdsa.PublicKey, error) { return didcore.Secp256k1PubFromHex(h) }

// SelectDefaultJOSESigningVM calls didcore.SelectDefaultJOSESigningVM.
func SelectDefaultJOSESigningVM(doc *didcore.DIDDocument, purpose string) (*didcore.VerificationMethodEntry, error) {
	return didcore.SelectDefaultJOSESigningVM(doc, purpose)
}

// SelectDefaultSigningVM calls didcore.SelectDefaultSigningVM.
func SelectDefaultSigningVM(doc *didcore.DIDDocument, purpose string) (*didcore.VerificationMethodEntry, error) {
	return didcore.SelectDefaultSigningVM(doc, purpose)
}

// SelectLatestActiveVMForKey calls didcore.SelectLatestActiveVMForKey.
func SelectLatestActiveVMForKey(doc *didcore.DIDDocument, purpose string, kind didcore.KeyKind) (*didcore.VerificationMethodEntry, error) {
	return didcore.SelectLatestActiveVMForKey(doc, purpose, kind)
}

// SelectLatestActiveVMForPurpose calls didcore.SelectLatestActiveVMForPurpose.
func SelectLatestActiveVMForPurpose(doc *didcore.DIDDocument, purpose string) (*didcore.VerificationMethodEntry, error) {
	return didcore.SelectLatestActiveVMForPurpose(doc, purpose)
}

// SelectVMForPurpose calls didcore.SelectVMForPurpose.
func SelectVMForPurpose(doc *didcore.DIDDocument, purpose, kid string) (*didcore.VerificationMethodEntry, error) {
	return didcore.SelectVMForPurpose(doc, purpose, kid)
}

// StatusAnswer calls didcore.StatusAnswer.
func StatusAnswer(status int) didcore.Answer { return didcore.StatusAnswer(status) }

// UncompressedBytes calls didcore.UncompressedBytes.
func UncompressedBytes(pub *ecdsa.PublicKey) ([]byte, error) { return didcore.UncompressedBytes(pub) }

// VMIsP256 calls didcore.VMIsP256.
func VMIsP256(vm *didcore.VerificationMethodEntry) bool { return didcore.VMIsP256(vm) }

// VMIsRSA calls didcore.VMIsRSA.
func VMIsRSA(vm *didcore.VerificationMethodEntry) bool { return didcore.VMIsRSA(vm) }

// VMIsSecp256k1 calls didcore.VMIsSecp256k1.
func VMIsSecp256k1(vm *didcore.VerificationMethodEntry) bool { return didcore.VMIsSecp256k1(vm) }

// VMKeyKind calls didcore.VMKeyKind.
func VMKeyKind(vm *didcore.VerificationMethodEntry) (didcore.KeyKind, bool) {
	return didcore.VMKeyKind(vm)
}
