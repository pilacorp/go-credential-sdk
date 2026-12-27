// Package attribute encodes the on-chain records that publish a DID document's
// verification methods, and builds the document updates that change them.
//
// A DID document's keys reach the chain only through setAttribute and
// setAttributeByIssuer: the document hash alone carries no key. Two record
// shapes exist, and did-registrar reads both:
//
//   - "key/N": one verification method, #key-N, as a JSON Record.
//   - "vm": every verification method of the document, as a JSON array of
//     VMRecord. A bundle overwrites the whole set, so it names every method.
//
// did-registrar holds an update to what its attribute writes: a document that
// changes one method needs that method's key/N, or the "vm" bundle when its id is
// not #key-N; one that changes more needs the bundle; and a revoked method needs
// a record carrying its revocation. The helpers in update.go produce a document
// and an attribute that satisfy this.
//
// Encoders, decoders and helpers hold a record to one set of rules, the ones
// did-registrar checks before it writes the record. The decoders check a value
// that is about to be written; they are not a reader of the chain, which would
// have to read past records nobody checked.
package attribute

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/didv2/internal/errtext"
)

// Purpose short codes used in a record's "p" list.
const (
	PurposeAssert = "assert" // assertionMethod
	PurposeAuth   = "auth"   // authentication
)

// VMBundleAttributeName names the attribute that carries every verification
// method of a document in one value.
const VMBundleAttributeName = "vm"

// Verification method types a record's "kt" can name. A record without "kt" is
// secp256k1, which is what every record written before "kt" existed is.
const (
	KeyTypeSecp256k1  = "EcdsaSecp256k1VerificationKey2019"
	KeyTypeMultikey   = "Multikey"
	KeyTypeJsonWebKey = "JsonWebKey"
)

// ErrJsonWebKeyNotAccepted is returned for a JsonWebKey method, which
// did-registrar refuses until pilacorp/did-registrar#348 is deployed. The check
// is in Record.Validate. Once #348 is deployed, the check goes and this stays,
// marked Deprecated, so callers still build.
var ErrJsonWebKeyNotAccepted = errors.New("did-registrar does not accept JsonWebKey methods yet; " +
	"publish a secp256k1 key as publicKeyHex or a P-256 key as publicKeyMultibase")

var errNilRecord = errors.New("attribute record is nil")

// Record is the JSON value of a key/N attribute.
type Record struct {
	// PublicKey is the key: hex as in publicKeyHex for secp256k1, multibase for a
	// Multikey, the JWK as JSON for a JsonWebKey.
	PublicKey string `json:"k"`
	// Purposes lists the purpose short codes the method is granted.
	Purposes []string `json:"p"`
	// KeyType names the method type. Empty means secp256k1.
	KeyType string `json:"kt,omitempty"`
	// Revoked, when present, marks the method as revoked.
	Revoked *RevokedRecord `json:"revoked,omitempty"`
}

// RevokedRecord carries when a method was revoked and why.
type RevokedRecord struct {
	// Time is the moment the method was revoked.
	Time time.Time `json:"t"`
	// Reason says why. Its values, such as keyCompromise and superseded, are
	// names borrowed from RFC 5280 §5.3.1; the record is not a CRL.
	Reason string `json:"reason"`
}

// UnmarshalJSON reads "t" as did-registrar does: empty or white space is no
// time, anything else must parse with Go's time.RFC3339. That is looser than
// RFC 3339 in some forms, and refuses a lower-case t or z and a leap second.
func (r *RevokedRecord) UnmarshalJSON(b []byte) error {
	var w struct {
		T      string `json:"t"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(b, &w); err != nil {
		return errors.New(`revoked must be an object whose "t" and "reason" are strings`)
	}

	*r = RevokedRecord{Reason: w.Reason}

	if strings.TrimSpace(w.T) == "" {
		return nil
	}

	t, err := time.Parse(time.RFC3339, w.T)
	if err != nil {
		return fmt.Errorf("revoked.t %s is not a time such as 2026-01-31T00:00:00Z", errtext.Quote(w.T))
	}

	r.Time = t

	return nil
}

// VMRecord is one entry of a "vm" bundle: a record and the "#fragment" of the
// method it describes.
type VMRecord struct {
	ID string `json:"id"`
	Record
}

// Validate refuses what did-registrar refuses in a key/N record or a "vm"
// entry before it writes it:
//   - an empty key, or one padded with white space;
//   - a kt other than none, KeyTypeSecp256k1 or KeyTypeMultikey; a
//     KeyTypeJsonWebKey gives ErrJsonWebKeyNotAccepted;
//   - a purpose other than auth or assert;
//   - a revoked block without a time, or with one outside 0001-01-01 to
//     9999-12-31 in UTC.
//
// It does not check that the key text is a key.
func (r *Record) Validate() error {
	if r == nil {
		return errNilRecord
	}
	if r.PublicKey == "" || strings.TrimSpace(r.PublicKey) != r.PublicKey {
		return fmt.Errorf("record.k (public key) is empty or padded with space: %s", errtext.Quote(r.PublicKey))
	}

	switch r.KeyType {
	case "", KeyTypeSecp256k1, KeyTypeMultikey:
	case KeyTypeJsonWebKey:
		return fmt.Errorf("record.kt %q: %w", r.KeyType, ErrJsonWebKeyNotAccepted)
	default:
		return fmt.Errorf("unsupported record.kt %s: want %q, %q or none",
			errtext.Quote(r.KeyType), KeyTypeSecp256k1, KeyTypeMultikey)
	}

	for _, p := range r.Purposes {
		if p != PurposeAssert && p != PurposeAuth {
			return fmt.Errorf("invalid purpose %s (only %q and %q are allowed)",
				errtext.Quote(p), PurposeAssert, PurposeAuth)
		}
	}

	if r.Revoked != nil {
		if err := checkRevocationTime(r.Revoked.Time); err != nil {
			return fmt.Errorf("revoked.t: %w", err)
		}
	}

	return nil
}

// checkRevocationTime refuses a time a protobuf Timestamp cannot carry, which
// is how did-registrar answers it: years 0001 to 9999 in UTC. The first instant
// of that range is refused too: it is Go's zero time, read as no revocation.
func checkRevocationTime(t time.Time) error {
	if t.IsZero() {
		return errors.New("the revocation has no time")
	}

	if year := t.UTC().Year(); year < 1 || year > 9999 {
		return errors.New("the revocation time is outside 0001-01-01 to 9999-12-31 in UTC")
	}

	return nil
}

// Encode validates the record and marshals it to the setAttribute value.
func (r *Record) Encode() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}

	return json.Marshal(normalized(*r))
}

// normalized is the form of a record that is written, sharing nothing that a
// caller can change: no purposes are [], because a reader outside Go that
// iterates "p" fails on null, and the revocation time is in UTC, so one instant
// is one value.
func normalized(r Record) Record {
	if r.Purposes == nil {
		r.Purposes = []string{}
	}

	if r.Revoked != nil {
		r.Revoked = &RevokedRecord{Time: r.Revoked.Time.UTC(), Reason: r.Revoked.Reason}
	}

	return r
}

// Validate requires a "#fragment" id, then the record's own rules.
func (r VMRecord) Validate() error {
	if !strings.HasPrefix(r.ID, "#") || strings.TrimSpace(r.ID) == "#" {
		return fmt.Errorf("record.id must be a #fragment, got %s", errtext.Quote(r.ID))
	}

	return r.Record.Validate()
}

// DecodeRecord parses a key/N value that is about to be written and refuses
// what did-registrar refuses: member names that are repeated or not spelled
// exactly, and what Validate refuses. It ignores a member it does not know.
//
// The value's size is the caller's to bound; memory grows with it.
func DecodeRecord(value []byte) (*Record, error) {
	var r Record
	if err := decode(value, &r); err != nil {
		return nil, fmt.Errorf("decode attribute record: %w", err)
	}

	if err := r.Validate(); err != nil {
		return nil, err
	}

	return &r, nil
}

// EncodeVMBundle validates a bundle and marshals it to the setAttribute value.
// A bundle is non-empty and names no method twice.
func EncodeVMBundle(records []VMRecord) ([]byte, error) {
	if err := validateBundle(records); err != nil {
		return nil, err
	}

	out := make([]VMRecord, len(records))
	for i, r := range records {
		out[i] = VMRecord{ID: r.ID, Record: normalized(r.Record)}
	}

	return json.Marshal(out)
}

// DecodeVMBundle parses a "vm" value that is about to be written, under the
// rules of DecodeRecord and EncodeVMBundle.
//
// The value's size is the caller's to bound; memory grows with it.
func DecodeVMBundle(value []byte) ([]VMRecord, error) {
	var records []VMRecord
	if err := decode(value, &records); err != nil {
		return nil, fmt.Errorf("decode vm bundle: %w", err)
	}

	if err := validateBundle(records); err != nil {
		return nil, err
	}

	return records, nil
}

// decode reads a value into out. The error of encoding/json is copied as
// bounded text, since it can hold a whole string or number of the value.
func decode(value []byte, out any) error {
	// First: it bounds the nesting, and encoding/json keeps the last of two
	// members with one name.
	if err := requireExactNames(value); err != nil {
		return err
	}

	err := json.Unmarshal(value, out)
	switch err.(type) {
	case *json.SyntaxError, *json.UnmarshalTypeError:
		return errors.New(errtext.Quote(err.Error()))
	default: // nil, or what RevokedRecord.UnmarshalJSON answered, bounded there
		return err
	}
}

func validateBundle(records []VMRecord) error {
	if len(records) == 0 {
		return errors.New("vm bundle is empty")
	}

	seen := make(map[string]struct{}, len(records))

	for i, r := range records {
		if err := r.Validate(); err != nil {
			return fmt.Errorf("vm bundle entry %d: %w", i, err)
		}

		key := strings.ToLower(r.ID)
		if _, dup := seen[key]; dup {
			return fmt.Errorf("vm bundle names %s twice", errtext.Quote(r.ID))
		}

		seen[key] = struct{}{}
	}

	return nil
}
