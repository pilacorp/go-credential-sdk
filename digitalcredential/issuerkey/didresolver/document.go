package didresolver

// The rules by which a DID document is read — W3C DID Resolution v1.0 and
// W3C Controlled Identifiers v1.0 — live in module didcore, so the root module
// and this one read a document the same way, from one copy. These names keep
// the meaning and the godoc they have there.

import (
	"time"

	"github.com/pilacorp/go-credential-sdk/didcore"
)

type (
	// Answer is what a resolver's status says about a DID.
	Answer = didcore.Answer
	// Resolution is a DID Resolution Result as read from its JSON.
	Resolution = didcore.Resolution
)

const (
	// AnswerNone is no answer about the DID.
	AnswerNone = didcore.AnswerNone
	// AnswerDocument is a document for the DID.
	AnswerDocument = didcore.AnswerDocument
	// AnswerNotFound is a DID that does not exist.
	AnswerNotFound = didcore.AnswerNotFound
	// AnswerDeactivated is a DID that has been deactivated.
	AnswerDeactivated = didcore.AnswerDeactivated
	// AnswerRefused is a DID or a DID method the resolver refuses.
	AnswerRefused = didcore.AnswerRefused
)

// StatusAnswer reads an HTTP status as an Answer (DID Resolution §9.1).
func StatusAnswer(status int) Answer { return didcore.StatusAnswer(status) }

// ReadResolution reads the JSON of a DID Resolution Result.
func ReadResolution(body []byte) (Resolution, error) { return didcore.ReadResolution(body) }

// CheckDocument refuses a DID document this SDK does not read (CID §2.2, §2.3).
func CheckDocument(doc map[string]any, did string) error { return didcore.CheckDocument(doc, did) }

// CheckMethod refuses a verification method whose members are not in the form
// CID §2.2 sets.
func CheckMethod(vm map[string]any) error { return didcore.CheckMethod(vm) }

// ParseDateTimeStamp reads an XML Schema dateTimeStamp.
func ParseDateTimeStamp(s string) (time.Time, error) { return didcore.ParseDateTimeStamp(s) }
