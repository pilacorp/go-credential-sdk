// Package docindex lets the packages that verify read a DID document once. The index is an unexported part of
// verificationmethod.DIDDocument, which they cannot build and which is no business of a caller, so verificationmethod
// sets Read when it is initialised.
package docindex

// Read returns a copy of doc, a *verificationmethod.DIDDocument, whose readers find a key without going through the
// document again. It shares the lists of doc, writes nothing to it and can be used by several goroutines. Keep it
// inside one verification: it answers from the document as it was here.
// A doc that every reader refuses is returned as it is.
var Read func(doc any) any
