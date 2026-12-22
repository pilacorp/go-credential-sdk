package attribute

import (
	"testing"
	"time"
)

// Each part of a record makes it another record. In this package because no
// operation of did changes some of them, such as the key.
func TestSameRecordComparesEveryPart(t *testing.T) {
	at := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	base := func() *Record {
		return &Record{
			PublicKey: "02aa", Purposes: []string{PurposeAssert}, KeyType: KeyTypeMultikey,
			Revoked: &RevokedRecord{Time: at, Reason: "superseded"},
		}
	}

	for name, edit := range map[string]func(*Record){
		"key":           func(r *Record) { r.PublicKey = "02bb" },
		"kind":          func(r *Record) { r.KeyType = "" },
		"purposes":      func(r *Record) { r.Purposes = nil },
		"no revocation": func(r *Record) { r.Revoked = nil },
		"time":          func(r *Record) { r.Revoked.Time = at.Add(time.Second) },
		"reason":        func(r *Record) { r.Revoked.Reason = "keyCompromise" },
	} {
		other := base()
		edit(other)

		if sameRecord(base(), other) || sameRecord(other, base()) {
			t.Errorf("another %s: the same record", name)
		}
	}

	zoned := base()
	zoned.Revoked.Time = at.In(time.FixedZone("", 7*3600))

	if !sameRecord(base(), zoned) {
		t.Error("one instant in two zones: two records")
	}
}
