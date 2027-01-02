package verificationmethod

import (
	"reflect"
	"strings"

	"github.com/pilacorp/go-credential-sdk/internal/docindex"
	"github.com/pilacorp/go-credential-sdk/internal/urlref"
)

func init() {
	docindex.Read = func(doc any) any {
		d := doc.(*DIDDocument)
		if r, err := d.read(); err == nil {
			return r.DIDDocument
		}
		return d // every reader refuses it
	}
}

// purposes are the relationships with a field in DIDDocument, in the order index.lists and key.in have them.
// UnmarshalJSON and MarshalJSON name them by position.
var purposes = [...]string{"authentication", "assertionMethod"}

// index is what a document says, by key. Every reader of a document answers from it, so a document is gone through in
// one place, newIndex. Nothing writes to it afterwards. One made for a single key has keys alone.
type index struct {
	keys  map[urlref.ID]*key
	own   urlref.ID               // of the document itself, which names no key
	all   []*key                  // that of each entry of verificationMethod
	lists [len(purposes)][]listed // the relationships
}

// key is what a document says of one id.
type key struct {
	id      urlref.ID
	methods []int // its entries in verificationMethod
	// method is the one of them a lookup gives: one written in full before one that only becomes that URL. two says
	// that two of them differ, so that no lookup gives any.
	method    int
	full, two bool
	elsewhere []VerificationMethodEntry // those of revoked entries in the relationships with no field here
	in        [len(purposes)]struct {
		listed, referenced bool
		embedded           *VerificationMethodEntry // all the relationship embeds under one id are one method
	}
}

// listed is an entry of a relationship: a method embedded there, or a reference when method is nil.
type listed struct {
	key    *key
	method *VerificationMethodEntry
}

// reading is a document that has its index, for a reader of more than one key. read alone makes one.
// base is not in the index: goroutines can share an index, not a Base.
type reading struct {
	*DIDDocument
	base *urlref.Base
}

// read returns d with its index, a copy unless d has one. An edit made before the call counts.
func (d *DIDDocument) read() (reading, error) {
	if err := d.readable(); err != nil {
		return reading{}, err
	}
	base := urlref.At(d.ID)
	if d.index == nil {
		one := *d
		one.index = newIndex(d, base, nil)
		d = &one
	}
	return reading{d, base}, nil
}

// key returns the key url names, an empty one when the document does not hold it, and the Base of d. Without an index
// it goes through d once and keeps nothing of the other keys.
func (d *DIDDocument) key(url string) (*key, *urlref.Base, error) {
	if err := d.readable(); err != nil {
		return nil, nil, err
	}
	base := urlref.At(d.ID)
	id := base.ID(url)
	if err := namesNoKey(base, id); err != nil {
		return nil, nil, err
	}
	if d.index != nil {
		return d.index.of(id), base, nil
	}
	return newIndex(d, base, &id).of(id), base, nil
}

// of returns the key with this id, an empty one when the document does not name it.
func (x *index) of(id urlref.ID) *key {
	if k := x.keys[id]; k != nil {
		return k
	}
	return &key{id: id}
}

// newIndex goes through d, which is readable, for the one key only when that is not nil.
func newIndex(d *DIDDocument, base *urlref.Base, only *urlref.ID) *index {
	x := &index{keys: map[urlref.ID]*key{}, own: base.ID("")}
	fragment := ""
	if only == nil {
		x.keys, x.all = make(map[urlref.ID]*key, len(d.VerificationMethod)), make([]*key, len(d.VerificationMethod))
	} else {
		fragment, _ = only.Fragment()
	}
	at := func(ref string) *key { // nil for a key not asked about
		if !strings.HasSuffix(ref, fragment) {
			return nil // without making ref absolute
		}
		id := base.ID(ref)
		if only != nil && id != *only {
			return nil
		}
		k := x.keys[id]
		if k == nil {
			k = &key{id: id}
			x.keys[id] = k
		}
		return k
	}
	for i := range d.VerificationMethod {
		if k := at(d.VerificationMethod[i].ID); k != nil {
			k.add(base, d.VerificationMethod, i)
			if only == nil {
				x.all[i] = k
			}
		}
	}
	var read asRead // of a document without one, every entry is a reference
	if d.asRead != nil {
		read = *d.asRead
	}
	for _, vm := range read.elsewhere {
		if k := at(vm.ID); k != nil {
			k.elsewhere = append(k.elsewhere, vm)
		}
	}
	for p, name := range purposes {
		list := d.relationship(name)
		if only == nil {
			x.lists[p] = make([]listed, len(list))
		}
		for i, ref := range list {
			if !strings.HasSuffix(ref, fragment) { // as at does, without a call for each of a long list
				continue
			}
			k := at(ref)
			if k == nil {
				continue
			}
			in := &k.in[p]
			in.listed = true
			var method *VerificationMethodEntry
			if d.asRead != nil {
				method = read.lists[p][i].method
			}
			if method == nil {
				in.referenced = true
			} else {
				in.embedded = method
			}
			if only == nil {
				x.lists[p][i] = listed{k, method}
			}
		}
	}
	return x
}

// differ tells whether two entries of one id are two methods: anything but how they write the id is different.
func differ(a, b VerificationMethodEntry) bool {
	a.ID = b.ID
	return !reflect.DeepEqual(a, b)
}

// add adds entry i of vms, the methods of a document, to those of k.
func (k *key) add(base *urlref.Base, vms []VerificationMethodEntry, i int) {
	k.methods = append(k.methods, i)
	if len(k.methods) == 1 {
		k.method = i
		k.full = base.InFull(vms[i].ID, k.id)
		return
	}
	vm, first := vms[i], vms[k.method]
	short, other := inShort(base.Document(), vm.ID), inShort(base.Document(), first.ID)
	if len(short) <= 1 || short[0] != '#' || short != other {
		k.two = k.two || differ(vm, first)
	}
	if !k.full && base.InFull(vms[i].ID, k.id) {
		k.method, k.full = i, true
	}
}
