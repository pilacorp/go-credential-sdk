package cose

import (
	"encoding/binary"
	"strconv"
)

// CBOR major types (RFC 8949 §3.1).
const (
	majorUint   = 0
	majorNint   = 1
	majorBytes  = 2
	majorText   = 3
	majorArray  = 4
	majorMap    = 5
	majorTag    = 6
	majorSimple = 7
)

// cborNull is the simple value null (RFC 8949 §3.3).
const cborNull = 0xf6

// cborBreak ends an indefinite-length item (RFC 8949 §3.2.1).
const cborBreak = 0xff

// head is the head of one CBOR data item (RFC 8949 §3).
type head struct {
	major      byte
	arg        uint64 // the value, the length or the count
	indefinite bool   // additional information 31
	size       int    // bytes the head takes
}

// The readers below walk bytes that decMode.Wellformed accepted: every head
// fits, every length is in range, nesting is bounded and nothing trails. They
// do no bounds checking of their own and must not be given other bytes.

// readHead reads the head of the item at data[off].
func readHead(data []byte, off int) head {
	b := data[off]
	h := head{major: b >> 5, size: 1}
	switch ai := b & 0x1f; {
	case ai < 24:
		h.arg = uint64(ai)
	case ai == 24:
		h.arg, h.size = uint64(data[off+1]), 2
	case ai == 25:
		h.arg, h.size = uint64(binary.BigEndian.Uint16(data[off+1:])), 3
	case ai == 26:
		h.arg, h.size = uint64(binary.BigEndian.Uint32(data[off+1:])), 5
	case ai == 27:
		h.arg, h.size = binary.BigEndian.Uint64(data[off+1:]), 9
	default: // 31; Wellformed refuses 28 to 30
		h.indefinite = true
	}
	return h
}

// readHeadWithin reads the head at data[off] like readHead, for bytes
// Wellformed has not seen: ok is false when the head does not fit in data or
// uses a reserved additional information value (28 to 30).
func readHeadWithin(data []byte, off int) (h head, ok bool) {
	if off >= len(data) {
		return head{}, false
	}
	size := 1
	switch ai := data[off] & 0x1f; {
	case ai == 24:
		size = 2
	case ai == 25:
		size = 3
	case ai == 26:
		size = 5
	case ai == 27:
		size = 9
	case ai >= 28 && ai <= 30:
		return head{}, false
	}
	if size > len(data)-off {
		return head{}, false
	}
	return readHead(data, off), true
}

// skipItem returns the offset just past the item at data[off].
func skipItem(data []byte, off int) int {
	h := readHead(data, off)
	off += h.size
	switch h.major {
	case majorBytes, majorText:
		if !h.indefinite {
			return off + int(h.arg)
		}
	case majorArray, majorMap:
		if !h.indefinite {
			n := h.arg
			if h.major == majorMap {
				n *= 2
			}
			for ; n > 0; n-- {
				off = skipItem(data, off)
			}
			return off
		}
	case majorTag:
		return skipItem(data, off)
	default: // integers and simple values: the head is the item
		return off
	}
	for data[off] != cborBreak {
		off = skipItem(data, off)
	}
	return off + 1
}

// readString returns the content of the byte or text string at data[off]
// and the offset past it. A definite-length string is returned as a view of
// data; an indefinite-length one is its chunks joined into a new slice.
func readString(data []byte, off int) ([]byte, int) {
	h := readHead(data, off)
	off += h.size
	if !h.indefinite {
		end := off + int(h.arg)
		return data[off:end:end], end
	}
	joined := []byte{}
	for data[off] != cborBreak {
		var chunk []byte
		chunk, off = readString(data, off)
		joined = append(joined, chunk...)
	}
	return joined, off + 1
}

// appendHead appends the head of an item of the given major type and
// argument in its shortest form, as deterministic encoding requires (RFC 8949
// §4.2.1).
func appendHead(b []byte, major byte, arg uint64) []byte {
	m := major << 5
	switch {
	case arg < 24:
		return append(b, m|byte(arg))
	case arg <= 0xff:
		return append(b, m|24, byte(arg))
	case arg <= 0xffff:
		return binary.BigEndian.AppendUint16(append(b, m|25), uint16(arg))
	case arg <= 0xffffffff:
		return binary.BigEndian.AppendUint32(append(b, m|26), uint32(arg))
	}
	return binary.BigEndian.AppendUint64(append(b, m|27), arg)
}

// intText is the decimal text of the integer a uint or nint head carries.
func intText(h head) string {
	if h.major == majorUint {
		return strconv.FormatUint(h.arg, 10)
	}
	if h.arg < 1<<63 {
		return strconv.FormatInt(-1-int64(h.arg), 10)
	}
	return "-1-" + strconv.FormatUint(h.arg, 10)
}

// itemName names the item a head starts in error texts, with its article.
// Major type 7 holds both the simple values and the floating-point numbers
// (RFC 8949 §3.3), so it is named by which of them it is.
func itemName(h head) string {
	if h.major != majorSimple {
		return [...]string{"an unsigned integer", "a negative integer", "a byte string", "a text string",
			"an array", "a map", "a tagged item"}[h.major]
	}
	switch {
	case h.size > 2: // additional information 25, 26, 27
		return "a floating-point number"
	case h.size == 1 && h.arg == 20:
		return "false"
	case h.size == 1 && h.arg == 21:
		return "true"
	case h.size == 1 && h.arg == 22:
		return "null"
	case h.size == 1 && h.arg == 23:
		return "undefined"
	}
	return "the simple value " + strconv.FormatUint(h.arg, 10)
}
