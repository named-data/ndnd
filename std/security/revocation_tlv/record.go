package revocationtlv

import (
	"crypto/sha256"
	"fmt"
	"math"

	enc "github.com/named-data/ndnd/std/encoding"
)

// ParseRecord validates required fields, duplicate fields, and NNI lengths
// before using the generated ordered decoder.
func ParseRecord(wire enc.WireView) (*RevocationRecord, error) {
	reader := wire
	seen := make(map[enc.TLNum]bool, 4)
	order := map[enc.TLNum]int{0xC9: 0, 0xCB: 1, 0xCA: 2, 0xCD: 3}
	lastField := -1
	knownFields := make(enc.Wire, 0, 4)
	for reader.Pos() < reader.Length() {
		start := reader.Pos()
		typ, err := reader.ReadTLNum()
		if err != nil {
			return nil, err
		}
		length, err := reader.ReadTLNum()
		if err != nil || uint64(length) > uint64(reader.Length()-reader.Pos()) {
			return nil, fmt.Errorf("truncated revocation field %d", typ)
		}
		switch typ {
		case 0xC9, 0xCB, 0xCA, 0xCD:
			if seen[typ] {
				return nil, fmt.Errorf("duplicate revocation field %d", typ)
			}
			if order[typ] < lastField {
				return nil, fmt.Errorf("out-of-order revocation field %d", typ)
			}
			lastField = order[typ]
			seen[typ] = true
			if typ == 0xCA {
				if length != sha256.Size {
					return nil, fmt.Errorf("invalid revocation public-key hash length: %d", length)
				}
			} else if length != 1 && length != 2 && length != 4 && length != 8 {
				return nil, fmt.Errorf("invalid revocation NNI length: %d", length)
			}
		default:
			if typ <= 31 || typ&1 != 0 {
				return nil, enc.ErrUnrecognizedField{TypeNum: typ}
			}
		}
		if err := reader.Skip(int(length)); err != nil {
			return nil, err
		}
		if _, known := order[typ]; known {
			knownFields = append(knownFields, reader.Range(start, reader.Pos())...)
		}
	}
	if !seen[0xC9] || !seen[0xCB] || !seen[0xCA] {
		return nil, fmt.Errorf("missing required revocation field")
	}
	// The generated decoder advances its ordered-field cursor for extensions.
	// Decode only the known fields so an ignorable extension cannot hide one.
	record, err := ParseRevocationRecord(enc.NewWireView(knownFields), false)
	if err != nil {
		return nil, err
	}
	if len(record.PublicKeyHash) != sha256.Size {
		return nil, fmt.Errorf("missing decoded revocation public-key hash")
	}
	if record.Reason > math.MaxUint8 || record.Timestamp > math.MaxInt64 {
		return nil, fmt.Errorf("revocation reason or timestamp is out of range")
	}
	if nb, ok := record.NotBefore.Get(); ok && nb > math.MaxInt64 {
		return nil, fmt.Errorf("revocation NotBefore is out of range")
	}
	return record, nil
}
