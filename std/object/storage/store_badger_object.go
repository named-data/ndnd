//go:build !js

package storage

import (
	"bytes"
	"errors"

	"github.com/dgraph-io/badger/v4"
	enc "github.com/named-data/ndnd/std/encoding"
)

// LatestObject returns the highest direct version, segmented or unsegmented.
// Prefer segment zero, but never select an older version due to missing data.
func (s *BadgerStore) LatestObject(name enc.Name) (wire []byte, err error) {
	if len(name) == 0 || name.At(-1).IsSegment() {
		return nil, nil
	}
	base := s.nameKey(name)
	versioned := name.At(-1).IsVersion()
	typ := byte(enc.TypeVersionNameComponent)
	if versioned {
		typ = byte(enc.TypeSegmentNameComponent)
	}
	prefix := append(bytes.Clone(base), typ)
	err = s.db.View(func(txn *badger.Txn) error {
		// Canonical NNI components sort first by width, then big-endian
		// integer. Restrict the search to just the requested component type.
		opts := badger.DefaultIteratorOptions
		opts.Reverse = true
		opts.PrefetchValues = false
		it := txn.NewIterator(opts)
		defer it.Close()
		for it.Seek(append(base, typ+1)); it.ValidForPrefix(prefix); it.Next() {
			key := it.Item().Key()
			view := enc.NewBufferView(key[len(base):])
			if !versioned {
				ver, e := view.ReadComponent()
				if e != nil || !ver.IsVersion() || !ver.Equal(enc.NewVersionComponent(ver.NumberVal())) {
					continue
				}
				// A terminal version is itself a complete Data name.
				if view.Pos() == view.Length() {
					wire, e = it.Item().ValueCopy(nil)
					return e
				}
			}
			versionKey := key[:len(base)+view.Pos()]
			seg, e := view.ReadComponent()
			if e != nil || view.Pos() != view.Length() || !seg.IsSegment() || !seg.Equal(enc.NewSegmentComponent(seg.NumberVal())) {
				continue
			}
			// The first direct segment fixes the version. At most one
			// point lookup is needed regardless of the object's size.
			item := it.Item()
			if seg.NumberVal() != 0 {
				zeroKey := append(bytes.Clone(versionKey), enc.NewSegmentComponent(0).Bytes()...)
				if zero, e := txn.Get(zeroKey); e == nil {
					item = zero
				} else if !errors.Is(e, badger.ErrKeyNotFound) {
					return e
				}
			}
			wire, e = item.ValueCopy(nil)
			return e
		}
		// The segment range excludes the exact, unsegmented version.
		if versioned {
			item, e := txn.Get(base)
			if errors.Is(e, badger.ErrKeyNotFound) {
				return nil
			}
			if e != nil {
				return e
			}
			wire, e = item.ValueCopy(nil)
			return e
		}
		return nil
	})
	return
}
