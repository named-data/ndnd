//go:build !js

package security

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/dgraph-io/badger/v4"
)

type badgerRevocationBackend struct {
	db *badger.DB
}

// NewBadgerRevocationStore uses a database dedicated to revocation records.
// The caller owns the database lifecycle. Multiple stores may share the same
// dedicated DB handle, but must not share its keyspace with keys or other data.
func NewBadgerRevocationStore(db *badger.DB) RevocationStore {
	return &revocationStore{backend: &badgerRevocationBackend{db: db}}
}

func (s *badgerRevocationBackend) insert(name, wire []byte) (bool, error) {
	if s.db == nil {
		return false, fmt.Errorf("revocation database is not configured")
	}
	for {
		inserted := false
		err := s.db.Update(func(tx *badger.Txn) error {
			current, err := tx.Get(name)
			if err == nil {
				value, err := current.ValueCopy(nil)
				if err != nil {
					return err
				}
				if !bytes.Equal(value, wire) {
					return ErrRevocationConflict
				}
				return nil
			}
			if !errors.Is(err, badger.ErrKeyNotFound) {
				return err
			}
			inserted = true
			return tx.Set(name, wire)
		})
		if errors.Is(err, badger.ErrConflict) {
			continue
		}
		// A successful insertion or replay must acknowledge durable evidence,
		// even if the caller opened Badger with its asynchronous-write default.
		if err == nil && !s.db.Opts().SyncWrites && !s.db.Opts().InMemory {
			err = s.db.Sync()
		}
		return inserted && err == nil, err
	}
}

func (s *badgerRevocationBackend) get(name []byte) ([]byte, error) {
	if s.db == nil {
		return nil, fmt.Errorf("revocation database is not configured")
	}
	var wire []byte
	err := s.db.View(func(tx *badger.Txn) error {
		item, err := tx.Get(name)
		if errors.Is(err, badger.ErrKeyNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		wire, err = item.ValueCopy(nil)
		if err == nil && len(wire) == 0 {
			return fmt.Errorf("stored revocation wire is empty")
		}
		return err
	})
	return wire, err
}

func (s *badgerRevocationBackend) list(prefix []byte) ([][]byte, error) {
	if s.db == nil {
		return nil, fmt.Errorf("revocation database is not configured")
	}
	out := make([][]byte, 0)
	err := s.db.View(func(tx *badger.Txn) error {
		it := tx.NewIterator(badger.DefaultIteratorOptions)
		defer it.Close()
		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			wire, err := it.Item().ValueCopy(nil)
			if err != nil {
				return err
			}
			out = append(out, wire)
		}
		return nil
	})
	return out, err
}
