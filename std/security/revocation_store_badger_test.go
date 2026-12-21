//go:build !js

package security_test

import (
	"testing"
	"time"

	"github.com/dgraph-io/badger/v4"
	enc "github.com/named-data/ndnd/std/encoding"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	"github.com/named-data/ndnd/std/object/storage"
	sec "github.com/named-data/ndnd/std/security"
	"github.com/named-data/ndnd/std/security/keychain"
	"github.com/named-data/ndnd/std/security/trust_schema"
	"github.com/stretchr/testify/require"
)

func TestBadgerRevocationStore(t *testing.T) {
	db, err := badger.Open(badger.DefaultOptions(t.TempDir()).WithLogger(nil).WithSyncWrites(true))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	testRevocationStore(t, sec.NewBadgerRevocationStore(db))
}

func TestBadgerTrustConfigReopen(t *testing.T) {
	_, key := revocationStoreFixture(t, 1)
	certWire, err := sec.SelfSign(sec.SignCertArgs{Signer: key, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)})
	require.NoError(t, err)
	cert, _, err := spec.Spec{}.ReadData(enc.NewWireView(certWire))
	require.NoError(t, err)
	options := badger.DefaultOptions(t.TempDir()).WithLogger(nil).WithSyncWrites(true)
	db, err := badger.Open(options)
	require.NoError(t, err)
	_, err = sec.NewBadgerRevocationStore(db).Insert(makeRevocationRecordWire(t, cert, key))
	require.NoError(t, err)
	require.NoError(t, db.Close())
	db, err = badger.Open(options)
	require.NoError(t, err)
	defer db.Close()
	kc := keychain.NewKeyChainMem(storage.NewMemoryStore())
	require.NoError(t, kc.InsertCert(certWire.Join()))
	trust, err := sec.NewTrustConfig(kc, &trust_schema.NullSchema{}, []enc.Name{cert.Name()})
	require.NoError(t, err)
	trust.SetRevocationStore(sec.NewBadgerRevocationStore(db))
	record, err := trust.CheckRevoke(cert)
	require.NoError(t, err)
	require.NotNil(t, record)
}

func TestBadgerRevocationStoreReopen(t *testing.T) {
	path := t.TempDir()
	options := badger.DefaultOptions(path).WithLogger(nil).WithSyncWrites(true)
	db, err := badger.Open(options)
	require.NoError(t, err)
	store := sec.NewBadgerRevocationStore(db)
	testRevocationStore(t, store)
	wires, err := store.List(nil)
	require.NoError(t, err)
	require.NoError(t, db.Close())
	db, err = badger.Open(options)
	require.NoError(t, err)
	defer db.Close()
	reopened := sec.NewBadgerRevocationStore(db)
	reloaded, err := reopened.List(nil)
	require.NoError(t, err)
	require.Equal(t, wires, reloaded)
}

func TestBadgerRevocationStoreConcurrentInstances(t *testing.T) {
	db, err := badger.Open(badger.DefaultOptions(t.TempDir()).WithLogger(nil))
	require.NoError(t, err)
	defer db.Close()
	testConcurrentRevocationStore(t, sec.NewBadgerRevocationStore(db), sec.NewBadgerRevocationStore(db))
}

func TestBadgerRevocationStoreClosed(t *testing.T) {
	db, err := badger.Open(badger.DefaultOptions(t.TempDir()).WithLogger(nil))
	require.NoError(t, err)
	store := sec.NewBadgerRevocationStore(db)
	require.NoError(t, db.Close())
	cert, key := revocationStoreFixture(t, 1)
	wire := makeRevocationRecordWire(t, cert, key)
	_, err = store.Insert(wire)
	require.Error(t, err)
	_, err = store.Check(cert)
	require.Error(t, err)
	_, err = store.List(nil)
	require.Error(t, err)
}

func TestBadgerRevocationStoreNilDatabase(t *testing.T) {
	store := sec.NewBadgerRevocationStore(nil)
	cert, key := revocationStoreFixture(t, 1)
	wire := makeRevocationRecordWire(t, cert, key)
	data, _, err := sec.ParseRevocation(wire)
	require.NoError(t, err)

	inserted, err := store.Insert(wire)
	require.False(t, inserted)
	require.ErrorContains(t, err, "revocation database is not configured")
	_, err = store.Get(data.Name())
	require.ErrorContains(t, err, "revocation database is not configured")
	_, err = store.Check(cert)
	require.ErrorContains(t, err, "revocation database is not configured")
	_, err = store.List(nil)
	require.ErrorContains(t, err, "revocation database is not configured")
}

func TestBadgerRevocationStoreRejectsEmptyStoredWire(t *testing.T) {
	db, err := badger.Open(badger.DefaultOptions("").WithInMemory(true).WithLogger(nil))
	require.NoError(t, err)
	defer db.Close()
	cert, key := revocationStoreFixture(t, 1)
	data, _, err := sec.ParseRevocation(makeRevocationRecordWire(t, cert, key))
	require.NoError(t, err)
	require.NoError(t, db.Update(func(tx *badger.Txn) error {
		return tx.Set(data.Name().BytesInner(), []byte{})
	}))
	store := sec.NewBadgerRevocationStore(db)
	_, err = store.Get(data.Name())
	require.ErrorContains(t, err, "stored revocation wire is empty")
	_, err = store.Check(cert)
	require.ErrorContains(t, err, "stored revocation wire is empty")
	_, err = store.List(nil)
	require.Error(t, err)
}
