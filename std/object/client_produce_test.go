package object_test

import (
	"errors"
	"testing"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/object"
	"github.com/named-data/ndnd/std/object/storage"
	"github.com/named-data/ndnd/std/security/signer"
	"github.com/stretchr/testify/require"
)

type failingCommitStore struct {
	ndn.Store
	rolledBack bool
}

func (s *failingCommitStore) Begin() (ndn.Store, error) { return s, nil }
func (*failingCommitStore) Commit() error               { return errors.New("injected commit failure") }
func (s *failingCommitStore) Rollback() error           { s.rolledBack = true; return nil }

func TestProducePropagatesCommitFailure(t *testing.T) {
	name, err := enc.NameFromStr("/object/v=1")
	require.NoError(t, err)
	store := &failingCommitStore{Store: storage.NewMemoryStore()}
	produced, err := object.Produce(ndn.ProduceArgs{Name: name, Content: enc.Wire{[]byte("content")}}, store, signer.NewSha256Signer())
	require.ErrorContains(t, err, "commit failure")
	require.Nil(t, produced)
	require.True(t, store.rolledBack)
}
