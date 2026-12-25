package object_test

import (
	"bytes"
	"testing"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	basic "github.com/named-data/ndnd/std/engine/basic"
	"github.com/named-data/ndnd/std/engine/face"
	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/object"
	"github.com/named-data/ndnd/std/object/storage"
	"github.com/named-data/ndnd/std/security/signer"
	"github.com/stretchr/testify/require"
)

func TestTryStoreSegmentedObject(t *testing.T) {
	store := storage.NewMemoryStore()
	name, err := enc.NameFromStr("/local/object/v=1")
	require.NoError(t, err)
	content := bytes.Repeat([]byte("segment"), 3000)
	_, err = object.Produce(ndn.ProduceArgs{Name: name, Content: enc.Wire{content}}, store, signer.AsContextSigner(signer.NewSha256Signer()))
	require.NoError(t, err)

	engine := basic.NewEngine(face.NewDummyFace(), basic.NewDummyTimer())
	require.NoError(t, engine.Start())
	defer engine.Stop()
	client := object.NewClient(engine, store, nil)
	result := make(chan ndn.ConsumeState, 1)
	engine.Post(func() {
		client.ConsumeExt(ndn.ConsumeExtArgs{Name: name, TryStore: true, Callback: func(state ndn.ConsumeState) { result <- state }})
	})
	select {
	case state := <-result:
		require.NoError(t, state.Error())
		require.Equal(t, content, state.Content().Join())
	case <-time.After(2 * time.Second):
		t.Fatal("timed out consuming a fully stored object")
	}
}
