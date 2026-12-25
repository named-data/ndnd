package sync

import (
	"testing"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/ndn/svs_ps"
	"github.com/stretchr/testify/require"
)

func TestLegacyVectorAndCheckpointRestart(t *testing.T) {
	local, err := enc.NameFromStr("/local")
	require.NoError(t, err)
	remote, err := enc.NameFromStr("/remote")
	require.NoError(t, err)
	group, err := enc.NameFromStr("/net/32=DV/32=PSD")
	require.NoError(t, err)
	vector := NewSvMap[uint64](2)
	vector.Set(local.TlvStr(), 11, 5)
	vector.Set(remote.TlvStr(), 22, 3)
	legacy := (&svs_ps.InstanceState{
		Name: local, BootstrapTime: 11,
		StateVector: vector.Encode(func(n uint64) uint64 { return n }),
	}).Encode()
	restart := func(w enc.Wire, unordered bool) svsDataState {
		s, err := NewSvsALO(SvsAloOpts{Name: local, InitialState: w, Unordered: unordered,
			Svs: SvSyncOpts{Client: &checkpointClient{}, GroupPrefix: group}})
		require.NoError(t, err)
		defer s.svs.ticker.Stop()
		require.Equal(t, uint64(11), s.BootTime())
		require.Equal(t, uint64(5), s.SeqNo())
		require.NoError(t, s.SubscribePublisher(remote, func(SvsPub) {}))
		return s.state.Get(remote.TlvStr(), 22)
	}
	// A legacy discovery vector alone does not establish durable processing.
	old := restart(legacy, false)
	require.Equal(t, uint64(3), old.Latest)
	require.Zero(t, old.Known)
	require.Len(t, old.fetches, 3)
	var saved enc.Wire
	checkpoint, err := NewCheckpoint(legacy, func(w enc.Wire) error { saved = w; return nil })
	require.NoError(t, err)
	for _, n := range []uint64{1, 3} {
		require.NoError(t, checkpoint.Mark(SvsPub{Publisher: remote, BootTime: 22, SeqNum: n, State: legacy}))
	}
	for _, unordered := range []bool{false, true} {
		entry := restart(saved, unordered)
		require.Equal(t, uint64(1), entry.Known)
		require.Len(t, entry.fetches, 1)
		require.Contains(t, entry.fetches, uint64(2))
		require.True(t, entry.fetches[2].inFlight)
	}
}

type checkpointClient struct{ ndn.Client }

func (*checkpointClient) ConsumeExt(ndn.ConsumeExtArgs) {}
func (*checkpointClient) IsCongested() bool             { return false }
