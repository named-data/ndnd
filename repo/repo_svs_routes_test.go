package repo

import (
	"testing"

	"github.com/named-data/ndnd/repo/tlv"
	enc "github.com/named-data/ndnd/std/encoding"
	basic "github.com/named-data/ndnd/std/engine/basic"
	"github.com/named-data/ndnd/std/engine/face"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	"github.com/named-data/ndnd/std/object"
	"github.com/named-data/ndnd/std/object/storage"
	"github.com/stretchr/testify/require"
)

type routeRecorder struct {
	ndn.Client
	announced []ndn.Announcement
	withdrawn []string
}

func (c *routeRecorder) AnnouncePrefix(a ndn.Announcement) {
	c.announced = append(c.announced, a)
}

func (c *routeRecorder) WithdrawPrefix(name enc.Name, _ func(error)) {
	c.withdrawn = append(c.withdrawn, name.String())
}

func TestRepoSvsRoutes(t *testing.T) {
	for _, prefix := range []string{"", "/multicast"} {
		group, err := enc.NameFromStr("/group")
		require.NoError(t, err)
		cmd := &tlv.SyncJoin{Group: &spec.NameContainer{Name: group}}
		if prefix != "" {
			name, err := enc.NameFromStr(prefix)
			require.NoError(t, err)
			cmd.MulticastPrefix = &spec.NameContainer{Name: name}
		}
		engine := basic.NewEngine(face.NewDummyFace(), basic.NewDummyTimer())
		client := &routeRecorder{Client: object.NewClient(engine, storage.NewMemoryStore(), nil)}
		r := NewRepoSvs(DefaultConfig(), client, cmd)
		require.NoError(t, r.Start())
		require.NoError(t, r.Stop())
		require.Len(t, client.announced, 2)
		data, sync := client.announced[0], client.announced[1]
		require.True(t, data.Expose && sync.Expose)
		require.False(t, data.Multicast)
		require.True(t, sync.Multicast)
		require.Equal(t, "/group", data.Name.String())
		require.Equal(t, prefix+"/group/32=svs/v=3", sync.Name.String())
		require.ElementsMatch(t, []string{data.Name.String(), sync.Name.String()}, client.withdrawn)
	}
}
