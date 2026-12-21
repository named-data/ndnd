package spec_2022_test

import (
	"testing"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/ndn/spec_2022"
	"github.com/named-data/ndnd/std/security/signer"
	"github.com/named-data/ndnd/std/types/optional"
	"github.com/stretchr/testify/require"
)

func TestMakeDataSignatureTime(t *testing.T) {
	name, err := enc.NameFromStr("/time/data")
	require.NoError(t, err)
	config := &ndn.DataConfig{}
	before := time.Now().Truncate(time.Millisecond)
	packet, err := spec_2022.Spec{}.MakeData(name, config, nil, signer.NewSha256Signer())
	require.NoError(t, err)
	data, _, err := spec_2022.Spec{}.ReadData(enc.NewWireView(packet.Wire))
	require.NoError(t, err)
	require.NotNil(t, data.Signature().SigTime())
	require.False(t, data.Signature().SigTime().Before(before))
	require.False(t, config.SigTime.IsSet(), "encoding must not mutate the caller's configuration")
	fixed := time.UnixMilli(1704067200000)
	config.SigTime = optional.Some(time.Duration(fixed.UnixMilli()) * time.Millisecond)
	packet, err = spec_2022.Spec{}.MakeData(name, config, nil, signer.NewSha256Signer())
	require.NoError(t, err)
	data, _, err = spec_2022.Spec{}.ReadData(enc.NewWireView(packet.Wire))
	require.NoError(t, err)
	require.True(t, data.Signature().SigTime().Equal(fixed))
}
