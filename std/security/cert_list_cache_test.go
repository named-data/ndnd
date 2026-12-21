package security

import (
	"errors"
	"testing"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	"github.com/named-data/ndnd/std/security/signer"
	"github.com/stretchr/testify/require"
)

func TestCertListCacheRetainsOriginalWire(t *testing.T) {
	key, err := enc.NameFromStr("/cache/KEY/key")
	require.NoError(t, err)
	prefix, err := CertListPrefix(key)
	require.NoError(t, err)
	packet, err := spec.Spec{}.MakeData(prefix.Append(enc.NewVersionComponent(1)), &ndn.DataConfig{}, nil, signer.NewSha256Signer())
	require.NoError(t, err)
	data, _, err := spec.Spec{}.ReadData(enc.NewWireView(packet.Wire))
	require.NoError(t, err)
	original := packet.Wire.Join()
	cache := NewCertListCache()
	cache.Put(key, data)
	_, found := cache.getWire(prefix)
	require.False(t, found)
	cache.putWire(key, data, packet.Wire)
	packet.Wire[0][0] ^= 0xff
	wire, found := cache.getWire(prefix)
	require.True(t, found)
	require.Equal(t, original, wire.Join())
	wire[0][0] ^= 0xff
	wire, found = cache.getWire(data.Name())
	require.True(t, found)
	require.Equal(t, original, wire.Join())
}

func TestCertListCacheRejectsMissingOrCorruptEvidence(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(map[bool]string{false: "missing wire", true: "corrupt wire"}[corrupt], func(t *testing.T) {
			key, err := enc.NameFromStr("/cache/KEY/key")
			require.NoError(t, err)
			prefix, err := CertListPrefix(key)
			require.NoError(t, err)
			packet, err := spec.Spec{}.MakeData(prefix.Append(enc.NewVersionComponent(1)), &ndn.DataConfig{}, nil, signer.NewSha256Signer())
			require.NoError(t, err)
			data, _, err := spec.Spec{}.ReadData(enc.NewWireView(packet.Wire))
			require.NoError(t, err)
			cache := NewCertListCache()
			cache.Put(key, data)
			cached, found := cache.Get(prefix)
			require.True(t, found, "the public parsed-Data cache API remains compatible")
			require.Equal(t, data, cached)
			if corrupt {
				cache.cache.Store(prefix.TlvStr(), certListCacheEntry{data: data, wire: enc.Wire{{0xff}}})
			}
			trust := &TrustConfig{certListCache: cache}
			called, fetched := false, false
			trust.exploreCertList(certListArgs{
				visitedLists: map[string]struct{}{},
				args: TrustConfigValidateArgs{
					Fetch: func(_ enc.Name, _ *ndn.InterestConfig, callback ndn.ExpressCallbackFunc) {
						fetched = true
						callback(ndn.ExpressCallbackArgs{Result: ndn.InterestResultError, Error: errors.New("refetch is required")})
					},
					Callback: func(valid bool, err error) {
						called = true
						require.False(t, valid)
						require.Error(t, err)
					},
				},
			}, prefix)
			require.True(t, called)
			require.Equal(t, !corrupt, fetched)
		})
	}
}
