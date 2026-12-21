package security_test

import (
	"testing"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	sec "github.com/named-data/ndnd/std/security"
	"github.com/named-data/ndnd/std/types/optional"
	"github.com/stretchr/testify/require"
)

func TestCertCacheExpiryBoundary(t *testing.T) {
	cert, key := revocationStoreFixture(t, 1)
	for _, test := range []struct {
		label     string
		remaining time.Duration
		cached    bool
	}{
		{"expired", -time.Minute, false}, {"near expiry", 4 * time.Minute, false}, {"current", 6 * time.Minute, true},
	} {
		t.Run(test.label, func(t *testing.T) {
			packet, err := spec.Spec{}.MakeData(cert.Name(), &ndn.DataConfig{
				ContentType:  optional.Some(ndn.ContentTypeKey),
				SigNotBefore: optional.Some(time.Now().Add(-time.Hour)), SigNotAfter: optional.Some(time.Now().Add(test.remaining)),
			}, cert.Content(), key)
			require.NoError(t, err)
			data, _, err := spec.Spec{}.ReadData(enc.NewWireView(packet.Wire))
			require.NoError(t, err)
			cache := sec.NewCertCache()
			cache.Put(data)
			_, found := cache.Get(data.Name())
			require.Equal(t, test.cached, found)
		})
	}
}
