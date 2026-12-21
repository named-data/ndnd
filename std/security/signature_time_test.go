package security_test

import (
	"testing"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	"github.com/named-data/ndnd/std/object/storage"
	sec "github.com/named-data/ndnd/std/security"
	"github.com/named-data/ndnd/std/security/keychain"
	"github.com/named-data/ndnd/std/security/signer"
	"github.com/named-data/ndnd/std/security/trust_schema"
	"github.com/named-data/ndnd/std/types/optional"
	"github.com/stretchr/testify/require"
)

func TestSignatureTimeValidation(t *testing.T) {
	name, err := enc.NameFromStr("/time/KEY/key")
	require.NoError(t, err)
	key, err := signer.KeygenEd25519(name)
	require.NoError(t, err)
	now := time.Now().Truncate(time.Second)
	for _, expired := range []bool{false, true} {
		t.Run(map[bool]string{false: "current", true: "expired"}[expired], func(t *testing.T) {
			end := now.Add(time.Hour)
			if expired {
				end = now.Add(-time.Hour)
			}
			start := end.Add(-2 * time.Hour)
			wire, err := sec.SelfSign(sec.SignCertArgs{Signer: key, NotBefore: start, NotAfter: end})
			require.NoError(t, err)
			cert, _, err := spec.Spec{}.ReadData(enc.NewWireView(wire))
			require.NoError(t, err)
			// Historical roots must also have been self-signed during their validity.
			root, err := spec.Spec{}.MakeData(cert.Name(), &ndn.DataConfig{
				ContentType:  optional.Some(ndn.ContentTypeKey),
				SigNotBefore: optional.Some(start), SigNotAfter: optional.Some(end),
				SigTime: optional.Some(time.Duration(start.UnixMilli()) * time.Millisecond),
			}, cert.Content(), key)
			require.NoError(t, err)
			wire = root.Wire
			cert, _, err = spec.Spec{}.ReadData(enc.NewWireView(wire))
			require.NoError(t, err)
			kc := keychain.NewKeyChainMem(storage.NewMemoryStore())
			require.NoError(t, kc.Store().Put(cert.Name(), wire.Join()))
			trust, err := sec.NewTrustConfig(kc, &trust_schema.NullSchema{}, []enc.Name{cert.Name()})
			require.NoError(t, err)
			for _, test := range []struct {
				label string
				at    time.Time
				valid bool
			}{
				{"before", start.Add(-time.Millisecond), false}, {"start", start, true},
				{"within", start.Add(time.Hour), true}, {"end", end, true},
				{"after", end.Add(time.Millisecond), false},
			} {
				t.Run(test.label, func(t *testing.T) {
					packet, err := spec.Spec{}.MakeData(name.Append(enc.NewGenericComponent("data")), &ndn.DataConfig{
						SigTime: optional.Some(time.Duration(test.at.UnixMilli()) * time.Millisecond),
					}, nil, signer.WithKeyLocator(key, cert.Name()))
					require.NoError(t, err)
					data, covered, err := spec.Spec{}.ReadData(enc.NewWireView(packet.Wire))
					require.NoError(t, err)
					require.Equal(t, test.valid, sec.ValidateSigTime(data, cert))
					result := make(chan bool, 1)
					trust.Validate(sec.TrustConfigValidateArgs{
						Data: data, DataSigCov: covered, UseSignatureTime: optional.Some(true),
						Fetch: func(_ enc.Name, _ *ndn.InterestConfig, cb ndn.ExpressCallbackFunc) {
							parsed, sigCov, err := spec.Spec{}.ReadData(enc.NewWireView(wire))
							cb(ndn.ExpressCallbackArgs{Result: ndn.InterestResultData, Data: parsed, SigCovered: sigCov, RawData: wire, Error: err})
						},
						Callback: func(valid bool, _ error) { result <- valid },
					})
					require.Equal(t, test.valid, <-result)
				})
			}
			require.False(t, sec.ValidateSigTime(nil, cert))
			require.False(t, sec.ValidateSigTime(cert, nil))
			unsigned, err := spec.Spec{}.MakeData(name, &ndn.DataConfig{}, nil, nil)
			require.NoError(t, err)
			data, _, err := spec.Spec{}.ReadData(enc.NewWireView(unsigned.Wire))
			require.NoError(t, err)
			require.False(t, sec.ValidateSigTime(data, cert))
		})
	}
}

func TestSelfSignedCertificateSignatureTime(t *testing.T) {
	name, err := enc.NameFromStr("/self-time/KEY/key")
	require.NoError(t, err)
	key, err := signer.KeygenEd25519(name)
	require.NoError(t, err)
	start := time.Now().Truncate(time.Second).Add(-3 * time.Hour)
	end := start.Add(time.Hour)
	seed, err := sec.SelfSign(sec.SignCertArgs{Signer: key, NotBefore: start, NotAfter: end})
	require.NoError(t, err)
	cert, _, err := spec.Spec{}.ReadData(enc.NewWireView(seed))
	require.NoError(t, err)
	for _, test := range []struct {
		name   string
		at     time.Time
		ignore bool
		valid  bool
	}{
		{"before", start.Add(-time.Millisecond), false, false},
		{"start", start, false, true},
		{"end", end, false, true},
		{"after", end.Add(time.Millisecond), false, false},
		{"ignore", end.Add(time.Millisecond), true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			packet, err := spec.Spec{}.MakeData(cert.Name(), &ndn.DataConfig{
				ContentType:  optional.Some(ndn.ContentTypeKey),
				SigNotBefore: optional.Some(start), SigNotAfter: optional.Some(end),
				SigTime: optional.Some(time.Duration(test.at.UnixMilli()) * time.Millisecond),
			}, cert.Content(), key)
			require.NoError(t, err)
			data, covered, err := spec.Spec{}.ReadData(enc.NewWireView(packet.Wire))
			require.NoError(t, err)
			kc := keychain.NewKeyChainMem(storage.NewMemoryStore())
			require.NoError(t, kc.Store().Put(data.Name(), packet.Wire.Join()))
			trust, err := sec.NewTrustConfig(kc, &trust_schema.NullSchema{}, []enc.Name{data.Name()})
			require.NoError(t, err)
			result := make(chan bool, 1)
			trust.Validate(sec.TrustConfigValidateArgs{
				Data: data, DataSigCov: covered, UseSignatureTime: optional.Some(true),
				IgnoreValidity: optional.Some(test.ignore),
				Fetch: func(_ enc.Name, _ *ndn.InterestConfig, _ ndn.ExpressCallbackFunc) {
					t.Fatal("configured self-signed root must not fetch")
				},
				Callback: func(valid bool, _ error) { result <- valid },
			})
			require.Equal(t, test.valid, <-result)
		})
	}
}
