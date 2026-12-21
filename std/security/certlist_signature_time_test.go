package security_test

import (
	"fmt"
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

func certListTimeName(t *testing.T, value string) enc.Name {
	t.Helper()
	name, err := enc.NameFromStr(value)
	require.NoError(t, err)
	return name
}

func certListWithoutTime(t *testing.T, wire enc.Wire, key ndn.Signer) enc.Wire {
	t.Helper()
	data, _, err := spec.Spec{}.ReadData(enc.NewWireView(wire))
	require.NoError(t, err)
	packet := &spec.Packet{Data: data.(*spec.Data)}
	packet.Data.SignatureInfo.SignatureTime.Unset()
	encoder := spec.PacketEncoder{Data_encoder: spec.DataEncoder{SignatureValue_estLen: key.EstimateSize()}}
	encoder.Init(packet)
	wire = encoder.Encode(packet)
	wire[encoder.Data_encoder.SignatureValue_wireIdx] = make([]byte, int(key.EstimateSize()))
	_, covered, err := spec.Spec{}.ReadData(enc.NewWireView(wire))
	require.NoError(t, err)
	signature, err := key.Sign(covered)
	require.NoError(t, err)
	wire[encoder.Data_encoder.SignatureValue_wireIdx] = signature
	return wire
}

func validateCertListTime(t *testing.T, trust *sec.TrustConfig, store ndn.Store, wire enc.Wire, historical, ignore bool) (bool, error) {
	t.Helper()
	data, covered, err := spec.Spec{}.ReadData(enc.NewWireView(wire))
	require.NoError(t, err)
	type result struct {
		valid bool
		err   error
	}
	results := make(chan result, 1)
	trust.Validate(sec.TrustConfigValidateArgs{
		Data: data, DataSigCov: covered,
		UseSignatureTime: optional.Some(historical), IgnoreValidity: optional.Some(ignore),
		Fetch: func(name enc.Name, config *ndn.InterestConfig, callback ndn.ExpressCallbackFunc) {
			wire, err := store.Get(name, config.CanBePrefix)
			if err != nil || len(wire) == 0 {
				callback(ndn.ExpressCallbackArgs{Result: ndn.InterestResultError, Error: fmt.Errorf("missing certificate evidence: %s", name)})
				return
			}
			data, covered, err := spec.Spec{}.ReadData(enc.NewBufferView(wire))
			callback(ndn.ExpressCallbackArgs{Result: ndn.InterestResultData, Data: data,
				SigCovered: covered, RawData: enc.Wire{wire}, IsLocal: true, Error: err})
		}, Callback: func(valid bool, err error) { results <- result{valid, err} },
	})
	select {
	case result := <-results:
		return result.valid, result.err
	case <-time.After(time.Second):
		t.Fatal("CertList validation did not invoke its callback")
		return false, nil
	}
}

func TestCertListSignatureTime(t *testing.T) {
	start := time.Now().Truncate(time.Second).Add(-time.Hour)
	end := start.Add(2 * time.Hour)
	before, after := start.Add(-time.Millisecond), end.Add(time.Millisecond)
	for _, cached := range []bool{false, true} {
		for _, test := range []struct {
			name   string
			at     *time.Time
			ignore bool
			valid  bool
		}{
			{"before", &before, false, false}, {"start", &start, false, true},
			{"end", &end, false, true}, {"after", &after, false, false},
			{"missing", nil, false, false}, {"ignore-after", &after, true, true},
			{"ignore-missing", nil, true, true},
		} {
			t.Run(fmt.Sprintf("%s/cached=%v", test.name, cached), func(t *testing.T) {
				root, err := signer.KeygenEd25519(certListTimeName(t, "/list-time/root/KEY/key"))
				require.NoError(t, err)
				rootWire, err := sec.SelfSign(sec.SignCertArgs{Signer: root, NotBefore: start, NotAfter: end})
				require.NoError(t, err)
				rootData, _, err := spec.Spec{}.ReadData(enc.NewWireView(rootWire))
				require.NoError(t, err)
				anchor, err := signer.KeygenEd25519(certListTimeName(t, "/list-time/anchor/KEY/key"))
				require.NoError(t, err)
				anchorWire, err := sec.SelfSign(sec.SignCertArgs{Signer: anchor, NotBefore: start, NotAfter: end})
				require.NoError(t, err)
				anchorData, _, err := spec.Spec{}.ReadData(enc.NewWireView(anchorWire))
				require.NoError(t, err)
				secret, err := signer.MarshalSecretToData(anchor)
				require.NoError(t, err)
				preWire, err := sec.SignCert(sec.SignCertArgs{Signer: root, Data: secret,
					IssuerId: enc.NewGenericComponent("root"), NotBefore: start, NotAfter: end})
				require.NoError(t, err)
				pre, _, err := spec.Spec{}.ReadData(enc.NewWireView(preWire))
				require.NoError(t, err)
				content, err := sec.EncodeCertList([]enc.Name{pre.Name()})
				require.NoError(t, err)
				prefix, err := sec.CertListPrefix(anchor.KeyName())
				require.NoError(t, err)
				config := &ndn.DataConfig{}
				if test.at != nil {
					config.SigTime = optional.Some(time.Duration(test.at.UnixMilli()) * time.Millisecond)
				}
				list, err := spec.Spec{}.MakeData(prefix.Append(enc.NewVersionComponent(1)), config, content, anchor)
				require.NoError(t, err)
				if test.at == nil {
					list.Wire = certListWithoutTime(t, list.Wire, anchor)
				}
				listData, covered, err := spec.Spec{}.ReadData(enc.NewWireView(list.Wire))
				require.NoError(t, err)
				valid, err := signer.ValidateData(listData, covered, anchorData)
				require.NoError(t, err)
				require.True(t, valid, "the fixture must have a valid cryptographic signature")
				require.Equal(t, test.at == nil, listData.Signature().SigTime() == nil)
				store := storage.NewMemoryStore()
				kc := keychain.NewKeyChainMem(store)
				require.NoError(t, kc.InsertCert(rootWire.Join()))
				require.NoError(t, store.Put(listData.Name(), list.Wire.Join()))
				trust, err := sec.NewTrustConfig(kc, &trust_schema.NullSchema{}, []enc.Name{rootData.Name()})
				require.NoError(t, err)
				if cached {
					// Authenticate and cache the list before its listed certificate is available.
					// The failed chain must not promote the anchor and skip the next list check.
					valid, err := validateCertListTime(t, trust, store, anchorWire, false, false)
					require.False(t, valid)
					require.Error(t, err)
				}
				require.NoError(t, kc.InsertCert(preWire.Join()))
				valid, err = validateCertListTime(t, trust, store, anchorWire, true, test.ignore)
				require.Equal(t, test.valid, valid)
				if test.valid {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, "CertList signature time is outside anchor validity")
				}
			})
		}
	}
}
