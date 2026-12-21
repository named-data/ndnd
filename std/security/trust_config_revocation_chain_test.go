package security_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	"github.com/named-data/ndnd/std/object/storage"
	sec "github.com/named-data/ndnd/std/security"
	"github.com/named-data/ndnd/std/security/keychain"
	revocationtlv "github.com/named-data/ndnd/std/security/revocation_tlv"
	"github.com/named-data/ndnd/std/security/signer"
	"github.com/named-data/ndnd/std/security/trust_schema"
	"github.com/named-data/ndnd/std/types/optional"
	"github.com/stretchr/testify/require"
)

func chainCert(t *testing.T, key, issuer ndn.Signer) enc.Wire {
	t.Helper()
	data, err := signer.MarshalSecretToData(key)
	require.NoError(t, err)
	wire, err := sec.SignCert(sec.SignCertArgs{
		Signer: issuer, Data: data, IssuerId: enc.NewGenericComponent("issuer"),
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	})
	require.NoError(t, err)
	return wire
}

func chainData(t *testing.T, wire enc.Wire) ndn.Data {
	t.Helper()
	data, _, err := spec.Spec{}.ReadData(enc.NewWireView(wire))
	require.NoError(t, err)
	return data
}

func validateChainWire(t *testing.T, trust *sec.TrustConfig, store ndn.Store, wire enc.Wire) (bool, error) {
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
		Fetch: func(name enc.Name, config *ndn.InterestConfig, callback ndn.ExpressCallbackFunc) {
			wire, err := store.Get(name, config.CanBePrefix)
			if err != nil || len(wire) == 0 {
				callback(ndn.ExpressCallbackArgs{Result: ndn.InterestResultError, Error: fmt.Errorf("fetch %s: %v", name, err)})
				return
			}
			cert, covered, err := spec.Spec{}.ReadData(enc.NewBufferView(wire))
			callback(ndn.ExpressCallbackArgs{
				Result: ndn.InterestResultData, Data: cert, SigCovered: covered,
				RawData: enc.Wire{wire}, IsLocal: true, Error: err,
			})
		},
		Callback: func(valid bool, err error) { results <- result{valid, err} },
	})
	select {
	case result := <-results:
		return result.valid, result.err
	case <-time.After(time.Second):
		t.Fatal("certificate validation did not invoke its callback")
		return false, nil
	}
}

type failingChainRevocations struct {
	sec.RevocationStore
	target enc.Name
	err    error
}

func (s *failingChainRevocations) Check(cert ndn.Data) (*revocationtlv.RevocationRecord, error) {
	if cert.Name().Equal(s.target) && s.err != nil {
		return nil, s.err
	}
	return s.RevocationStore.Check(cert)
}

func TestTrustConfigRechecksCachedCertificateAncestors(t *testing.T) {
	for _, target := range []string{"root", "intermediate", "storage failure"} {
		t.Run(target, func(t *testing.T) {
			root, err := signer.KeygenEd25519(revocationStoreName(t, "/chain/root/KEY/root"))
			require.NoError(t, err)
			rootWire := chainCert(t, root, root)
			middle, err := signer.KeygenEd25519(revocationStoreName(t, "/chain/middle/KEY/middle"))
			require.NoError(t, err)
			middleWire := chainCert(t, middle, root)
			leaf, err := signer.KeygenEd25519(revocationStoreName(t, "/chain/leaf/KEY/leaf"))
			require.NoError(t, err)
			leafWire := chainCert(t, leaf, middle)
			store := storage.NewMemoryStore()
			kc := keychain.NewKeyChainMem(store)
			for _, wire := range []enc.Wire{rootWire, middleWire, leafWire} {
				require.NoError(t, kc.InsertCert(wire.Join()))
			}
			rootCert := chainData(t, rootWire)
			trust, err := sec.NewTrustConfig(kc, &trust_schema.NullSchema{}, []enc.Name{rootCert.Name()})
			require.NoError(t, err)
			shared := sec.NewMemoryRevocationStore()
			revocations := &failingChainRevocations{RevocationStore: shared, target: rootCert.Name()}
			trust.SetRevocationStore(revocations)
			packet, err := spec.Spec{}.MakeData(revocationStoreName(t, "/chain/data"), &ndn.DataConfig{}, nil,
				signer.WithKeyLocator(leaf, chainData(t, leafWire).Name()))
			require.NoError(t, err)
			valid, err := validateChainWire(t, trust, store, packet.Wire)
			require.NoError(t, err)
			require.True(t, valid)

			if target == "storage failure" {
				revocations.err = errors.New("injected ancestor storage failure")
			} else {
				cert := rootCert
				if target == "intermediate" {
					cert = chainData(t, middleWire)
				}
				// This bypasses TrustConfig.InsertRevoke, as another instance may.
				_, err = shared.Insert(makeRevocationRecordWire(t, cert, root))
				require.NoError(t, err)
			}
			valid, err = validateChainWire(t, trust, store, packet.Wire)
			require.False(t, valid)
			if target == "storage failure" {
				require.ErrorContains(t, err, "injected ancestor storage failure")
			} else {
				require.ErrorContains(t, err, "certificate is revoked")
			}
		})
	}
}

func TestTrustConfigRechecksCertListAuthorization(t *testing.T) {
	for _, mode := range []string{"cached certificate", "learned anchor", "storage failure", "explicit promotion", "invalid prefix", "skip invalid prefix"} {
		t.Run(mode, func(t *testing.T) {
			root, err := signer.KeygenEd25519(revocationStoreName(t, "/certlist/root/KEY/root"))
			require.NoError(t, err)
			rootWire := chainCert(t, root, root)
			anchor, err := signer.KeygenEd25519(revocationStoreName(t, "/certlist/workspace/KEY/anchor"))
			require.NoError(t, err)
			anchorWire := chainCert(t, anchor, anchor)
			preWire := chainCert(t, anchor, root)
			// Different issuers distinguish the self-signed and certified copies.
			preData := chainData(t, preWire)
			anchorData := chainData(t, anchorWire)
			anchorPacket, err := spec.Spec{}.MakeData(
				anchorData.Name().Prefix(-2).Append(enc.NewGenericComponent("self"), anchorData.Name().At(-1)),
				&ndn.DataConfig{
					ContentType: optional.Some(ndn.ContentTypeKey), SigNotBefore: optional.Some(time.Now().Add(-time.Hour)),
					SigNotAfter: optional.Some(time.Now().Add(time.Hour)),
				}, anchorData.Content(), anchor)
			require.NoError(t, err)
			anchorWire = anchorPacket.Wire
			anchorData = chainData(t, anchorWire)
			store := storage.NewMemoryStore()
			kc := keychain.NewKeyChainMem(store)
			for _, wire := range []enc.Wire{rootWire, preWire, anchorWire} {
				require.NoError(t, kc.InsertCert(wire.Join()))
			}
			trust, err := sec.NewTrustConfig(kc, &trust_schema.NullSchema{}, []enc.Name{chainData(t, rootWire).Name()})
			require.NoError(t, err)
			shared := sec.NewMemoryRevocationStore()
			revocations := &failingChainRevocations{RevocationStore: shared, target: preData.Name()}
			trust.SetRevocationStore(revocations)
			prime, err := spec.Spec{}.MakeData(revocationStoreName(t, "/certlist/prime"), &ndn.DataConfig{}, nil, signer.WithKeyLocator(anchor, preData.Name()))
			require.NoError(t, err)
			valid, err := validateChainWire(t, trust, store, prime.Wire)
			require.NoError(t, err)
			require.True(t, valid)
			listed := []enc.Name{preData.Name()}
			if mode == "invalid prefix" {
				listed = []enc.Name{revocationStoreName(t, "/other/KEY/key/issuer/v=1")}
			} else if mode == "skip invalid prefix" {
				listed = append([]enc.Name{revocationStoreName(t, "/other/KEY/key/issuer/v=1")}, listed...)
			}
			content, err := sec.EncodeCertList(listed)
			require.NoError(t, err)
			prefix, err := sec.CertListPrefix(anchor.KeyName())
			require.NoError(t, err)
			list, err := spec.Spec{}.MakeData(prefix.Append(enc.NewVersionComponent(1)), &ndn.DataConfig{}, content, anchor)
			require.NoError(t, err)
			require.NoError(t, store.Put(prefix.Append(enc.NewVersionComponent(1)), list.Wire.Join()))
			if mode == "learned anchor" {
				valid, err = validateChainWire(t, trust, store, anchorWire)
				require.NoError(t, err)
				require.True(t, valid)
			}
			switch mode {
			case "storage failure":
				revocations.err = errors.New("injected CertList storage failure")
			case "invalid prefix", "skip invalid prefix":
			default:
				_, err = shared.Insert(makeRevocationRecordWire(t, preData, root))
				require.NoError(t, err)
			}
			if mode == "explicit promotion" {
				trust.PromoteAnchor(anchorData, anchorWire)
			}
			valid, err = validateChainWire(t, trust, store, anchorWire)
			if mode == "explicit promotion" || mode == "skip invalid prefix" {
				require.NoError(t, err)
				require.True(t, valid)
			} else {
				require.False(t, valid)
				switch mode {
				case "storage failure":
					require.ErrorContains(t, err, "injected CertList storage failure")
				case "invalid prefix":
					require.ErrorContains(t, err, "outside anchor key")
				default:
					require.ErrorContains(t, err, "certificate is revoked")
				}
			}
		})
	}
}

type chainSelectionSchema struct{ key ndn.Signer }

func (*chainSelectionSchema) Check(enc.Name, enc.Name) bool { return true }
func (s *chainSelectionSchema) Suggest(enc.Name, ndn.KeyChain) ndn.Signer {
	return s.key
}

func TestTrustConfigSignerSelectionChecksLocalChain(t *testing.T) {
	for _, target := range []string{"none", "root", "intermediate", "leaf", "storage failure", "missing issuer"} {
		t.Run(target, func(t *testing.T) {
			root, err := signer.KeygenEd25519(revocationStoreName(t, "/selection/root/KEY/root"))
			require.NoError(t, err)
			rootWire := chainCert(t, root, root)
			middle, err := signer.KeygenEd25519(revocationStoreName(t, "/selection/middle/KEY/middle"))
			require.NoError(t, err)
			middleWire := chainCert(t, middle, root)
			leaf, err := signer.KeygenEd25519(revocationStoreName(t, "/selection/leaf/KEY/leaf"))
			require.NoError(t, err)
			leafWire := chainCert(t, leaf, middle)
			rootData, middleData, leafData := chainData(t, rootWire), chainData(t, middleWire), chainData(t, leafWire)
			store := storage.NewMemoryStore()
			kc := keychain.NewKeyChainMem(store)
			for _, wire := range []enc.Wire{rootWire, middleWire, leafWire} {
				require.NoError(t, kc.InsertCert(wire.Join()))
			}
			trust, err := sec.NewTrustConfig(kc, &chainSelectionSchema{key: signer.WithKeyLocator(leaf, leafData.Name())}, []enc.Name{rootData.Name()})
			require.NoError(t, err)
			shared := sec.NewMemoryRevocationStore()
			revocations := &failingChainRevocations{RevocationStore: shared, target: rootData.Name()}
			trust.SetRevocationStore(revocations)
			selected := trust.Suggest(revocationStoreName(t, "/selection/data"))
			require.NotNil(t, selected)
			require.Equal(t, leafData.Name(), selected.KeyLocator())
			switch target {
			case "root", "intermediate", "leaf":
				cert := map[string]ndn.Data{"root": rootData, "intermediate": middleData, "leaf": leafData}[target]
				_, err = shared.Insert(makeRevocationRecordWire(t, cert, root))
				require.NoError(t, err)
			case "storage failure":
				revocations.err = errors.New("injected signer ancestor storage failure")
			case "missing issuer":
				require.NoError(t, store.Remove(middleData.Name()))
			}
			selected = trust.Suggest(revocationStoreName(t, "/selection/data"))
			if target == "none" {
				require.NotNil(t, selected)
			} else {
				require.Nil(t, selected)
			}
		})
	}
}
