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
	"github.com/named-data/ndnd/std/security/signer"
	"github.com/named-data/ndnd/std/security/trust_schema"
	"github.com/stretchr/testify/require"
)

type failingAnchorStore struct {
	ndn.Store
	target enc.Name
	err    error
}

func (s *failingAnchorStore) Get(name enc.Name, prefix bool) ([]byte, error) {
	if s.err != nil && name.Equal(s.target) {
		return nil, s.err
	}
	return s.Store.Get(name, prefix)
}

func TestTrustConfigBindsExplicitAnchorMaterial(t *testing.T) {
	for _, configured := range []bool{false, true} {
		for _, mode := range []string{"same material", "different material", "revoked presented version", "revoked pinned version", "storage failure", "missing evidence", "malformed evidence", "name mismatch"} {
			t.Run(fmt.Sprintf("%s/store=%v", mode, configured), func(t *testing.T) {
				root, err := signer.KeygenEd25519(revocationStoreName(t, "/pinned/root/KEY/key"))
				require.NoError(t, err)
				rootWire := chainCert(t, root, root)
				rootData := chainData(t, rootWire)
				store := &failingAnchorStore{Store: storage.NewMemoryStore(), target: rootData.Name()}
				kc := keychain.NewKeyChainMem(store)
				require.NoError(t, kc.InsertCert(rootWire.Join()))
				trust, err := sec.NewTrustConfig(kc, &trust_schema.NullSchema{}, []enc.Name{rootData.Name()})
				require.NoError(t, err)
				shared := sec.NewMemoryRevocationStore()
				if configured {
					trust.SetRevocationStore(shared)
				}
				candidate := root
				if mode == "different material" {
					candidate, err = signer.KeygenEd25519(root.KeyName())
					require.NoError(t, err)
				}
				wire, err := sec.SelfSign(sec.SignCertArgs{Signer: candidate, IssuerId: enc.NewGenericComponent("renewed"),
					NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)})
				require.NoError(t, err)
				switch mode {
				case "revoked presented version":
					_, err = shared.Insert(makeRevocationRecordWire(t, chainData(t, wire), root))
					require.NoError(t, err)
				case "revoked pinned version":
					_, err = shared.Insert(makeRevocationRecordWire(t, rootData, root))
					require.NoError(t, err)
				case "storage failure":
					store.err = errors.New("injected pinned-anchor read failure")
				case "missing evidence":
					require.NoError(t, store.Remove(rootData.Name()))
				case "malformed evidence":
					require.NoError(t, store.Put(rootData.Name(), []byte{0xff}))
				case "name mismatch":
					require.NoError(t, store.Put(rootData.Name(), wire.Join()))
				}
				valid, err := validateChainWire(t, trust, store, wire)
				expected := mode == "same material" || mode == "revoked pinned version" || mode == "revoked presented version" && !configured
				require.Equal(t, expected, valid)
				if expected {
					require.NoError(t, err)
				} else {
					require.Error(t, err)
					if mode == "storage failure" {
						require.ErrorContains(t, err, "injected pinned-anchor read failure")
					}
				}
			})
		}
	}
}

func validateAnchorBinding(t *testing.T, trust *sec.TrustConfig, store ndn.Store, wire enc.Wire, missingCoverage, missingRaw bool) (bool, error, int) {
	t.Helper()
	data, covered, err := spec.Spec{}.ReadData(enc.NewWireView(wire))
	require.NoError(t, err)
	type result struct {
		valid bool
		err   error
	}
	results := make(chan result, 1)
	listFetches := 0
	trust.Validate(sec.TrustConfigValidateArgs{
		Data: data, DataSigCov: covered,
		Fetch: func(name enc.Name, config *ndn.InterestConfig, callback ndn.ExpressCallbackFunc) {
			wire, err := store.Get(name, config.CanBePrefix)
			if err != nil || len(wire) == 0 {
				if err == nil {
					err = fmt.Errorf("missing anchor evidence: %s", name)
				}
				callback(ndn.ExpressCallbackArgs{Result: ndn.InterestResultError, Error: err})
				return
			}
			data, covered, err := spec.Spec{}.ReadData(enc.NewBufferView(wire))
			raw := enc.Wire{wire}
			if name.At(-1).IsKeyword("auth") {
				listFetches++
				if missingCoverage {
					covered = nil
				}
				if missingRaw {
					raw = nil
				}
			}
			callback(ndn.ExpressCallbackArgs{Result: ndn.InterestResultData, Data: data,
				SigCovered: covered, RawData: raw, IsLocal: true, Error: err})
		}, Callback: func(valid bool, err error) { results <- result{valid, err} },
	})
	select {
	case result := <-results:
		return result.valid, result.err, listFetches
	case <-time.After(time.Second):
		t.Fatal("anchor validation did not invoke its callback")
		return false, nil, listFetches
	}
}

func TestTrustConfigBindsCachedCertListMaterial(t *testing.T) {
	for _, mode := range []string{"same material", "different material", "missing fetched coverage", "missing raw evidence", "dependency storage failure"} {
		t.Run(mode, func(t *testing.T) {
			root, err := signer.KeygenEd25519(revocationStoreName(t, "/list-binding/root/KEY/key"))
			require.NoError(t, err)
			rootWire := chainCert(t, root, root)
			anchor, err := signer.KeygenEd25519(revocationStoreName(t, "/list-binding/workspace/KEY/key"))
			require.NoError(t, err)
			anchorWire, err := sec.SelfSign(sec.SignCertArgs{Signer: anchor,
				NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)})
			require.NoError(t, err)
			preWire := chainCert(t, anchor, root)
			preData := chainData(t, preWire)
			store := &failingAnchorStore{Store: storage.NewMemoryStore(), target: preData.Name()}
			kc := keychain.NewKeyChainMem(store)
			for _, wire := range []enc.Wire{rootWire, preWire, anchorWire} {
				require.NoError(t, kc.InsertCert(wire.Join()))
			}
			trust, err := sec.NewTrustConfig(kc, &trust_schema.NullSchema{}, []enc.Name{chainData(t, rootWire).Name()})
			require.NoError(t, err)
			trust.SetRevocationStore(sec.NewMemoryRevocationStore())
			content, err := sec.EncodeCertList([]enc.Name{preData.Name()})
			require.NoError(t, err)
			prefix, err := sec.CertListPrefix(anchor.KeyName())
			require.NoError(t, err)
			list, err := spec.Spec{}.MakeData(prefix.Append(enc.NewVersionComponent(1)), &ndn.DataConfig{}, content, anchor)
			require.NoError(t, err)
			require.NoError(t, store.Put(prefix.Append(enc.NewVersionComponent(1)), list.Wire.Join()))
			if mode != "missing fetched coverage" {
				valid, err, fetched := validateAnchorBinding(t, trust, store, anchorWire, false, mode == "missing raw evidence")
				require.NoError(t, err)
				require.True(t, valid)
				require.Equal(t, 1, fetched)
			}
			candidate := anchor
			if mode == "different material" {
				candidate, err = signer.KeygenEd25519(anchor.KeyName())
				require.NoError(t, err)
			}
			if mode == "dependency storage failure" {
				store.err = errors.New("injected CertList dependency read failure")
			}
			renewed, err := sec.SelfSign(sec.SignCertArgs{Signer: candidate, IssuerId: enc.NewGenericComponent("renewed"),
				NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)})
			require.NoError(t, err)
			valid, err, fetched := validateAnchorBinding(t, trust, store, renewed, mode == "missing fetched coverage", false)
			if mode == "same material" || mode == "missing raw evidence" {
				require.True(t, valid)
				require.NoError(t, err)
				if mode == "same material" {
					require.Zero(t, fetched, "the original signed CertList is retained in cache")
				} else {
					require.Equal(t, 1, fetched, "parsed Data without its signed wire cannot authorize a cache shortcut")
				}
			} else {
				require.False(t, valid)
				require.Error(t, err)
				if mode == "missing fetched coverage" {
					require.ErrorContains(t, err, "signature-covered wire is missing")
				} else if mode == "dependency storage failure" {
					require.ErrorContains(t, err, "injected CertList dependency read failure")
				}
			}
		})
	}
}
