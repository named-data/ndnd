package security

import (
	"fmt"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
)

type revocationKeyChain struct {
	ndn.KeyChain
	store ndn.Store
}

func (kc *revocationKeyChain) Store() ndn.Store { return kc.store }

// Schema signer selection must not retrieve a revoked certificate from storage.
// Other store operations remain unchanged; retained certificate evidence is not deleted.
type revocationSigningStore struct {
	ndn.Store
	revocations RevocationStore
}

func (s *revocationSigningStore) Get(name enc.Name, prefix bool) ([]byte, error) {
	wire, err := s.Store.Get(name, prefix)
	if err != nil || len(wire) == 0 {
		return nil, err
	}
	cert, _, err := spec.Spec{}.ReadData(enc.NewBufferView(wire))
	if err != nil {
		return nil, err
	}
	record, err := s.revocations.Check(cert)
	if err != nil {
		return nil, err
	}
	if record != nil {
		return nil, fmt.Errorf("certificate is revoked: %s", cert.Name())
	}
	return wire, nil
}
