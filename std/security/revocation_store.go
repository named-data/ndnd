package security

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	revocationtlv "github.com/named-data/ndnd/std/security/revocation_tlv"
)

var ErrRevocationConflict = errors.New("conflicting revocation record already stored")

// RevocationStore retains authenticated records independently of certificates.
// Insert validates syntax, not signatures or publisher authority. The caller
// must authenticate and authorize a record before insertion.
type RevocationStore interface {
	Insert(enc.Wire) (bool, error)
	Get(enc.Name) (enc.Wire, error)
	List(enc.Name) ([]enc.Wire, error)
	// Check returns an effective revocation for the exact certificate, or nil.
	// Storage errors and name/hash mismatches are errors, not an absent record.
	Check(ndn.Data) (*revocationtlv.RevocationRecord, error)
}

type revocationBackend interface {
	insert([]byte, []byte) (bool, error)
	get([]byte) ([]byte, error)
	list([]byte) ([][]byte, error)
}

type revocationStore struct {
	backend revocationBackend
}

// ParseRevocation parses a signed Data envelope and its revocation content.
// It does not authenticate the signature.
func ParseRevocation(wire enc.Wire) (ndn.Data, *revocationtlv.RevocationRecord, error) {
	reader := enc.NewWireView(wire)
	if _, err := reader.ReadTLNum(); err != nil {
		return nil, nil, err
	}
	length, err := reader.ReadTLNum()
	if err != nil || uint64(length) != uint64(reader.Length()-reader.Pos()) {
		return nil, nil, fmt.Errorf("expected exactly one revocation Data envelope")
	}
	data, _, err := spec.Spec{}.ReadData(enc.NewWireView(wire))
	if err != nil {
		return nil, nil, fmt.Errorf("parse revocation Data: %w", err)
	}
	if data.Signature() == nil || data.Signature().SigType() == ndn.SignatureNone || len(data.Signature().SigValue()) == 0 {
		return nil, nil, fmt.Errorf("revocation Data is not signed")
	}
	if ct, ok := data.ContentType().Get(); !ok || ct != ndn.ContentTypeKey {
		return nil, nil, fmt.Errorf("invalid revocation Data content type")
	}
	if containsImplicitDigest(data.Name()) {
		return nil, nil, fmt.Errorf("revocation Data name must not contain an implicit digest")
	}
	if _, err := CertNameFromRevocationRecordName(data.Name()); err != nil {
		return nil, nil, err
	}
	record, err := revocationtlv.ParseRecord(enc.NewWireView(data.Content()))
	if err != nil {
		return nil, nil, fmt.Errorf("parse revocation content: %w", err)
	}
	return data, record, nil
}

func (s *revocationStore) Insert(wire enc.Wire) (bool, error) {
	data, _, err := ParseRevocation(wire)
	if err != nil {
		return false, err
	}
	return s.backend.insert(data.Name().BytesInner(), wire.Join())
}

func (s *revocationStore) Get(name enc.Name) (enc.Wire, error) {
	wire, err := s.backend.get(name.BytesInner())
	if err != nil || wire == nil {
		return nil, err
	}
	if len(wire) == 0 {
		return nil, fmt.Errorf("stored revocation wire is empty: %s", name)
	}
	data, _, err := ParseRevocation(enc.Wire{wire})
	if err != nil {
		return nil, err
	}
	if !data.Name().Equal(name) {
		return nil, fmt.Errorf("stored revocation name does not match %s", name)
	}
	return enc.Wire{wire}, nil
}

func (s *revocationStore) List(prefix enc.Name) ([]enc.Wire, error) {
	rows, err := s.backend.list(prefix.BytesInner())
	if err != nil {
		return nil, err
	}
	out := make([]enc.Wire, 0, len(rows))
	for _, row := range rows {
		data, _, err := ParseRevocation(enc.Wire{row})
		if err != nil {
			return nil, err
		}
		if !prefix.IsPrefix(data.Name()) {
			return nil, fmt.Errorf("stored revocation is outside requested prefix %s", prefix)
		}
		exact, err := s.Get(data.Name())
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(exact.Join(), row) {
			return nil, fmt.Errorf("stored revocation has a malformed key or conflicting wire: %s", data.Name())
		}
		out = append(out, enc.Wire{row})
	}
	return out, nil
}

func (s *revocationStore) Check(cert ndn.Data) (*revocationtlv.RevocationRecord, error) {
	if cert == nil {
		return nil, fmt.Errorf("certificate is nil")
	}
	if ct, ok := cert.ContentType().Get(); !ok || ct != ndn.ContentTypeKey {
		return nil, fmt.Errorf("invalid certificate content type")
	}
	name, ok := revocationRecordName(cert)
	if !ok {
		return nil, fmt.Errorf("invalid revocation target certificate")
	}
	wire, err := s.Get(name)
	if err != nil || len(wire) == 0 {
		return nil, err
	}
	_, record, err := ParseRevocation(wire)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(cert.Content().Join())
	if !bytes.Equal(hash[:], record.PublicKeyHash) {
		return nil, fmt.Errorf("revocation public-key hash does not match certificate %s", cert.Name())
	}
	if nb, ok := record.NotBefore.Get(); ok && cert.Signature() != nil {
		if signed := cert.Signature().SigTime(); signed != nil && signed.UnixMilli() < int64(nb) {
			return nil, nil
		}
	}
	return record, nil
}

type memoryRevocationBackend struct {
	mutex   sync.RWMutex
	records map[string][]byte
}

// NewMemoryRevocationStore creates a thread-safe, non-persistent store.
func NewMemoryRevocationStore() RevocationStore {
	return &revocationStore{backend: &memoryRevocationBackend{records: make(map[string][]byte)}}
}

func (s *memoryRevocationBackend) insert(name, wire []byte) (bool, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if current, ok := s.records[string(name)]; ok {
		if !bytes.Equal(current, wire) {
			return false, ErrRevocationConflict
		}
		return false, nil
	}
	s.records[string(name)] = bytes.Clone(wire)
	return true, nil
}

func (s *memoryRevocationBackend) get(name []byte) ([]byte, error) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()
	return bytes.Clone(s.records[string(name)]), nil
}

func (s *memoryRevocationBackend) list(prefix []byte) ([][]byte, error) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()
	out := make([][]byte, 0)
	for key, wire := range s.records {
		if bytes.HasPrefix([]byte(key), prefix) {
			out = append(out, bytes.Clone(wire))
		}
	}
	return out, nil
}
