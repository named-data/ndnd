package security_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	sec "github.com/named-data/ndnd/std/security"
	"github.com/named-data/ndnd/std/security/signer"
	"github.com/named-data/ndnd/std/types/optional"
	"github.com/stretchr/testify/require"
)

func revocationStoreName(t *testing.T, value string) enc.Name {
	t.Helper()
	name, err := enc.NameFromStr(value)
	require.NoError(t, err)
	return name
}

func revocationStoreFixture(t *testing.T, version uint64) (ndn.Data, ndn.Signer) {
	t.Helper()
	key, err := signer.KeygenEd25519(revocationStoreName(t, "/test/alice/KEY/key"))
	require.NoError(t, err)
	secret, err := signer.MarshalSecret(key)
	require.NoError(t, err)
	secretData, _, err := spec.Spec{}.ReadData(enc.NewWireView(secret))
	require.NoError(t, err)
	wire, err := sec.SignCert(sec.SignCertArgs{
		Data: secretData, Signer: key, IssuerId: enc.NewGenericComponent("self"),
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	})
	require.NoError(t, err)
	cert, _, err := spec.Spec{}.ReadData(enc.NewWireView(wire))
	require.NoError(t, err)
	encoded, err := spec.Spec{}.MakeData(cert.Name().Prefix(-1).Append(enc.NewVersionComponent(version)), &ndn.DataConfig{
		ContentType:  optional.Some(ndn.ContentTypeKey),
		SigNotBefore: optional.Some(time.Now().Add(-time.Hour)), SigNotAfter: optional.Some(time.Now().Add(time.Hour)),
		SigTime: optional.Some(time.Duration(time.Now().UnixMilli()) * time.Millisecond),
	}, cert.Content(), signer.AsContextSigner(key))
	require.NoError(t, err)
	cert, _, err = spec.Spec{}.ReadData(enc.NewWireView(encoded.Wire))
	require.NoError(t, err)
	return cert, key
}

func testRevocationStore(t *testing.T, store sec.RevocationStore) {
	t.Helper()
	cert, key := revocationStoreFixture(t, 1)
	wire, err := sec.RevokeCert(sec.RevokeCertArgs{Cert: cert, Signer: key})
	require.NoError(t, err)
	data, _, err := sec.ParseRevocation(wire)
	require.NoError(t, err)
	// No certificate or private key has been inserted into this store.
	inserted, err := store.Insert(wire)
	require.NoError(t, err)
	require.True(t, inserted)
	inserted, err = store.Insert(wire)
	require.NoError(t, err)
	require.False(t, inserted)
	stored, err := store.Get(data.Name())
	require.NoError(t, err)
	require.Equal(t, wire.Join(), stored.Join())
	records, err := store.List(revocationStoreName(t, "/test/alice"))
	require.NoError(t, err)
	require.Len(t, records, 1)
	records, err = store.List(revocationStoreName(t, "/test/al"))
	require.NoError(t, err)
	require.Empty(t, records)
	record, err := store.Check(cert)
	require.NoError(t, err)
	require.NotNil(t, record)

	conflict, err := sec.RevokeCert(sec.RevokeCertArgs{
		Cert: cert, Signer: key, Timestamp: optional.Some(time.Now().Add(time.Minute)),
	})
	require.NoError(t, err)
	inserted, err = store.Insert(conflict)
	require.ErrorIs(t, err, sec.ErrRevocationConflict)
	require.False(t, inserted)
	stored, err = store.Get(data.Name())
	require.NoError(t, err)
	require.Equal(t, wire.Join(), stored.Join())

	otherCert, _ := revocationStoreFixture(t, 1)
	_, err = store.Check(otherCert)
	require.ErrorContains(t, err, "public-key hash")
	_, err = store.Check(nil)
	require.Error(t, err)
	_, err = store.Insert(nil)
	require.Error(t, err)
	_, err = store.Insert(enc.Wire{append(append([]byte{}, wire.Join()...), wire.Join()...)})
	require.Error(t, err)
}

func TestMemoryRevocationStore(t *testing.T) {
	testRevocationStore(t, sec.NewMemoryRevocationStore())
}

func TestRevocationStoreRejectsMalformedNames(t *testing.T) {
	for _, value := range []string{
		"/test/alice/REVOKE/key/issuer/54=/issuer",
		"/test/alice/REVOKE/key/issuer/54=%00%00%00/issuer",
		"/test/alice/REVOKE//issuer/v=1/issuer",
		"/test/alice/REVOKE/key//v=1/",
		"/test/alice/REVOKE/key/32=issuer/v=1/32=issuer",
	} {
		t.Run(value, func(t *testing.T) {
			_, err := sec.CertNameFromRevocationRecordName(revocationStoreName(t, value))
			require.Error(t, err)
		})
	}
}

func TestRevocationStoreExactVersion(t *testing.T) {
	cert, key := revocationStoreFixture(t, 1)
	newCertWire, err := spec.Spec{}.MakeData(
		cert.Name().Prefix(-1).Append(enc.NewVersionComponent(2)),
		&ndn.DataConfig{ContentType: optional.Some(ndn.ContentTypeKey)}, cert.Content(), key)
	require.NoError(t, err)
	newCert, _, err := spec.Spec{}.ReadData(enc.NewWireView(newCertWire.Wire))
	require.NoError(t, err)
	store := sec.NewMemoryRevocationStore()
	wire, err := sec.RevokeCert(sec.RevokeCertArgs{Cert: cert, Signer: key})
	require.NoError(t, err)
	_, err = store.Insert(wire)
	require.NoError(t, err)
	revoked, err := store.Check(newCert)
	require.NoError(t, err)
	require.Nil(t, revoked)
}

func TestRevocationStoreNotBefore(t *testing.T) {
	cert, key := revocationStoreFixture(t, 1)
	for _, test := range []struct {
		name        string
		cutoff      time.Time
		wantRevoked bool
	}{
		{"before", time.Now().Add(-time.Hour), true},
		{"equal", *cert.Signature().SigTime(), true},
		{"after", time.Now().Add(time.Hour), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := sec.NewMemoryRevocationStore()
			wire, err := sec.RevokeCert(sec.RevokeCertArgs{Cert: cert, Signer: key, NotBefore: optional.Some(test.cutoff)})
			require.NoError(t, err)
			_, err = store.Insert(wire)
			require.NoError(t, err)
			record, err := store.Check(cert)
			require.NoError(t, err)
			require.Equal(t, test.wantRevoked, record != nil)
			rows, err := store.List(nil)
			require.NoError(t, err)
			require.Len(t, rows, 1)
		})
	}
}

func TestRevocationStoreMissingSignatureTime(t *testing.T) {
	cert, key := revocationStoreFixture(t, 1)
	wire, err := sec.RevokeCert(sec.RevokeCertArgs{Cert: cert, Signer: key, NotBefore: optional.Some(time.Now().Add(time.Hour))})
	require.NoError(t, err)
	store := sec.NewMemoryRevocationStore()
	_, err = store.Insert(wire)
	require.NoError(t, err)
	// Check evaluates metadata; cryptographic certificate validation is separate.
	cert.(*spec.Data).SignatureInfo.SignatureTime.Unset()
	record, err := store.Check(cert)
	require.NoError(t, err)
	require.NotNil(t, record)
}

func TestRevokeCertRejectsInvalidArguments(t *testing.T) {
	cert, key := revocationStoreFixture(t, 1)
	for _, args := range []sec.RevokeCertArgs{
		{Cert: cert},
		{Cert: cert, Signer: key, Timestamp: optional.Some(time.UnixMilli(-1))},
		{Cert: cert, Signer: key, Timestamp: optional.Some(time.Date(3000, 1, 1, 0, 0, 0, 0, time.UTC))},
		{Cert: cert, Signer: key, NotBefore: optional.Some(time.UnixMilli(-1))},
		{Cert: cert, Signer: key, Reason: 256},
		{Cert: cert, Signer: key, Freshness: optional.Some(-time.Millisecond)},
		{Cert: cert, Signer: key, Freshness: optional.Some(-time.Nanosecond)},
	} {
		_, err := sec.RevokeCert(args)
		require.Error(t, err)
	}
}

func TestRevokeCertBuilderRoundTrip(t *testing.T) {
	cert, key := revocationStoreFixture(t, 1)
	timestamp := time.Now().Truncate(time.Millisecond)
	for reason := range 256 {
		t.Run(fmt.Sprint(reason), func(t *testing.T) {
			args := sec.RevokeCertArgs{Cert: cert, Signer: key, Reason: sec.RevocationReason(reason), Timestamp: optional.Some(timestamp)}
			if reason%2 == 0 {
				args.NotBefore = optional.Some(time.UnixMilli(0))
			}
			switch reason % 3 {
			case 0:
				args.Freshness = optional.Some(time.Duration(0))
			case 1:
				args.Freshness = optional.Some(17 * time.Millisecond)
			}
			wire, err := sec.RevokeCert(args)
			require.NoError(t, err)
			data, record, err := sec.ParseRevocation(wire)
			require.NoError(t, err)
			require.Equal(t, uint64(reason), record.Reason)
			require.Equal(t, uint64(timestamp.UnixMilli()), record.Timestamp)
			require.Equal(t, args.NotBefore.IsSet(), record.NotBefore.IsSet())
			if args.NotBefore.IsSet() {
				require.Equal(t, uint64(0), record.NotBefore.Unwrap())
			}
			if args.Freshness.IsSet() {
				require.Equal(t, args.Freshness.Unwrap(), data.Freshness().Unwrap())
			}
			hash := sha256.Sum256(cert.Content().Join())
			require.Equal(t, hash[:], record.PublicKeyHash)
			target, err := sec.CertNameFromRevocationRecordName(data.Name())
			require.NoError(t, err)
			require.True(t, cert.Name().Equal(target))
			_, covered, err := spec.Spec{}.ReadData(enc.NewWireView(wire))
			require.NoError(t, err)
			valid, err := signer.ValidateData(data, covered, cert)
			require.NoError(t, err)
			require.True(t, valid)
			store := sec.NewMemoryRevocationStore()
			inserted, err := store.Insert(wire)
			require.NoError(t, err)
			require.True(t, inserted)
			stored, err := store.Get(data.Name())
			require.NoError(t, err)
			require.Equal(t, wire.Join(), stored.Join())
		})
	}
}

func insertDigest(name enc.Name, at int, digest enc.Component) enc.Name {
	out := make(enc.Name, len(name)+1)
	copy(out, name[:at])
	out[at] = digest
	copy(out[at+1:], name[at:])
	return out
}

func TestRevocationRejectsImplicitDigestDataNames(t *testing.T) {
	cert, key := revocationStoreFixture(t, 1)
	wire := makeRevocationRecordWire(t, cert, key)
	data, _, err := sec.ParseRevocation(wire)
	require.NoError(t, err)
	hash := sha256.Sum256(wire.Join())
	digest := enc.Component{Typ: enc.TypeImplicitSha256DigestComponent, Val: hash[:]}
	store := sec.NewMemoryRevocationStore()
	for at := 0; at <= len(data.Name()); at++ {
		t.Run(fmt.Sprintf("record/%d", at), func(t *testing.T) {
			badName := insertDigest(data.Name(), at, digest)
			packet, err := spec.Spec{}.MakeData(badName, &ndn.DataConfig{ContentType: optional.Some(ndn.ContentTypeKey)}, data.Content(), key)
			require.NoError(t, err)
			_, _, err = sec.ParseRevocation(packet.Wire)
			require.ErrorContains(t, err, "implicit digest")
			inserted, err := store.Insert(packet.Wire)
			require.Error(t, err)
			require.False(t, inserted)
			if at != len(data.Name()) {
				_, err = sec.CertNameFromRevocationRecordName(badName)
				require.Error(t, err)
			}
		})
	}
	for at := 0; at <= len(cert.Name()); at++ {
		t.Run(fmt.Sprintf("certificate/%d", at), func(t *testing.T) {
			packet, err := spec.Spec{}.MakeData(insertDigest(cert.Name(), at, digest),
				&ndn.DataConfig{ContentType: optional.Some(ndn.ContentTypeKey)}, cert.Content(), key)
			require.NoError(t, err)
			malformed, _, err := spec.Spec{}.ReadData(enc.NewWireView(packet.Wire))
			require.NoError(t, err)
			_, err = sec.RevokeCert(sec.RevokeCertArgs{Cert: malformed, Signer: key})
			require.Error(t, err)
			_, err = store.Check(malformed)
			require.Error(t, err)
		})
	}
	rows, err := store.List(nil)
	require.NoError(t, err)
	require.Empty(t, rows)
	target, err := sec.CertNameFromRevocationRecordName(data.Name().Append(digest))
	require.NoError(t, err)
	require.True(t, cert.Name().Equal(target))
	_, err = sec.CertNameFromRevocationRecordName(data.Name().Append(digest, digest))
	require.Error(t, err)
	_, err = sec.CertNameFromRevocationRecordName(data.Name().Append(enc.Component{Typ: enc.TypeImplicitSha256DigestComponent, Val: hash[:31]}))
	require.Error(t, err)
}

func TestRevocationStoreConcurrentReplay(t *testing.T) {
	testConcurrentRevocationStore(t, sec.NewMemoryRevocationStore())
}

func testConcurrentRevocationStore(t *testing.T, stores ...sec.RevocationStore) {
	t.Helper()
	cert, key := revocationStoreFixture(t, 10)
	wire, err := sec.RevokeCert(sec.RevokeCertArgs{Cert: cert, Signer: key})
	require.NoError(t, err)
	var inserted atomic.Int32
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func(store sec.RevocationStore) {
			defer wg.Done()
			added, err := store.Insert(wire)
			if err != nil {
				t.Error(err)
				return
			}
			if added {
				inserted.Add(1)
			}
			record, err := store.Check(cert)
			if err != nil || record == nil {
				t.Errorf("concurrent Check: %v, %v", record, err)
			}
			rows, err := store.List(nil)
			if err != nil || len(rows) != 1 || !bytes.Equal(rows[0].Join(), wire.Join()) {
				t.Errorf("concurrent List: %v", err)
			}
		}(stores[i%len(stores)])
	}
	wg.Wait()
	require.Equal(t, int32(1), inserted.Load())
}
