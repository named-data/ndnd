package revocationtlv_test

import (
	"bytes"
	"fmt"
	"math"
	"testing"

	enc "github.com/named-data/ndnd/std/encoding"
	revocationtlv "github.com/named-data/ndnd/std/security/revocation_tlv"
	"github.com/named-data/ndnd/std/types/optional"
	"github.com/stretchr/testify/require"
)

func TestParseRecord(t *testing.T) {
	for _, nb := range []optional.Optional[uint64]{optional.None[uint64](), optional.Some(uint64(456))} {
		record := &revocationtlv.RevocationRecord{Timestamp: 123, Reason: 9, PublicKeyHash: bytes.Repeat([]byte{1}, 32), NotBefore: nb}
		parsed, err := revocationtlv.ParseRecord(enc.NewWireView(record.Encode()))
		require.NoError(t, err)
		require.Equal(t, record, parsed)
	}
}

func TestParseRecordRejectsOutOfRangeValues(t *testing.T) {
	for _, record := range []*revocationtlv.RevocationRecord{
		{Timestamp: 1, Reason: 256, PublicKeyHash: make([]byte, 32)},
		{Timestamp: math.MaxUint64, Reason: 9, PublicKeyHash: make([]byte, 32)},
		{Timestamp: 1, Reason: 9, PublicKeyHash: make([]byte, 31)},
		{Timestamp: 1, Reason: 9, PublicKeyHash: make([]byte, 33)},
		{Timestamp: 1, Reason: 9, PublicKeyHash: make([]byte, 32), NotBefore: optional.Some(uint64(math.MaxUint64))},
	} {
		_, err := revocationtlv.ParseRecord(enc.NewWireView(record.Encode()))
		require.Error(t, err)
	}
}

func TestParseRecordMalformed(t *testing.T) {
	valid := (&revocationtlv.RevocationRecord{Timestamp: 1, Reason: 9, PublicKeyHash: make([]byte, 32)}).Bytes()
	for _, test := range []struct {
		name string
		wire []byte
	}{
		{"missing timestamp", valid[3:]},
		{"missing reason", append(append([]byte{}, valid[:3]...), valid[6:]...)},
		{"missing hash", valid[:6]},
		{"duplicate timestamp", append(append([]byte{}, valid...), valid[:3]...)},
		{"duplicate reason", append(append([]byte{}, valid...), valid[3:6]...)},
		{"duplicate hash", append(append([]byte{}, valid...), valid[6:]...)},
		{"duplicate NotBefore", append(append([]byte{}, valid...), 0xCD, 1, 0, 0xCD, 1, 0)},
		{"invalid NNI", append([]byte{0xC9, 0}, valid[3:]...)},
		{"oversize NNI", append(append([]byte{0xC9, 9}, make([]byte, 9)...), valid[3:]...)},
		{"unknown critical", append(append([]byte{}, valid...), 0xCF, 0)},
		{"truncated", valid[:len(valid)-1]},
		{"malformed length", []byte{0xC9, 0xFD}},
		{"out-of-order hash", append([]byte{0xC9, 1, 1, 0xCB, 1, 9, 0xCD, 1, 0, 0xCA, 32}, bytes.Repeat([]byte{0xCE, 0}, 16)...)},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := revocationtlv.ParseRecord(enc.NewBufferView(test.wire))
			require.Error(t, err)
		})
	}
}

func TestParseRecordSkipsNonCriticalExtensions(t *testing.T) {
	record := &revocationtlv.RevocationRecord{
		Timestamp: 123, Reason: 9, PublicKeyHash: bytes.Repeat([]byte{1}, 32), NotBefore: optional.Some(uint64(456)),
	}
	wire := record.Bytes()
	for _, position := range []int{0, 3, 6, 40, len(wire)} {
		t.Run(fmt.Sprint(position), func(t *testing.T) {
			withExtension := append(append(append([]byte{}, wire[:position]...), 0xCE, 0), wire[position:]...)
			parsed, err := revocationtlv.ParseRecord(enc.NewBufferView(withExtension))
			require.NoError(t, err)
			require.Equal(t, record, parsed)
		})
	}
}
