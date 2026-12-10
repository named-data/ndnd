//go:generate gondn_tlv_gen
package svs_ps

import (
	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn/svs/v3"
)

type InstanceState struct {
	//+field:name
	Name enc.Name `tlv:"0x07"`
	//+field:natural
	BootstrapTime uint64 `tlv:"0xd4"`
	//+field:struct:svs.StateVector
	StateVector *svs.StateVector `tlv:"0xc9"`
	// Local acknowledged-delivery resume metadata; never advertised as SVS progress.
	//+field:sequence:*ReceiveProgress:struct:ReceiveProgress
	Resume []*ReceiveProgress `tlv:"0xd8"`
}

// +tlv-model:nocopy
type HistorySnap struct {
	//+field:sequence:*HistorySnapEntry:struct:HistorySnapEntry:nocopy
	Entries []*HistorySnapEntry `tlv:"0x82"`
}

// +tlv-model:nocopy
type HistorySnapEntry struct {
	//+field:natural
	SeqNo uint64 `tlv:"0xd6"`
	//+field:wire
	Content enc.Wire `tlv:"0x83"`
}

// +tlv-model:nocopy
type HistoryIndex struct {
	//+field:sequence:uint64:natural
	SeqNos []uint64 `tlv:"0x84"`
}

// ReceiveProgress records consumer recovery progress for one publisher/boot.
// The contiguous acknowledged cursor is stored in InstanceState.StateVector.
type ReceiveProgress struct {
	//+field:name
	Name enc.Name `tlv:"0x07"`
	//+field:natural
	BootstrapTime uint64 `tlv:"0xd4"`
	//+field:natural
	LatestSeqNo uint64 `tlv:"0xd6"`
	//+field:sequence:*SeqNoRange:struct:SeqNoRange
	AckedRanges []*SeqNoRange `tlv:"0xd8"`
}

type SeqNoRange struct {
	//+field:natural
	First uint64 `tlv:"0xd6"`
	//+field:natural
	Last uint64 `tlv:"0xd8"`
}
