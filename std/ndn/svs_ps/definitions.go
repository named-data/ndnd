//go:generate gondn_tlv_gen
package svs_ps

import (
	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn/svs/v3"
)

// InstanceState stores sync knowledge and optional application resume coverage.
type InstanceState struct {
	//+field:name
	Name enc.Name `tlv:"0x07"`
	//+field:natural
	BootstrapTime uint64 `tlv:"0xd4"`
	//+field:struct:svs.StateVector
	StateVector *svs.StateVector `tlv:"0xc9"`
	//+field:sequence:*Progress:struct:Progress
	Received []*Progress `tlv:"0xda"`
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

// Progress records a contiguous prefix and additional coverage for one publisher/boot.
type Progress struct {
	//+field:name
	Name enc.Name `tlv:"0x07"`
	//+field:natural
	BootstrapTime uint64 `tlv:"0xd4"`
	//+field:natural
	SeqNo uint64 `tlv:"0xd6"`
	//+field:sequence:*SeqNoRange:struct:SeqNoRange
	Ranges []*SeqNoRange `tlv:"0xd8"`
}

type SeqNoRange struct {
	//+field:natural
	First uint64 `tlv:"0xd6"`
	//+field:natural
	Last uint64 `tlv:"0xd8"`
}
