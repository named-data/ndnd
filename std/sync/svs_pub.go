package sync

import (
	enc "github.com/named-data/ndnd/std/encoding"
)

// SvsPub is the generic received data publication from SVS.
type SvsPub struct {
	// Publisher that produced the data.
	Publisher enc.Name
	// DataName is the name of the data.
	DataName enc.Name
	// Content of the data publication.
	Content enc.Wire
	// Boot time of the publisher.
	BootTime uint64
	// Sequence number of the publisher.
	SeqNum uint64
	// IsSnapshot is true if this is a snapshot.
	IsSnapshot bool
	// State carries the sync vector for Checkpoint.Mark. Saving it directly
	// does not record any completed publications.
	State enc.Wire

	// Coverage identifies the sequences represented by a snapshot. Applications
	// can mark them processed after all of its required content is recoverable.
	Coverage []SvsPubRange

	// subcribers is the list of subscribers.
	subcribers []func(SvsPub)
}

// Bytes gets the bytes of the data publication.
//
// This will allocate a new byte slice and copy the content.
// Using Content directly is more efficient whenever possible.
func (p *SvsPub) Bytes() []byte {
	return p.Content.Join()
}

// SvsPubRange identifies inclusive publication coverage for one publisher/boot.
type SvsPubRange struct {
	Publisher enc.Name
	BootTime  uint64
	First     uint64
	Last      uint64
}
