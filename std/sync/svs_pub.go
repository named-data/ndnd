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
	// State is the fetched resume state for legacy ordered delivery. With
	// OnStateChange enabled, persist through that callback after Ack instead.
	State enc.Wire

	// subcribers is the list of subscribers.
	subcribers []func(SvsPub)
	// onAck records durable handling when explicit acknowledgement is enabled.
	onAck func() error
}

// Bytes gets the bytes of the data publication.
//
// This will allocate a new byte slice and copy the content.
// Using Content directly is more efficient whenever possible.
func (p *SvsPub) Bytes() []byte {
	return p.Content.Join()
}

// Ack records durable handling of this publication, or the entire supplied
// snapshot. It is idempotent and has the same meaning in both delivery modes.
// With OnStateChange unset, it is a no-op for legacy ordered callers.
func (p SvsPub) Ack() error {
	if p.onAck == nil {
		return nil
	}
	return p.onAck()
}
