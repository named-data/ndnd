package sync

import (
	"fmt"

	enc "github.com/named-data/ndnd/std/encoding"
	spec_svsps "github.com/named-data/ndnd/std/ndn/svs_ps"
)

// instanceState returns the current state of the instance.
func (s *SvsALO) instanceState() enc.Wire {
	return (&spec_svsps.InstanceState{
		Name: s.opts.Name, BootstrapTime: s.BootTime(),
		StateVector: s.state.Encode(func(v svsDataState) uint64 { return v.Latest }),
	}).Encode()
}

// parseInstanceState restores discovery separately from the selected resume coverage.
// Only the constructor should call this function.
func (s *SvsALO) parseInstanceState(wire enc.Wire) error {
	state, err := parseState(wire)
	if err != nil {
		return err
	}
	if !state.Name.Equal(s.opts.Name) {
		return fmt.Errorf("initial state name mismatch: %v != %v", state.Name, s.opts.Name)
	}
	s.opts.Svs.BootTime = state.BootstrapTime
	streams := NewSvMap[bool](0)
	for _, node := range state.StateVector.Entries {
		for _, seq := range node.SeqNoEntries {
			key := node.Name.TlvStr()
			if len(node.Name) == 0 || streams.Get(key, seq.BootstrapTime) {
				return fmt.Errorf("invalid sync state entry")
			}
			streams.Set(key, seq.BootstrapTime, true)
			entry := svsDataState{Latest: seq.SeqNo}
			if node.Name.Equal(s.opts.Name) && seq.BootstrapTime == state.BootstrapTime {
				entry.Known, entry.Pending = seq.SeqNo, seq.SeqNo
			}
			s.state.Set(key, seq.BootstrapTime, entry)
		}
	}
	seen := NewSvMap[bool](0)
	for _, p := range state.Received {
		key := p.Name.TlvStr()
		entry := s.state.Get(key, p.BootstrapTime)
		if !streams.Get(key, p.BootstrapTime) || seen.Get(key, p.BootstrapTime) ||
			p.SeqNo > entry.Latest ||
			(p.Name.Equal(s.opts.Name) && p.BootstrapTime == state.BootstrapTime) {
			return fmt.Errorf("invalid received progress entry")
		}
		seen.Set(key, p.BootstrapTime, true)
		previous := p.SeqNo
		for _, r := range p.Ranges {
			if r.First == 0 || r.First > r.Last || r.Last > entry.Latest ||
				previous == ^uint64(0) || r.First <= previous+1 {
				return fmt.Errorf("invalid received progress range")
			}
			previous = r.Last
		}
		entry.Known, entry.Pending = p.SeqNo, p.SeqNo
		entry.receivedRanges = p.Ranges
		s.state.Set(key, p.BootstrapTime, entry)
	}
	// Sync always advertises the highest discovered sequences, including across gaps.
	s.opts.Svs.InitialState = state.StateVector
	return nil
}
