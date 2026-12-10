package sync

import (
	"fmt"

	enc "github.com/named-data/ndnd/std/encoding"
	spec_svsps "github.com/named-data/ndnd/std/ndn/svs_ps"
)

// instanceState returns the current state of the instance.
func (s *SvsALO) instanceState() enc.Wire {
	state := spec_svsps.InstanceState{Name: s.opts.Name, BootstrapTime: s.BootTime()}
	state.StateVector = s.state.encode(func(publisher enc.Name, entry SvMapVal[svsDataState]) uint64 {
		known := entry.Value.Known
		if s.opts.OnStateChange != nil &&
			!(publisher.Equal(s.opts.Name) && entry.Boot == s.BootTime()) {
			p := s.getProgress(publisher.TlvStr(), entry.Boot)
			known = p.ackedThrough
			if entry.Value.Latest > known || len(p.ackedRanges) > 0 {
				state.Resume = append(state.Resume, &spec_svsps.ReceiveProgress{
					Name:          publisher,
					BootstrapTime: entry.Boot,
					LatestSeqNo:   entry.Value.Latest,
					AckedRanges:   p.ackedRanges,
				})
			}
		}
		return known
	})
	return state.Encode()
}

// parseInstanceState parses an instance state into the current state.
// Only the constructor should call this function.
func (s *SvsALO) parseInstanceState(wire enc.Wire) error {
	initState, err := spec_svsps.ParseInstanceState(enc.NewWireView(wire), true)
	if err != nil {
		return err
	}

	if !initState.Name.Equal(s.opts.Name) {
		return fmt.Errorf("initial state name mismatch: %v != %v", initState.Name, s.opts.Name)
	}

	if s.opts.OnStateChange != nil && initState.StateVector == nil {
		return fmt.Errorf("acknowledged state is missing its state vector")
	}

	s.opts.Svs.BootTime = initState.BootstrapTime
	s.opts.Svs.InitialState = initState.StateVector

	for _, entry := range initState.StateVector.Entries {
		hash := entry.Name.TlvStr()
		for _, seqEntry := range entry.SeqNoEntries {
			s.state.Set(hash, seqEntry.BootstrapTime, svsDataState{
				Known:   seqEntry.SeqNo,
				Latest:  seqEntry.SeqNo,
				Pending: seqEntry.SeqNo,
			})
		}
	}

	if s.opts.OnStateChange == nil {
		return nil
	}
	seen := NewSvMap[bool](0)
	for _, resume := range initState.Resume {
		key := resume.Name.TlvStr()
		entry := s.state.Get(key, resume.BootstrapTime)
		if len(resume.Name) == 0 || seen.Get(key, resume.BootstrapTime) ||
			resume.LatestSeqNo < entry.Known ||
			(resume.Name.Equal(s.opts.Name) && resume.BootstrapTime == initState.BootstrapTime) {
			return fmt.Errorf("invalid acknowledged resume entry")
		}
		seen.Set(key, resume.BootstrapTime, true)
		previous := entry.Known
		for _, r := range resume.AckedRanges {
			if r.First == 0 || r.First > r.Last || r.Last > resume.LatestSeqNo ||
				previous == ^uint64(0) || r.First <= previous+1 {
				return fmt.Errorf("invalid acknowledged resume range")
			}
			previous = r.Last
		}
		p := s.getProgress(key, resume.BootstrapTime)
		p.ackedRanges = resume.AckedRanges
		entry.Latest = resume.LatestSeqNo
		s.state.Set(key, resume.BootstrapTime, entry)
	}
	return nil
}
