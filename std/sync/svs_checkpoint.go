package sync

import (
	"cmp"
	"fmt"
	"slices"

	enc "github.com/named-data/ndnd/std/encoding"
	svsv3 "github.com/named-data/ndnd/std/ndn/svs/v3"
	"github.com/named-data/ndnd/std/ndn/svs_ps"
)

// Checkpoint records application progress independently of a running SvsALO.
type Checkpoint struct {
	name  enc.Name
	boot  uint64
	state SvMap[checkpointEntry]
	save  func(enc.Wire) error
}

type checkpointEntry struct {
	latest   uint64
	consumed *svs_ps.Progress
}

// NewCheckpoint takes the same initial bytes as SvsAloOpts.InitialState.
// The save callback runs synchronously and must not reenter Mark.
func NewCheckpoint(initial enc.Wire, save func(enc.Wire) error) (*Checkpoint, error) {
	if save == nil {
		return nil, fmt.Errorf("missing checkpoint save callback")
	}
	c, err := loadCheckpoint(initial)
	if err != nil {
		return nil, err
	}
	c.save = save
	return c, nil
}

func loadCheckpoint(initial enc.Wire) (*Checkpoint, error) {
	c := &Checkpoint{state: NewSvMap[checkpointEntry](0)}
	if initial.Length() > 0 {
		state, err := parseState(initial)
		if err != nil {
			return nil, err
		}
		c.name, c.boot = state.Name, state.BootstrapTime
		c.mergeVector(state.StateVector)
		for _, p := range state.Received {
			key := p.Name.TlvStr()
			entry := c.state.Get(key, p.BootstrapTime)
			if entry.consumed != nil {
				return nil, fmt.Errorf("duplicate received progress entry")
			}
			entry.consumed = p
			c.state.Set(key, p.BootstrapTime, entry)
		}
	}
	return c, nil
}

func parseState(wire enc.Wire) (*svs_ps.InstanceState, error) {
	state, err := svs_ps.ParseInstanceState(enc.NewWireView(wire), true)
	if err != nil {
		return nil, err
	}
	if state.StateVector == nil || len(state.Name) == 0 {
		return nil, fmt.Errorf("invalid SVS instance state")
	}
	return state, nil
}

func (r *Checkpoint) advance(key string, boot, seq uint64) checkpointEntry {
	entry := r.state.Get(key, boot)
	if seq > entry.latest {
		entry.latest = seq
		r.state.Set(key, boot, entry)
	}
	return entry
}

func (r *Checkpoint) mergeVector(vector *svsv3.StateVector) {
	for _, node := range vector.Entries {
		key := node.Name.TlvStr()
		for _, entry := range node.SeqNoEntries {
			r.advance(key, entry.BootstrapTime, entry.SeqNo)
		}
	}
}

func (r *Checkpoint) encode() enc.Wire {
	var received []*svs_ps.Progress
	vector := r.state.Encode(func(entry checkpointEntry) uint64 {
		if entry.consumed != nil {
			received = append(received, entry.consumed)
		}
		return entry.latest
	})
	return (&svs_ps.InstanceState{
		Name: r.name, BootstrapTime: r.boot,
		StateVector: vector,
		Received:    received,
	}).Encode()
}

// Mark saves progress after the application has handled pub, including all
// required entries of a snapshot. A failed save can be retried with the same
// publication. A later successful save also includes earlier marks.
//
// Callers must serialize Mark calls on the same checkpoint. Wait for each
// call to return, including its save callback, before starting the next.
func (r *Checkpoint) Mark(pub SvsPub) error {
	state, err := parseState(pub.State)
	if err != nil {
		return err
	}
	coverage := pub.Coverage
	if !pub.IsSnapshot {
		coverage = []SvsPubRange{{
			Publisher: pub.Publisher, BootTime: pub.BootTime,
			First: pub.SeqNum, Last: pub.SeqNum,
		}}
	}
	for _, span := range coverage {
		if len(span.Publisher) == 0 || span.First == 0 || span.First > span.Last {
			return fmt.Errorf("invalid publication coverage")
		}
	}

	// A deferred publication may carry an older vector. Never regress a high
	// or infer consumption from discovery.
	if len(r.name) == 0 {
		r.name, r.boot = state.Name, state.BootstrapTime
	} else if !r.name.Equal(state.Name) || r.boot != state.BootstrapTime {
		return fmt.Errorf("checkpoint identity or boot mismatch")
	}
	r.mergeVector(state.StateVector)
	for _, span := range coverage {
		if span.Publisher.Equal(r.name) && span.BootTime == r.boot {
			continue
		}
		key := span.Publisher.TlvStr()
		entry := r.advance(key, span.BootTime, span.Last)
		if entry.consumed == nil {
			entry.consumed = &svs_ps.Progress{
				Name: span.Publisher.Clone(), BootstrapTime: span.BootTime,
			}
			r.state.Set(key, span.BootTime, entry)
		}
		p := entry.consumed
		if span.Last <= p.SeqNo {
			continue
		}
		ranges := append(p.Ranges, &svs_ps.SeqNoRange{
			First: max(span.First, p.SeqNo+1), Last: span.Last,
		})
		slices.SortFunc(ranges, func(a, b *svs_ps.SeqNoRange) int {
			return cmp.Compare(a.First, b.First)
		})
		merged := ranges[:0]
		for _, entry := range ranges {
			if len(merged) > 0 {
				prev := merged[len(merged)-1]
				if prev.Last == ^uint64(0) || entry.First <= prev.Last+1 {
					prev.Last = max(prev.Last, entry.Last)
					continue
				}
			}
			merged = append(merged, entry)
		}
		for len(merged) > 0 && p.SeqNo != ^uint64(0) && merged[0].First == p.SeqNo+1 {
			p.SeqNo = merged[0].Last
			merged = merged[1:]
		}
		p.Ranges = merged
	}
	return r.save(r.encode())
}

// RestorePublisher merges a separately saved Publish result into an application
// checkpoint. Only the local producer sequence is taken from published.
func RestorePublisher(initial, published enc.Wire) (enc.Wire, error) {
	if published.Length() == 0 {
		return initial, nil
	}
	producer, err := parseState(published)
	if err != nil {
		return nil, err
	}
	c, err := loadCheckpoint(initial)
	if err != nil {
		return nil, err
	}
	if len(c.name) == 0 {
		c.name, c.boot = producer.Name, producer.BootstrapTime
	} else if !c.name.Equal(producer.Name) || c.boot != producer.BootstrapTime {
		return nil, fmt.Errorf("publisher identity or boot mismatch")
	}
	var seq uint64
	for _, node := range producer.StateVector.Entries {
		if node.Name.Equal(producer.Name) {
			for _, entry := range node.SeqNoEntries {
				if entry.BootstrapTime == producer.BootstrapTime {
					seq = max(seq, entry.SeqNo)
				}
			}
		}
	}
	if seq == 0 {
		return nil, fmt.Errorf("missing producer sequence")
	}
	c.advance(c.name.TlvStr(), c.boot, seq)
	return c.encode(), nil
}
