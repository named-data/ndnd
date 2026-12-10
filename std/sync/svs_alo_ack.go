package sync

import (
	"errors"
	"slices"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn/svs_ps"
)

// ackedEnd returns the end of the acknowledged range containing seqNo, or zero.
func (p *aloProgress) ackedEnd(seqNo uint64) uint64 {
	if seqNo <= p.ackedThrough {
		return p.ackedThrough
	}
	for _, r := range p.ackedRanges {
		if seqNo < r.First {
			break
		}
		if seqNo <= r.Last {
			return r.Last
		}
	}
	return 0
}

func (p *aloProgress) ackRange(first, last uint64) {
	if last <= p.ackedThrough {
		return
	}
	first = max(first, p.ackedThrough+1)
	ranges := append(p.ackedRanges, &svs_ps.SeqNoRange{First: first, Last: last})
	slices.SortFunc(ranges, func(a, b *svs_ps.SeqNoRange) int {
		if a.First < b.First {
			return -1
		}
		if a.First > b.First {
			return 1
		}
		return 0
	})
	merged := make([]*svs_ps.SeqNoRange, 0, len(ranges))
	for _, r := range ranges {
		if len(merged) > 0 {
			prev := merged[len(merged)-1]
			if prev.Last == ^uint64(0) || r.First <= prev.Last+1 {
				prev.Last = max(prev.Last, r.Last)
				continue
			}
		}
		merged = append(merged, &svs_ps.SeqNoRange{First: r.First, Last: r.Last})
	}
	for len(merged) > 0 && p.ackedThrough != ^uint64(0) && merged[0].First == p.ackedThrough+1 {
		p.ackedThrough = merged[0].Last
		merged = merged[1:]
	}
	p.ackedRanges = merged
	for seq, fetch := range p.fetches {
		if first <= seq && seq <= last {
			if fetch.retryTimer != nil {
				fetch.retryTimer.Stop()
				fetch.retryTimer = nil
			}
			// An issued request occupies its slot until the callback completes.
			if !fetch.inFlight {
				delete(p.fetches, seq)
			}
		}
	}
}

type aloPubRange struct {
	publisher             enc.Name
	bootTime, first, last uint64
}

func (s *SvsALO) makeAck(ranges []aloPubRange) func() error {
	for i := range ranges {
		ranges[i].publisher = ranges[i].publisher.Clone()
	}
	return func() error {
		s.mutex.Lock()
		defer s.mutex.Unlock()
		if s.delivery.stopped {
			return errors.New("sync stopped before acknowledgement")
		}
		for _, r := range ranges {
			s.getProgress(r.publisher.TlvStr(), r.bootTime).ackRange(r.first, r.last)
		}
		s.notifyStateChange()
		return nil
	}
}

func (s *SvsALO) notifyStateChange() {
	select {
	case s.stateChanges <- struct{}{}:
	default:
	}
}
