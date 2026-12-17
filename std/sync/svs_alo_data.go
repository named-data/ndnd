package sync

import (
	"math/rand/v2"
	"slices"
	gosync "sync"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/ndn/svs_ps"
)

type svsDataState struct {
	// Known is the fetched sequence number.
	// Data is handed off to outgoing pipe.
	Known uint64
	// Latest is the latest sequence number.
	// (Latest-Pending) is not in the pipeline.
	Latest uint64
	// Pending is the pending sequence number.
	// Completed and retrying requests do not occupy fetch slots.
	Pending uint64
	// PendingPubs is the fetched data not yet delivered.
	PendingPubs map[uint64]SvsPub
	// SnapBlock is the snapshot block flag.
	// If non-zero, fetching is blocked.
	SnapBlock int
}

// (AI GENERATED DESCRIPTION): Builds the full name for a data object by appending the node
// identifier, boot‑timestamp, and sequence number to the group’s prefix and marking the
// resulting name as immutable.
func (s *SvsALO) objectName(node enc.Name, boot uint64, seq uint64) enc.Name {
	return s.GroupPrefix().
		Append(node...).
		Append(enc.NewTimestampComponent(boot)).
		Append(enc.NewSequenceNumComponent(seq)).
		WithVersion(enc.VersionImmutable)
}

// (AI GENERATED DESCRIPTION): Publishes a new Data object with the supplied content, updates
// the SVS state vector and snapshot strategy, and returns the produced name and the instance’s
// serialized state.
func (s *SvsALO) produceObject(content enc.Wire) (enc.Name, enc.Wire, error) {
	// This instance owns the underlying SVS instance.
	// So we can be sure that the sequence number does not
	// change while we hold the lock on this instance.
	node := s.opts.Name
	boot := s.svs.GetBootTime()
	seq := s.svs.GetSeqNo(node) + 1

	name, err := s.client.Produce(ndn.ProduceArgs{
		Name:    s.objectName(node, boot, seq),
		Content: content,
	})
	if err != nil {
		return nil, nil, err
	}

	// We don't get notified of changes to our own state.
	// So we need to update the state vector ourselves.
	s.state.Set(node.TlvStr(), boot, svsDataState{
		Known:   seq,
		Latest:  seq,
		Pending: seq,
	})

	// Notify the snapshot strategy
	s.opts.Snapshot.onPublication(s.state, name)

	// Update the state vector
	if got := s.svs.IncrSeqNo(node); got != seq {
		panic("[BUG] sequence number mismatch - who changed it?")
	}

	if s.opts.OnStateChange != nil {
		s.notifyStateChange()
	}
	return name, s.instanceState(), nil
}

type aloFetch struct {
	inFlight     bool
	fetched      bool
	failureCount uint
	retryAt      time.Time
	retryTimer   *time.Timer
}

// aloProgress tracks consumer fetching and acknowledgements for one publisher boot.
type aloProgress struct {
	fetches      map[uint64]*aloFetch
	preferRetry  bool
	ackedThrough uint64
	ackedRanges  []*svs_ps.SeqNoRange
}

// aloDelivery holds receiver progress, scheduling, and shutdown state.
type aloDelivery struct {
	bootIndex map[string]int
	progress  SvMap[*aloProgress]
	stopped   bool
	done      chan struct{}
	// sendMutex preserves batch order without holding the state mutex on outpipe.
	sendMutex gosync.Mutex
}

func (s *SvsALO) getProgress(publisherKey string, bootTime uint64) *aloProgress {
	progress := s.delivery.progress.Get(publisherKey, bootTime)
	if progress == nil {
		entry := s.state.Get(publisherKey, bootTime)
		progress = &aloProgress{
			ackedThrough: entry.Known,
			fetches:      make(map[uint64]*aloFetch),
		}
		s.delivery.progress.Set(publisherKey, bootTime, progress)
	}
	return progress
}

func (s *SvsALO) stopDelivery() {
	if s.delivery.stopped {
		return
	}
	s.delivery.stopped = true
	close(s.delivery.done)
	for _, entries := range s.delivery.progress {
		for _, entry := range entries {
			if progress := entry.Value; progress != nil {
				for _, fetch := range progress.fetches {
					if fetch.retryTimer != nil {
						fetch.retryTimer.Stop()
					}
				}
			}
		}
	}
}

// nextFetch chooses retries and new publications fairly within one boot.
func (s *SvsALO) nextFetch(
	entry svsDataState,
	progress *aloProgress,
	now time.Time,
) (uint64, *aloFetch) {
	known := entry.Known
	var retrySeq uint64
	var retryFetch *aloFetch
	for seqNo, fetch := range progress.fetches {
		if !fetch.inFlight && !fetch.fetched && seqNo > known &&
			progress.ackedEnd(seqNo) == 0 && !fetch.retryAt.After(now) {
			if retryFetch == nil || fetch.retryAt.Before(retryFetch.retryAt) ||
				(fetch.retryAt.Equal(retryFetch.retryAt) && seqNo < retrySeq) {
				retrySeq, retryFetch = seqNo, fetch
			}
		}
	}
	nextSeq := max(entry.Pending, known)
	for nextSeq < entry.Latest {
		nextSeq++
		if end := progress.ackedEnd(nextSeq); end > 0 {
			nextSeq = end
		} else {
			break
		}
	}
	canFetchNew := entry.Pending < entry.Latest && nextSeq > known &&
		nextSeq <= entry.Latest && progress.ackedEnd(nextSeq) == 0
	if retryFetch != nil && (!canFetchNew || progress.preferRetry) {
		progress.preferRetry = false
		return retrySeq, retryFetch
	}
	if canFetchNew {
		progress.preferRetry = true
		fetch := &aloFetch{}
		progress.fetches[nextSeq] = fetch
		return nextSeq, fetch
	}
	return 0, nil
}

// scheduleFetches runs with mutex held. A gap does not occupy a slot while
// waiting for retry, and old boots cannot monopolize a publisher's slots.
func (s *SvsALO) scheduleFetches(publisher enc.Name) {
	if s.delivery.stopped || !s.nodePs.HasSub(publisher) {
		return
	}
	s.opts.Snapshot.onUpdate(s.state, publisher)
	publisherKey := publisher.TlvStr()
	entries := s.state[publisherKey]
	if len(entries) == 0 {
		return
	}
	inFlightCount := uint64(0)
	for _, entry := range entries {
		progress := s.getProgress(publisherKey, entry.Boot)
		for _, fetch := range progress.fetches {
			if fetch.inFlight {
				inFlightCount++
			}
		}
	}
	for inFlightCount < s.opts.MaxPipelineSize {
		if inFlightCount >= 2 && s.client.IsCongested() {
			return
		}
		found := false
		start := s.delivery.bootIndex[publisherKey] % len(entries)
		for offset := 0; offset < len(entries); offset++ {
			index := (start + offset) % len(entries)
			bootTime := entries[index].Boot
			entry := s.state.Get(publisherKey, bootTime)
			if !s.opts.Unordered && entry.SnapBlock != 0 {
				continue
			}
			progress := s.getProgress(publisherKey, bootTime)
			seqNo, fetch := s.nextFetch(entry, progress, time.Now())
			if fetch == nil {
				continue
			}
			fetch.inFlight = true
			if fetch.retryTimer != nil {
				fetch.retryTimer.Stop()
				fetch.retryTimer = nil
			}
			entry = s.state.Get(publisherKey, bootTime)
			entry.Pending = max(entry.Pending, seqNo)
			s.state.Set(publisherKey, bootTime, entry)
			s.delivery.bootIndex[publisherKey] = (index + 1) % len(entries)
			inFlightCount++
			s.fetchPublication(publisher, bootTime, seqNo, fetch)
			found = true
			break
		}
		if !found {
			return
		}
	}
}

func (s *SvsALO) retryDelay(failureCount uint) time.Duration {
	const initialDelay = 2 * time.Second
	const maxDelay = time.Minute
	delay := initialDelay
	for i := uint(1); i < failureCount && delay < maxDelay; i++ {
		if delay > maxDelay/2 {
			delay = maxDelay
			break
		}
		delay *= 2
	}
	delay = min(delay, maxDelay)
	// Jitter stays below the cap, including when the backoff reaches its maximum.
	return max(time.Nanosecond, delay/2+time.Duration(rand.Int64N(max(1, int64(delay-delay/2)))))
}

func (s *SvsALO) fetchPublication(publisher enc.Name, bootTime, seqNo uint64, fetch *aloFetch) {
	// ConsumeExt may invoke its callback synchronously on a local error.
	go s.client.ConsumeExt(ndn.ConsumeExtArgs{
		Name:          s.objectName(publisher, bootTime, seqNo),
		TryStore:      s.opts.TryStore,
		OnCertExpired: s.opts.Svs.OnCertExpired,
		Callback: func(status ndn.ConsumeState) {
			s.completeFetch(publisher, bootTime, seqNo, fetch, status)
		},
	})
}

func (s *SvsALO) completeFetch(
	publisher enc.Name,
	bootTime, seqNo uint64,
	fetch *aloFetch,
	status ndn.ConsumeState,
) {
	s.delivery.sendMutex.Lock()
	defer s.delivery.sendMutex.Unlock()
	s.mutex.Lock()
	var outgoing []SvsPub
	defer func() {
		s.mutex.Unlock()
		for _, pub := range outgoing {
			s.queuePub(pub)
		}
	}()
	progress := s.getProgress(publisher.TlvStr(), bootTime)
	if s.delivery.stopped || progress.fetches[seqNo] != fetch || !fetch.inFlight {
		return
	}
	fetch.inFlight = false
	entry := s.state.Get(publisher.TlvStr(), bootTime)
	if seqNo <= entry.Known || progress.ackedEnd(seqNo) > 0 {
		delete(progress.fetches, seqNo)
		s.scheduleFetches(publisher)
		return
	}
	if err := status.Error(); err != nil {
		fetch.failureCount++
		delay := s.retryDelay(fetch.failureCount)
		fetch.retryAt = time.Now().Add(delay)
		fetch.retryTimer = time.AfterFunc(delay, func() {
			s.mutex.Lock()
			defer s.mutex.Unlock()
			if !s.delivery.stopped && progress.fetches[seqNo] == fetch {
				fetch.retryTimer = nil
				s.scheduleFetches(publisher)
			}
		})
		s.queueError(&ErrSync{Publisher: publisher, BootTime: bootTime, Err: err})
		s.scheduleFetches(publisher)
		return
	}
	if !s.nodePs.HasSub(publisher) || (!s.opts.Unordered && entry.SnapBlock != 0) {
		return
	}
	fetch.fetched = true
	pub := SvsPub{
		Publisher: publisher.Clone(),
		DataName:  status.Name(),
		Content:   status.Content(),
		BootTime:  bootTime,
		SeqNum:    seqNo,
	}
	if s.opts.OnStateChange != nil {
		pub.onAck = s.makeAck([]aloPubRange{
			{publisher: publisher, bootTime: bootTime, first: seqNo, last: seqNo},
		})
	}
	if !s.opts.Unordered {
		if entry.PendingPubs == nil {
			entry.PendingPubs = make(map[uint64]SvsPub)
			s.state.Set(publisher.TlvStr(), bootTime, entry)
		}
		entry.PendingPubs[seqNo] = pub
		outgoing = s.collectOrdered(publisher, bootTime)
		s.scheduleFetches(publisher)
		return
	}
	for entry.Known != ^uint64(0) {
		next := entry.Known + 1
		if end := progress.ackedEnd(next); end > 0 {
			entry.Known = end
			continue
		}
		ready := progress.fetches[next]
		if ready == nil || !ready.fetched {
			break
		}
		entry.Known = next
		delete(progress.fetches, next)
	}
	s.state.Set(publisher.TlvStr(), bootTime, entry)
	pub.State = s.instanceState()
	pub.subcribers = slices.Collect(s.nodePs.Subs(publisher))
	s.scheduleFetches(publisher)
	outgoing = append(outgoing, pub)
}

// collectOrdered removes contiguous publications under the state mutex.
// The caller sends the returned batch after releasing that mutex.
func (s *SvsALO) collectOrdered(publisher enc.Name, bootTime uint64) []SvsPub {
	key := publisher.TlvStr()
	entry := s.state.Get(key, bootTime)
	var pubs []SvsPub
	for entry.Known != ^uint64(0) {
		next := entry.Known + 1
		if end := s.getProgress(key, bootTime).ackedEnd(next); end > 0 {
			entry.Known = end
			s.state.Set(key, bootTime, entry)
			continue
		}
		pub, ok := entry.PendingPubs[next]
		if !ok {
			break
		}
		entry.Known = pub.SeqNum
		delete(entry.PendingPubs, next)
		delete(s.getProgress(key, bootTime).fetches, next)
		s.state.Set(key, bootTime, entry)
		pub.State = s.instanceState()
		pub.subcribers = slices.Collect(s.nodePs.Subs(publisher))
		pubs = append(pubs, pub)
	}
	return pubs
}

// snapRecvCallback is called by the snapshot strategy to indicate
// that a snapshot has been fetched.
func (s *SvsALO) snapRecvCallback(callback snapRecvCallback) {
	s.delivery.sendMutex.Lock()
	defer s.delivery.sendMutex.Unlock()
	s.mutex.Lock()
	var outgoing []SvsPub
	defer func() {
		s.mutex.Unlock()
		for _, pub := range outgoing {
			s.queuePub(pub)
		}
	}()
	if s.delivery.stopped {
		return
	}

	// Trigger fetch for all publishers even if the callback fails
	defer func() {
		for name := range s.state.Iter() {
			s.scheduleFetches(name)
		}
	}()

	var before SvMap[uint64]
	if s.opts.OnStateChange != nil {
		before = make(SvMap[uint64])
		for key, entries := range s.state {
			for _, entry := range entries {
				before.Set(key, entry.Boot, entry.Value.Known)
				s.getProgress(key, entry.Boot)
			}
		}
	}
	pub, err := callback(s.state)
	if err != nil {
		s.queueError(err)
		return
	}
	if pub.Content == nil {
		return
	}
	if s.opts.OnStateChange != nil {
		var covered []aloPubRange
		for publisher, entries := range s.state.Iter() {
			key := publisher.TlvStr()
			for _, entry := range entries {
				previous := before.Get(key, entry.Boot)
				if s.delivery.progress.Get(key, entry.Boot) == nil {
					s.delivery.progress.Set(key, entry.Boot, &aloProgress{
						ackedThrough: previous,
						fetches:      make(map[uint64]*aloFetch),
					})
				}
				if entry.Value.Known > previous {
					covered = append(covered, aloPubRange{
						publisher: publisher,
						bootTime:  entry.Boot,
						first:     previous + 1,
						last:      entry.Value.Known,
					})
				}
				value := entry.Value
				value.Latest = max(value.Latest, value.Known)
				s.state.Set(key, entry.Boot, value)
			}
		}
		pub.onAck = s.makeAck(covered)
		s.notifyStateChange()
	}
	pub.State = s.instanceState()
	pub.subcribers = slices.Collect(s.nodePs.Subs(pub.Publisher))
	outgoing = append(outgoing, pub)
	if !s.opts.Unordered {
		for publisher, entries := range s.state.Iter() {
			for _, entry := range entries {
				outgoing = append(outgoing, s.collectOrdered(publisher, entry.Boot)...)
			}
		}
	}
}

// queuePub sends outside the state mutex. Callers serialize batches with sendMutex.
func (s *SvsALO) queuePub(pub SvsPub) {
	select {
	case s.outpipe <- pub:
	case <-s.delivery.done:
	}
}

// queueError queues an error to the application.
func (s *SvsALO) queueError(err error) {
	select {
	case s.errpipe <- err:
	default:
	}
}
