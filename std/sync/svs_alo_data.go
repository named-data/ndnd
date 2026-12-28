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

	fetches        map[uint64]*aloFetch
	preferRetry    bool
	receivedRanges []*svs_ps.SeqNoRange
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

	return name, s.instanceState(), nil
}

type aloFetch struct {
	inFlight     bool
	fetched      bool
	failureCount uint
	retryAt      time.Time
	retryTimer   *time.Timer
}

// receivedEnd returns the end of a startup receive range containing seqNo.
// These ranges are read only after startup; application processing is separate.
func (entry *svsDataState) receivedEnd(seqNo uint64) uint64 {
	for _, r := range entry.receivedRanges {
		if seqNo < r.First {
			break
		}
		if seqNo <= r.Last {
			return r.Last
		}
	}
	return 0
}

// advanceKnown follows completed fetches and startup receive ranges.
// It runs under the ALO state mutex; active requests keep their fetch slots.
func (entry *svsDataState) advanceKnown() {
	for entry.Known != ^uint64(0) {
		next := entry.Known + 1
		if end := entry.receivedEnd(next); end > 0 {
			entry.Known = end
			continue
		}
		ready := entry.fetches[next]
		if ready == nil || !ready.fetched {
			break
		}
		entry.Known = next
		delete(entry.fetches, next)
	}
}

// aloDelivery holds scheduling and shutdown state.
type aloDelivery struct {
	bootIndex map[string]int
	stopped   bool
	done      chan struct{}
	// sendMutex preserves batch order without holding the state mutex on outpipe.
	sendMutex gosync.Mutex
}

func (s *SvsALO) stopDelivery() {
	if s.delivery.stopped {
		return
	}
	s.delivery.stopped = true
	close(s.delivery.done)
	for _, entries := range s.state {
		for _, entry := range entries {
			for _, fetch := range entry.Value.fetches {
				if fetch.retryTimer != nil {
					fetch.retryTimer.Stop()
				}
			}
		}
	}
}

// nextFetch chooses retries and new publications fairly within one boot.
func (entry *svsDataState) nextFetch(now time.Time) (uint64, *aloFetch) {
	known := entry.Known
	var retrySeq uint64
	var retryFetch *aloFetch
	for seqNo, fetch := range entry.fetches {
		if !fetch.inFlight && !fetch.fetched && seqNo > known &&
			entry.receivedEnd(seqNo) == 0 && !fetch.retryAt.After(now) {
			if retryFetch == nil || fetch.retryAt.Before(retryFetch.retryAt) ||
				(fetch.retryAt.Equal(retryFetch.retryAt) && seqNo < retrySeq) {
				retrySeq, retryFetch = seqNo, fetch
			}
		}
	}
	nextSeq := max(entry.Pending, known)
	for nextSeq < entry.Latest {
		nextSeq++
		if end := entry.receivedEnd(nextSeq); end > 0 {
			nextSeq = end
		} else {
			break
		}
	}
	canFetchNew := entry.Pending < entry.Latest && nextSeq > known &&
		nextSeq <= entry.Latest && entry.receivedEnd(nextSeq) == 0
	if retryFetch != nil && (!canFetchNew || entry.preferRetry) {
		entry.preferRetry = false
		return retrySeq, retryFetch
	}
	if canFetchNew {
		entry.preferRetry = true
		fetch := &aloFetch{}
		if entry.fetches == nil {
			entry.fetches = make(map[uint64]*aloFetch)
		}
		entry.fetches[nextSeq] = fetch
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
		for _, fetch := range entry.Value.fetches {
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
			entry := &entries[index].Value
			if !s.opts.Unordered && entry.SnapBlock != 0 {
				continue
			}
			seqNo, fetch := entry.nextFetch(time.Now())
			if fetch == nil {
				continue
			}
			fetch.inFlight = true
			if fetch.retryTimer != nil {
				fetch.retryTimer.Stop()
				fetch.retryTimer = nil
			}
			entry.Pending = max(entry.Pending, seqNo)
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
			// Delivery can block on a subscriber waiting for the same engine.
			go s.completeFetch(publisher, bootTime, seqNo, fetch, status)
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
	key := publisher.TlvStr()
	entry := s.state.Get(key, bootTime)
	if s.delivery.stopped || entry.fetches[seqNo] != fetch || !fetch.inFlight {
		return
	}
	fetch.inFlight = false
	if seqNo <= entry.Known || entry.receivedEnd(seqNo) > 0 {
		delete(entry.fetches, seqNo)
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
			if !s.delivery.stopped && s.state.Get(key, bootTime).fetches[seqNo] == fetch {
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

	if !s.opts.Unordered {
		if entry.PendingPubs == nil {
			entry.PendingPubs = make(map[uint64]SvsPub)
			s.state.Set(key, bootTime, entry)
		}
		entry.PendingPubs[seqNo] = pub
		outgoing = s.collectOrdered(publisher, bootTime)
		s.scheduleFetches(publisher)
		return
	}
	entry.advanceKnown()
	entry.Pending = max(entry.Pending, entry.Known)
	s.state.Set(key, bootTime, entry)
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
		if end := entry.receivedEnd(next); end > 0 {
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
		delete(entry.fetches, next)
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

	before := make(SvMap[uint64])
	for key, entries := range s.state {
		for _, entry := range entries {
			before.Set(key, entry.Boot, entry.Value.Known)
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
	for publisher, entries := range s.state.Iter() {
		key := publisher.TlvStr()
		for _, entry := range entries {
			previous := before.Get(key, entry.Boot)
			if entry.Value.Known > previous {
				pub.Coverage = append(pub.Coverage, SvsPubRange{
					Publisher: publisher.Clone(), BootTime: entry.Boot,
					First: previous + 1, Last: entry.Value.Known,
				})
			}
			value := entry.Value
			if s.opts.Unordered {
				value.advanceKnown()
			}
			for seq, fetch := range value.fetches {
				if seq <= value.Known && !fetch.inFlight {
					if fetch.retryTimer != nil {
						fetch.retryTimer.Stop()
						fetch.retryTimer = nil
					}
					delete(value.fetches, seq)
				}
			}
			for seq := range value.PendingPubs {
				if seq <= value.Known {
					delete(value.PendingPubs, seq)
				}
			}
			value.Pending = max(value.Pending, value.Known)
			value.Latest = max(value.Latest, value.Known)
			s.state.Set(key, entry.Boot, value)
		}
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
