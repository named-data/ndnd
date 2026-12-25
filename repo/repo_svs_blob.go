package repo

import (
	"fmt"
	"maps"
	"slices"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/log"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
)

func (r *RepoSvs) blobJobsName() enc.Name {
	return r.cmd.Group.Name.Append(enc.NewKeywordComponent("blob-fetch-pending"))
}

// readBlobJobs restores repo work independently of the ALO checkpoint.
func (r *RepoSvs) readBlobJobs() ([]enc.Name, error) {
	wire, err := r.client.Store().Get(r.blobJobsName(), false)
	if err != nil || wire == nil {
		return nil, err
	}
	jobs, err := spec.ParseLinks(enc.NewBufferView(wire), false)
	if err != nil {
		return nil, err
	}
	for _, name := range jobs.Names {
		if !r.cmd.Group.Name.IsPrefix(name) {
			return nil, fmt.Errorf("pending BlobFetch outside group: %s", name)
		}
		r.blobs[name.TlvStr()] = name
	}
	return slices.Collect(maps.Values(r.blobs)), nil
}

// saveBlobJobs requires blobMu. A single write replaces the pending list.
func (r *RepoSvs) saveBlobJobs() error {
	jobs := spec.Links{Names: slices.Collect(maps.Values(r.blobs))}
	return r.client.Store().Put(r.blobJobsName(), jobs.Bytes())
}

// processBlobFetch durably accepts a command before ALO state can advance.
func (r *RepoSvs) processBlobFetch(name enc.Name) error {
	if !r.cmd.Group.Name.IsPrefix(name) {
		log.Warn(r, "Ignoring BlobFetch outside group", "name", name)
		return nil
	}
	r.blobMu.Lock()
	defer r.blobMu.Unlock()
	if r.stopped() {
		return ndn.ErrCancelled
	}
	key := name.TlvStr()
	if _, ok := r.blobs[key]; ok {
		return nil
	}
	name = name.Clone()
	r.blobs[key] = name
	if err := r.saveBlobJobs(); err != nil {
		delete(r.blobs, key)
		return err
	}
	go r.fetchBlob(name)
	return nil
}

func (r *RepoSvs) retryBlob(name enc.Name, action func() error) bool {
	for delay := time.Second; ; delay = min(2*delay, time.Minute) {
		err := action()
		if err == nil {
			return true
		}
		if r.stopped() {
			return false
		}
		log.Warn(r, "BlobFetch retry", "err", err, "name", name, "delay", delay)
		select {
		case <-r.stop:
			return false
		case <-time.After(delay):
		}
	}
}

func (r *RepoSvs) fetchBlob(name enc.Name) {
	// Cleanup retries should never download the object again.
	if !r.retryBlob(name, func() error { return r.fetchBlobOnce(name) }) {
		return
	}
	if r.retryBlob(name, func() error { return r.finishBlob(name) }) {
		log.Info(r, "BlobFetch success", "name", name)
	}
}

func (r *RepoSvs) finishBlob(name enc.Name) error {
	r.blobMu.Lock()
	defer r.blobMu.Unlock()
	if r.stopped() {
		return ndn.ErrCancelled
	}
	key := name.TlvStr()
	delete(r.blobs, key)
	if err := r.saveBlobJobs(); err != nil {
		r.blobs[key] = name
		return err
	}
	return nil
}

func (r *RepoSvs) fetchBlobOnce(name enc.Name) error {
	// A crash may leave a complete blob and its pending job. Validate the local
	// packets: the engine storage hook runs before signature validation.
	if len(name) > 0 && name.At(-1).IsVersion() && r.localBlob(name) {
		return nil
	}
	// The segment fetcher expects calls on the engine goroutine.
	result := make(chan error, 1)
	r.client.Engine().Post(func() {
		if !r.stopped() {
			r.client.Consume(name, func(status ndn.ConsumeState) {
				result <- status.Error()
			})
		}
	})
	select {
	case <-r.stop:
		return ndn.ErrCancelled
	case err := <-result:
		return err
	}
}

func (r *RepoSvs) localBlob(name enc.Name) bool {
	last := uint64(0)
	for seg := uint64(0); seg <= last; seg++ {
		packetName := name.Append(enc.NewSegmentComponent(seg))
		raw, err := r.client.Store().Get(packetName, false)
		if err != nil || raw == nil {
			return false
		}
		data, sigCov, err := spec.Spec{}.ReadData(enc.NewBufferView(raw))
		if err != nil || !data.Name().Equal(packetName) {
			return false
		}
		final, ok := data.FinalBlockID().Get()
		if !ok || !final.IsSegment() || final.NumberVal() < seg {
			return false
		}
		if seg != 0 && final.NumberVal() != last {
			return false
		}
		last = final.NumberVal()
		valid := make(chan bool, 1)
		r.client.ValidateExt(ndn.ValidateExtArgs{
			Data: data, RawData: enc.Wire{raw}, SigCovered: sigCov,
			Callback: func(ok bool, _ error) { valid <- ok },
		})
		select {
		case <-r.stop:
			return false
		case ok := <-valid:
			if !ok {
				return false
			}
		}
	}
	return true
}

func (r *RepoSvs) stopped() bool {
	select {
	case <-r.stop:
		return true
	default:
		return false
	}
}
