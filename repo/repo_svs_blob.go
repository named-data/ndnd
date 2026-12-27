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

type blobJob struct {
	name   enc.Name
	source enc.Name
}

// The pending list remains readable as spec.Links. Each Name may be
// followed by a non-critical local TLV containing the explicit forwarding hint.
const sourceField = 0xF0

func (r *RepoSvs) blobJobsName() enc.Name {
	return r.cmd.Group.Name.Append(enc.NewKeywordComponent("blob-fetch-pending"))
}

func (r *RepoSvs) validBlobHint(source enc.Name) bool {
	group := r.cmd.Group.Name
	return len(source) > len(group) && group.IsPrefix(source)
}

// readBlobJobs restores repo work independently of the ALO checkpoint.
func (r *RepoSvs) readBlobJobs() ([]blobJob, error) {
	wire, err := r.client.Store().Get(r.blobJobsName(), false)
	if err != nil || wire == nil {
		return nil, err
	}
	view := enc.NewBufferView(wire)
	var key string
	for view.Pos() < view.Length() {
		field, err := view.ReadComponent()
		if err != nil {
			return nil, err
		}
		switch field.Typ {
		case enc.TypeName:
			v := enc.NewBufferView(field.Val)
			name, err := v.ReadName()
			if err != nil || !r.cmd.Group.Name.IsPrefix(name) {
				return nil, fmt.Errorf("invalid pending BlobFetch name: %s", name)
			}
			key = name.TlvStr()
			r.blobs[key] = blobJob{name: name}
		case sourceField:
			source, err := enc.NameFromBytes(field.Val)
			if err != nil || key == "" || !r.validBlobHint(source) {
				return nil, fmt.Errorf("invalid pending BlobFetch source")
			}
			job := r.blobs[key]
			job.source = source
			r.blobs[key] = job
			key = ""
		default:
			return nil, fmt.Errorf("unknown pending BlobFetch field %d", field.Typ)
		}
	}
	return slices.Collect(maps.Values(r.blobs)), nil
}

// saveBlobJobs requires blobMu. A single write replaces the pending list.
func (r *RepoSvs) saveBlobJobs() error {
	wire := []byte{}
	for _, job := range r.blobs {
		wire = append(wire, job.name.Bytes()...)
		if len(job.source) > 0 {
			wire = append(wire, enc.Component{Typ: sourceField, Val: job.source.Bytes()}.Bytes()...)
		}
	}
	return r.client.Store().Put(r.blobJobsName(), wire)
}

// processBlobFetch durably accepts a command before ALO state can advance.
func (r *RepoSvs) processBlobFetch(name, source enc.Name) error {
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
	old, pending := r.blobs[key]
	if !r.validBlobHint(source) {
		source = nil
	}
	if pending && (len(source) == 0 || source.Equal(old.source)) {
		return nil
	}
	name = name.Clone()
	r.blobs[key] = blobJob{name: name, source: source.Clone()}
	if err := r.saveBlobJobs(); err != nil {
		if pending {
			r.blobs[key] = old
		} else {
			delete(r.blobs, key)
		}
		return err
	}
	if !pending {
		go r.fetchBlob(name)
	}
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
	key := name.TlvStr()
	hinted := false
	// Cleanup retries should never download the object again.
	if !r.retryBlob(name, func() error {
		// A later announcement may have supplied a new hint.
		r.blobMu.Lock()
		source := r.blobs[key].source
		r.blobMu.Unlock()
		if r.stopped() {
			return ndn.ErrCancelled
		}
		// Alternate with normal routing for replicas and stale publishers.
		hinted = !hinted && len(source) > 0
		var hints []enc.Name
		if hinted {
			hints = []enc.Name{source}
		}
		return r.fetchBlobOnce(name, hints)
	}) {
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
	job := r.blobs[key]
	delete(r.blobs, key)
	if err := r.saveBlobJobs(); err != nil {
		r.blobs[key] = job
		return err
	}
	return nil
}

func (r *RepoSvs) fetchBlobOnce(name enc.Name, hints []enc.Name) error {
	// A crash may leave a complete blob and its pending job. Validate the local
	// packets: the engine storage hook runs before signature validation.
	if len(name) > 0 && name.At(-1).IsVersion() && r.localBlob(name) {
		return nil
	}
	// The segment fetcher expects calls on the engine goroutine.
	result := make(chan error, 1)
	r.client.Engine().Post(func() {
		if !r.stopped() {
			r.client.ConsumeExt(ndn.ConsumeExtArgs{
				Name:           name,
				ForwardingHint: hints,
				Callback:       func(status ndn.ConsumeState) { result <- status.Error() },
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
