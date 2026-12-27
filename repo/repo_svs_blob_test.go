package repo

import (
	"testing"

	"github.com/named-data/ndnd/repo/tlv"
	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	"github.com/named-data/ndnd/std/object/storage"
	"github.com/stretchr/testify/require"
)

type blobJobClient struct {
	ndn.Client
	store ndn.Store
}

func (c *blobJobClient) Store() ndn.Store { return c.store }

func TestBlobJobsRestart(t *testing.T) {
	group, err := enc.NameFromStr("/group")
	require.NoError(t, err)
	name, err := enc.NameFromStr("/group/blob/v=1")
	require.NoError(t, err)
	c := &blobJobClient{store: storage.NewMemoryStore()}
	session := func() *RepoSvs {
		return NewRepoSvs(DefaultConfig(), c, &tlv.SyncJoin{Group: &spec.NameContainer{Name: group}})
	}
	r := session()
	r.blobMu.Lock()
	r.blobs[name.TlvStr()] = blobJob{name: name}
	err = r.saveBlobJobs()
	r.blobMu.Unlock()
	require.NoError(t, err)
	restarted := session()
	jobs, err := restarted.readBlobJobs()
	require.NoError(t, err)
	require.Equal(t, []blobJob{{name: name}}, jobs)
	require.NoError(t, restarted.finishBlob(name))
	jobs, err = session().readBlobJobs()
	require.NoError(t, err)
	require.Empty(t, jobs)

	outside, err := enc.NameFromStr("/other/blob")
	require.NoError(t, err)
	links := spec.Links{Names: []enc.Name{outside}}
	require.NoError(t, c.store.Put(r.blobJobsName(), links.Bytes()))
	_, err = session().readBlobJobs()
	require.Error(t, err)
}
