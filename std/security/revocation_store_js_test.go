//go:build js && wasm

package security_test

import (
	"syscall/js"
	"testing"

	sec "github.com/named-data/ndnd/std/security"
	jsutil "github.com/named-data/ndnd/std/utils/js"
	"github.com/stretchr/testify/require"
)

func browserRevocationStore(t *testing.T, name string) (js.Value, sec.RevocationStore) {
	t.Helper()
	factory := js.Global().Get("__newRevocationTestStore")
	if factory.Type() != js.TypeFunction {
		t.Skip("requires the browser RevocationStoreJS test host")
	}
	api := factory.Invoke(name)
	store, err := sec.NewJsRevocationStore(api)
	require.NoError(t, err)
	return api, store
}

func TestJsRevocationStore(t *testing.T) {
	_, store := browserRevocationStore(t, t.Name())
	testRevocationStore(t, store)
}

func TestJsRevocationStoreConcurrentInstances(t *testing.T) {
	_, first := browserRevocationStore(t, t.Name())
	_, second := browserRevocationStore(t, t.Name())
	testConcurrentRevocationStore(t, first, second)
}

func TestJsRevocationStoreReopen(t *testing.T) {
	api, store := browserRevocationStore(t, t.Name())
	testRevocationStore(t, store)
	before, err := store.List(nil)
	require.NoError(t, err)
	api.Call("close")
	_, reopened := browserRevocationStore(t, t.Name())
	after, err := reopened.List(nil)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestJsRevocationStoreFailures(t *testing.T) {
	api, store := browserRevocationStore(t, t.Name())
	api.Call("close")
	cert, key := revocationStoreFixture(t, 1)
	_, err := store.Insert(makeRevocationRecordWire(t, cert, key))
	require.Error(t, err)
	_, err = store.Check(cert)
	require.Error(t, err)
	_, err = store.List(nil)
	require.Error(t, err)
}

func TestJsRevocationStoreRejectsEmptyStoredWire(t *testing.T) {
	api, store := browserRevocationStore(t, t.Name())
	cert, key := revocationStoreFixture(t, 1)
	data, _, err := sec.ParseRevocation(makeRevocationRecordWire(t, cert, key))
	require.NoError(t, err)
	_, err = jsutil.Await(api.Call("insert", jsutil.SliceToJsArray(data.Name().BytesInner()), jsutil.SliceToJsArray([]byte{})))
	require.NoError(t, err)
	_, err = store.Get(data.Name())
	require.ErrorContains(t, err, "stored revocation wire is empty")
	_, err = store.Check(cert)
	require.ErrorContains(t, err, "stored revocation wire is empty")
	_, err = store.List(nil)
	require.Error(t, err)
}
