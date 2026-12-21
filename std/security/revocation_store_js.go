//go:build js && wasm

package security

import (
	"fmt"
	"syscall/js"

	jsutil "github.com/named-data/ndnd/std/utils/js"
)

type jsRevocationBackend struct {
	api js.Value
}

// NewJsRevocationStore wraps the asynchronous revocation_store_js.ts contract.
// Its methods must run in a goroutine, never in a synchronous js.FuncOf callback.
func NewJsRevocationStore(api js.Value) (RevocationStore, error) {
	if api.IsUndefined() || api.IsNull() || api.Type() != js.TypeObject {
		return nil, fmt.Errorf("revocation store is not configured")
	}
	for _, method := range []string{"insert", "get", "list"} {
		if api.Get(method).Type() != js.TypeFunction {
			return nil, fmt.Errorf("revocation store is missing %s", method)
		}
	}
	return &revocationStore{backend: &jsRevocationBackend{api: api}}, nil
}

func (s *jsRevocationBackend) insert(name, wire []byte) (bool, error) {
	result, err := jsutil.Await(s.api.Call("insert", jsutil.SliceToJsArray(name), jsutil.SliceToJsArray(wire)))
	if err != nil {
		return false, err
	}
	if result.Type() != js.TypeNumber {
		return false, fmt.Errorf("invalid revocation insertion result type")
	}
	switch result.Float() {
	case 1:
		return true, nil
	case 0:
		return false, nil
	case -1:
		return false, ErrRevocationConflict
	default:
		return false, fmt.Errorf("invalid revocation insertion result")
	}
}

func (s *jsRevocationBackend) get(name []byte) ([]byte, error) {
	result, err := jsutil.Await(s.api.Call("get", jsutil.SliceToJsArray(name)))
	if err != nil || result.IsNull() || result.IsUndefined() {
		return nil, err
	}
	if !result.InstanceOf(js.Global().Get("Uint8Array")) {
		return nil, fmt.Errorf("stored revocation is not a Uint8Array")
	}
	return jsutil.JsArrayToSlice(result), nil
}

func (s *jsRevocationBackend) list(prefix []byte) ([][]byte, error) {
	result, err := jsutil.Await(s.api.Call("list", jsutil.SliceToJsArray(prefix)))
	if err != nil {
		return nil, err
	}
	if !js.Global().Get("Array").Call("isArray", result).Bool() {
		return nil, fmt.Errorf("revocation list is not an array")
	}
	out := make([][]byte, result.Length())
	for i := range out {
		if !result.Index(i).InstanceOf(js.Global().Get("Uint8Array")) {
			return nil, fmt.Errorf("revocation list contains a non-binary record")
		}
		out[i] = jsutil.JsArrayToSlice(result.Index(i))
	}
	return out, nil
}
