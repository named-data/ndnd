//go:build js && wasm

package face

import (
	"fmt"
	"syscall/js"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	jsutil "github.com/named-data/ndnd/std/utils/js"
)

type WasmWsFace struct {
	baseFace
	url        string
	conn       js.Value
	disconnect func()
}

// (AI GENERATED DESCRIPTION): Creates a new Wasm WebSocket face, initializing its base face with the given local flag, setting the URL, and starting with no active connection.
func NewWasmWsFace(url string, local bool) *WasmWsFace {
	return &WasmWsFace{
		baseFace: newBaseFace(local),
		url:      url,
		conn:     js.Null(),
	}
}

// (AI GENERATED DESCRIPTION): Returns a string representation of a Wasm WebSocket face, formatted as "wasm‑ws‑face (<url>)".
func (f *WasmWsFace) String() string {
	return fmt.Sprintf("wasm-ws-face (%s)", f.url)
}

// (AI GENERATED DESCRIPTION): Opens the Wasm WebSocket face, initializing the required callbacks and starting the underlying connection if it is not already running.
func (f *WasmWsFace) Open() error {
	if f.disconnect != nil {
		return nil
	}

	if f.onError == nil || f.onPkt == nil {
		return fmt.Errorf("face callbacks are not set")
	}

	f.reopen()

	return nil
}

// (AI GENERATED DESCRIPTION): Closes the WebSocket face by marking it as closed, shutting down the underlying JavaScript connection, and clearing the connection reference.
func (f *WasmWsFace) Close() error {
	f.setStateClosed()
	if f.disconnect != nil {
		f.disconnect()
	}
	f.conn = js.Null()

	return nil
}

// (AI GENERATED DESCRIPTION): Sends a packet over the WebSocket connection if the face is running, converting the packet’s bytes to a JavaScript array before invoking `conn.send`.
func (f *WasmWsFace) Send(pkt enc.Wire) error {
	if !f.IsRunning() {
		return nil
	}

	arr := jsutil.SliceToJsArray(pkt.Join())
	f.conn.Call("send", arr)

	return nil
}

func (f *WasmWsFace) reopen() {
	// It seems now Go cannot handle exceptions thrown by JS
	conn := js.Global().Get("WebSocket").New(f.url)
	conn.Set("binaryType", "arraybuffer")
	f.conn = conn

	onMessage := js.FuncOf(f.receive)
	onOpen := js.FuncOf(func(this js.Value, args []js.Value) any {
		f.setStateUp()
		return nil
	})
	onDisconnect := js.FuncOf(func(this js.Value, args []js.Value) any {
		// A failed handshake can fire both error and close. Detach on the first.
		f.disconnect()
		f.setStateDown()
		time.AfterFunc(4*time.Second, func() {
			// Close or a subsequent Open invalidates this socket's retry.
			if f.conn.Equal(conn) {
				f.reopen()
			}
		})
		return nil
	})

	conn.Call("addEventListener", "message", onMessage)
	conn.Call("addEventListener", "open", onOpen)
	conn.Call("addEventListener", "error", onDisconnect)
	conn.Call("addEventListener", "close", onDisconnect)
	f.disconnect = func() {
		f.disconnect = nil
		conn.Call("removeEventListener", "message", onMessage)
		conn.Call("removeEventListener", "open", onOpen)
		conn.Call("removeEventListener", "error", onDisconnect)
		conn.Call("removeEventListener", "close", onDisconnect)
		onMessage.Release()
		onOpen.Release()
		onDisconnect.Release()
		conn.Call("close")
	}
}

// (AI GENERATED DESCRIPTION): Handles incoming WebSocket events by extracting the event data payload, converting it to a Go byte slice, and passing it to the face’s packet handler.
func (f *WasmWsFace) receive(this js.Value, args []js.Value) any {
	event := args[0]
	data := event.Get("data")
	f.onPkt(jsutil.JsArrayToSlice(data))
	return nil
}
