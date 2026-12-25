package face

import (
	"testing"
	"time"
)

func TestRepeatedTCPCloseWithoutReceiver(t *testing.T) {
	tr := &UnicastTCPTransport{rechan: make(chan bool, 1)}
	tr.Close()
	done := make(chan struct{})
	go func() {
		tr.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("second Close blocked with a queued shutdown signal")
	}
	select {
	case reconnect := <-tr.rechan:
		if reconnect {
			t.Fatal("unexpected reconnect signal")
		}
	default:
		t.Fatal("missing shutdown signal")
	}
}
