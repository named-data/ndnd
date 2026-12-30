package sync

import (
	"testing"
	"time"
)

func TestSvSyncGetPeriodicTimeoutSmall(t *testing.T) {
	for _, d := range []time.Duration{
		time.Nanosecond,
		5 * time.Nanosecond,
		9 * time.Nanosecond,
	} {
		s := &SvSync{o: SvSyncOpts{PeriodicTimeout: d}}
		if got := s.getPeriodicTimeout(); got != d {
			t.Fatalf("PeriodicTimeout=%v: got %v, want %v", d, got, d)
		}
	}

	s := &SvSync{o: SvSyncOpts{PeriodicTimeout: 10 * time.Nanosecond}}
	got := s.getPeriodicTimeout()
	if got < 9*time.Nanosecond || got >= 11*time.Nanosecond {
		t.Fatalf("PeriodicTimeout=10ns: got %v, want in [9ns, 11ns)", got)
	}
}
