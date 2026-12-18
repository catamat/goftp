package transfer

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestProgress(t *testing.T) {
	var got Progress
	m := New(t.Context(), "file", 100, 200, 0, func(p Progress) { got = p })
	m.start = time.Now().Add(-time.Second)
	m.last = m.start
	if err := m.Add(50); err != nil {
		t.Fatal(err)
	}
	if got.Transferred != 150 || got.Total != 200 || got.AverageBytesPerSecond <= 0 || got.AverageBytesPerSecond > 51 || got.Remaining <= 0 {
		t.Fatal(got)
	}
	if err := m.Add(50); err != nil {
		t.Fatal(err)
	}
	m.Emit()
	if got.Remaining != 0 || got.Transferred != got.Total {
		t.Fatal(got)
	}
}
func TestLimitedTransferCancels(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	m := New(ctx, "x", 0, -1, 1, nil)
	cancel()
	if err := m.Add(1024); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
