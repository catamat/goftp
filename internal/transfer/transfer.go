package transfer

import (
	"context"
	"io"
	"time"
)

type Progress struct {
	Path                                  string
	Transferred, Total                    int64
	BytesPerSecond, AverageBytesPerSecond float64
	Elapsed, Remaining                    time.Duration
}

type Meter struct {
	Context context.Context
	Limit   int64
	Report  func(Progress)
	Progress
	start, last       time.Time
	initial, previous int64
}

func New(ctx context.Context, path string, offset, total, limit int64, fn func(Progress)) *Meter {
	now := time.Now()
	return &Meter{Context: ctx, Limit: limit, Report: fn, Progress: Progress{Path: path, Transferred: offset, Total: total, Remaining: -1}, start: now, last: now, initial: offset, previous: offset}
}

func (m *Meter) Add(n int) error {
	m.Transferred += int64(n)
	if m.Limit > 0 {
		wait := time.Duration(float64(m.Transferred-m.initial)/float64(m.Limit)*float64(time.Second)) - time.Since(m.start)
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-m.Context.Done():
				t.Stop()
				return m.Context.Err()
			case <-t.C:
			}
		}
	}
	if time.Since(m.last) >= 200*time.Millisecond {
		m.Emit()
	}
	return m.Context.Err()
}

func (m *Meter) Emit() {
	now := time.Now()
	m.Elapsed = now.Sub(m.start)
	if dt := now.Sub(m.last).Seconds(); dt > 0 {
		m.BytesPerSecond = float64(m.Transferred-m.previous) / dt
	}
	if m.Elapsed > 0 {
		m.AverageBytesPerSecond = float64(m.Transferred-m.initial) / m.Elapsed.Seconds()
	}
	if m.Total >= m.Transferred && m.AverageBytesPerSecond > 0 {
		m.Remaining = time.Duration(float64(m.Total-m.Transferred) / m.AverageBytesPerSecond * float64(time.Second))
	}
	m.previous, m.last = m.Transferred, now
	if m.Report != nil {
		m.Report(m.Progress)
	}
}

type Writer struct {
	W io.Writer
	M *Meter
}

func (w Writer) Write(p []byte) (int, error) {
	if err := w.M.Context.Err(); err != nil {
		return 0, err
	}
	n, err := w.W.Write(p)
	if err == nil {
		err = w.M.Add(n)
	}
	return n, err
}
