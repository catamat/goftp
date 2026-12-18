package sftp

import (
	"bytes"
	"io/fs"
	"testing"
	"time"

	"github.com/catamat/goftp/internal/wire"
)

func TestAttrs(t *testing.T) {
	e := wire.Entry{Mode: fs.ModeDir | 0750, Size: 1 << 35, ModTime: time.Unix(1600000000, 0)}
	d := wire.Parse(PutAttrs(nil, e))
	if got := GetAttrs(d); d.End() != nil || got != e {
		t.Fatal(got, d.Err)
	}
}

func FuzzFrame(f *testing.F) {
	f.Add([]byte{0, 0, 0, 5, 1, 0, 0, 0, 3})
	f.Add([]byte{255, 255, 255, 255})
	f.Fuzz(func(t *testing.T, b []byte) {
		var frame Frame
		d, err := frame.Receive(bytes.NewReader(b))
		if err == nil {
			if len(d.Rest) > MaxFrame {
				t.Fatal("frame too large")
			}
			GetAttrs(d)
			d.Bytes()
		}
	})
}
