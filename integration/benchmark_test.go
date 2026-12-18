package integration_test

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// Measure both endpoints together over TCP loopback. The source is normally
// already in the filesystem cache. Report client and server allocations.
func BenchmarkTransfers(b *testing.B) {
	payload := bytes.Repeat([]byte("0123456789abcdef"), 1<<20)
	for _, mode := range modes {
		b.Run(string(mode), func(b *testing.B) {
			e := setup(b, mode, nil)
			must(b, os.WriteFile(filepath.Join(e.root, "src"), payload, 0600))
			c := e.dial(b)
			b.Run("Read", func(b *testing.B) {
				b.SetBytes(int64(len(payload)))
				b.ReportAllocs()
				for b.Loop() {
					must(b, c.Read(b.Context(), "/src", io.Discard))
				}
			})
			b.Run("Write", func(b *testing.B) {
				b.SetBytes(int64(len(payload)))
				b.ReportAllocs()
				for b.Loop() {
					must(b, c.Write(b.Context(), "/dst", bytes.NewReader(payload)))
				}
			})
		})
	}
}
