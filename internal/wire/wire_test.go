package wire

import (
	"path"
	"strings"
	"testing"
)

func FuzzPath(f *testing.F) {
	for _, name := range []string{"one/two", "/../../outside", "x/./a", "..", "/a/..", "/", "\x00", "a\r\nb"} {
		f.Add(name)
	}
	f.Fuzz(func(t *testing.T, name string) {
		p, err := Path("/base", name)
		if err == nil && (!path.IsAbs(p) || path.Clean(p) != p || strings.ContainsAny(p, "\r\n\x00\\")) {
			t.Fatalf("invalid path %q", p)
		}
	})
}

func TestPath(t *testing.T) {
	for _, p := range []string{"../../outside", "/..", "/one/../../", "a\\b", "file\nname", "file\rname", "file\x00name"} {
		if _, err := Path("/base", p); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
}
