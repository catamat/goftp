package client

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"io/fs"
	"testing"
)

func TestInvalidConfig(t *testing.T) {
	for _, c := range []Config{
		{}, {Host: "localhost", Protocol: SFTP, Username: "test"},
		{Host: "localhost", Protocol: FTPS, Username: "test", TLSConfig: &tls.Config{InsecureSkipVerify: true}},
		{Host: "localhost", Protocol: FTP, Username: "test\r\n"},
		{Host: "localhost", Protocol: FTP, Username: "test", TLSConfig: &tls.Config{}},
	} {
		if _, err := Dial(t.Context(), c); err == nil {
			t.Fatalf("invalid configuration accepted: %v", c.Protocol)
		}
	}
}

func TestListFallbacks(t *testing.T) {
	for _, line := range []string{"-rw-r--r-- 1 owner group 123 Jan  2 12:45 title one", "-rw-r--r--   2 test test 123 Mar 28 2026 title one", "02-03-26  08:51PM           123 title one"} {
		e, err := parseList(line)
		if err != nil || e.Name != "title one" || e.Size != 123 || e.ModTime.IsZero() {
			t.Errorf("%q: %+v %v", line, e, err)
		}
	}
	e, err := parseMLSD("type=dir;modify=20261209110000; name with spaces")
	if err != nil || !e.IsDir() || e.Name != "name with spaces" || e.ModTime.IsZero() {
		t.Fatal(e, err)
	}
	l, err := parseList("lrwxrwxrwx 1 root root 8 Jan  2 12:45 shortcut -> /target")
	if err != nil || l.Mode&fs.ModeSymlink == 0 || l.Name != "shortcut" {
		t.Fatal(l, err)
	}
}

func TestRetry(t *testing.T) {
	calls := 0
	err := retry(context.Background(), 1, func() error {
		calls++
		if calls == 1 {
			return io.ErrUnexpectedEOF
		}
		return nil
	})
	if err != nil || calls != 2 {
		t.Fatal(err, calls)
	}
	calls = 0
	err = retry(context.Background(), 2, func() error { calls++; return fs.ErrPermission })
	if !errors.Is(err, fs.ErrPermission) || calls != 1 {
		t.Fatal(err, calls)
	}
}

func FuzzListings(f *testing.F) {
	for _, seed := range []string{"type=file;size=423; name", "-rw-r--r-- 1 user group 0 Feb 28 2025 x", "04-02-26  10:30AM <DIR> file", "🌎", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, line string) {
		for _, parse := range []func(string) (Entry, error){parseList, parseMLSD} {
			if e, err := parse(line); err == nil && e.Size < 0 {
				t.Fatal("negative size")
			}
		}
	})
}

func FuzzPassiveReply(f *testing.F) {
	f.Add("Entering Passive Mode (127,0,0,1,100,1)")
	f.Add("(|||30000|)")
	f.Fuzz(func(t *testing.T, msg string) {
		for _, code := range []int{227, 229} {
			if port, err := dataPort(code, msg); err == nil && (port < 1 || port > 65535) {
				t.Fatal(port)
			}
		}
	})
}
