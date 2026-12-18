package integration_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/catamat/goftp/client"
	"github.com/catamat/goftp/server"
)

func TestResumeAndIntegrity(t *testing.T) {
	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			ctx := t.Context()
			e := setup(t, mode, nil)
			c := e.dial(t)
			src := filepath.Join(t.TempDir(), "src")
			data := []byte("existing and remaining")
			must(t, os.WriteFile(src, data, 0600))
			must(t, os.WriteFile(filepath.Join(e.root, "a.goftp-part"), data[:7], 0600))
			must(t, c.Upload(ctx, src, "/a", client.TransferOptions{Resume: true}))
			got, err := os.ReadFile(filepath.Join(e.root, "a"))
			must(t, err)
			if !bytes.Equal(data, got) {
				t.Fatal("resume failed")
			}
			dst := filepath.Join(t.TempDir(), "out")
			must(t, os.WriteFile(dst, []byte("previous"), 0600))
			must(t, os.WriteFile(dst+".goftp-part", []byte("wrong"), 0600))
			if err = c.Download(ctx, "a", dst, client.TransferOptions{Resume: true}); !errors.Is(err, client.ErrIntegrity) {
				t.Fatalf("invalid prefix: %v", err)
			}
			got, err = os.ReadFile(dst)
			must(t, err)
			if string(got) != "previous" {
				t.Fatal("damaged prior download")
			}
			must(t, os.WriteFile(filepath.Join(e.root, "a.goftp-part"), []byte("bad"), 0600))
			if err = c.Upload(ctx, src, "a", client.TransferOptions{Resume: true}); !errors.Is(err, client.ErrIntegrity) {
				t.Fatalf("invalid upload prefix: %v", err)
			}
			got, err = os.ReadFile(filepath.Join(e.root, "a"))
			must(t, err)
			if !bytes.Equal(got, data) {
				t.Fatal("damaged prior upload")
			}
		})
	}
}

func TestLargeOffset(t *testing.T) {
	for _, mode := range []client.Protocol{client.FTP, client.SFTP} {
		t.Run(string(mode), func(t *testing.T) {
			e := setup(t, mode, nil)
			f, err := os.Create(filepath.Join(e.root, "sparse"))
			must(t, err)
			defer f.Close()
			const offset = int64(1<<32 + 123)
			if _, err = f.WriteAt([]byte("last bytes"), offset); err != nil {
				t.Skip(err)
			}
			must(t, f.Close())
			c := e.dial(t)
			entry, err := c.Stat(t.Context(), "sparse")
			must(t, err)
			if entry.Size != offset+10 {
				t.Fatal(entry)
			}
			var b bytes.Buffer
			must(t, c.Read(t.Context(), "sparse", &b, client.TransferOptions{Offset: offset}))
			if b.String() != "last bytes" {
				t.Fatal("wrong offset")
			}
		})
	}
}

func TestCancellation(t *testing.T) {
	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			e := setup(t, mode, nil)
			c := e.dial(t)
			dst := filepath.Join(t.TempDir(), "out")
			must(t, os.WriteFile(dst, []byte("original"), 0600))
			must(t, os.WriteFile(filepath.Join(e.root, "file"), make([]byte, 1<<20), 0600))
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			if err := c.Download(ctx, "file", dst, client.TransferOptions{BandwidthLimit: 1024}); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("download: %v", err)
			}
			b, err := os.ReadFile(dst)
			must(t, err)
			if string(b) != "original" {
				t.Fatal("cancelled download replaced target")
			}
			must(t, c.Ping(t.Context()))
		})
	}
}

func TestDraining(t *testing.T) {
	for _, mode := range []client.Protocol{client.FTP, client.SFTP} {
		t.Run(string(mode), func(t *testing.T) {
			started := make(chan struct{}, 1)
			e := setup(t, mode, func(cfg *server.Config) {
				cfg.BandwidthLimit = 32768
				cfg.OnEvent = func(ev server.Event) {
					if ev.Type == server.TransferStarted {
						started <- struct{}{}
					}
				}
			})
			c := e.dial(t)
			done := make(chan error, 1)
			go func() { done <- c.Write(t.Context(), "/a", bytes.NewReader(make([]byte, 16384))) }()
			select {
			case <-started:
			case <-time.After(4 * time.Second):
				t.Fatal("no transfer")
			}
			tr, sessions := e.s.Transfers(), e.s.Sessions()
			if len(tr) != 1 || len(sessions) != 1 || sessions[0].Username != "test" || tr[0].SessionID != sessions[0].ID {
				t.Fatalf("%v %v", tr, sessions)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			must(t, e.s.Shutdown(ctx))
			must(t, <-done)
			if len(e.s.Sessions()) != 0 || len(e.s.Transfers()) != 0 {
				t.Fatal("session leak")
			}
		})
	}
}

func TestUserIsolation(t *testing.T) {
	for _, mode := range []client.Protocol{client.FTP, client.SFTP} {
		t.Run(string(mode), func(t *testing.T) {
			root := t.TempDir()
			e := setup(t, mode, func(cfg *server.Config) {
				cfg.Users = nil
				cfg.Authenticate = func(ctx context.Context, cred server.Credentials) (server.User, error) {
					if cred.Username != "test" || cred.Password != "secret" || cred.Protocol != mode {
						return server.User{}, server.ErrAuthentication
					}
					return server.User{Root: root, Permissions: server.UploadOnly}, nil
				}
			})
			c := e.dial(t)
			must(t, c.Write(t.Context(), "new", strings.NewReader("first")))
			if err := c.Write(t.Context(), "new", strings.NewReader("second")); err == nil {
				t.Fatal("overwrite allowed")
			}
			if _, err := c.List(t.Context(), "/"); err == nil {
				t.Fatal("list allowed")
			}
			if err := c.Read(t.Context(), "new", io.Discard); err == nil {
				t.Fatal("download allowed")
			}
			if err := c.Write(t.Context(), "../escape", strings.NewReader("bad")); err == nil {
				t.Fatal("invalid path accepted")
			}
			b, err := os.ReadFile(filepath.Join(root, "new"))
			must(t, err)
			if string(b) != "first" {
				t.Fatal("file replaced")
			}
			if _, err = os.Stat(filepath.Join(e.root, "new")); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("wrong root")
			}
		})
	}
}

func TestPool(t *testing.T) {
	e := setup(t, client.SFTP, nil)
	e.config.MaxConnections = 2
	c := e.dial(t)
	var wg sync.WaitGroup
	for i := range 10 {
		wg.Go(func() {
			p := fmt.Sprintf("file%d", i)
			if err := c.Write(t.Context(), p, strings.NewReader(p)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(e.s.Sessions()) > 2 {
		t.Fatal("pool exceeded its limit")
	}
	for _, sess := range e.s.Sessions() {
		must(t, e.s.Disconnect(sess.ID))
	}
}

func TestMultipleListeners(t *testing.T) {
	e := setup(t, client.FTP, nil)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	done := make(chan error, 1)
	go func() { done <- e.s.ServeProtocol(l, server.SFTP) }()
	c := e.dial(t)
	must(t, c.Write(t.Context(), "a", strings.NewReader("shared")))
	e.config.Protocol = client.SFTP
	e.config.HostKeySHA256 = server.Fingerprint(e.host.Public())
	e.config.Port = l.Addr().(*net.TCPAddr).Port
	other := e.dial(t)
	var b bytes.Buffer
	must(t, other.Read(t.Context(), "a", &b))
	if b.String() != "shared" {
		t.Fatal("wrong root")
	}
	e.s.Close()
	if err := <-done; !errors.Is(err, server.ErrClosed) {
		t.Fatal(err)
	}
}

func TestBlockedSymlink(t *testing.T) {
	e := setup(t, client.SFTP, nil)
	c := e.dial(t)
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(e.root, "link")); err != nil {
		t.Skip(err)
	}
	if err := c.Write(t.Context(), "link/out", strings.NewReader("x")); err == nil {
		t.Fatal("followed link")
	}
	if _, err := os.Stat(filepath.Join(outside, "out")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
}

// TestLargeDownload exercises the full data path across multiple SSH rekeys.
// It reads a sparse 4 GiB fixture and verifies every byte in the sink.
func TestLargeDownload(t *testing.T) {
	if os.Getenv("GOFTP_LARGE") != "1" {
		t.Skip("set GOFTP_LARGE=1 for full 4 GiB transfers")
	}
	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			e := setup(t, mode, nil)
			f, err := os.Create(filepath.Join(e.root, "large"))
			must(t, err)
			defer f.Close()
			const offset = int64(1<<32 + 123)
			_, err = f.WriteAt([]byte{123}, offset)
			must(t, err)
			must(t, f.Close())
			c := e.dial(t)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			sink := &sparseSink{length: offset + 1}
			must(t, c.Read(ctx, "/large", sink))
			if sink.count != sink.length {
				t.Fatalf("received %d of %d", sink.count, sink.length)
			}
		})
	}
}

type sparseSink struct{ count, length int64 }

func (s *sparseSink) Write(b []byte) (int, error) {
	n := len(b)
	s.count += int64(n)
	if s.count == s.length && len(b) > 0 {
		if b[len(b)-1] != 123 {
			return 0, client.ErrIntegrity
		}
		b = b[:len(b)-1]
	}
	for _, v := range b {
		if v != 0 {
			return 0, client.ErrIntegrity
		}
	}
	return n, nil
}
