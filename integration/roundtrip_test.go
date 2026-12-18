package integration_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io/fs"
	"math/big"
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

type environment struct {
	root   string
	s      *server.Server
	config client.Config
	cert   []byte
	host   ed25519.PrivateKey
	key    ed25519.PrivateKey
}

var modes = []client.Protocol{client.FTP, client.FTPS, client.FTPSImplicit, client.SFTP}

func setup(t testing.TB, protocol client.Protocol, custom func(*server.Config)) *environment {
	t.Helper()
	_, host, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	tmpl := &x509.Certificate{Subject: pkix.Name{CommonName: "GoFTP localhost test"}, SerialNumber: big.NewInt(3), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, tlsKey.Public(), tlsKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	root := t.TempDir()
	cfg := server.Config{Protocol: protocol, Root: root, HostKey: host, TLSConfig: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: tlsKey}}}, Users: []server.User{{Username: "test", Password: "secret", PublicKeys: []crypto.PublicKey{key.Public()}, Permissions: server.ReadWrite}}, DataTimeout: 4 * time.Second, IdleTimeout: 10 * time.Second, AuthTimeout: 5 * time.Second}
	if custom != nil {
		custom(&cfg)
	}
	s, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(l) }()
	t.Cleanup(func() {
		s.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := s.Shutdown(ctx); err != nil {
			t.Error(err)
		}
		if err := <-done; !errors.Is(err, server.ErrClosed) {
			t.Errorf("serve: %v", err)
		}
	})
	cc := client.Config{Protocol: protocol, Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, Username: "test", Password: "secret", Timeout: 5 * time.Second}
	switch protocol {
	case client.SFTP:
		cc.HostKeySHA256 = server.Fingerprint(host.Public())
	case client.FTPS, client.FTPSImplicit:
		cc.TLSConfig = &tls.Config{RootCAs: roots}
	}
	return &environment{root, s, cc, der, host, key}
}

func (e *environment) dial(t testing.TB) *client.Client {
	t.Helper()
	c, err := client.Dial(t.Context(), e.config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestRoundtrip(t *testing.T) {
	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			ctx := t.Context()
			e := setup(t, mode, nil)
			c := e.dial(t)
			must(t, c.Ping(ctx))
			must(t, c.MkdirAll(ctx, "/sub dir/second"))
			p := "/sub dir/second/À test.mxf"
			data := bytes.Repeat([]byte{0, 1, 2, 13, 10, 255, 42}, 820000)
			must(t, c.Write(ctx, p, bytes.NewReader(data)))
			must(t, c.Append(ctx, p, strings.NewReader("tail")))
			data = append(data, []byte("tail")...)
			listing, err := c.List(ctx, "sub dir/second")
			must(t, err)
			if len(listing) != 1 || listing[0].Name != "À test.mxf" || listing[0].Size != int64(len(data)) {
				t.Fatalf("bad list %+v", listing)
			}
			var dst bytes.Buffer
			must(t, c.Read(ctx, p, &dst, client.TransferOptions{Offset: 17}))
			if !bytes.Equal(dst.Bytes(), data[17:]) {
				t.Fatalf("bad read %d/%d", dst.Len(), len(data))
			}
			src := filepath.Join(t.TempDir(), "file")
			must(t, os.WriteFile(src, data, 0600))
			var progress client.Progress
			must(t, c.Upload(ctx, src, "/copy", client.TransferOptions{Verify: true, Progress: func(p client.Progress) { progress = p }}))
			if progress.Transferred != int64(len(data)) {
				t.Fatalf("progress %+v", progress)
			}
			out := filepath.Join(t.TempDir(), "out")
			must(t, os.WriteFile(out+".goftp-part", data[:4321], 0600))
			sum := sha256.Sum256(data)
			must(t, c.Download(ctx, "/copy", out, client.TransferOptions{Resume: true, ExpectedSHA256: hex.EncodeToString(sum[:])}))
			b, err := os.ReadFile(out)
			must(t, err)
			if !bytes.Equal(b, data) {
				t.Fatal("resume mismatch")
			}
			must(t, c.Rename(ctx, "/copy", "/moved"))
			must(t, c.Remove(ctx, "/moved"))
			must(t, c.RemoveAll(ctx, "sub dir"))
			exists, err := c.Exists(ctx, p)
			must(t, err)
			if exists {
				t.Fatal("file still exists")
			}
			must(t, c.Close())
			if !errors.Is(c.Ping(ctx), client.ErrClosed) {
				t.Fatal("closed connection reused")
			}
		})
	}
}

func TestActiveAndSessionReuse(t *testing.T) {
	for _, mode := range []client.Protocol{client.FTP, client.FTPS, client.FTPSImplicit} {
		t.Run(string(mode), func(t *testing.T) {
			e := setup(t, mode, func(cfg *server.Config) { cfg.EnableActiveMode = true; cfg.RequireSessionReuse = mode != client.FTP })
			e.config.ActiveMode = true
			c := e.dial(t)
			must(t, c.Write(t.Context(), "/a", strings.NewReader("abc")))
			var b bytes.Buffer
			must(t, c.Read(t.Context(), "/a", &b))
			if b.String() != "abc" {
				t.Fatal("active data mismatch")
			}
		})
	}
}

func TestDirectory(t *testing.T) {
	for _, mode := range []client.Protocol{client.FTP, client.SFTP} {
		t.Run(string(mode), func(t *testing.T) {
			c := setup(t, mode, nil).dial(t)
			src, dst := t.TempDir(), t.TempDir()
			for _, p := range []string{"a", "b", "c/d", "c/e"} {
				must(t, os.MkdirAll(filepath.Dir(filepath.Join(src, p)), 0755))
				must(t, os.WriteFile(filepath.Join(src, p), []byte(p), 0600))
			}
			must(t, c.UploadDir(t.Context(), src, "/r"))
			must(t, c.DownloadDir(t.Context(), "/r", dst))
			for _, p := range []string{"a", "b", "c/d", "c/e"} {
				b, err := os.ReadFile(filepath.Join(dst, p))
				must(t, err)
				if string(b) != p {
					t.Fatal("tree mismatch")
				}
			}
		})
	}
}

func TestIdentity(t *testing.T) {
	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			e := setup(t, mode, nil)
			cfg := e.config
			cfg.Password = "wrong"
			if c, err := client.Dial(t.Context(), cfg); !errors.Is(err, client.ErrAuthentication) {
				t.Fatalf("wrong password: %v %v", c, err)
			}
			switch mode {
			case client.SFTP:
				cfg = e.config
				cfg.HostKeySHA256 = "wrong"
				if _, err := client.Dial(t.Context(), cfg); !errors.Is(err, client.ErrHostKey) {
					t.Fatal(err)
				}
				e.config.PrivateKey = e.key
				e.config.Password = ""
				e.dial(t)
			case client.FTPS, client.FTPSImplicit:
				cfg = e.config
				cfg.TLSConfig = nil
				if _, err := client.Dial(t.Context(), cfg); err == nil {
					t.Fatal("accepted untrusted certificate")
				}
			}
		})
	}
}

func TestPermissions(t *testing.T) {
	for _, mode := range []client.Protocol{client.FTP, client.SFTP} {
		t.Run(string(mode), func(t *testing.T) {
			e := setup(t, mode, func(cfg *server.Config) { cfg.Users[0].Permissions = server.ReadOnly })
			must(t, os.WriteFile(filepath.Join(e.root, "original"), []byte("content"), 0600))
			c := e.dial(t)
			if err := c.Write(t.Context(), "original", strings.NewReader("other")); !errors.Is(err, fs.ErrPermission) {
				t.Fatalf("write: %v", err)
			}
			if err := c.Remove(t.Context(), "original"); !errors.Is(err, fs.ErrPermission) {
				t.Fatalf("delete: %v", err)
			}
			if err := c.Rename(t.Context(), "original", "other"); !errors.Is(err, fs.ErrPermission) {
				t.Fatalf("rename: %v", err)
			}
			var b bytes.Buffer
			must(t, c.Read(t.Context(), "original", &b))
			if b.String() != "content" {
				t.Fatal("file changed")
			}
		})
	}
}

func TestQuotaAndEvents(t *testing.T) {
	for _, mode := range []client.Protocol{client.FTP, client.SFTP} {
		t.Run(string(mode), func(t *testing.T) {
			var mu sync.Mutex
			events := map[server.EventType]bool{}
			e := setup(t, mode, func(cfg *server.Config) {
				cfg.Users[0].Quota = 10
				cfg.OnEvent = func(ev server.Event) { mu.Lock(); events[ev.Type] = true; mu.Unlock() }
			})
			c := e.dial(t)
			must(t, c.Write(t.Context(), "/a", strings.NewReader("original")))
			if err := c.Write(t.Context(), "/a", strings.NewReader("too much content")); err == nil {
				t.Fatal("exceeded quota")
			}
			b, err := os.ReadFile(filepath.Join(e.root, "a"))
			must(t, err)
			if string(b) != "original" {
				t.Fatal("original lost")
			}
			mu.Lock()
			defer mu.Unlock()
			for _, kind := range []server.EventType{server.Connected, server.Authenticated, server.TransferStarted, server.TransferCompleted, server.TransferFailed, server.FileCreated} {
				if !events[kind] {
					t.Errorf("missing event %s", kind)
				}
			}
		})
	}
}
