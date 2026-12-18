package ssh

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/catamat/goftp/internal/wire"
)

func TestSession(t *testing.T) {
	_, host, _ := ed25519.GenerateKey(rand.Reader)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	for _, tc := range []struct {
		name, pw string
		signer   crypto.Signer
		trust    bool
		want     error
	}{
		{"Password", "test", nil, true, nil},
		{"Key", "", key, true, nil},
		{"BadPassword", "bad", nil, true, wire.ErrAuth},
		{"NoPasswordFallback", "test", other, true, wire.ErrAuth},
		{"HostKey", "test", nil, false, wire.ErrHostKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			done := make(chan error, 1)
			data := bytes.Repeat([]byte("transfer"), 800000)
			go func() {
				conn, e := l.Accept()
				if e != nil {
					done <- e
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				c, e := Server(conn, host, 3, func(u, p string, k crypto.PublicKey) bool {
					return u == "test" && (p == "test" || Fingerprint(k) == Fingerprint(key.Public()))
				})
				if e == nil {
					_, e = io.CopyN(c, c, int64(len(data)))
					// Keep the channel open until the client has received the whole echo.
					if e == nil {
						c.Read(make([]byte, 1))
					}
					c.Close()
				}
				done <- e
			}()
			conn, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			cfg := ClientConfig{Username: "test", Password: tc.pw, PrivateKey: tc.signer, HostKeySHA256: Fingerprint(host.Public())}
			if !tc.trust {
				cfg.HostKeySHA256 = Fingerprint(other.Public())
			}
			ch, err := cfg.Open(conn, l.Addr().String())
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if err != nil {
				conn.Close()
				<-done
				return
			}
			written := make(chan error, 1)
			go func() { _, e := ch.Write(data); written <- e }()
			b := make([]byte, len(data))
			if _, err = io.ReadFull(ch, b); err != nil {
				t.Fatal(err)
			}
			if err = <-written; err != nil || !bytes.Equal(b, data) {
				t.Fatalf("echo failed: %v", err)
			}
			ch.Close()
			if e := <-done; e != nil {
				t.Fatal(e)
			}
		})
	}
}
