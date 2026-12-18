package integration_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/catamat/goftp/client"
	"github.com/catamat/goftp/server"
)

func sshConnect(t *testing.T, e *environment, auth ssh.AuthMethod) (*ssh.Client, error) {
	t.Helper()
	addr := net.JoinHostPort(e.config.Host, strconv.Itoa(e.config.Port))
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	must(t, err)
	t.Cleanup(func() { conn.Close() })
	must(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	host, err := ssh.NewPublicKey(e.host.Public())
	must(t, err)
	cfg := &ssh.ClientConfig{
		User: e.config.Username, Auth: []ssh.AuthMethod{auth},
		HostKeyCallback: ssh.FixedHostKey(host),
	}
	c, ch, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		return nil, err
	}
	return ssh.NewClient(c, ch, reqs), nil
}

func TestSSHSubsystemOnly(t *testing.T) {
	e := setup(t, client.SFTP, nil)
	c, err := sshConnect(t, e, ssh.Password(e.config.Password))
	must(t, err)
	defer c.Close()
	if ok, _, err := c.SendRequest("tcpip-forward", true, nil); err != nil || ok {
		t.Fatalf("global forwarding request: accepted=%v err=%v", ok, err)
	}
	if _, _, err := c.OpenChannel("direct-tcpip", nil); err == nil {
		t.Fatal("forwarding channel accepted")
	}
	ch, requests, err := c.OpenChannel("session", nil)
	must(t, err)
	go ssh.DiscardRequests(requests)
	defer ch.Close()
	for _, req := range []struct {
		name, arg string
		want      bool
	}{
		{"shell", "", false},
		{"exec", "test", false},
		{"subsystem", "other", false},
		{"subsystem", "sftp", true},
		{"subsystem", "sftp", false},
		{"shell", "", false},
	} {
		var payload []byte
		if req.arg != "" {
			payload = ssh.Marshal(&struct{ Name string }{req.arg})
		}
		ok, err := ch.SendRequest(req.name, true, payload)
		must(t, err)
		if ok != req.want {
			t.Fatalf("request %q %q: accepted=%v", req.name, req.arg, ok)
		}
	}
	if _, _, err := c.OpenChannel("session", nil); err == nil {
		t.Fatal("second session accepted")
	}
}

// A probe presents a supported public key but declines to sign anything.
type probe struct {
	pub   ssh.PublicKey
	asked bool
}

func (p *probe) PublicKey() ssh.PublicKey { return p.pub }
func (p *probe) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	p.asked = true
	return nil, errors.New("no private key")
}

func TestSSHVerifiedKey(t *testing.T) {
	var calls atomic.Int32
	e := setup(t, client.SFTP, func(cfg *server.Config) {
		want := server.Fingerprint(cfg.Users[0].PublicKeys[0])
		cfg.Users = nil
		cfg.Authenticate = func(ctx context.Context, creds server.Credentials) (server.User, error) {
			calls.Add(1)
			if creds.Password != "" || creds.Username != "test" || server.Fingerprint(creds.PublicKey) != want {
				return server.User{}, server.ErrAuthentication
			}
			return server.User{Permissions: server.ReadOnly}, nil
		}
	})
	key, err := ssh.NewPublicKey(e.key.Public())
	must(t, err)
	p := &probe{pub: key}
	if _, err := sshConnect(t, e, ssh.PublicKeys(p)); err == nil || !p.asked || calls.Load() != 0 {
		t.Fatalf("unsigned key probe: signing requested=%v login calls=%d err=%v", p.asked, calls.Load(), err)
	}
	e.config.PrivateKey = e.key
	c := e.dial(t)
	must(t, c.Ping(t.Context()))
	if n := calls.Load(); n != 1 {
		t.Fatalf("expected one verified login, got %d", n)
	}
}

func TestSSHRSAAndKnownHosts(t *testing.T) {
	host, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	user, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	e := setup(t, client.SFTP, func(cfg *server.Config) {
		cfg.HostKey = host
		cfg.Users[0].Password = ""
		cfg.Users[0].PublicKeys = []crypto.PublicKey{user.Public()}
	})
	e.config.PrivateKey = user
	e.config.HostKeySHA256 = client.Fingerprint(host.Public())
	e.config.KnownHosts = filepath.Join(t.TempDir(), "known_hosts")
	addr := net.JoinHostPort(e.config.Host, strconv.Itoa(e.config.Port))
	writeHost := func(k crypto.PublicKey) {
		t.Helper()
		pub, err := ssh.NewPublicKey(k)
		must(t, err)
		line := knownhosts.Line([]string{addr}, pub)
		must(t, os.WriteFile(e.config.KnownHosts, []byte(line+"\n"), 0600))
	}
	writeHost(user.Public())
	if _, err := client.Dial(t.Context(), e.config); !errors.Is(err, client.ErrHostKey) {
		t.Fatalf("expected a host error for a valid pin and wrong known_hosts entry: %v", err)
	}
	writeHost(host.Public())
	c := e.dial(t)
	must(t, c.Ping(t.Context()))
}

func TestSSHAuthLimit(t *testing.T) {
	e := setup(t, client.SFTP, func(cfg *server.Config) { cfg.MaxAuthAttempts = 1 })
	e.config.Password = "wrong"
	if _, err := client.Dial(t.Context(), e.config); !errors.Is(err, client.ErrAuthentication) {
		t.Fatalf("unexpected authentication error at attempt limit: %v", err)
	}
}
