// Package client transfers files over FTP, explicit or implicit FTPS, and SFTP.
// A Client owns a bounded pool of authenticated sessions and is safe for
// concurrent use. All remote paths use forward slashes.
package client

import (
	"context"
	"crypto"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"path"
	"strconv"
	"sync"
	"time"

	"github.com/catamat/goftp/internal/ssh"
	"github.com/catamat/goftp/internal/transfer"
	"github.com/catamat/goftp/internal/wire"
)

type (
	Protocol = wire.Protocol
	Entry    = wire.Entry
	Error    = wire.Error
	Progress = transfer.Progress
)

const (
	FTP          = wire.FTP
	FTPS         = wire.FTPS
	FTPSImplicit = wire.FTPSImplicit
	SFTP         = wire.SFTP
)

var (
	ErrAuthentication = wire.ErrAuth
	ErrHostKey        = wire.ErrHostKey
	ErrUnsupported    = wire.ErrUnsupported
	ErrIntegrity      = wire.ErrIntegrity
	ErrClosed         = net.ErrClosed
)

// Config selects one remote endpoint. Set HostKeySHA256 or KnownHosts for
// SFTP. A configured private key takes precedence over password authentication.
type Config struct {
	Protocol                  Protocol
	Host                      string
	Port                      int
	Username, Password        string
	PrivateKey                crypto.Signer
	HostKeySHA256, KnownHosts string
	TLSConfig                 *tls.Config
	Timeout                   time.Duration
	MaxConnections            int
	BandwidthLimit            int64
	ActiveMode                bool
	ActiveAddress             string
	SFTPRequests              int
	Logger                    *slog.Logger
}

// Capabilities reports features advertised by the first session.
type Capabilities struct {
	Resume, Append, MLSD, AtomicRename, SHA256 bool
}

type backend interface {
	ping() error
	stat(string) (Entry, error)
	list(string) ([]Entry, error)
	mutate(string, string, string) error
	get(string, io.Writer, int64) error
	put(string, io.Reader, int64, bool) error
	checksum(string) (string, error)
	features() Capabilities
}

// Client manages a pool of sessions for one remote endpoint.
type Client struct {
	cfg    Config
	caps   Capabilities
	tokens chan struct{}
	idle   chan *session
	mu     sync.Mutex
	closed bool
	ctx    context.Context
	cancel context.CancelFunc
}

type session struct {
	idleSince time.Time
	backend
	ctx  context.Context
	conn net.Conn
	cfg  *Config
}

// ParsePrivateKey reads an Ed25519 or RSA key in OpenSSH or PKCS#8 format.
func ParsePrivateKey(data, passphrase []byte) (crypto.Signer, error) {
	return ssh.ParsePrivateKey(data, passphrase)
}

// Fingerprint returns the OpenSSH SHA256 fingerprint of a supported key.
func Fingerprint(k crypto.PublicKey) string { return ssh.Fingerprint(k) }

// Dial connects, checks the server identity and authenticates before returning.
func Dial(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.Protocol.Port() == 0 || cfg.Host == "" || cfg.Port < 0 || cfg.Port > 65535 || cfg.Username == "" || !wire.Text(cfg.Username) || !wire.Text(cfg.Password) ||
		cfg.Timeout < 0 || cfg.MaxConnections < 0 || cfg.MaxConnections > 1024 || cfg.BandwidthLimit < 0 || cfg.SFTPRequests < 0 || cfg.SFTPRequests > 128 {
		return nil, fmt.Errorf("goftp: invalid client configuration")
	}
	if cfg.Port == 0 {
		cfg.Port = cfg.Protocol.Port()
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.MaxConnections == 0 {
		cfg.MaxConnections = 2
	}
	if cfg.SFTPRequests == 0 {
		cfg.SFTPRequests = 16
	}
	if cfg.Protocol == SFTP {
		if cfg.HostKeySHA256 == "" && cfg.KnownHosts == "" {
			return nil, ErrHostKey
		}
		if cfg.ActiveMode || cfg.TLSConfig != nil {
			return nil, fs.ErrInvalid
		}
	} else if cfg.PrivateKey != nil || cfg.HostKeySHA256 != "" || cfg.KnownHosts != "" {
		return nil, fs.ErrInvalid
	}
	if cfg.Protocol == FTP && cfg.TLSConfig != nil {
		return nil, fs.ErrInvalid
	}
	if cfg.Protocol == FTPS || cfg.Protocol == FTPSImplicit {
		if cfg.TLSConfig == nil {
			cfg.TLSConfig = &tls.Config{}
		} else {
			cfg.TLSConfig = cfg.TLSConfig.Clone()
		}
		if cfg.TLSConfig.InsecureSkipVerify {
			return nil, fmt.Errorf("goftp: TLS peer verification is required")
		}
		cfg.TLSConfig.MinVersion = max(cfg.TLSConfig.MinVersion, tls.VersionTLS12)
		if cfg.TLSConfig.ServerName == "" {
			cfg.TLSConfig.ServerName = cfg.Host
		}
	}
	c := &Client{cfg: cfg, tokens: make(chan struct{}, cfg.MaxConnections), idle: make(chan *session, cfg.MaxConnections)}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	if err := c.run(ctx, func(s *session) error { c.caps = s.features(); return nil }); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (c *Client) connect(ctx context.Context) (*session, error) {
	cfg := &c.cfg
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	dialer := net.Dialer{Timeout: cfg.Timeout}
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	s := &session{cfg: cfg, ctx: ctx, conn: wire.NewIdleConn(raw, cfg.Timeout)}
	if cfg.Protocol == SFTP {
		sshConfig := ssh.ClientConfig{
			Username: cfg.Username, Password: cfg.Password, PrivateKey: cfg.PrivateKey,
			HostKeySHA256: cfg.HostKeySHA256, KnownHosts: cfg.KnownHosts,
		}
		var ch io.ReadWriteCloser
		ch, err = sshConfig.Open(s.conn, addr)
		if err == nil {
			s.backend, err = openSFTP(ch, cfg.SFTPRequests)
		}
	} else {
		s.backend, err = openFTP(s)
	}
	if err != nil {
		raw.Close()
		return nil, err
	}
	if cfg.Logger != nil {
		cfg.Logger.Debug("goftp connected", "address", addr, "protocol", cfg.Protocol)
	}
	return s, nil
}

func (c *Client) run(parent context.Context, fn func(*session) error) error {
	select {
	case <-c.ctx.Done():
		return ErrClosed
	case <-parent.Done():
		return parent.Err()
	case c.tokens <- struct{}{}:
	}
	defer func() { <-c.tokens }()
	if c.ctx.Err() != nil {
		return ErrClosed
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	unbind := context.AfterFunc(c.ctx, cancel)
	defer unbind()
	var s *session
	select {
	case s = <-c.idle:
		// An SSH receive loop may have reached its idle deadline while the
		// session was in the pool. Reconnect before sending a new operation.
		if time.Since(s.idleSince) >= c.cfg.Timeout/2 {
			s.conn.Close()
			s = nil
		}
	default:
	}
	if s == nil {
		var err error
		s, err = c.connect(ctx)
		if err != nil {
			if parent.Err() != nil {
				return parent.Err()
			}
			return err
		}
	}
	s.ctx = ctx
	stop := context.AfterFunc(ctx, func() { s.conn.Close() })
	err := fn(s)
	reusable := stop() && ctx.Err() == nil && err == nil
	s.ctx = nil
	c.mu.Lock()
	closed := c.closed
	if reusable && !closed {
		s.idleSince = time.Now()
		c.idle <- s
	}
	c.mu.Unlock()
	if !reusable || closed {
		s.conn.Close()
	}
	if parent.Err() != nil {
		return parent.Err()
	}
	if closed {
		return ErrClosed
	}
	return err
}

// Close interrupts active operations and releases all pooled connections.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		c.cancel()
	}
	for {
		select {
		case s := <-c.idle:
			s.conn.Close()
		default:
			return nil
		}
	}
}

func (c *Client) Capabilities() Capabilities { return c.caps }
func (c *Client) Ping(ctx context.Context) error {
	return c.run(ctx, func(s *session) error { return s.ping() })
}

func remote(name string) (string, error) { return wire.Path("/", name) }
func (c *Client) Stat(ctx context.Context, name string) (Entry, error) {
	p, err := remote(name)
	if err != nil {
		return Entry{}, err
	}
	var e Entry
	err = c.run(ctx, func(s *session) error { var err error; e, err = s.stat(p); return err })
	return e, err
}

func (c *Client) Exists(ctx context.Context, name string) (bool, error) {
	_, err := c.Stat(ctx, name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (c *Client) List(ctx context.Context, name string) ([]Entry, error) {
	p, err := remote(name)
	if err != nil {
		return nil, err
	}
	var result []Entry
	err = c.run(ctx, func(s *session) error { var e error; result, e = s.list(p); return e })
	return result, err
}

func (c *Client) mutate(ctx context.Context, op, name, to string) error {
	p, err := remote(name)
	if err != nil || p == "/" {
		return fs.ErrInvalid
	}
	if op == "rename" {
		to, err = remote(to)
		if err != nil || to == "/" {
			return fs.ErrInvalid
		}
	}
	return c.run(ctx, func(s *session) error { return s.mutate(op, p, to) })
}

func (c *Client) Mkdir(ctx context.Context, p string) error { return c.mutate(ctx, "mkdir", p, "") }
func (c *Client) Rename(ctx context.Context, from, to string) error {
	return c.mutate(ctx, "rename", from, to)
}

func (c *Client) Remove(ctx context.Context, p string) error {
	e, err := c.Stat(ctx, p)
	if err != nil {
		return err
	}
	op := "remove"
	if e.IsDir() {
		op = "rmdir"
	}
	return c.mutate(ctx, op, p, "")
}

func (c *Client) MkdirAll(ctx context.Context, p string) error {
	p, err := remote(p)
	if err != nil {
		return err
	}
	var dirs []string
	for p != "/" {
		e, err := c.Stat(ctx, p)
		if err == nil {
			if !e.IsDir() {
				return fs.ErrExist
			}
			break
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		dirs = append(dirs, p)
		p = path.Dir(p)
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err = c.Mkdir(ctx, dirs[i]); err != nil {
			if e, check := c.Stat(ctx, dirs[i]); check != nil || !e.IsDir() {
				return err
			}
		}
	}
	return nil
}

// Walk visits the starting path and its children without following symbolic links.
func (c *Client) Walk(ctx context.Context, name string, fn func(string, Entry) error) error {
	p, err := remote(name)
	if err != nil {
		return err
	}
	e, err := c.Stat(ctx, p)
	if err != nil {
		return err
	}
	return c.walk(ctx, p, e, fn, false)
}

func (c *Client) walk(ctx context.Context, p string, e Entry, fn func(string, Entry) error, post bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(p) > 8192 {
		return fs.ErrInvalid
	}
	if !post {
		if err := fn(p, e); err != nil {
			if err == fs.SkipDir && e.IsDir() {
				return nil
			}
			return err
		}
	}
	if e.IsDir() {
		list, err := c.List(ctx, p)
		if err != nil {
			return err
		}
		for _, child := range list {
			if !wire.Name(child.Name) {
				return wire.ErrProtocol
			}
			if err = c.walk(ctx, path.Join(p, child.Name), child, fn, post); err != nil {
				return err
			}
		}
	}
	if post {
		return fn(p, e)
	}
	return nil
}

// RemoveAll deletes a subtree in postorder. It refuses the remote root.
func (c *Client) RemoveAll(ctx context.Context, name string) error {
	p, err := remote(name)
	if err != nil || p == "/" {
		return fs.ErrInvalid
	}
	e, err := c.Stat(ctx, p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return c.walk(ctx, p, e, func(name string, e Entry) error {
		op := "remove"
		if e.IsDir() {
			op = "rmdir"
		}
		return c.mutate(ctx, op, name, "")
	}, true)
}
