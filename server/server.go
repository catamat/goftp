// Package server serves directories over FTP, explicit or implicit FTPS, and
// SFTP. Users, authorization and transfer monitoring are shared by listeners.
package server

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/catamat/goftp/internal/ssh"
	"github.com/catamat/goftp/internal/transfer"
	"github.com/catamat/goftp/internal/wire"
)

type (
	Protocol = wire.Protocol
	Progress = transfer.Progress
	Entry    = wire.Entry
)

const (
	FTP          = wire.FTP
	FTPS         = wire.FTPS
	FTPSImplicit = wire.FTPSImplicit
	SFTP         = wire.SFTP
)

var ErrClosed = net.ErrClosed
var ErrAuthentication = wire.ErrAuth

// Permissions are additive. Zero grants no operations.
type Permissions uint32

const (
	List Permissions = 1 << iota
	Read
	Write
	Overwrite
	Append
	Delete
	Rename
	Mkdir
	ReadOnly   = List | Read
	UploadOnly = Write | Mkdir
	ReadWrite  = ReadOnly | Write | Overwrite | Append | Delete | Rename | Mkdir
)

// User grants access to Root or an application-provided filesystem. Leave
// Password empty to disable static password login for this user.
type User struct {
	Username, Password, Root string
	PublicKeys               []crypto.PublicKey
	Permissions              Permissions
	Quota                    int64
	Filesystem               Filesystem
}

// Credentials contains either a password or a verified SSH public key.
// Check the method as well as the username before granting access.
type Credentials struct {
	Username, Password, RemoteAddr string
	PublicKey                      crypto.PublicKey
	Protocol                       Protocol
}

// Config selects the default listener and the users shared across protocols.
// Exactly one of Users and Authenticate must be set. Callbacks run on the
// serving goroutines and must be safe to invoke concurrently.
type Config struct {
	Protocol                                             Protocol
	Address                                              string
	Root                                                 string
	Users                                                []User
	Authenticate                                         func(context.Context, Credentials) (User, error)
	TLSConfig                                            *tls.Config
	HostKey                                              crypto.Signer
	PassiveIP                                            string
	PassivePortMin, PassivePortMax                       int
	EnableActiveMode                                     bool
	RequireSessionReuse                                  bool
	MaxConnections, MaxConnectionsPerIP, MaxAuthAttempts int
	IdleTimeout, AuthTimeout, DataTimeout                time.Duration
	BandwidthLimit                                       int64
	OnEvent                                              func(Event)
	Logger                                               *slog.Logger
}

// Server owns its listeners and authenticated sessions.
type Server struct {
	cfg          Config
	mu           sync.Mutex
	closed       bool
	listeners    map[net.Listener]struct{}
	sessions     map[uint64]*session
	next         uint64
	wg           sync.WaitGroup
	failures     map[string]failures
	storageMu    sync.Mutex
	reservations map[uploadKey]int64
}

type failures struct {
	since time.Time
	n     int
}

type session struct {
	server    *Server
	conn      net.Conn
	ctx       context.Context
	cancel    context.CancelFunc
	info      Session
	user      User
	fs        Filesystem
	clos      io.Closer
	transfers map[uint64]Transfer
}

// ParsePrivateKey reads an Ed25519 or RSA key in OpenSSH or PKCS#8 format.
func ParsePrivateKey(data, passphrase []byte) (crypto.Signer, error) {
	return ssh.ParsePrivateKey(data, passphrase)
}

// ParsePublicKey reads a single OpenSSH public key without authorized_keys options.
func ParsePublicKey(data []byte) (crypto.PublicKey, error) { return ssh.ParsePublicKey(data) }
func Fingerprint(k crypto.PublicKey) string                { return ssh.Fingerprint(k) }

// New validates configuration. It never binds a socket or creates a directory.
func New(cfg Config) (*Server, error) {
	if cfg.Protocol.Port() == 0 || cfg.MaxConnections < 0 || cfg.MaxConnectionsPerIP < 0 || cfg.MaxAuthAttempts < 0 || cfg.MaxAuthAttempts > 100 ||
		cfg.IdleTimeout < 0 || cfg.AuthTimeout < 0 || cfg.DataTimeout < 0 || cfg.BandwidthLimit < 0 ||
		cfg.PassivePortMin < 0 || cfg.PassivePortMax < cfg.PassivePortMin || cfg.PassivePortMax > 65535 ||
		cfg.PassivePortMin == 0 && cfg.PassivePortMax != 0 || cfg.PassiveIP != "" && net.ParseIP(cfg.PassiveIP).To4() == nil {
		return nil, fmt.Errorf("goftp: invalid server configuration")
	}
	if cfg.MaxConnections == 0 {
		cfg.MaxConnections = 128
	}
	if cfg.MaxConnectionsPerIP == 0 {
		cfg.MaxConnectionsPerIP = 16
	}
	if cfg.MaxAuthAttempts == 0 {
		cfg.MaxAuthAttempts = 5
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	if cfg.AuthTimeout == 0 {
		cfg.AuthTimeout = 30 * time.Second
	}
	if cfg.DataTimeout == 0 {
		cfg.DataTimeout = 30 * time.Second
	}
	if cfg.Address == "" {
		cfg.Address = fmt.Sprintf("127.0.0.1:%d", cfg.Protocol.Port())
	}
	if cfg.TLSConfig != nil {
		cfg.TLSConfig = cfg.TLSConfig.Clone()
		cfg.TLSConfig.MinVersion = max(cfg.TLSConfig.MinVersion, tls.VersionTLS12)
	}
	if (cfg.Authenticate == nil) == (len(cfg.Users) == 0) {
		return nil, fmt.Errorf("goftp: configure users or an authentication callback")
	}
	names := make(map[string]bool)
	cfg.Users = slices.Clone(cfg.Users)
	for _, u := range cfg.Users {
		if !validUser(cfg, u) || names[u.Username] || u.Password == "" && len(u.PublicKeys) == 0 {
			return nil, fmt.Errorf("goftp: invalid user configuration")
		}
		for _, key := range u.PublicKeys {
			if Fingerprint(key) == "" {
				return nil, fmt.Errorf("goftp: unsupported user key")
			}
		}
		names[u.Username] = true
	}
	s := &Server{cfg: cfg, listeners: make(map[net.Listener]struct{}), sessions: make(map[uint64]*session), failures: make(map[string]failures), reservations: make(map[uploadKey]int64)}
	if err := s.check(cfg.Protocol); err != nil {
		return nil, err
	}
	return s, nil
}

func validUser(cfg Config, u User) bool {
	return u.Username != "" && wire.Text(u.Username) && u.Permissions&^ReadWrite == 0 && u.Quota >= 0 && (u.Filesystem != nil && u.Quota == 0 || u.Filesystem == nil && (u.Root != "" || cfg.Root != ""))
}

func (s *Server) check(p Protocol) error {
	switch p {
	case FTP:
	case FTPS, FTPSImplicit:
		cfg := s.cfg.TLSConfig
		if cfg == nil || len(cfg.Certificates) == 0 && cfg.GetCertificate == nil || cfg.InsecureSkipVerify || cfg.GetConfigForClient != nil || s.cfg.RequireSessionReuse && cfg.SessionTicketsDisabled {
			return fmt.Errorf("goftp: invalid TLS server configuration")
		}
	case SFTP:
		if s.cfg.HostKey == nil || Fingerprint(s.cfg.HostKey.Public()) == "" {
			return fmt.Errorf("goftp: an SSH host key is required")
		}
	default:
		return wire.ErrUnsupported
	}
	return nil
}

// ListenAndServe listens on Config.Address until the server stops.
func (s *Server) ListenAndServe() error {
	l, err := net.Listen("tcp", s.cfg.Address)
	if err != nil {
		return err
	}
	return s.Serve(l)
}

// Serve accepts TCP connections on l using the configured protocol.
func (s *Server) Serve(l net.Listener) error { return s.ServeProtocol(l, s.cfg.Protocol) }

// ServeProtocol owns l. Multiple calls may serve different protocols at once.
func (s *Server) ServeProtocol(l net.Listener, p Protocol) error {
	defer l.Close()
	if err := s.check(p); err != nil {
		return err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrClosed
	}
	s.listeners[l] = struct{}{}
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.listeners, l); s.mu.Unlock() }()
	for {
		conn, err := l.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return ErrClosed
			}
			return err
		}
		if !s.accept(conn, p) {
			conn.Close()
		}
	}
}

func (s *Server) accept(conn net.Conn, p Protocol) bool {
	peer, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return false
	}
	if _, ok := conn.LocalAddr().(*net.TCPAddr); !ok {
		return false
	}
	ip := peer.IP.String()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || len(s.sessions) >= s.cfg.MaxConnections || s.blocked(ip) {
		return false
	}
	n := 0
	for _, c := range s.sessions {
		if c.info.IP == ip {
			n++
		}
	}
	if n >= s.cfg.MaxConnectionsPerIP {
		return false
	}
	s.next++
	ctx, cancel := context.WithCancel(context.Background())
	c := &session{server: s, conn: conn, ctx: ctx, cancel: cancel, info: Session{ID: s.next, Protocol: p, RemoteAddr: peer.String(), IP: ip, ConnectedAt: time.Now()}, transfers: make(map[uint64]Transfer)}
	s.sessions[s.next] = c
	s.wg.Go(c.serve)
	return true
}

func (s *Server) blocked(ip string) bool {
	f := s.failures[ip]
	if time.Since(f.since) > time.Minute {
		delete(s.failures, ip)
		return false
	}
	return f.n >= s.cfg.MaxAuthAttempts*3
}

func (c *session) serve() {
	s := c.server
	defer func() {
		c.stop()
		if c.clos != nil {
			c.clos.Close()
		}
		s.mu.Lock()
		delete(s.sessions, c.info.ID)
		s.mu.Unlock()
		c.emit(Disconnected, Transfer{}, "")
	}()
	c.emit(Connected, Transfer{}, "")
	c.conn.SetDeadline(time.Now().Add(s.cfg.AuthTimeout))
	if c.info.Protocol == SFTP {
		// The initial handshake has an absolute deadline. Normal idle deadlines
		// are enabled by login once credentials have been verified.
		conn := wire.NewIdleConn(c.conn, 0)
		ch, err := ssh.Server(conn, s.cfg.HostKey, s.cfg.MaxAuthAttempts, func(user, pw string, key crypto.PublicKey) bool {
			if !c.login(user, pw, key) {
				return false
			}
			conn.StartIdleTimeout(s.cfg.IdleTimeout)
			return true
		})
		if err == nil {
			defer ch.Close()
			c.serveSFTP(ch)
		}
		return
	}
	c.serveFTP()
}

func (c *session) login(name, password string, key crypto.PublicKey) bool {
	s := c.server
	var u User
	var ok bool
	s.mu.Lock()
	blocked := s.blocked(c.info.IP)
	s.mu.Unlock()
	if blocked || !wire.Text(name) || name == "" {
		return false
	}
	if s.cfg.Authenticate != nil {
		ctx, cancel := context.WithDeadline(c.ctx, c.info.ConnectedAt.Add(s.cfg.AuthTimeout))
		defer cancel()
		var err error
		u, err = s.cfg.Authenticate(ctx, Credentials{Username: name, Password: password, RemoteAddr: c.info.RemoteAddr, PublicKey: key, Protocol: c.info.Protocol})
		u.Username = name
		ok = err == nil && ctx.Err() == nil && validUser(s.cfg, u)
	} else {
		for _, user := range s.cfg.Users {
			if user.Username != name {
				continue
			}
			u = user
			if key == nil {
				a, b := sha256.Sum256([]byte(user.Password)), sha256.Sum256([]byte(password))
				ok = user.Password != "" && subtle.ConstantTimeCompare(a[:], b[:]) == 1
			} else {
				for _, allowed := range user.PublicKeys {
					if Fingerprint(key) == Fingerprint(allowed) {
						ok = true
						break
					}
				}
			}
			break
		}
	}
	if ok {
		if u.Root == "" {
			u.Root = s.cfg.Root
		}
		c.fs = u.Filesystem
		if c.fs == nil {
			disk, err := newDisk(s, u.Root, u.Quota)
			if err != nil {
				ok = false
			} else {
				c.fs = disk
				c.clos = disk
			}
		}
	}
	if !ok {
		s.mu.Lock()
		f := s.failures[c.info.IP]
		if f.n == 0 {
			f.since = time.Now()
		}
		f.n++
		if len(s.failures) >= 4096 {
			for k, v := range s.failures {
				if time.Since(v.since) > time.Minute {
					delete(s.failures, k)
				}
			}
		}
		if len(s.failures) < 4096 || f.n > 1 {
			s.failures[c.info.IP] = f
		}
		s.mu.Unlock()
		c.emit(AuthenticationFailed, Transfer{}, "")
		return false
	}
	u.Password = ""
	c.user = u
	s.mu.Lock()
	c.info.Username = name
	s.mu.Unlock()
	c.conn.SetDeadline(time.Time{})
	c.emit(Authenticated, Transfer{}, "")
	return true
}

func (c *session) stop() { c.cancel(); c.conn.Close() }

// Disconnect terminates one session and its unfinished transfers.
func (s *Server) Disconnect(id uint64) error {
	s.mu.Lock()
	c := s.sessions[id]
	s.mu.Unlock()
	if c == nil {
		return ErrClosed
	}
	c.stop()
	return nil
}

func (s *Server) stop(force bool) {
	s.mu.Lock()
	s.closed = true
	var listeners []net.Listener
	var sessions []*session
	for l := range s.listeners {
		listeners = append(listeners, l)
	}
	for _, c := range s.sessions {
		if force || len(c.transfers) == 0 {
			sessions = append(sessions, c)
		}
	}
	s.mu.Unlock()
	for _, l := range listeners {
		l.Close()
	}
	for _, c := range sessions {
		c.stop()
	}
}

// Close immediately interrupts all sessions and stops accepting connections.
func (s *Server) Close() error { s.stop(true); return nil }

// Shutdown stops listeners, drains current transfers and waits for cleanup.
// Expiration of ctx forces the remaining connections closed.
func (s *Server) Shutdown(ctx context.Context) error {
	s.stop(false)
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		s.Close()
		return ctx.Err()
	}
}
