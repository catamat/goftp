// Package wire contains shared transport and path conventions.
package wire

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"path"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

type Protocol string

const (
	FTP          Protocol = "ftp"
	FTPS         Protocol = "ftps"
	FTPSImplicit Protocol = "ftps-implicit"
	SFTP         Protocol = "sftp"
)

func (p Protocol) Port() int {
	switch p {
	case FTP, FTPS:
		return 21
	case FTPSImplicit:
		return 990
	case SFTP:
		return 22
	}
	return 0
}

var (
	ErrUnsupported = errors.New("goftp: operation not supported")
	ErrAuth        = errors.New("goftp: authentication failed")
	ErrHostKey     = errors.New("goftp: host key verification failed")
	ErrIntegrity   = errors.New("goftp: integrity check failed")
	ErrProtocol    = errors.New("goftp: invalid protocol message")
)

type Entry struct {
	Name    string
	Mode    fs.FileMode
	Size    int64
	ModTime time.Time
}

func (e Entry) IsDir() bool { return e.Mode.IsDir() }
func FromInfo(i fs.FileInfo) Entry {
	return Entry{Name: i.Name(), Mode: i.Mode(), Size: i.Size(), ModTime: i.ModTime()}
}

type Error struct {
	Protocol Protocol
	Op       string
	Path     string
	Code     int
	Err      error
}

func (e *Error) Error() string {
	return fmt.Sprintf("goftp: %s %s %q (%d): %v", e.Protocol, e.Op, e.Path, e.Code, e.Err)
}

func (e *Error) Unwrap() error { return e.Err }

func Text(s string) bool {
	return len(s) <= 8192 && utf8.ValidString(s) && !strings.ContainsAny(s, "\x00\r\n")
}

func Name(s string) bool {
	return s != "" && s != "." && s != ".." && Text(s) && !strings.ContainsAny(s, "/\\")
}

func Path(cwd, p string) (string, error) {
	if !Text(p) || p == "" || strings.Contains(p, "\\") {
		return "", fs.ErrInvalid
	}
	if !path.IsAbs(p) {
		p = cwd + "/" + p
	}
	var parts []string
	for _, s := range strings.Split(p, "/") {
		switch s {
		case "", ".":
			continue
		case "..":
			if len(parts) == 0 {
				return "", fs.ErrPermission
			}
			parts = parts[:len(parts)-1]
		default:
			parts = append(parts, s)
		}
	}
	return "/" + strings.Join(parts, "/"), nil
}

// IdleConn renews only the deadline of the direction making progress.
type IdleConn struct {
	net.Conn
	timeout atomic.Int64
}

func NewIdleConn(conn net.Conn, timeout time.Duration) *IdleConn {
	c := &IdleConn{Conn: conn}
	c.timeout.Store(int64(timeout))
	return c
}

// StartIdleTimeout replaces the authentication deadline, including for a
// background SSH read that may already be waiting on the socket.
func (c *IdleConn) StartIdleTimeout(timeout time.Duration) {
	c.timeout.Store(int64(timeout))
	c.SetDeadline(time.Now().Add(timeout))
}

func (c *IdleConn) Read(p []byte) (int, error) {
	if timeout := time.Duration(c.timeout.Load()); timeout > 0 {
		c.SetReadDeadline(time.Now().Add(timeout))
	}
	return c.Conn.Read(p)
}

func (c *IdleConn) Write(p []byte) (int, error) {
	if timeout := time.Duration(c.timeout.Load()); timeout > 0 {
		c.SetWriteDeadline(time.Now().Add(timeout))
	}
	return c.Conn.Write(p)
}

func Write(w io.Writer, b []byte) error {
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}
