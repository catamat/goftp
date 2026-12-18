package client

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"path"
	"strconv"
	"strings"
	"time"

	"context"

	"github.com/catamat/goftp/internal/wire"
)

type ftpConn struct {
	s       *session
	control net.Conn
	reader  *bufio.Reader
	tls     *tls.Config
	feat    map[string]string
}

func openFTP(s *session) (*ftpConn, error) {
	f := &ftpConn{s: s, control: s.conn, feat: make(map[string]string)}
	cfg := s.cfg
	if cfg.TLSConfig != nil {
		f.tls = cfg.TLSConfig.Clone()
		// Keep session tickets private to this control connection.
		f.tls.ClientSessionCache = tls.NewLRUClientSessionCache(8)
	}
	if cfg.Protocol == FTPSImplicit {
		if err := f.secure(); err != nil {
			return nil, err
		}
	}
	f.reader = bufio.NewReaderSize(f.control, 16<<10)
	if _, err := f.expect("", 220); err != nil {
		return nil, err
	}
	if cfg.Protocol == FTPS {
		if _, err := f.expect("AUTH TLS", 234); err != nil {
			return nil, err
		}
		if f.reader.Buffered() != 0 {
			return nil, wire.ErrProtocol
		}
		if err := f.secure(); err != nil {
			return nil, err
		}
		f.reader.Reset(f.control)
	}
	code, _, err := f.cmd("USER " + cfg.Username)
	if err != nil {
		return nil, err
	}
	if code == 331 {
		code, _, err = f.cmd("PASS " + cfg.Password)
		if err != nil {
			return nil, err
		}
	}
	if code != 230 {
		return nil, ErrAuthentication
	}
	if f.tls != nil {
		for _, op := range []string{"PBSZ 0", "PROT P"} {
			if _, err = f.expect(op, 200); err != nil {
				return nil, err
			}
		}
	}
	if _, err = f.expect("TYPE I", 200); err != nil {
		return nil, err
	}
	code, info, err := f.cmd("FEAT")
	if err != nil {
		return nil, err
	}
	if code == 211 {
		for _, line := range strings.Split(info, "\n") {
			name, arg, _ := strings.Cut(strings.ToUpper(strings.TrimSpace(line)), " ")
			f.feat[name] = arg
		}
	}
	if f.has("UTF8") {
		if _, _, err = f.cmd("OPTS UTF8 ON"); err != nil {
			return nil, err
		}
	}
	return f, nil
}

func (f *ftpConn) secure() error {
	c := tls.Client(f.control, f.tls)
	if err := c.HandshakeContext(f.s.ctx); err != nil {
		return err
	}
	f.control = c
	return nil
}

func (f *ftpConn) has(name string) bool { _, ok := f.feat[name]; return ok }
func (f *ftpConn) features() Capabilities {
	return Capabilities{Resume: f.has("REST"), Append: true, MLSD: f.has("MLST") || f.has("MLSD"), SHA256: strings.Contains(f.feat["HASH"], "SHA-256")}
}

func (f *ftpConn) cmd(cmd string) (int, string, error) {
	if cmd != "" {
		if !wire.Text(cmd) {
			return 0, "", fs.ErrInvalid
		}
		if _, err := io.WriteString(f.control, cmd+"\r\n"); err != nil {
			return 0, "", err
		}
	}
	var msg strings.Builder
	var code int
	for msg.Len() < 256<<10 {
		b, err := f.reader.ReadSlice('\n')
		if err != nil {
			return 0, "", err
		}
		line := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
		if code == 0 {
			if len(line) < 3 {
				return 0, "", wire.ErrProtocol
			}
			code, err = strconv.Atoi(line[:3])
			if err != nil || code < 100 || code > 599 {
				return 0, "", wire.ErrProtocol
			}
			if len(line) == 3 {
				return code, "", nil
			}
			switch line[3] {
			case ' ':
				return code, line[4:], nil
			case '-':
				line = line[4:]
			default:
				return 0, "", wire.ErrProtocol
			}
		} else if strings.HasPrefix(line, strconv.Itoa(code)+" ") {
			msg.WriteString(line[4:])
			return code, msg.String(), nil
		}
		msg.WriteString(line)
		msg.WriteByte('\n')
	}
	return 0, "", wire.ErrProtocol
}

func (f *ftpConn) failure(cmd string, code int, msg string) error {
	op, name, _ := strings.Cut(cmd, " ")
	if op == "PASS" || op == "USER" {
		return ErrAuthentication
	}
	cause := wire.ErrProtocol
	low := strings.ToLower(msg)
	switch code {
	case 530:
		cause = ErrAuthentication
	case 500, 501, 502, 504:
		cause = ErrUnsupported
	case 550, 553:
		switch {
		case strings.Contains(low, "exist") && !strings.Contains(low, "not exist"):
			cause = fs.ErrExist
		case strings.Contains(low, "denied") || strings.Contains(low, "permission") || strings.Contains(low, "allowed"):
			cause = fs.ErrPermission
		default:
			cause = fs.ErrNotExist
		}
	case 421, 425, 426:
		cause = io.ErrUnexpectedEOF
	}
	return &Error{Protocol: f.s.cfg.Protocol, Op: op, Path: name, Code: code, Err: cause}
}

func (f *ftpConn) expect(cmd string, want ...int) (string, error) {
	code, msg, err := f.cmd(cmd)
	if err != nil {
		return "", err
	}
	for _, n := range want {
		if n == code {
			return msg, nil
		}
	}
	return "", f.failure(cmd, code, msg)
}

func (f *ftpConn) ping() error { _, err := f.expect("NOOP", 200); return err }
func (f *ftpConn) mutate(op, p, to string) error {
	var err error
	switch op {
	case "mkdir":
		_, err = f.expect("MKD "+p, 257, 250)
	case "rename":
		if _, err = f.expect("RNFR "+p, 350); err == nil {
			_, err = f.expect("RNTO "+to, 250)
		}
	case "remove":
		_, err = f.expect("DELE "+p, 250)
	case "rmdir":
		_, err = f.expect("RMD "+p, 250)
	default:
		return ErrUnsupported
	}
	return err
}

func (f *ftpConn) checksum(p string) (string, error) {
	if !f.features().SHA256 {
		return "", ErrUnsupported
	}
	if _, err := f.expect("OPTS HASH SHA-256", 200); err != nil {
		return "", err
	}
	msg, err := f.expect("HASH "+p, 213)
	if err != nil {
		return "", err
	}
	for _, s := range strings.Fields(msg) {
		if len(s) == 64 {
			return strings.ToLower(s), nil
		}
	}
	return "", wire.ErrProtocol
}

func dataPort(code int, msg string) (int, error) {
	_, s, ok := strings.Cut(msg, "(")
	s, _, end := strings.Cut(s, ")")
	if !ok || !end || len(s) < 5 {
		return 0, wire.ErrProtocol
	}
	if code == 229 {
		if s[0] != s[1] || s[0] != s[2] || s[0] != s[len(s)-1] {
			return 0, wire.ErrProtocol
		}
		n, err := strconv.ParseUint(s[3:len(s)-1], 10, 16)
		if err != nil || n == 0 {
			return 0, wire.ErrProtocol
		}
		return int(n), nil
	}
	fields := strings.Split(s, ",")
	if len(fields) != 6 {
		return 0, wire.ErrProtocol
	}
	n := 0
	for i, v := range fields {
		b, err := strconv.ParseUint(strings.TrimSpace(v), 10, 8)
		if err != nil {
			return 0, wire.ErrProtocol
		}
		if i >= 4 {
			n = n*256 + int(b)
		}
	}
	if n == 0 {
		return 0, wire.ErrProtocol
	}
	return n, nil
}

func (f *ftpConn) passive() (net.Conn, error) {
	peer := f.control.RemoteAddr().(*net.TCPAddr)
	code, msg, err := f.cmd("EPSV")
	if err != nil {
		return nil, err
	}
	if code != 229 {
		if peer.IP.To4() == nil || code < 500 {
			return nil, f.failure("EPSV", code, msg)
		}
		msg, err = f.expect("PASV", 227)
		if err != nil {
			return nil, err
		}
		code = 227
	}
	port, err := dataPort(code, msg)
	if err != nil {
		return nil, err
	}
	// A PASV reply cannot redirect the client to a different host.
	addr := net.TCPAddr{IP: peer.IP, Zone: peer.Zone, Port: port}
	dialer := net.Dialer{Timeout: f.s.cfg.Timeout}
	return dialer.DialContext(f.s.ctx, "tcp", addr.String())
}

func (f *ftpConn) active() (*net.TCPListener, error) {
	local := f.control.LocalAddr().(*net.TCPAddr)
	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: local.IP, Zone: local.Zone})
	if err != nil {
		return nil, err
	}
	ip := local.IP
	if f.s.cfg.ActiveAddress != "" {
		ip = net.ParseIP(f.s.cfg.ActiveAddress)
		if ip == nil {
			l.Close()
			return nil, fs.ErrInvalid
		}
	}
	port := l.Addr().(*net.TCPAddr).Port
	family := 2
	if ip.To4() != nil {
		family = 1
	}
	_, err = f.expect(fmt.Sprintf("EPRT |%d|%s|%d|", family, ip, port), 200)
	if errors.Is(err, ErrUnsupported) && family == 1 {
		_, err = f.expect(fmt.Sprintf("PORT %s,%d,%d", strings.ReplaceAll(ip.String(), ".", ","), port/256, port%256), 200)
	}
	if err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (f *ftpConn) data(cmd string, offset int64, fn func(net.Conn) error) error {
	var l *net.TCPListener
	var conn net.Conn
	var err error
	if f.s.cfg.ActiveMode {
		l, err = f.active()
		if err != nil {
			return err
		}
		defer l.Close()
		stop := context.AfterFunc(f.s.ctx, func() { l.Close() })
		defer stop()
	} else {
		conn, err = f.passive()
		if err != nil {
			return err
		}
		defer conn.Close()
	}
	if offset > 0 {
		if _, err = f.expect(fmt.Sprintf("REST %d", offset), 350); err != nil {
			return err
		}
	}
	if _, err = f.expect(cmd, 125, 150); err != nil {
		return err
	}
	if l != nil {
		l.SetDeadline(time.Now().Add(f.s.cfg.Timeout))
		conn, err = l.Accept()
		if err != nil {
			return err
		}
		defer conn.Close()
		if !conn.RemoteAddr().(*net.TCPAddr).IP.Equal(f.control.RemoteAddr().(*net.TCPAddr).IP) {
			return fs.ErrPermission
		}
	}
	raw := conn
	stop := context.AfterFunc(f.s.ctx, func() { raw.Close() })
	defer stop()
	conn = wire.NewIdleConn(raw, f.s.cfg.Timeout)
	if f.tls != nil {
		secure := tls.Client(conn, f.tls)
		if err = secure.HandshakeContext(f.s.ctx); err != nil {
			return err
		}
		conn = secure
	}
	if err = fn(conn); err != nil {
		return err
	}
	if err = conn.Close(); err != nil {
		return err
	}
	_, err = f.expect("", 226, 250)
	return err
}

func (f *ftpConn) get(p string, w io.Writer, offset int64) error {
	return f.data("RETR "+p, offset, func(c net.Conn) error { _, err := io.CopyBuffer(w, c, make([]byte, 256<<10)); return err })
}

func (f *ftpConn) put(p string, r io.Reader, offset int64, appendMode bool) error {
	cmd := "STOR "
	if appendMode {
		cmd = "APPE "
	}
	return f.data(cmd+p, offset, func(c net.Conn) error { _, err := io.CopyBuffer(c, r, make([]byte, 256<<10)); return err })
}

func (f *ftpConn) stat(p string) (Entry, error) {
	if f.has("MLST") {
		text, err := f.expect("MLST "+p, 250)
		if err == nil {
			for _, line := range strings.Split(text, "\n") {
				line = strings.TrimLeft(line, " ")
				if strings.Contains(strings.ToLower(line), "type=") {
					e, err := parseMLSD(line)
					e.Name = path.Base(p)
					return e, err
				}
			}
			return Entry{}, wire.ErrProtocol
		}
		if !errors.Is(err, ErrUnsupported) {
			return Entry{}, err
		}
	}
	if p == "/" {
		return Entry{Name: "/", Mode: fs.ModeDir | 0755}, nil
	}
	list, err := f.list(path.Dir(p))
	if err != nil {
		return Entry{}, err
	}
	for _, e := range list {
		if e.Name == path.Base(p) {
			return e, nil
		}
	}
	return Entry{}, fs.ErrNotExist
}
