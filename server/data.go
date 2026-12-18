package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/catamat/goftp/internal/transfer"
	"github.com/catamat/goftp/internal/wire"
)

func (f *ftpSession) resetData() {
	if f.passive != nil {
		f.passive.Close()
		f.passive = nil
	}
	f.address = nil
}

func (f *ftpSession) listenData(op string) error {
	f.resetData()
	local := f.conn.LocalAddr().(*net.TCPAddr)
	ip := local.IP
	cfg := &f.server.cfg
	if op == "PASV" && ip.To4() == nil {
		return f.reply(522, "Use EPSV")
	}
	for port := cfg.PassivePortMin; port <= cfg.PassivePortMax; port++ {
		l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: ip, Port: port, Zone: local.Zone})
		if err != nil {
			continue
		}
		f.passive = l
		n := l.Addr().(*net.TCPAddr).Port
		if op == "EPSV" {
			return f.reply(229, fmt.Sprintf("Entering Extended Passive Mode (|||%d|)", n))
		}
		if cfg.PassiveIP != "" {
			ip = net.ParseIP(cfg.PassiveIP)
		}
		return f.reply(227, fmt.Sprintf("Entering Passive Mode (%s,%d,%d)", strings.ReplaceAll(ip.String(), ".", ","), n/256, n%256))
	}
	return f.reply(425, "No passive port available")
}

func (f *ftpSession) activeData(op, arg string) error {
	f.resetData()
	if !f.server.cfg.EnableActiveMode {
		return f.reply(502, "Active mode disabled")
	}
	var ip net.IP
	var port int
	if op == "PORT" {
		fields := strings.Split(arg, ",")
		if len(fields) != 6 {
			return f.reply(501, "Invalid address")
		}
		var b [6]byte
		for i, v := range fields {
			n, err := strconv.ParseUint(v, 10, 8)
			if err != nil {
				return f.reply(501, "Invalid address")
			}
			b[i] = byte(n)
		}
		ip = net.IPv4(b[0], b[1], b[2], b[3])
		port = int(b[4])*256 + int(b[5])
	} else if len(arg) > 0 {
		fields := strings.Split(arg, arg[:1])
		if len(fields) != 5 || fields[4] != "" || fields[1] != "1" && fields[1] != "2" {
			return f.reply(501, "Invalid address")
		}
		ip = net.ParseIP(fields[2])
		port, _ = strconv.Atoi(fields[3])
	}
	peer := f.conn.RemoteAddr().(*net.TCPAddr)
	if port < 1024 || port > 65535 || !ip.Equal(peer.IP) {
		return f.reply(501, "Data address rejected")
	}
	f.address = &net.TCPAddr{IP: peer.IP, Zone: peer.Zone, Port: port}
	return f.reply(200, "OK")
}

func (f *ftpSession) connectData(ctx context.Context) (net.Conn, error) {
	timeout := f.server.cfg.DataTimeout
	var raw net.Conn
	var err error
	if l := f.passive; l != nil {
		stop := context.AfterFunc(ctx, func() { l.Close() })
		defer stop()
		l.SetDeadline(time.Now().Add(timeout))
		for {
			raw, err = l.Accept()
			if err != nil {
				return nil, err
			}
			if raw.RemoteAddr().(*net.TCPAddr).IP.Equal(f.conn.RemoteAddr().(*net.TCPAddr).IP) {
				break
			}
			raw.Close()
		}
		l.Close()
	} else {
		d := net.Dialer{Timeout: timeout}
		raw, err = d.DialContext(ctx, "tcp", f.address.String())
		if err != nil {
			return nil, err
		}
	}
	context.AfterFunc(ctx, func() { raw.Close() })
	c := wire.NewIdleConn(raw, timeout)
	if f.tls == nil {
		return c, nil
	}
	t := tls.Server(c, f.tls)
	if err = t.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	if f.server.cfg.RequireSessionReuse && !t.ConnectionState().DidResume {
		raw.Close()
		return nil, wire.ErrAuth
	}
	return t, nil
}

func (f *ftpSession) transfer(cmd command, commands <-chan command) error {
	offset := f.rest
	f.rest = 0
	defer f.resetData()
	if f.tls != nil && !f.protected {
		return f.reply(536, "PROT P required")
	}
	if f.passive == nil && f.address == nil {
		return f.reply(425, "Open a data connection first")
	}
	listing := cmd.op == "LIST" || cmd.op == "NLST" || cmd.op == "MLSD"
	if listing {
		if cmd.op == "LIST" && strings.HasPrefix(cmd.arg, "-") {
			_, cmd.arg, _ = strings.Cut(cmd.arg, " ")
		}
		if cmd.arg == "" {
			cmd.arg = f.cwd
		}
	}
	p, err := wire.Path(f.cwd, cmd.arg)
	if err != nil {
		return f.failure(err)
	}
	var send func(net.Conn) error
	var upload Upload
	var a *active
	switch {
	case listing:
		entries, e := f.list(p)
		if e != nil {
			return f.failure(e)
		}
		send = func(conn net.Conn) error {
			w := bufio.NewWriterSize(conn, 64<<10)
			for _, e := range entries {
				line := e.Name
				switch cmd.op {
				case "MLSD":
					line = facts(e, e.Name)
				case "LIST":
					line = fmt.Sprintf("%s 1 owner group %12d %s %s", e.Mode, e.Size, e.ModTime.UTC().Format("Jan _2 15:04"), e.Name)
				}
				if _, err := io.WriteString(w, line+"\r\n"); err != nil {
					return err
				}
			}
			return w.Flush()
		}
	case cmd.op == "RETR":
		r, e, err := f.open(p)
		if err != nil {
			return f.failure(err)
		}
		defer r.Close()
		if offset > e.Size {
			return f.failure(fs.ErrInvalid)
		}
		a = f.begin(p, false, offset, e.Size)
		send = func(conn net.Conn) error {
			_, err := io.CopyN(transfer.Writer{W: conn, M: a.Meter}, io.NewSectionReader(r, offset, e.Size-offset), e.Size-offset)
			return err
		}
	default:
		app := cmd.op == "APPE"
		var size int64
		upload, size, err = f.upload(p, WriteOptions{Create: offset == 0, Append: app, Truncate: !app && offset == 0})
		if err != nil {
			return f.failure(err)
		}
		if app {
			offset = size
		}
		if offset > size {
			upload.Abort()
			return f.failure(fs.ErrInvalid)
		}
		a = f.begin(p, true, offset, -1)
		send = func(conn net.Conn) error {
			dst := io.NewOffsetWriter(upload, offset)
			_, err := io.CopyBuffer(transfer.Writer{W: dst, M: a.Meter}, conn, make([]byte, 256<<10))
			return err
		}
	}
	if err = f.reply(150, "Opening data connection"); err == nil {
		err = f.copyData(commands, send, a)
	}
	if upload != nil {
		if err == nil {
			err = upload.Commit()
		} else {
			upload.Abort()
		}
		if err == nil {
			f.emit(FileCreated, a.tr, p)
		}
	}
	if a != nil {
		a.finish(err)
	}
	if errors.Is(err, context.Canceled) {
		f.reply(426, "Transfer aborted")
		return f.reply(226, "Abort complete")
	}
	if errors.Is(err, ErrQuota) {
		return f.failure(err)
	}
	if err != nil {
		return f.reply(426, "Data transfer failed")
	}
	return f.reply(226, "Transfer complete")
}

func (f *ftpSession) copyData(commands <-chan command, copyFn func(net.Conn) error, a *active) error {
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	if a != nil {
		a.Context = ctx
	}
	result := make(chan error, 1)
	go func() {
		data, err := f.connectData(ctx)
		if err == nil {
			err = copyFn(data)
			data.Close()
		}
		result <- err
	}()
	for {
		select {
		case err := <-result:
			return err
		case cmd, ok := <-commands:
			if !ok || cmd.op == "ABOR" || cmd.op == "QUIT" {
				cancel()
				<-result
				if cmd.op == "QUIT" {
					f.stop()
				}
				return context.Canceled
			}
			if cmd.op == "NOOP" {
				f.reply(200, "OK")
			} else {
				f.reply(503, "Transfer in progress")
			}
		case <-ctx.Done():
			<-result
			return context.Canceled
		}
	}
}
