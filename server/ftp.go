package server

import (
	"bufio"

	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"

	"strconv"
	"strings"
	"time"

	"github.com/catamat/goftp/internal/wire"
)

type ftpSession struct {
	*session
	ctrl                    net.Conn
	tls                     *tls.Config
	secure, protected, pbsz bool
	userName, cwd, from     string
	rest                    int64
	passive                 *net.TCPListener
	address                 *net.TCPAddr
	attempts                int
}

type command struct{ op, arg string }

func (f *ftpSession) reply(code int, msg string) error {
	_, err := fmt.Fprintf(f.ctrl, "%d %s\r\n", code, msg)
	return err
}

func (f *ftpSession) secureControl() error {
	c := tls.Server(f.conn, f.tls)
	if err := c.HandshakeContext(f.ctx); err != nil {
		return err
	}
	f.ctrl = c
	f.secure = true
	return nil
}

func (c *session) serveFTP() {
	f := &ftpSession{session: c, ctrl: c.conn, cwd: "/"}
	defer f.resetData()
	if c.info.Protocol != FTP {
		f.tls = c.server.cfg.TLSConfig.Clone()
		// Each control session gets a distinct ticket key, including for PROT P.
		var key [32]byte
		rand.Read(key[:])
		f.tls.SetSessionTicketKeys([][32]byte{key})
		if c.info.Protocol == FTPSImplicit && f.secureControl() != nil {
			return
		}
	}
	if f.reply(220, "GoFTP ready") != nil {
		return
	}
	r := bufio.NewReaderSize(f.ctrl, 16<<10)
	for c.user.Username == "" {
		cmd, err := readCommand(r)
		if err != nil {
			return
		}
		if cmd.op == "AUTH" && c.info.Protocol == FTPS && !f.secure {
			if !strings.EqualFold(cmd.arg, "TLS") {
				f.reply(504, "Expected TLS")
				continue
			}
			if r.Buffered() != 0 || f.reply(234, "Proceed with TLS") != nil || f.secureControl() != nil {
				return
			}
			r.Reset(f.ctrl)
			continue
		}
		if f.command(cmd) != nil {
			return
		}
	}
	// Keep reading control traffic during transfers so ABOR and disconnect
	// interrupt an outstanding accept, handshake or data copy.
	commands := make(chan command)
	go func() {
		defer close(commands)
		for {
			cmd, err := readCommand(r)
			if err != nil {
				return
			}
			select {
			case commands <- cmd:
			case <-c.ctx.Done():
				return
			}
		}
	}()
	for {
		f.ctrl.SetDeadline(time.Now().Add(c.server.cfg.IdleTimeout))
		cmd, ok := <-commands
		if !ok {
			return
		}
		f.ctrl.SetDeadline(time.Time{})
		switch cmd.op {
		case "STOR", "APPE", "RETR", "MLSD", "LIST", "NLST":
			if f.transfer(cmd, commands) != nil {
				return
			}
		default:
			f.ctrl.SetWriteDeadline(time.Now().Add(c.server.cfg.DataTimeout))
			if f.command(cmd) != nil {
				return
			}
		}
		if c.drained() {
			return
		}
	}
}

func readCommand(r *bufio.Reader) (command, error) {
	b, err := r.ReadSlice('\n')
	if err != nil {
		return command{}, err
	}
	line := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	if !wire.Text(line) {
		return command{}, wire.ErrProtocol
	}
	op, arg, _ := strings.Cut(line, " ")
	return command{strings.ToUpper(op), arg}, nil
}

func (f *ftpSession) command(cmd command) error {
	op, arg := cmd.op, cmd.arg
	cfg := &f.server.cfg
	switch op {
	case "QUIT":
		f.reply(221, "Goodbye")
		return io.EOF
	case "NOOP":
		return f.reply(200, "OK")
	case "SYST":
		return f.reply(215, "UNIX Type: L8")
	case "FEAT":
		features := "211-Features\r\n UTF8\r\n EPSV\r\n SIZE\r\n MDTM\r\n REST STREAM\r\n MLST type*;size*;modify*;\r\n MLSD\r\n HASH SHA-256*\r\n"
		if cfg.EnableActiveMode {
			features += " EPRT\r\n"
		}
		if f.tls != nil {
			features += " PBSZ\r\n PROT\r\n"
			if f.info.Protocol == FTPS {
				features += " AUTH TLS\r\n"
			}
		}
		_, err := io.WriteString(f.ctrl, features+"211 End\r\n")
		return err
	case "OPTS":
		switch strings.ToUpper(arg) {
		case "UTF8 ON", "UTF-8 ON", "HASH SHA-256":
			return f.reply(200, "OK")
		}
		return f.reply(501, "Unsupported option")
	case "PBSZ":
		if !f.secure || arg != "0" {
			return f.reply(503, "TLS and PBSZ 0 required")
		}
		f.pbsz = true
		return f.reply(200, "PBSZ=0")
	case "PROT":
		if !f.pbsz || !strings.EqualFold(arg, "P") {
			return f.reply(536, "Private data channel required")
		}
		f.protected = true
		return f.reply(200, "Private")
	case "AUTH":
		return f.reply(503, "TLS unavailable or already negotiated")
	}
	if f.tls != nil && !f.secure {
		return f.reply(534, "TLS required")
	}
	if op == "USER" || op == "PASS" {
		if f.user.Username != "" {
			return f.reply(503, "Already logged in")
		}
		if op == "USER" {
			f.userName = arg
			return f.reply(331, "Password required")
		}
		if f.userName == "" {
			return f.reply(503, "Send USER first")
		}
		if f.login(f.userName, arg, nil) {
			return f.reply(230, "Logged in")
		}
		f.userName = ""
		f.attempts++
		if f.attempts >= cfg.MaxAuthAttempts {
			f.reply(530, "Authentication failed")
			return wire.ErrAuth
		}
		return f.reply(530, "Authentication failed")
	}
	if f.user.Username == "" {
		return f.reply(530, "Login required")
	}
	switch op {
	case "TYPE":
		switch strings.ToUpper(arg) {
		case "I", "L 8", "A", "A N":
			return f.reply(200, "OK")
		}
		return f.reply(504, "Unsupported type")
	case "MODE":
		if arg == "S" {
			return f.reply(200, "OK")
		}
		return f.reply(504, "Stream mode only")
	case "STRU":
		if arg == "F" {
			return f.reply(200, "OK")
		}
		return f.reply(504, "File structure only")
	case "PWD", "XPWD":
		return f.reply(257, quote(f.cwd))
	case "PASV", "EPSV":
		return f.listenData(op)
	case "PORT", "EPRT":
		return f.activeData(op, arg)
	case "REST":
		n, err := strconv.ParseInt(arg, 10, 64)
		if err != nil || n < 0 {
			return f.reply(501, "Invalid offset")
		}
		f.rest = n
		return f.reply(350, "Restart position accepted")
	case "ABOR":
		f.resetData()
		f.rest = 0
		return f.reply(225, "No transfer")
	case "CDUP", "XCUP":
		arg = ".."
		if f.cwd == "/" {
			arg = "/"
		}
	case "MLST", "STAT":
		if arg == "" {
			arg = f.cwd
		}
	case "CWD", "XCWD", "SIZE", "MDTM", "HASH", "RNFR", "RNTO", "MKD", "XMKD", "RMD", "XRMD", "DELE":
	default:
		return f.reply(502, "Command unsupported")
	}
	p, err := wire.Path(f.cwd, arg)
	if err != nil {
		return f.failure(err)
	}
	switch op {
	case "CWD", "XCWD", "CDUP", "XCUP":
		if !f.allow(List) && !f.allow(Mkdir) {
			return f.failure(fs.ErrPermission)
		}
		e, err := f.fs.Stat(p)
		if err != nil {
			return f.failure(err)
		}
		if !e.IsDir() {
			return f.failure(fs.ErrInvalid)
		}
		f.cwd = p
		return f.reply(250, "Directory changed")
	case "SIZE", "MDTM", "MLST", "STAT":
		e, err := f.stat(p)
		if err != nil {
			return f.failure(err)
		}
		if op == "MLST" || op == "STAT" {
			_, err = fmt.Fprintf(f.ctrl, "250-Listing\r\n %s\r\n250 End\r\n", facts(e, p))
			return err
		}
		if op == "MDTM" {
			return f.reply(213, stamp(e.ModTime))
		}
		if !e.Mode.IsRegular() {
			return f.failure(fs.ErrInvalid)
		}
		return f.reply(213, strconv.FormatInt(e.Size, 10))
	case "HASH":
		r, e, err := f.open(p)
		if err != nil {
			return f.failure(err)
		}
		defer r.Close()
		hash := sha256.New()
		if _, err = io.CopyN(hash, io.NewSectionReader(r, 0, e.Size), e.Size); err != nil {
			return f.failure(err)
		}
		return f.reply(213, fmt.Sprintf("SHA-256 0-%d %x %s", e.Size, hash.Sum(nil), p))
	case "RNFR":
		if !f.allow(Rename) {
			return f.failure(fs.ErrPermission)
		}
		if _, err = f.fs.Stat(p); err != nil {
			return f.failure(err)
		}
		f.from = p
		return f.reply(350, "Destination required")
	case "RNTO":
		if f.from == "" {
			return f.reply(503, "RNFR required")
		}
		err = f.change("rename", f.from, p, true)
		f.from = ""
	case "DELE":
		err = f.change("remove", p, "", false)
	case "RMD", "XRMD":
		err = f.change("rmdir", p, "", false)
	case "MKD", "XMKD":
		if err = f.change("mkdir", p, "", false); err == nil {
			return f.reply(257, quote(p))
		}
	}
	if err != nil {
		return f.failure(err)
	}
	return f.reply(250, "OK")
}

func (f *ftpSession) failure(err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return f.reply(550, "File not found")
	case errors.Is(err, fs.ErrPermission):
		return f.reply(550, "Permission denied")
	case errors.Is(err, fs.ErrExist):
		return f.reply(550, "File exists")
	case errors.Is(err, ErrQuota):
		return f.reply(552, "Quota exceeded")
	case errors.Is(err, fs.ErrInvalid):
		return f.reply(553, "Invalid path or offset")
	default:
		return f.reply(451, "Operation failed")
	}
}

func quote(s string) string    { return "\"" + strings.ReplaceAll(s, "\"", "\"\"") + "\"" }
func stamp(t time.Time) string { return t.UTC().Format("20060102150405") }
func facts(e Entry, name string) string {
	kind := "file"
	if e.IsDir() {
		kind = "dir"
	}
	return fmt.Sprintf("type=%s;size=%d;modify=%s; %s", kind, e.Size, stamp(e.ModTime), name)
}
