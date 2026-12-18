package client

import (
	"errors"
	"io"
	"io/fs"
	"path"

	s "github.com/catamat/goftp/internal/sftp"
	"github.com/catamat/goftp/internal/wire"
)

type sftpConn struct {
	input, output s.Frame
	rw            io.ReadWriteCloser
	id            uint32
	depth         int
	posix         bool
}

func openSFTP(rw io.ReadWriteCloser, depth int) (*sftpConn, error) {
	c := &sftpConn{rw: rw, depth: depth}
	if err := c.output.Send(rw, wire.Msg(s.Init).Uint(3)); err != nil {
		return nil, err
	}
	d, err := c.input.Receive(rw)
	if err != nil {
		return nil, err
	}
	if d.Byte() != s.Version || d.Uint() != 3 {
		return nil, ErrUnsupported
	}

	for len(d.Rest) > 0 && d.Err == nil {
		name, v := d.String(), d.String()
		if name == s.PosixRename && v == "1" {
			c.posix = true
		}
	}
	return c, d.End()
}

func (c *sftpConn) features() Capabilities {
	return Capabilities{Resume: true, Append: true, AtomicRename: c.posix}
}

func (c *sftpConn) checksum(string) (string, error) { return "", ErrUnsupported }

func (c *sftpConn) send(tag byte, arg wire.Packet) (uint32, error) {
	c.id++
	return c.id, c.output.Request(c.rw, tag, c.id, arg)
}

func (c *sftpConn) receive(want byte) (uint32, *wire.Decoder, error) {
	d, err := c.input.Receive(c.rw)
	if err != nil {
		return 0, nil, err
	}
	tag, id := d.Byte(), d.Uint()
	if tag == s.Status {
		code := d.Uint()
		d.Bytes()
		d.Bytes()
		if d.End() != nil {
			return id, nil, wire.ErrProtocol
		}
		var cause error
		switch code {
		case s.OK:
			if want != s.Status {
				return id, nil, wire.ErrProtocol
			}
			return id, d, nil
		case s.EOF:
			return id, nil, io.EOF
		case s.NoSuchFile:
			cause = fs.ErrNotExist
		case s.Denied:
			cause = fs.ErrPermission
		case s.Unsupported:
			cause = ErrUnsupported
		default:
			cause = errors.New("remote operation failed")
		}
		return id, nil, &Error{Protocol: SFTP, Code: int(code), Err: cause}
	}
	if tag != want {
		return id, nil, wire.ErrProtocol
	}
	return id, d, d.Err
}

func (c *sftpConn) request(tag byte, arg wire.Packet, want byte) (*wire.Decoder, error) {
	id, err := c.send(tag, arg)
	if err != nil {
		return nil, err
	}
	got, d, err := c.receive(want)
	if got != id && (err == nil || got != 0) {
		return nil, wire.ErrProtocol
	}
	if e, ok := err.(*Error); ok {
		e.Op = map[byte]string{s.Open: "open", s.Close: "close", s.Stat: "stat", s.Lstat: "stat", s.Fstat: "fstat", s.Opendir: "list", s.Readdir: "readdir", s.Remove: "remove", s.Mkdir: "mkdir", s.Rmdir: "rmdir", s.Rename: "rename", s.Extended: "rename", s.Realpath: "realpath"}[tag]
		switch tag {
		case s.Open, s.Lstat, s.Stat, s.Mkdir, s.Remove, s.Rmdir, s.Opendir, s.Rename:
			e.Path = wire.Parse(arg).String()
		}
	}
	return d, err
}

func (c *sftpConn) ping() error {
	_, err := c.request(s.Realpath, wire.Packet(nil).String("."), s.Name)
	return err
}

func (c *sftpConn) stat(p string) (Entry, error) {
	d, err := c.request(s.Lstat, wire.Packet(nil).String(p), s.Attrs)
	if err != nil {
		return Entry{}, err
	}
	e := s.GetAttrs(d)
	e.Name = path.Base(p)
	return e, d.End()
}

func (c *sftpConn) mutate(op, p, to string) error {
	arg := wire.Packet(nil).String(p)
	var tag byte
	switch op {
	case "mkdir":
		tag = s.Mkdir
		arg = arg.Uint(0)
	case "rename":
		tag = s.Rename
		arg = arg.String(to)
		if c.posix {
			tag = s.Extended
			arg = append(wire.Packet(nil).String(s.PosixRename), arg...)
		}
	case "remove":
		tag = s.Remove
	case "rmdir":
		tag = s.Rmdir
	default:
		return ErrUnsupported
	}
	_, err := c.request(tag, arg, s.Status)
	return err
}

func (c *sftpConn) open(tag byte, p string, flags uint32) (wire.Packet, error) {
	arg := wire.Packet(nil).String(p)
	if tag == s.Open {
		arg = arg.Uint(flags).Uint(0)
	}
	d, err := c.request(tag, arg, s.Handle)
	if err != nil {
		return nil, err
	}
	handle := d.Bytes()
	if d.End() != nil || len(handle) > 256 {
		return nil, wire.ErrProtocol
	}
	return wire.Packet(nil).Bytes(handle), nil
}

func (c *sftpConn) close(handle wire.Packet) error {
	_, err := c.request(s.Close, handle, s.Status)
	return err
}

func (c *sftpConn) list(p string) ([]Entry, error) {
	handle, err := c.open(s.Opendir, p, 0)
	if err != nil {
		return nil, err
	}
	var out []Entry
	for {
		d, err := c.request(s.Readdir, handle, s.Name)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		n := d.Uint()
		if n == 0 || n > 65536 {
			return nil, wire.ErrProtocol
		}
		for ; n > 0; n-- {
			name := d.String()
			d.Bytes()
			e := s.GetAttrs(d)
			if d.Err != nil {
				return nil, d.Err
			}
			if name == "." || name == ".." {
				continue
			}
			if !wire.Name(name) {
				return nil, wire.ErrProtocol
			}
			e.Name = name
			out = append(out, e)
		}
		if d.End() != nil {
			return nil, d.End()
		}
	}
	return out, c.close(handle)
}

// Keep requests bounded and deliver data in file order even if replies
// arrive out of order. A short packet never creates a gap in the output.
func (c *sftpConn) get(p string, w io.Writer, offset int64) error {
	handle, err := c.open(s.Open, p, s.ReadOnly)
	if err != nil {
		return err
	}
	d, err := c.request(s.Fstat, handle, s.Attrs)
	if err != nil {
		return err
	}
	size := s.GetAttrs(d).Size
	if d.End() != nil || offset > size {
		return wire.ErrProtocol
	}
	chunks := make([][]byte, c.depth)
	for offset < size {
		count := int(min(int64(c.depth), 1+(size-offset-1)/s.Block))
		first := c.id + 1
		for i := range count {
			pos := offset + int64(i*s.Block)
			arg := handle.Long(uint64(pos)).Uint(uint32(min(s.Block, size-pos)))
			if _, err = c.send(s.Read, arg); err != nil {
				return err
			}
			chunks[i] = chunks[i][:0]
		}
		for range count {
			id, d, err := c.receive(s.Data)
			if err != nil {
				return err
			}
			i := id - first
			if i >= uint32(count) || len(chunks[i]) != 0 {
				return wire.ErrProtocol
			}
			b := d.Bytes()
			if d.End() != nil || len(b) == 0 || int64(len(b)) > min(s.Block, size-offset-int64(i)*s.Block) {
				return wire.ErrProtocol
			}
			chunks[i] = append(chunks[i], b...)
		}
		for _, b := range chunks[:count] {
			if err = wire.Write(w, b); err != nil {
				return err
			}
			offset += int64(len(b))
			if len(b) < s.Block {
				break
			}
		}
	}
	return c.close(handle)
}

func (c *sftpConn) put(p string, r io.Reader, offset int64, appendMode bool) error {
	flags := s.WriteOnly | s.Create
	if appendMode {
		flags |= s.Append
	} else if offset == 0 {
		flags |= s.Truncate
	}
	handle, err := c.open(s.Open, p, flags)
	if err != nil {
		return err
	}
	// Encode the handle, offset and payload directly in a reusable request.
	arg := make(wire.Packet, len(handle)+12+s.Block)
	copy(arg, handle)
	buf := arg[len(handle)+12:]
	depth := c.depth
	if appendMode {
		depth = 1
	}
	seen := make([]bool, depth)
	for {
		first := c.id + 1
		count := 0
		var end bool
		for count < depth {
			n, readErr := r.Read(buf)
			if readErr != nil && readErr != io.EOF {
				return readErr
			}
			if n == 0 && readErr == nil {
				return io.ErrNoProgress
			}
			if n > 0 {
				head := arg[:len(handle)].Long(uint64(offset)).Uint(uint32(n))
				if _, err = c.send(s.Write, head[:len(head)+n]); err != nil {
					return err
				}
				offset += int64(n)
				seen[count] = false
				count++
			}
			if readErr == io.EOF {
				end = true
				break
			}
		}
		for range count {
			id, _, err := c.receive(s.Status)
			if err != nil {
				return err
			}
			i := id - first
			if i >= uint32(count) || seen[i] {
				return wire.ErrProtocol
			}
			seen[i] = true
		}
		if end {
			break
		}
	}
	return c.close(handle)
}
