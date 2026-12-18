package server

import (
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"math"

	s "github.com/catamat/goftp/internal/sftp"
	"github.com/catamat/goftp/internal/wire"
)

type handle struct {
	buffer wire.Packet
	name   string
	entry  Entry
	read   ReadFile
	write  Upload
	append bool
	dir    []Entry
	failed error
	active *active
}

func (h *handle) finish(commit bool) error {
	err := h.failed
	if !commit && err == nil {
		err = io.ErrUnexpectedEOF
	}
	if h.read != nil {
		if e := h.read.Close(); err == nil {
			err = e
		}
	}
	if h.write != nil {
		if err == nil {
			err = h.write.Commit()
		} else {
			h.write.Abort()
		}
		if err == nil {
			h.active.c.emit(FileCreated, h.active.tr, h.name)
		}
	}
	if h.active != nil {
		h.active.finish(err)
	}
	return err
}

func (c *session) serveSFTP(ch io.ReadWriteCloser) {
	var in, out s.Frame
	d, err := in.Receive(ch)
	if err != nil || d.Byte() != s.Init || d.Uint() < 3 {
		return
	}
	if out.Send(ch, wire.Msg(s.Version).Uint(3).String(s.PosixRename).String("1")) != nil {
		return
	}
	handles := make(map[string]*handle)
	defer func() {
		for _, h := range handles {
			h.finish(false)
		}
	}()
	for {
		d, err = in.Receive(ch)
		if err != nil {
			return
		}
		tag, id := d.Byte(), d.Uint()
		p, err := c.request(handles, tag, id, d)
		if err != nil || p == nil {
			p = status(id, err)
		}
		if out.Send(ch, p) != nil || c.drained() {
			return
		}
	}
}

func status(id uint32, err error) wire.Packet {
	code, msg := s.Failure, "Operation failed"
	switch {
	case err == nil:
		code, msg = s.OK, "OK"
	case errors.Is(err, io.EOF):
		code, msg = s.EOF, "EOF"
	case errors.Is(err, fs.ErrNotExist):
		code, msg = s.NoSuchFile, "No such file"
	case errors.Is(err, fs.ErrPermission):
		code, msg = s.Denied, "Permission denied"
	case errors.Is(err, wire.ErrUnsupported):
		code, msg = s.Unsupported, "Unsupported"
	case errors.Is(err, wire.ErrProtocol):
		code, msg = s.BadMessage, "Invalid request"
	case errors.Is(err, ErrQuota):
		msg = "Quota exceeded"
	}
	return wire.Msg(s.Status).Uint(id).Uint(code).String(msg).String("")
}

func (c *session) request(handles map[string]*handle, tag byte, id uint32, d *wire.Decoder) (wire.Packet, error) {
	if tag == s.Close || tag == s.Read || tag == s.Write || tag == s.Fstat || tag == s.Readdir {
		key := d.String()
		h := handles[key]
		if h == nil || d.Err != nil {
			return nil, wire.ErrProtocol
		}
		if tag == s.Close {
			if d.End() != nil {
				return nil, wire.ErrProtocol
			}
			delete(handles, key)
			return nil, h.finish(true)
		}
		p, err := h.request(tag, id, d)
		// Abort a failed stream before acknowledging the error. A client
		// may never send CLOSE after a failed pipelined write.
		if h.failed != nil {
			delete(handles, key)
			h.finish(false)
		}
		return p, err
	}
	replace := false
	if tag == s.Extended {
		if d.String() != s.PosixRename {
			return nil, wire.ErrUnsupported
		}
		tag = s.Rename
		replace = true
	}
	p, err := wire.Path("/", d.String())
	if err != nil || d.Err != nil {
		return nil, wire.ErrProtocol
	}
	switch tag {
	case s.Realpath, s.Stat, s.Lstat:
		if d.End() != nil {
			return nil, wire.ErrProtocol
		}
		if tag == s.Realpath {
			if p != "/" {
				if _, err = c.stat(p); err != nil {
					return nil, err
				}
			}
			return wire.Msg(s.Name).Uint(id).Uint(1).String(p).String(p).Uint(0), nil
		}
		e, err := c.stat(p)
		if err != nil {
			return nil, err
		}
		return s.PutAttrs(wire.Msg(s.Attrs).Uint(id), e), nil
	case s.Mkdir, s.Remove, s.Rmdir, s.Rename:
		op, to := "remove", ""
		switch tag {
		case s.Mkdir:
			op = "mkdir"
			s.GetAttrs(d)
		case s.Rmdir:
			op = "rmdir"
		case s.Rename:
			op = "rename"
			to, err = wire.Path("/", d.String())
			if err != nil {
				return nil, err
			}
		}
		if d.End() != nil {
			return nil, wire.ErrProtocol
		}
		return nil, c.change(op, p, to, replace)
	case s.Open, s.Opendir:
		if len(handles) >= 64 {
			return nil, fs.ErrPermission
		}
		h := &handle{name: p}
		if tag == s.Opendir {
			if d.End() != nil {
				return nil, wire.ErrProtocol
			}
			h.dir, err = c.list(p)
			if err != nil {
				return nil, err
			}
			h.entry.Mode = fs.ModeDir
		} else {
			flags := d.Uint()
			s.GetAttrs(d)
			if d.End() != nil || flags&^63 != 0 {
				return nil, wire.ErrProtocol
			}
			if flags == s.ReadOnly {
				h.read, h.entry, err = c.open(p)
				if err != nil {
					return nil, err
				}
				h.active = c.begin(p, false, 0, h.entry.Size)
			} else if flags&s.WriteOnly != 0 && flags&s.ReadOnly == 0 {
				h.append = flags&s.Append != 0
				opt := WriteOptions{Create: flags&s.Create != 0, Exclusive: flags&s.Exclusive != 0, Append: h.append, Truncate: flags&s.Truncate != 0}
				if opt.Append && opt.Truncate || opt.Exclusive && !opt.Create {
					return nil, fs.ErrInvalid
				}
				h.write, h.entry.Size, err = c.upload(p, opt)
				if err != nil {
					return nil, err
				}
				h.entry.Mode = 0600
				h.active = c.begin(p, true, 0, -1)
			} else {
				return nil, wire.ErrUnsupported
			}
		}
		key := rand.Text()
		handles[key] = h
		return wire.Msg(s.Handle).Uint(id).String(key), nil
	default:
		return nil, wire.ErrUnsupported
	}
}

func (h *handle) request(tag byte, id uint32, d *wire.Decoder) (wire.Packet, error) {
	if h.failed != nil {
		return nil, h.failed
	}
	switch tag {
	case s.Fstat:
		return s.PutAttrs(wire.Msg(s.Attrs).Uint(id), h.entry), nil
	case s.Readdir:
		if !h.entry.IsDir() {
			return nil, fs.ErrInvalid
		}
		if len(h.dir) == 0 {
			return nil, io.EOF
		}
		n := min(48, len(h.dir))
		p := wire.Msg(s.Name).Uint(id).Uint(uint32(n))
		for _, e := range h.dir[:n] {
			p = s.PutAttrs(p.String(e.Name).String(e.Name), e)
		}
		h.dir = h.dir[n:]
		return p, nil
	case s.Read:
		off, length := int64(d.Long()), d.Uint()
		if d.End() != nil || off < 0 || length == 0 || h.read == nil {
			return nil, wire.ErrProtocol
		}
		if off >= h.entry.Size {
			return nil, io.EOF
		}
		size := int(min(int64(length), 128<<10, h.entry.Size-off))
		if cap(h.buffer) < 9+size {
			h.buffer = make(wire.Packet, 9+size)
		}
		b := h.buffer[9 : 9+size]
		n, err := h.read.ReadAt(b, off)
		if err != nil && !(err == io.EOF && n > 0) {
			h.failed = err
			return nil, err
		}
		if err = h.active.Add(n); err != nil {
			h.failed = err
			return nil, err
		}
		header := h.buffer[:0].Byte(s.Data).Uint(id).Uint(uint32(n))
		return header[:len(header)+n], nil
	case s.Write:
		off, b := int64(d.Long()), d.Bytes()
		if h.append {
			off = h.entry.Size
		}
		if d.End() != nil || off < 0 || off > math.MaxInt64-int64(len(b)) || h.write == nil {
			h.failed = wire.ErrProtocol
			return nil, h.failed
		}
		n, err := h.write.WriteAt(b, off)
		if err == nil && n != len(b) {
			err = io.ErrShortWrite
		}
		if err == nil {
			err = h.active.Add(n)
		}
		h.failed = err
		h.entry.Size = max(h.entry.Size, off+int64(n))
		return nil, err
	}
	return nil, wire.ErrUnsupported
}
