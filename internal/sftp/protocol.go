// Package sftp provides SFTP v3 framing and attributes.
package sftp

import (
	"encoding/binary"
	"io"
	"io/fs"
	"time"

	"github.com/catamat/goftp/internal/wire"
)

const (
	Init byte = iota + 1
	Version
	Open
	Close
	Read
	Write
	Lstat
	Fstat
	Setstat
	Fsetstat
	Opendir
	Readdir
	Remove
	Mkdir
	Rmdir
	Realpath
	Stat
	Rename
	Readlink
	Symlink
)
const (
	Status byte = 101 + iota
	Handle
	Data
	Name
	Attrs
)
const Extended byte = 200
const (
	ReadOnly uint32 = 1 << iota
	WriteOnly
	Append
	Create
	Truncate
	Exclusive
)
const (
	OK uint32 = iota
	EOF
	NoSuchFile
	Denied
	Failure
	BadMessage
	NoConnection
	Lost
	Unsupported
)

// Leave space for the handle and both framing headers within one SSH packet.
const Block = 32<<10 - 128
const MaxFrame = 1 << 20
const PosixRename = "posix-rename@openssh.com"

// Frame owns scratch space for one direction. Receive results are valid
// until the next use. The decoder never outlives a request.
type Frame struct {
	buf    wire.Packet
	header [4]byte
}

func (f *Frame) Send(w io.Writer, p wire.Packet) error {
	if len(p) == 0 || len(p) > MaxFrame {
		return wire.ErrProtocol
	}
	f.buf = f.buf[:0].Bytes(p)
	return wire.Write(w, f.buf)
}

func (f *Frame) Request(w io.Writer, tag byte, id uint32, arg wire.Packet) error {
	if len(arg) > MaxFrame-5 {
		return wire.ErrProtocol
	}
	f.buf = append(f.buf[:0].Uint(uint32(len(arg)+5)).Byte(tag).Uint(id), arg...)
	return wire.Write(w, f.buf)
}

func (f *Frame) Receive(r io.Reader) (*wire.Decoder, error) {
	b := f.header[:]
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(b[:])
	if n < 5 || n > MaxFrame {
		return nil, wire.ErrProtocol
	}
	if uint32(cap(f.buf)) < n {
		f.buf = make([]byte, n)
	}
	payload := f.buf[:n]
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return wire.Parse(payload), nil
}

func PutAttrs(p wire.Packet, e wire.Entry) wire.Packet {
	mode := uint32(e.Mode.Perm()) | 0100000
	if e.IsDir() {
		mode = uint32(e.Mode.Perm()) | 0040000
	}
	t := uint32(e.ModTime.Unix())
	return p.Uint(13).Long(uint64(e.Size)).Uint(mode).Uint(t).Uint(t)
}

func GetAttrs(d *wire.Decoder) wire.Entry {
	var e wire.Entry
	flags := d.Uint()
	if flags&^uint32(0x8000000f) != 0 {
		d.Err = wire.ErrProtocol
		return e
	}
	if flags&1 != 0 {
		e.Size = int64(d.Long())
		if e.Size < 0 {
			d.Err = wire.ErrProtocol
		}
	}
	if flags&2 != 0 {
		d.Take(8)
	}
	if flags&4 != 0 {
		m := d.Uint()
		e.Mode = fs.FileMode(m & 0777)
		switch m & 0170000 {
		case 0040000:
			e.Mode |= fs.ModeDir
		case 0120000:
			e.Mode |= fs.ModeSymlink
		case 0100000, 0:
		default:
			e.Mode |= fs.ModeIrregular
		}
	}
	if flags&8 != 0 {
		d.Uint()
		e.ModTime = time.Unix(int64(d.Uint()), 0)
	}
	if flags&0x80000000 != 0 {
		for n := d.Uint(); n > 0 && d.Err == nil; n-- {
			d.Bytes()
			d.Bytes()
		}
	}
	return e
}
