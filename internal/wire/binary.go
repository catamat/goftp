package wire

import "encoding/binary"

// Packet is an SFTP payload before framing.
type Packet []byte

func Msg(tag byte) Packet               { return Packet{tag} }
func (p Packet) Byte(i byte) Packet     { return append(p, i) }
func (p Packet) Uint(i uint32) Packet   { return binary.BigEndian.AppendUint32(p, i) }
func (p Packet) Long(i uint64) Packet   { return binary.BigEndian.AppendUint64(p, i) }
func (p Packet) String(s string) Packet { return append(p.Uint(uint32(len(s))), s...) }
func (p Packet) Bytes(b []byte) Packet  { return append(p.Uint(uint32(len(b))), b...) }

type Decoder struct {
	Rest []byte
	Err  error
}

func Parse(b []byte) *Decoder { return &Decoder{Rest: b} }
func (d *Decoder) Take(n int) []byte {
	if n < 0 || n > len(d.Rest) || d.Err != nil {
		d.Err = ErrProtocol
		d.Rest = nil
		return nil
	}
	b := d.Rest[:n:n]
	d.Rest = d.Rest[n:]
	return b
}

func (d *Decoder) Byte() byte {
	if b := d.Take(1); b != nil {
		return b[0]
	}
	return 0
}

func (d *Decoder) Uint() uint32 {
	if b := d.Take(4); b != nil {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}

func (d *Decoder) Long() uint64 {
	if b := d.Take(8); b != nil {
		return binary.BigEndian.Uint64(b)
	}
	return 0
}

func (d *Decoder) Bytes() []byte  { return d.Take(int(d.Uint())) }
func (d *Decoder) String() string { return string(d.Bytes()) }
func (d *Decoder) End() error {
	if len(d.Rest) != 0 {
		return ErrProtocol
	}
	return d.Err
}
