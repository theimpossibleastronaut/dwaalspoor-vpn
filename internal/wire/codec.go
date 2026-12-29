// Package wire contains the binary encoding of everything that travels between
// nodes. The format is strict: fixed order, explicit lengths, hard limits and
// no trailing bytes. There is exactly one valid encoding for a given record.
package wire

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"

	"dwaalspoor-vpn/internal/ident"
)

var ErrFormat = errors.New("wire: malformed message")

type Writer struct{ B []byte }

func (w *Writer) U8(v uint8) *Writer   { w.B = append(w.B, v); return w }
func (w *Writer) U16(v uint16) *Writer { w.B = binary.BigEndian.AppendUint16(w.B, v); return w }
func (w *Writer) U32(v uint32) *Writer { w.B = binary.BigEndian.AppendUint32(w.B, v); return w }
func (w *Writer) U64(v uint64) *Writer { w.B = binary.BigEndian.AppendUint64(w.B, v); return w }
func (w *Writer) Raw(v []byte) *Writer { w.B = append(w.B, v...); return w }
func (w *Writer) Hash(h ident.Hash) *Writer {
	w.B = append(w.B, h[:]...)
	return w
}
func (w *Writer) Bytes(v []byte) *Writer { w.U32(uint32(len(v))); return w.Raw(v) }
func (w *Writer) Str(s string) *Writer {
	if len(s) > 255 {
		s = s[:255]
	}
	w.U8(uint8(len(s)))
	w.B = append(w.B, s...)
	return w
}
func (w *Writer) Addr(a netip.AddrPort) *Writer {
	b := a.Addr().Unmap().AsSlice()
	return w.U8(uint8(len(b))).Raw(b).U16(a.Port())
}

// Reader keeps the first error, so callers check once at the end with Done.
type Reader struct {
	B   []byte
	Err error
}

func (r *Reader) take(n int) []byte {
	if r.Err != nil || n < 0 || len(r.B) < n {
		r.Err = ErrFormat
		return nil
	}
	v := r.B[:n]
	r.B = r.B[n:]
	return v
}
func (r *Reader) U8() uint8 {
	if b := r.take(1); b != nil {
		return b[0]
	}
	return 0
}
func (r *Reader) U16() uint16 {
	if b := r.take(2); b != nil {
		return binary.BigEndian.Uint16(b)
	}
	return 0
}
func (r *Reader) U32() uint32 {
	if b := r.take(4); b != nil {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}
func (r *Reader) U64() uint64 {
	if b := r.take(8); b != nil {
		return binary.BigEndian.Uint64(b)
	}
	return 0
}
func (r *Reader) Raw(n int) []byte { return append([]byte(nil), r.take(n)...) }

// view is Raw without a copy, and nobody can append over what follows it.
func (r *Reader) view(n int) []byte { return slices.Clip(r.take(n)) }

func (r *Reader) Hash() (h ident.Hash) {
	copy(h[:], r.take(32))
	return
}
func (r *Reader) Bytes(limit int) []byte {
	n := int(r.U32())
	if n > limit {
		r.Err = ErrFormat
		return nil
	}
	return r.Raw(n)
}
func (r *Reader) Str() string { return string(r.take(int(r.U8()))) }
func (r *Reader) Addr() netip.AddrPort {
	n := int(r.U8())
	if n != 4 && n != 16 {
		r.Err = ErrFormat
		return netip.AddrPort{}
	}
	a, _ := netip.AddrFromSlice(r.take(n))
	return netip.AddrPortFrom(a, r.U16())
}

// Done reports the first error, and rejects unread trailing bytes.
func (r *Reader) Done() error {
	if r.Err == nil && len(r.B) != 0 {
		r.Err = ErrFormat
	}
	return r.Err
}

// Addr18 has a fixed size, for places where the length must not vary.
func (w *Writer) Addr18(a netip.AddrPort) *Writer {
	var b [16]byte
	if a.IsValid() {
		b = a.Addr().As16()
	}
	return w.Raw(b[:]).U16(a.Port())
}
func (r *Reader) Addr18() netip.AddrPort {
	var b [16]byte
	copy(b[:], r.take(16))
	return netip.AddrPortFrom(netip.AddrFrom16(b).Unmap(), r.U16())
}
