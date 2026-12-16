// Package vault encrypts files at rest: AES-256-GCM in 64 KiB chunks, each bound to its
// position, with a marked last chunk so that truncation and reordering are detected.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
)

const (
	magic     = "GFE1"
	chunkSize = 64 << 10
	KeySize   = 32
)

var errBad = errors.New("encrypted file is damaged or the key is wrong")

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("bad key size")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// nonce is 4 random bytes of the file, then the chunk number.
func nonce(prefix []byte, n uint64) []byte {
	return binary.BigEndian.AppendUint64(append([]byte(nil), prefix...), n)
}

type writer struct {
	w      io.Writer
	gcm    cipher.AEAD
	prefix []byte
	buf    []byte
	n      uint64
	closed bool
}

// NewWriter encrypts everything written to it into w. Close must be called.
func NewWriter(w io.Writer, key []byte) (io.WriteCloser, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	prefix := make([]byte, 4)
	if _, err := rand.Read(prefix); err != nil {
		return nil, err
	}
	if _, err := w.Write(append([]byte(magic), prefix...)); err != nil {
		return nil, err
	}
	return &writer{w: w, gcm: gcm, prefix: prefix}, nil
}

func (e *writer) flush(last bool) error {
	flag := byte(0)
	if last {
		flag = 1
	}
	sealed := e.gcm.Seal(nil, nonce(e.prefix, e.n), e.buf, []byte{flag})
	e.n++
	e.buf = e.buf[:0]
	out := binary.BigEndian.AppendUint32(nil, uint32(len(sealed)))
	_, err := e.w.Write(append(out, sealed...))
	return err
}

func (e *writer) Write(p []byte) (int, error) {
	if e.closed {
		return 0, errors.New("write after close")
	}
	total := len(p)
	for len(p) > 0 {
		take := min(chunkSize-len(e.buf), len(p))
		e.buf = append(e.buf, p[:take]...)
		p = p[take:]
		// A full chunk is held back until more data arrives, so the last one is marked.
		if len(e.buf) == chunkSize && len(p) > 0 {
			if err := e.flush(false); err != nil {
				return 0, err
			}
		}
	}
	return total, nil
}

func (e *writer) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true
	return e.flush(true)
}

type reader struct {
	r      io.Reader
	gcm    cipher.AEAD
	prefix []byte
	n      uint64
	plain  []byte
	done   bool
}

// NewReader decrypts a file written by NewWriter. A damaged or cut file gives an error.
func NewReader(r io.Reader, key []byte) (io.Reader, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	head := make([]byte, len(magic)+4)
	if _, err := io.ReadFull(r, head); err != nil || string(head[:len(magic)]) != magic {
		return nil, errBad
	}
	return &reader{r: r, gcm: gcm, prefix: head[len(magic):]}, nil
}

func (d *reader) Read(p []byte) (int, error) {
	for len(d.plain) == 0 {
		if d.done {
			return 0, io.EOF
		}
		var size [4]byte
		if _, err := io.ReadFull(d.r, size[:]); err != nil {
			return 0, errBad // the last chunk is missing
		}
		n := binary.BigEndian.Uint32(size[:])
		if n < uint32(d.gcm.Overhead()) || n > chunkSize+uint32(d.gcm.Overhead()) {
			return 0, errBad
		}
		sealed := make([]byte, n)
		if _, err := io.ReadFull(d.r, sealed); err != nil {
			return 0, errBad
		}
		// The chunk is either a middle one or the last; only one tag can be right.
		plain, err := d.gcm.Open(nil, nonce(d.prefix, d.n), sealed, []byte{0})
		if err != nil {
			if plain, err = d.gcm.Open(nil, nonce(d.prefix, d.n), sealed, []byte{1}); err != nil {
				return 0, errBad
			}
			d.done = true
			var extra [1]byte
			if k, _ := d.r.Read(extra[:]); k != 0 {
				return 0, errBad // data after the last chunk
			}
		}
		d.n++
		d.plain = plain
	}
	k := copy(p, d.plain)
	d.plain = d.plain[k:]
	return k, nil
}
