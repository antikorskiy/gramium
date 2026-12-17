// Package pq is a second encryption layer inside libp2p Noise that does not rely on Noise.
//
//   - Secrecy: ephemeral X25519 AND ML-KEM-1024; both must be broken. Fresh keys per stream.
//   - Authentication: each side signs the transcript with its identity key.
//   - Optional pre-shared key: mixed into the keys, so secrecy and authentication hold
//     even if every public-key algorithm here is broken.
//   - Records are padded to 1 KiB to hide exact lengths.
package pq

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	x25519Size = 32
	block      = 1024
	maxRecord  = 16 * block // padded plaintext
	maxData    = maxRecord - 2
	maxSig     = 1024
)

// Config describes one side of the exchange.
type Config struct {
	// Context must be identical on both sides: protocol name and both peer identities.
	Context []byte
	// Sign signs with the local identity key.
	Sign func(msg []byte) ([]byte, error)
	// Verify checks a signature against the identity the caller expects, not one claimed by the channel.
	Verify func(msg, sig []byte) bool
	// PSK is an optional secret that both users exchanged in advance.
	PSK []byte
	// PadTo is the smallest record size (bytes of plaintext) this side sends. Larger values hide
	// message sizes better and cost bandwidth. The receiver accepts any size, so the two
	// sides need not agree. Zero means one block.
	PadTo int
}

var errAuth = errors.New("second layer: authentication failed (different shared keys, or interception)")

type direction struct {
	aead cipher.AEAD
	seq  uint64
}

// nonce is a counter: every key is used for one direction of one stream only.
func (d *direction) nonce() []byte {
	n := make([]byte, d.aead.NonceSize())
	binary.BigEndian.PutUint64(n[len(n)-8:], d.seq)
	d.seq++
	return n
}

// Conn encrypts records on top of an io.ReadWriter. It is not safe for concurrent use.
type Conn struct {
	rw        io.ReadWriter
	send      direction
	recv      direction
	plaintext []byte
	padTo     int
}

// Client starts the exchange.
func Client(rw io.ReadWriter, cfg Config) (*Conn, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	hello := append(eph.PublicKey().Bytes(), dk.EncapsulationKey().Bytes()...)
	if _, err := rw.Write(hello); err != nil {
		return nil, err
	}
	reply := make([]byte, x25519Size+mlkem.CiphertextSize1024)
	if _, err := io.ReadFull(rw, reply); err != nil {
		return nil, fmt.Errorf("second layer handshake: %w", err)
	}
	pqSecret, err := dk.Decapsulate(reply[x25519Size:])
	if err != nil {
		return nil, err
	}
	ecSecret, err := exchange(eph, reply[:x25519Size])
	if err != nil {
		return nil, err
	}
	c, transcript, err := newConn(rw, cfg, hello, reply, pqSecret, ecSecret, true)
	if err != nil {
		return nil, err
	}
	// The server proves its identity first.
	if err := c.checkProof(cfg, "server", transcript); err != nil {
		return nil, err
	}
	return c, c.sendProof(cfg, "client", transcript)
}

// Server answers an exchange started by Client.
func Server(rw io.ReadWriter, cfg Config) (*Conn, error) {
	hello := make([]byte, x25519Size+mlkem.EncapsulationKeySize1024)
	if _, err := io.ReadFull(rw, hello); err != nil {
		return nil, fmt.Errorf("second layer handshake: %w", err)
	}
	ek, err := mlkem.NewEncapsulationKey1024(hello[x25519Size:])
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ecSecret, err := exchange(eph, hello[:x25519Size])
	if err != nil {
		return nil, err
	}
	pqSecret, ciphertext := ek.Encapsulate()
	reply := append(eph.PublicKey().Bytes(), ciphertext...)
	if _, err := rw.Write(reply); err != nil {
		return nil, err
	}
	c, transcript, err := newConn(rw, cfg, hello, reply, pqSecret, ecSecret, false)
	if err != nil {
		return nil, err
	}
	if err := c.sendProof(cfg, "server", transcript); err != nil {
		return nil, err
	}
	return c, c.checkProof(cfg, "client", transcript)
}

func exchange(private *ecdh.PrivateKey, peerPublic []byte) ([]byte, error) {
	public, err := ecdh.X25519().NewPublicKey(peerPublic)
	if err != nil {
		return nil, err
	}
	return private.ECDH(public)
}

// absorb writes length-prefixed parts, so that no two inputs encode the same way.
func absorb(w io.Writer, parts ...[]byte) {
	for _, part := range parts {
		w.Write(binary.BigEndian.AppendUint64(nil, uint64(len(part))))
		w.Write(part)
	}
}

func newConn(rw io.ReadWriter, cfg Config, hello, reply, pqSecret, ecSecret []byte, client bool) (*Conn, []byte, error) {
	if cfg.Sign == nil || cfg.Verify == nil {
		return nil, nil, errors.New("second layer: identity functions are required")
	}
	h := sha512.New()
	absorb(h, cfg.Context, hello, reply)
	transcript := h.Sum(nil)

	secret := sha512.New()
	absorb(secret, pqSecret, ecSecret, cfg.PSK)
	keys, err := hkdf.Key(sha256.New, secret.Sum(nil), transcript, "gramium layer v2", 64)
	if err != nil {
		return nil, nil, err
	}
	var aeads [2]cipher.AEAD
	for i := range aeads {
		b, err := aes.NewCipher(keys[32*i : 32*i+32])
		if err != nil {
			return nil, nil, err
		}
		if aeads[i], err = cipher.NewGCM(b); err != nil {
			return nil, nil, err
		}
	}
	c := &Conn{rw: rw, send: direction{aead: aeads[0]}, recv: direction{aead: aeads[1]}, padTo: min(max(cfg.PadTo, block), maxRecord)}
	if !client {
		c.send, c.recv = c.recv, c.send
	}
	return c, transcript, nil
}

func proofMessage(role string, transcript []byte) []byte {
	return append([]byte("gramium "+role+" proof:"), transcript...)
}

func (c *Conn) sendProof(cfg Config, role string, transcript []byte) error {
	sig, err := cfg.Sign(proofMessage(role, transcript))
	if err != nil {
		return err
	}
	if len(sig) == 0 || len(sig) > maxSig {
		return errors.New("second layer: unexpected signature size")
	}
	_, err = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(sig))), sig...))
	return err
}

func (c *Conn) checkProof(cfg Config, role string, transcript []byte) error {
	var head [2]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return errAuth
	}
	n := binary.BigEndian.Uint16(head[:])
	if n == 0 || n > maxSig {
		return errAuth
	}
	sig := make([]byte, n)
	if _, err := io.ReadFull(c, sig); err != nil || !cfg.Verify(proofMessage(role, transcript), sig) {
		return errAuth
	}
	return nil
}

// Write sends p as records: length(4) | AES-256-GCM(dataLength(2) | data | zeros).
func (c *Conn) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		chunk := p[:min(len(p), maxData)]
		size := (len(chunk) + 2 + block - 1) / block * block
		if pad := (c.padTo + block - 1) / block * block; pad > size {
			size = min(pad, maxRecord)
		}
		plain := make([]byte, size)
		binary.BigEndian.PutUint16(plain, uint16(len(chunk)))
		copy(plain[2:], chunk)
		sealed := c.send.aead.Seal(make([]byte, 4), c.send.nonce(), plain, nil)
		binary.BigEndian.PutUint32(sealed[:4], uint32(len(sealed)-4))
		if _, err := c.rw.Write(sealed); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

func (c *Conn) Read(p []byte) (int, error) {
	if len(c.plaintext) == 0 {
		var head [4]byte
		if _, err := io.ReadFull(c.rw, head[:]); err != nil {
			return 0, err
		}
		n := binary.BigEndian.Uint32(head[:])
		overhead := uint32(c.recv.aead.Overhead())
		if n < block+overhead || n > maxRecord+overhead {
			return 0, errors.New("invalid encrypted record")
		}
		sealed := make([]byte, n)
		if _, err := io.ReadFull(c.rw, sealed); err != nil {
			return 0, io.ErrUnexpectedEOF
		}
		plain, err := c.recv.aead.Open(nil, c.recv.nonce(), sealed, nil)
		if err != nil {
			return 0, errors.New("encrypted record failed authentication")
		}
		size := int(binary.BigEndian.Uint16(plain))
		if size == 0 || size > len(plain)-2 {
			return 0, errors.New("invalid encrypted record")
		}
		c.plaintext = plain[2 : 2+size]
	}
	n := copy(p, c.plaintext)
	c.plaintext = c.plaintext[n:]
	return n, nil
}
