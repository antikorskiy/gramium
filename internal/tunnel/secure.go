package tunnel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Wire format. Nothing in it is constant:
//
//	client hello: salt(16) | epk XOR m1 (32) | padLen XOR m1 (2) | tag(16) | padding
//	server hello: esk XOR m2 (32) | padLen XOR m2 (2) | tag(16) | padding
//	then records: (length XOR mask)(2) | AES-GCM(kind(1) len(2) data padding)
//
// m1 and m2 are derived from the bridge's public key and the salt, so anyone without the
// bridge line sees uniform random bytes. The client hello is authenticated with a key from
// the bridge key and the current hour; the server proves it holds the private key by the
// tag of its reply. Session keys come from two X25519 exchanges (ephemeral and static), so
// recorded traffic stays safe if the bridge key leaks later.

const (
	saltLen     = 16
	tagLen      = 16
	maxHelloPad = 512
	maxData     = 16000
	maxCipher   = 1 + 2 + maxData + 2048 + 16
)

// Profile shapes record sizes.
type Profile struct {
	MinRecord int // records are padded to at least this many plaintext bytes
	MaxPad    int // extra random padding, 0..MaxPad
}

// DefaultProfile hides exact message sizes at a small cost.
var DefaultProfile = Profile{MinRecord: 64, MaxPad: 96}

var (
	errHandshake = errors.New("tunnel: handshake failed")
	errReplay    = errors.New("tunnel: replayed hello")
)

func randInt(n int) int {
	if n <= 0 {
		return 0
	}
	var b [4]byte
	rand.Read(b[:])
	return int(binary.BigEndian.Uint32(b[:]) % uint32(n+1))
}

func kdf(secret, salt []byte, info string, n int) []byte {
	out, err := hkdf.Key(sha256.New, secret, salt, info, n)
	if err != nil {
		panic(err) // only for a request longer than 255 blocks
	}
	return out
}

func xorInto(dst, src, m []byte) {
	for i := range src {
		dst[i] = src[i] ^ m[i]
	}
}

func mac(key []byte, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, key)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func hourBucket(t time.Time) uint32 { return uint32(t.Unix() / 3600) }

func bucketBytes(b uint32) []byte {
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], b)
	return out[:]
}

type direction struct {
	aead   cipher.AEAD
	lenKey []byte
	ctr    uint64
}

func newDirection(key, lenKey []byte) (direction, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return direction{}, err
	}
	g, err := cipher.NewGCM(block)
	return direction{aead: g, lenKey: lenKey}, err
}

func (d *direction) nonce() []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[4:], d.ctr)
	return n
}

func (d *direction) lenMask() [2]byte {
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], d.ctr)
	m := mac(d.lenKey, c[:])
	return [2]byte{m[0], m[1]}
}

// Conn is an encrypted record stream over another connection.
type Conn struct {
	net.Conn
	prof Profile

	wmu sync.Mutex
	w   direction

	rmu sync.Mutex
	r   direction
	buf []byte
}

type keys struct{ c2sEnc, s2cEnc, c2sLen, s2cLen, fin []byte }

func deriveKeys(dhEphemeral, dhStatic, transcript []byte) keys {
	k := kdf(append(append([]byte{}, dhEphemeral...), dhStatic...), transcript, "gramium tunnel keys v1", 160)
	return keys{k[0:32], k[32:64], k[64:96], k[96:128], k[128:160]}
}

func newConn(c net.Conn, k keys, client bool, prof Profile) (*Conn, error) {
	out := &Conn{Conn: c, prof: prof}
	we, wl, re, rl := k.c2sEnc, k.c2sLen, k.s2cEnc, k.s2cLen
	if !client {
		we, wl, re, rl = re, rl, we, wl
	}
	var err error
	if out.w, err = newDirection(we, wl); err != nil {
		return nil, err
	}
	if out.r, err = newDirection(re, rl); err != nil {
		return nil, err
	}
	return out, nil
}

func transcript(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func padding(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// Client runs the client side of the handshake over c.
func Client(c net.Conn, server *ecdh.PublicKey, prof Profile) (*Conn, error) {
	c.SetDeadline(time.Now().Add(30 * time.Second))
	defer c.SetDeadline(time.Time{})
	e, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	spub := server.Bytes()
	salt := padding(saltLen)
	m1 := kdf(spub, salt, "gramium obf c2s", 34)
	padLen := randInt(maxHelloPad)
	hello := make([]byte, saltLen+34, saltLen+34+tagLen+padLen)
	copy(hello, salt)
	xorInto(hello[saltLen:saltLen+32], e.PublicKey().Bytes(), m1[:32])
	var pl [2]byte
	binary.BigEndian.PutUint16(pl[:], uint16(padLen))
	xorInto(hello[saltLen+32:], pl[:], m1[32:34])
	macKey := kdf(spub, nil, "gramium hello mac v1", 32)
	tag := mac(macKey, hello, bucketBytes(hourBucket(time.Now())))[:tagLen]
	hello = append(append(hello, tag...), padding(padLen)...)
	if _, err := c.Write(hello); err != nil {
		return nil, err
	}

	reply := make([]byte, 32+2+tagLen)
	if _, err := io.ReadFull(c, reply); err != nil {
		return nil, errHandshake
	}
	m2 := kdf(spub, salt, "gramium obf s2c", 34)
	var epkS [32]byte
	xorInto(epkS[:], reply[:32], m2[:32])
	var rpl [2]byte
	xorInto(rpl[:], reply[32:34], m2[32:34])
	srvPub, err := ecdh.X25519().NewPublicKey(epkS[:])
	if err != nil {
		return nil, errHandshake
	}
	dh1, err1 := e.ECDH(srvPub)
	dh2, err2 := e.ECDH(server)
	if err1 != nil || err2 != nil {
		return nil, errHandshake
	}
	tr := transcript(hello[:saltLen+34], tag, reply[:34])
	k := deriveKeys(dh1, dh2, tr)
	if !hmac.Equal(mac(k.fin, tr)[:tagLen], reply[34:]) {
		return nil, errHandshake // not the bridge we meant, or someone in between
	}
	if _, err := io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint16(rpl[:]))); err != nil {
		return nil, errHandshake
	}
	return newConn(c, k, true, prof)
}

// Server runs the server side. The caller must have a replay check for (salt, tag).
type replayCache struct {
	mu   sync.Mutex
	seen map[[saltLen + tagLen]byte]time.Time
}

func (r *replayCache) fresh(salt, tag []byte, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = map[[saltLen + tagLen]byte]time.Time{}
	}
	for k, t := range r.seen {
		if now.Sub(t) > 3*time.Hour {
			delete(r.seen, k)
		}
	}
	var id [saltLen + tagLen]byte
	copy(id[:], salt)
	copy(id[saltLen:], tag)
	if _, dup := r.seen[id]; dup {
		return false
	}
	if len(r.seen) > 1<<20 { // refuse to grow without bound under attack
		return false
	}
	r.seen[id] = now
	return true
}

func serverHandshake(c net.Conn, priv *ecdh.PrivateKey, replay *replayCache, prof Profile, timeout time.Duration) (*Conn, error) {
	c.SetDeadline(time.Now().Add(timeout))
	defer c.SetDeadline(time.Time{})
	spub := priv.PublicKey().Bytes()
	hello := make([]byte, saltLen+34+tagLen)
	if _, err := io.ReadFull(c, hello); err != nil {
		return nil, errHandshake
	}
	salt := hello[:saltLen]
	macKey := kdf(spub, nil, "gramium hello mac v1", 32)
	now := time.Now()
	ok := false
	for _, d := range []int{0, -1, 1} {
		b := hourBucket(now) + uint32(int32(d))
		if hmac.Equal(mac(macKey, hello[:saltLen+34], bucketBytes(b))[:tagLen], hello[saltLen+34:]) {
			ok = true
		}
	}
	if !ok {
		return nil, errHandshake
	}
	if !replay.fresh(salt, hello[saltLen+34:], now) {
		return nil, errReplay
	}
	m1 := kdf(spub, salt, "gramium obf c2s", 34)
	var epk [32]byte
	xorInto(epk[:], hello[saltLen:saltLen+32], m1[:32])
	var pl [2]byte
	xorInto(pl[:], hello[saltLen+32:saltLen+34], m1[32:34])
	padLen := int(binary.BigEndian.Uint16(pl[:]))
	if padLen > maxHelloPad {
		return nil, errHandshake
	}
	clientPub, err := ecdh.X25519().NewPublicKey(epk[:])
	if err != nil {
		return nil, errHandshake
	}
	if _, err := io.CopyN(io.Discard, c, int64(padLen)); err != nil {
		return nil, errHandshake
	}
	e, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dh1, err1 := e.ECDH(clientPub)
	dh2, err2 := priv.ECDH(clientPub)
	if err1 != nil || err2 != nil {
		return nil, errHandshake
	}
	m2 := kdf(spub, salt, "gramium obf s2c", 34)
	reply := make([]byte, 34, 34+tagLen+maxHelloPad)
	xorInto(reply[:32], e.PublicKey().Bytes(), m2[:32])
	rpad := randInt(maxHelloPad)
	binary.BigEndian.PutUint16(pl[:], uint16(rpad))
	xorInto(reply[32:34], pl[:], m2[32:34])
	tr := transcript(hello[:saltLen+34], hello[saltLen+34:], reply[:34])
	k := deriveKeys(dh1, dh2, tr)
	reply = append(append(reply, mac(k.fin, tr)[:tagLen]...), padding(rpad)...)
	if _, err := c.Write(reply); err != nil {
		return nil, err
	}
	return newConn(c, k, false, prof)
}

// Write sends p as records.
func (c *Conn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	sent := 0
	for len(p) > 0 || sent == 0 && len(p) == 0 {
		chunk := p
		if len(chunk) > maxData {
			chunk = chunk[:maxData]
		}
		pad := randInt(c.prof.MaxPad)
		if short := c.prof.MinRecord - (3 + len(chunk) + pad); short > 0 {
			pad += short
		}
		pt := make([]byte, 3+len(chunk)+pad)
		binary.BigEndian.PutUint16(pt[1:3], uint16(len(chunk)))
		copy(pt[3:], chunk)
		ct := c.w.aead.Seal(nil, c.w.nonce(), pt, nil)
		mask := c.w.lenMask()
		out := make([]byte, 2+len(ct))
		binary.BigEndian.PutUint16(out, uint16(len(ct))^binary.BigEndian.Uint16(mask[:]))
		copy(out[2:], ct)
		c.w.ctr++
		if _, err := c.Conn.Write(out); err != nil {
			return sent, err
		}
		sent += len(chunk)
		p = p[len(chunk):]
		if len(p) == 0 {
			break
		}
	}
	return sent, nil
}

// Read returns decrypted data.
func (c *Conn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.buf) == 0 {
		var head [2]byte
		if _, err := io.ReadFull(c.Conn, head[:]); err != nil {
			return 0, err
		}
		mask := c.r.lenMask()
		n := int(binary.BigEndian.Uint16(head[:]) ^ binary.BigEndian.Uint16(mask[:]))
		if n < 3+16 || n > maxCipher {
			return 0, errors.New("tunnel: bad record")
		}
		ct := make([]byte, n)
		if _, err := io.ReadFull(c.Conn, ct); err != nil {
			return 0, err
		}
		pt, err := c.r.aead.Open(nil, c.r.nonce(), ct, nil)
		if err != nil {
			return 0, errors.New("tunnel: record rejected")
		}
		c.r.ctr++
		dataLen := int(binary.BigEndian.Uint16(pt[1:3]))
		if 3+dataLen > len(pt) {
			return 0, errors.New("tunnel: bad record")
		}
		c.buf = pt[3 : 3+dataLen]
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}
