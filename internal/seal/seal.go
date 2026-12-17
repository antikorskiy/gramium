// Package seal encrypts a message for a recipient who is offline: ephemeral X25519
// and ML-KEM-1024 to the recipient's long-term keys, an optional shared key, and a
// signature of the sender. Unlike a live stream it has no forward secrecy of its own: whoever
// later obtains the recipient's keys can open stored messages. The node therefore
// rotates and deletes those keys (see internal/keyring).
package seal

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
)

const (
	xSize = 32
	// PublicSize is the length of a recipient key: X25519 plus ML-KEM-1024.
	PublicSize = xSize + mlkem.EncapsulationKeySize1024
	// PrivateSize is the length of a stored private key.
	PrivateSize = xSize + mlkem.SeedSize
	block       = 1024
	MaxPlain    = 16 * block
	// MaxSealed bounds one sealed message.
	MaxSealed = xSize + mlkem.CiphertextSize1024 + MaxPlain + 4 + 1024 + 16
)

var errOpen = errors.New("sealed message cannot be opened")

// NewPrivate makes a private key to be stored by the recipient.
func NewPrivate() ([]byte, error) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	kem, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	return append(x.Bytes(), kem.Bytes()...), nil
}

func parsePrivate(private []byte) (*ecdh.PrivateKey, *mlkem.DecapsulationKey1024, error) {
	if len(private) != PrivateSize {
		return nil, nil, errors.New("invalid private key")
	}
	x, err := ecdh.X25519().NewPrivateKey(private[:xSize])
	if err != nil {
		return nil, nil, err
	}
	kem, err := mlkem.NewDecapsulationKey1024(private[xSize:])
	return x, kem, err
}

// Public returns the key senders need.
func Public(private []byte) ([]byte, error) {
	x, kem, err := parsePrivate(private)
	if err != nil {
		return nil, err
	}
	return append(x.PublicKey().Bytes(), kem.EncapsulationKey().Bytes()...), nil
}

// digest binds everything with length prefixes, so that no two inputs encode alike.
func digest(parts ...[]byte) []byte {
	h := sha512.New()
	for _, p := range parts {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(p))))
		h.Write(p)
	}
	return h.Sum(nil)
}

func aead(kemSecret, ecSecret, psk, transcript []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, digest(kemSecret, ecSecret, psk), transcript, "gramium sealed v1", 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// Seal encrypts plain. context must name the sender and the recipient.
func Seal(public []byte, sign func([]byte) ([]byte, error), context, psk, plain []byte) ([]byte, error) {
	if len(public) != PublicSize || len(plain) > MaxPlain {
		return nil, errors.New("cannot seal: bad key or message too long")
	}
	remote, err := ecdh.X25519().NewPublicKey(public[:xSize])
	if err != nil {
		return nil, err
	}
	kem, err := mlkem.NewEncapsulationKey1024(public[xSize:])
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ecSecret, err := eph.ECDH(remote)
	if err != nil {
		return nil, err
	}
	kemSecret, ct := kem.Encapsulate()
	out := append(eph.PublicKey().Bytes(), ct...)
	transcript := digest(context, public, out)
	sig, err := sign(digest(transcript, plain))
	if err != nil {
		return nil, err
	}
	if len(sig) == 0 || len(sig) > 1024 {
		return nil, errors.New("unexpected signature size")
	}
	// sigLength(2) | signature | dataLength(2) | data | zeros
	size := (len(sig) + len(plain) + 4 + block - 1) / block * block
	body := make([]byte, size)
	binary.BigEndian.PutUint16(body, uint16(len(sig)))
	copy(body[2:], sig)
	binary.BigEndian.PutUint16(body[2+len(sig):], uint16(len(plain)))
	copy(body[4+len(sig):], plain)
	gcm, err := aead(kemSecret, ecSecret, psk, transcript)
	if err != nil {
		return nil, err
	}
	// The key is used once, so a fixed nonce is safe.
	return gcm.Seal(out, make([]byte, gcm.NonceSize()), body, nil), nil
}

// Open decrypts and checks the sender's signature with verify.
func Open(private []byte, verify func(msg, sig []byte) bool, context, psk, sealed []byte) ([]byte, error) {
	x, kem, err := parsePrivate(private)
	if err != nil {
		return nil, err
	}
	head := xSize + mlkem.CiphertextSize1024
	if len(sealed) < head+16 || len(sealed) > MaxSealed {
		return nil, errOpen
	}
	remote, err := ecdh.X25519().NewPublicKey(sealed[:xSize])
	if err != nil {
		return nil, errOpen
	}
	ecSecret, err := x.ECDH(remote)
	if err != nil {
		return nil, errOpen
	}
	kemSecret, err := kem.Decapsulate(sealed[xSize:head])
	if err != nil {
		return nil, errOpen
	}
	public := append(x.PublicKey().Bytes(), kem.EncapsulationKey().Bytes()...)
	transcript := digest(context, public, sealed[:head])
	gcm, err := aead(kemSecret, ecSecret, psk, transcript)
	if err != nil {
		return nil, err
	}
	body, err := gcm.Open(nil, make([]byte, gcm.NonceSize()), sealed[head:], nil)
	if err != nil || len(body) < 4 {
		return nil, errOpen
	}
	n := int(binary.BigEndian.Uint16(body))
	if n == 0 || n > len(body)-4 {
		return nil, errOpen
	}
	sig, rest := body[2:2+n], body[2+n:]
	size := int(binary.BigEndian.Uint16(rest))
	if size > len(rest)-2 {
		return nil, errOpen
	}
	plain := rest[2 : 2+size]
	if !verify(digest(transcript, plain), sig) {
		return nil, errors.New("sealed message has a wrong signature")
	}
	return plain, nil
}
