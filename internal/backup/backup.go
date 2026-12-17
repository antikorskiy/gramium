// Package backup wraps a database image in a portable encrypted file. The backup
// passphrase is independent of the login password, so a stolen backup does not
// reveal the password, and changing the password does not invalidate old backups.
package backup

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
)

const (
	magic = "GRMBK1\n"
	// MinPassphrase is the shortest accepted backup passphrase.
	MinPassphrase = 12
	// MaxSize bounds an accepted backup file.
	MaxSize = 1 << 30

	saltSize = 16
)

// KDF stretches a passphrase into a 32-byte key. Callers pass Argon2id; it is a
// parameter so that this package stays free of dependencies and is testable.
type KDF func(passphrase string, salt []byte) []byte

// ErrOpen is returned for a wrong passphrase and for a damaged file alike.
var ErrOpen = errors.New("invalid backup passphrase or damaged backup")

func header(method byte) []byte { return append([]byte(magic), method) }

// Seal encrypts image. method is stored (authenticated) so that a restore can
// recreate the login method file.
func Seal(image []byte, passphrase string, method byte, kdf KDF) ([]byte, error) {
	if len(passphrase) < MinPassphrase {
		return nil, errors.New("backup passphrase is too short")
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(kdf(passphrase, salt))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	h := header(method)
	out := append(append(append([]byte{}, h...), salt...), nonce...)
	return gcm.Seal(out, nonce, image, h), nil
}

// Open decrypts a backup made by Seal.
func Open(data []byte, passphrase string, kdf KDF) (image []byte, method byte, err error) {
	h := len(magic) + 1
	if len(data) < h+saltSize+12+16 || string(data[:len(magic)]) != magic {
		return nil, 0, errors.New("not a Gramium backup")
	}
	method = data[len(magic)]
	salt := data[h : h+saltSize]
	block, err := aes.NewCipher(kdf(passphrase, salt))
	if err != nil {
		return nil, 0, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, 0, err
	}
	n := h + saltSize
	image, err = gcm.Open(nil, data[n:n+gcm.NonceSize()], data[n+gcm.NonceSize():], data[:h])
	if err != nil {
		return nil, 0, ErrOpen
	}
	return image, method, nil
}
