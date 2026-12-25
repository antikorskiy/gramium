// IMPORTANT NOTE: TOX SUPPPORT IS DISABLED, BUT DO NOT REMOVE THE COMMENTED CODE FRAGMENTS!!!
package core

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"gramium/internal/safe"
)

// The kill password is a second secret. Typing it where the master key is expected
// does not open anything: it destroys the data and then reports a wrong password.
// Only a salted Argon2id hash of it is stored, next to the database.

const (
	killSuffix = ".chk"
	// MinKillLength is short on purpose: it may have to be typed fast.
	MinKillLength = 6
)

type killFile struct {
	Salt []byte `json:"s"`
	Hash []byte `json:"h"`
}

// errWrong mimics a failed decryption, so that a wipe looks like a mistyped password.
var errWrong = errors.New("cipher: message authentication failed")

// HasKillPassword reports whether one is set.
func (am *AuthManager) HasKillPassword() bool {
	_, err := os.Stat(am.dbPath + killSuffix)
	return err == nil
}

func (am *AuthManager) killMatches(password string) bool {
	data, err := os.ReadFile(am.dbPath + killSuffix)
	if err != nil {
		return false
	}
	var k killFile
	if json.Unmarshal(data, &k) != nil || len(k.Salt) == 0 || len(k.Hash) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare(am.deriveKey(password, k.Salt), k.Hash) == 1
}

// SetKillPassword stores the kill password. current is the login secret.
func (am *AuthManager) SetKillPassword(current, kill string) error {
	if len(kill) < MinKillLength {
		return fmt.Errorf("kill password must be at least %d characters", MinKillLength)
	}
	if kill == current {
		return errors.New("the kill password must differ from your login secret")
	}
	if err := am.VerifyPassword(current); err != nil {
		return errors.New("invalid password")
	}
	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	data, err := json.Marshal(killFile{Salt: salt, Hash: am.deriveKey(kill, salt)})
	if err != nil {
		return err
	}
	return safe.WriteFile(am.dbPath+killSuffix, data, 0600)
}

// ClearKillPassword removes it.
func (am *AuthManager) ClearKillPassword(current string) error {
	if err := am.VerifyPassword(current); err != nil {
		return errors.New("invalid password")
	}
	return os.Remove(am.dbPath + killSuffix)
}

// Wiped reports whether the kill password was used in this process.
func (am *AuthManager) Wiped() bool {
	am.mu.Lock()
	defer am.mu.Unlock()
	return am.wiped
}

// dataTargets is everything this program keeps in the data directory.
func (am *AuthManager) dataTargets() []string {
	dir := filepath.Dir(am.dbPath)
	targets := []string{
		am.dbPath,
		am.dbPath + authMetaSuffix,
		am.dbPath + backupSuffix,
		am.dbPath + killSuffix,
		am.dbPath + ".enc",
		filepath.Join(dir, "meta.json"),
		filepath.Join(dir, "gramium.log"),
		filepath.Join(dir, "decrypted"),
		filepath.Join(dir, "files"),
		filepath.Join(dir, "backups"),
	}
	for _, pattern := range []string{".tmp-*", workDirPrefix + "*", "gramium.log.*"} {
		found, _ := filepath.Glob(filepath.Join(dir, pattern))
		targets = append(targets, found...)
	}
	return targets
}

// wipeLocked destroys all data of this program. The caller holds am.mu.
func (am *AuthManager) wipeLocked() {
	am.wiped = true
	if am.BeforeWipe != nil {
		am.BeforeWipe() // e.g. close the log file: Windows cannot delete open files
	}
	am.releaseLocked()
	for _, t := range am.dataTargets() {
		safe.Shred(t)
	}
	os.Remove(am.dbPath + lockSuffix)
}
