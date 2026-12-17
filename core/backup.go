// IMPORTANT NOTE: TOX SUPPPORT IS DISABLED, BUT DO NOT REMOVE THE COMMENTED CODE FRAGMENTS!!!
package core

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/argon2"

	"gramium/internal/backup"
	"gramium/internal/safe"
)

// backupKDF is Argon2id with its own parameters; the backup file format is versioned by its magic.
func backupKDF(passphrase string, salt []byte) []byte {
	return argon2.IDKey([]byte(passphrase), salt, 3, 64*1024, 4, 32)
}

// ExportBackup writes the whole account (contacts, history, keys, groups) to an
// encrypted file protected by its own passphrase. The login password is not needed to open it.
func (am *AuthManager) ExportBackup(password, passphrase, path string) error {
	if len(passphrase) < backup.MinPassphrase {
		return fmt.Errorf("backup passphrase must be at least %d characters", backup.MinPassphrase)
	}
	if err := am.VerifyPassword(password); err != nil {
		return err
	}
	if err := am.Save(); err != nil {
		return err
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	plain, _, _, err := am.readEncrypted(password)
	if err != nil {
		return err
	}
	method, err := am.LoadAuthMeta()
	if err != nil {
		return err
	}
	data, err := backup.Seal(plain, passphrase, byte(method), backupKDF)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return safe.WriteFile(path, data, 0600)
}

// RestoreBackup creates the database from a backup. It never overwrites an existing one.
// The restored account always uses the master-key method with newPassword.
func (am *AuthManager) RestoreBackup(path, passphrase, newPassword string) error {
	if len(newPassword) < MinPasswordLength {
		return fmt.Errorf("password must be at least %d characters", MinPasswordLength)
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	if err := am.lockLocked(); err != nil {
		return err
	}
	if _, err := os.Stat(am.dbPath); err == nil {
		return errors.New("a database already exists; restore only into an empty data directory")
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Size() > backup.MaxSize {
		return errors.New("backup file is too large")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	plain, _, err := backup.Open(data, passphrase, backupKDF)
	if err != nil {
		return err
	}
	db, err := openMemory(plain)
	if err != nil {
		return errors.New("backup does not contain a valid database")
	}
	var accounts int
	err = db.QueryRow("SELECT COUNT(*) FROM auth").Scan(&accounts)
	db.Close()
	if err != nil || accounts != 1 {
		return errors.New("backup does not contain a valid database")
	}
	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	if err := am.SaveAuthMeta(MethodPassword); err != nil {
		return err
	}
	return writeEncrypted(am.dbPath, plain, am.deriveKey(newPassword, salt), salt)
}

// BackupPath is the default place for a backup made now.
func (n *Node) BackupPath() string {
	return filepath.Join(filepath.Dir(n.Cfg.DBPath), "backups", "gramium-"+time.Now().Format("20060102-150405")+".grmbak")
}

// Backup writes an encrypted backup to path and returns the path used.
func (n *Node) Backup(password, passphrase, path string) (string, error) {
	if path == "" {
		path = n.BackupPath()
	}
	return path, n.AuthManager.ExportBackup(password, passphrase, path)
}
