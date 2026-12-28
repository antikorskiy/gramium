// IMPORTANT NOTE: TOX SUPPPORT IS DISABLED, BUT DO NOT REMOVE THE COMMENTED CODE FRAGMENTS!!!
package core

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	_ "modernc.org/sqlite"

	"gramium/internal/safe"
)

const (
	MethodPassword      = 1
	MethodLoginPassword = 2
	MethodSeed          = 3

	MinPasswordLength = 12 // for new passwords; existing ones still open

	authMetaSuffix = ".meta"
	lockSuffix     = ".lock"
	backupSuffix   = ".bak"
	workDirPrefix  = ".work-"
	saltLength     = 16
)

type AuthConfig struct {
	SaltLength int
	KeyLength  int
	Time       uint32
	Memory     uint32
	Threads    uint8
}

// DefaultAuthConfig must stay unchanged: existing databases are encrypted with it.
func DefaultAuthConfig() AuthConfig {
	return AuthConfig{
		SaltLength: saltLength,
		KeyLength:  32,
		Time:       2,
		Memory:     64 * 1024,
		Threads:    4,
	}
}

// AuthManager owns the encrypted database file: salt(16) | nonce(12) | AES-256-GCM ciphertext.
// While open, the database lives only in process memory (it may still be swapped by the OS).
type AuthManager struct {
	config AuthConfig
	dbPath string
	// ReadOnly stops every save: the encrypted file on disk stays as it was.
	ReadOnly bool

	mu     sync.Mutex
	unlock func()
	db     *sql.DB
	key    []byte
	salt   []byte
	wiped  bool

	// BeforeWipe runs just before the kill password destroys the data.
	BeforeWipe func()

	//TOX DISABLED!!!
	//
	//toxKey   []byte
	//toxSave  []byte
	//
	//TOX DISABLED!!!
}

type AuthMeta struct {
	Method int `json:"method"`
}

func NewAuthManager(dbPath string) *AuthManager {
	return &AuthManager{config: DefaultAuthConfig(), dbPath: dbPath}
}

// Lock prevents a second process from using the same data directory.
func (am *AuthManager) Lock() error {
	am.mu.Lock()
	defer am.mu.Unlock()
	return am.lockLocked()
}

func (am *AuthManager) lockLocked() error {
	if am.unlock != nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(am.dbPath), 0700); err != nil {
		return err
	}
	unlock, err := safe.Lock(am.dbPath + lockSuffix)
	if err != nil {
		return err
	}
	am.unlock = unlock
	// Plaintext copies left by older builds. Safe to delete while we hold the lock.
	stale, _ := filepath.Glob(filepath.Join(filepath.Dir(am.dbPath), workDirPrefix+"*"))
	for _, dir := range stale {
		os.RemoveAll(dir)
	}
	return nil
}

func (am *AuthManager) SaveAuthMeta(method int) error {
	data, err := json.Marshal(AuthMeta{Method: method})
	if err != nil {
		return err
	}
	return safe.WriteFile(am.dbPath+authMetaSuffix, data, 0600)
}

func (am *AuthManager) LoadAuthMeta() (int, error) {
	data, err := os.ReadFile(am.dbPath + authMetaSuffix)
	if err != nil {
		return 0, err
	}
	var meta AuthMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		return 0, err
	}
	// Older builds accepted "4", which produced an empty password.
	if meta.Method < MethodPassword || meta.Method > 4 {
		return 0, fmt.Errorf("unknown authentication method %d", meta.Method)
	}
	return meta.Method, nil
}

func (am *AuthManager) AuthMetaExists() bool {
	_, err := os.Stat(am.dbPath + authMetaSuffix)
	return err == nil
}

func (am *AuthManager) deriveKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt,
		am.config.Time, am.config.Memory, am.config.Threads, uint32(am.config.KeyLength))
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// writeEncrypted atomically writes plaintext with a fresh random nonce.
func writeEncrypted(path string, plaintext, key, salt []byte) error {
	gcm, err := newGCM(key)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	out := append(append([]byte{}, salt...), nonce...)
	return safe.WriteFile(path, gcm.Seal(out, nonce, plaintext, nil), 0600)
}

func (am *AuthManager) readEncrypted(password string) (plaintext, key, salt []byte, err error) {
	data, err := os.ReadFile(am.dbPath)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(data) < saltLength+12+16 {
		return nil, nil, nil, errors.New("database file is corrupted")
	}
	salt = append([]byte{}, data[:saltLength]...)
	key = am.deriveKey(password, salt)
	gcm, err := newGCM(key)
	if err != nil {
		return nil, nil, nil, err
	}
	n := gcm.NonceSize()
	plaintext, err = gcm.Open(nil, data[saltLength:saltLength+n], data[saltLength+n:], nil)
	if err != nil {
		return nil, nil, nil, errors.New("invalid password or corrupted file")
	}
	return plaintext, key, salt, nil
}

// serializer is implemented by modernc.org/sqlite connections.
type serializer interface {
	Serialize() ([]byte, error)
	Deserialize([]byte) error
}

// openMemory opens an in-memory database, optionally loaded from image.
// It has exactly one connection, which must live as long as the handle.
//
// A deserialized image is copied into SQLite's "memdb" VFS, so that the working
// database can always grow, whatever flags the driver passes to sqlite3_deserialize.
func openMemory(image []byte) (*sql.DB, error) {
	name := make([]byte, 16)
	if _, err := rand.Read(name); err != nil {
		return nil, err
	}
	uri := fmt.Sprintf("file:/gramium-%x?vfs=memdb", name)
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	err = db.Ping() // the database exists while this connection is open
	if err == nil && image != nil {
		err = load(image, uri)
	}
	if err == nil {
		_, err = db.Exec("PRAGMA secure_delete = ON")
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// load copies a serialized database into the empty database at uri.
func load(image []byte, uri string) error {
	src, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return err
	}
	defer src.Close()
	src.SetMaxOpenConns(1)
	if err := withSerializer(src, func(_ *sql.Conn, s serializer) error { return s.Deserialize(image) }); err != nil {
		return err
	}
	_, err = src.Exec("VACUUM INTO ?", uri)
	return err
}

func withSerializer(db *sql.DB, fn func(*sql.Conn, serializer) error) error {
	conn, err := db.Conn(context.Background())
	if err != nil {
		return err
	}
	defer conn.Close()
	var s serializer
	if err := conn.Raw(func(driverConn any) error {
		var ok bool
		if s, ok = driverConn.(serializer); !ok {
			return errors.New("SQLite driver cannot serialize")
		}
		return nil
	}); err != nil {
		return err
	}
	return fn(conn, s)
}

// image returns the database as bytes. It refuses a database without an account,
// so that a lost in-memory connection can never overwrite the file with nothing.
func image(db *sql.DB) ([]byte, error) {
	var out []byte
	err := withSerializer(db, func(conn *sql.Conn, s serializer) error {
		var accounts int
		if err := conn.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM auth").Scan(&accounts); err != nil {
			return err
		}
		if accounts != 1 {
			return errors.New("refusing to save a database without an account")
		}
		var err error
		out, err = s.Serialize()
		return err
	})
	return out, err
}

// CreateDatabase writes a new encrypted database. It never overwrites an existing one.
func (am *AuthManager) CreateDatabase(password string, meta *PeerMeta, method int) error {
	if method < MethodPassword || method > MethodSeed {
		return fmt.Errorf("unknown authentication method %d", method)
	}
	if len(password) < MinPasswordLength {
		return fmt.Errorf("password must be at least %d characters", MinPasswordLength)
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	if err := am.lockLocked(); err != nil {
		return err
	}
	if _, err := os.Stat(am.dbPath); err == nil {
		return errors.New("database already exists")
	}

	db, err := openMemory(nil)
	if err != nil {
		return err
	}
	defer db.Close()

	//TOX DISABLED!!!
	//
	//THOSE COLONS DELETED:
	//tox_key BLOB
	//tox_save BLOB
	//
	//TOX DISABLED!!!

	if err := migrate(db); err != nil {
		return fmt.Errorf("failed to create tables: %w", err)
	}
	featuresJSON, _ := json.Marshal(meta.Features)
	if _, err := db.Exec(`
        INSERT INTO auth (id, username, display_name, bio, avatar_hash, client_name, client_version, client_os, status, features, created_at)
        VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		meta.Username, meta.DisplayName, meta.Bio, meta.AvatarHash,
		meta.ClientName, meta.ClientVersion, meta.ClientOS, meta.Status, string(featuresJSON), time.Now().Unix()); err != nil {
		return fmt.Errorf("failed to save metadata: %w", err)
	}
	plain, err := image(db)
	if err != nil {
		return err
	}
	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	// The method file goes first: a database without it cannot be opened from the CLI.
	if err := am.SaveAuthMeta(method); err != nil {
		return fmt.Errorf("failed to save meta file: %w", err)
	}
	if err := writeEncrypted(am.dbPath, plain, am.deriveKey(password, salt), salt); err != nil {
		return fmt.Errorf("failed to encrypt database: %w", err)
	}
	return nil
}

func (am *AuthManager) OpenDatabase(password string) (*sql.DB, *PeerMeta, error) {
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.db != nil {
		return nil, nil, errors.New("database is already open")
	}
	if err := am.lockLocked(); err != nil {
		return nil, nil, err
	}
	if am.killMatches(password) {
		am.wipeLocked()
		return nil, nil, fmt.Errorf("failed to decrypt database: %w", errWrong)
	}
	plain, key, salt, err := am.readEncrypted(password)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decrypt database: %w", err)
	}
	db, err := openMemory(plain)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to open database: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			db.Close()
		}
	}()

	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return nil, nil, err
	}
	if version > schemaVersion {
		return nil, nil, errors.New("database was created by a newer Gramium version")
	}
	if version < schemaVersion {
		// Keep the untouched encrypted file in case the migration goes wrong.
		old, err := os.ReadFile(am.dbPath)
		if err != nil {
			return nil, nil, err
		}
		if err := safe.WriteFile(am.dbPath+backupSuffix, old, 0600); err != nil {
			return nil, nil, fmt.Errorf("failed to back up database: %w", err)
		}
	}
	if err := migrate(db); err != nil {
		return nil, nil, fmt.Errorf("failed to migrate database: %w", err)
	}

	meta := &PeerMeta{}
	var username, displayName, bio, avatarHash, clientName, clientVersion, clientOS, status, features sql.NullString
	if err := db.QueryRow(`
        SELECT username, display_name, bio, avatar_hash, client_name, client_version, client_os, status, features
        FROM auth LIMIT 1`).Scan(&username, &displayName, &bio, &avatarHash,
		&clientName, &clientVersion, &clientOS, &status, &features); err != nil {
		return nil, nil, fmt.Errorf("failed to read metadata: %w", err)
	}
	meta.Username, meta.DisplayName, meta.Bio, meta.AvatarHash = username.String, displayName.String, bio.String, avatarHash.String
	meta.ClientName, meta.ClientVersion, meta.ClientOS, meta.Status = clientName.String, clientVersion.String, clientOS.String, status.String
	if features.String != "" {
		json.Unmarshal([]byte(features.String), &meta.Features)
	}

	//TOX DISABLED!!!
	//
	//var privKey, toxKey, toxSave []byte
	//am.toxKey = toxKey
	//am.toxSave = toxSave
	//
	//TOX DISABLED!!!

	am.db, am.key, am.salt = db, key, salt
	ok = true
	return db, meta, nil
}

// Save encrypts a consistent snapshot of the open database over the database file.
func (am *AuthManager) Save() error {
	am.mu.Lock()
	defer am.mu.Unlock()
	return am.saveLocked()
}

func (am *AuthManager) saveLocked() error {
	if am.db == nil || am.wiped || am.ReadOnly {
		return nil
	}
	plain, err := image(am.db)
	if err != nil {
		return fmt.Errorf("failed to snapshot database: %w", err)
	}
	return writeEncrypted(am.dbPath, plain, am.key, am.salt)
}

// CloseDatabase saves, discards the in-memory database and releases the lock. It is safe to call twice.
func (am *AuthManager) CloseDatabase() error {
	am.mu.Lock()
	defer am.mu.Unlock()
	var err error
	if am.db != nil {
		err = am.saveLocked()
	}
	am.releaseLocked()
	return err
}

func (am *AuthManager) releaseLocked() {
	if am.db != nil {
		am.db.Close()
		am.db = nil
	}
	for i := range am.key {
		am.key[i] = 0
	}
	am.key, am.salt = nil, nil
	if am.unlock != nil {
		am.unlock()
		am.unlock = nil
	}
}

// VerifyPassword checks a password against the database file.
func (am *AuthManager) VerifyPassword(password string) error {
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.killMatches(password) {
		am.wipeLocked()
		return errors.New("invalid password")
	}
	if am.key != nil {
		if subtle.ConstantTimeCompare(am.key, am.deriveKey(password, am.salt)) != 1 {
			return errors.New("invalid password")
		}
		return nil
	}
	_, _, _, err := am.readEncrypted(password)
	return err
}

// ChangePassword re-encrypts the open database under a new password and salt.
func (am *AuthManager) ChangePassword(oldPassword, newPassword string) error {
	if len(newPassword) < MinPasswordLength {
		return fmt.Errorf("password must be at least %d characters", MinPasswordLength)
	}
	if err := am.VerifyPassword(oldPassword); err != nil {
		return errors.New("invalid old password")
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.db == nil {
		return errors.New("database is not open")
	}
	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	oldKey, oldSalt := am.key, am.salt
	am.key, am.salt = am.deriveKey(newPassword, salt), salt
	if err := am.saveLocked(); err != nil {
		am.key, am.salt = oldKey, oldSalt
		return fmt.Errorf("failed to re-encrypt: %w", err)
	}
	// The backup is still encrypted with the old password.
	os.Remove(am.dbPath + backupSuffix)
	return nil
}

// ExportDecryptedDatabase writes an UNENCRYPTED copy, including the private key.
func (am *AuthManager) ExportDecryptedDatabase(password, outputPath string) error {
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
	if err := os.MkdirAll(filepath.Dir(outputPath), 0700); err != nil {
		return err
	}
	return safe.WriteFile(outputPath, plain, 0600)
}

// PurgeDatabase deletes all data. Nothing is written back afterwards.
// Deleted files may still be recoverable from SSDs, snapshots or backups.
func (am *AuthManager) PurgeDatabase(password string) error {
	if err := am.VerifyPassword(password); err != nil {
		return errors.New("invalid password")
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.db != nil {
		am.db.Close()
		am.db = nil
	}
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
	}
	leftovers, _ := filepath.Glob(filepath.Join(dir, ".tmp-*"))
	var errs []error
	for _, t := range append(targets, leftovers...) {
		if err := os.RemoveAll(t); err != nil {
			errs = append(errs, err)
		}
	}
	//TOX DISABLED!!!
	//
	//am.toxKey = nil
	//am.toxSave = nil
	//
	//TOX DISABLED!!!

	am.releaseLocked()
	os.Remove(am.dbPath + lockSuffix)
	return errors.Join(errs...)
}

func (am *AuthManager) GetPrivKey() ([]byte, error) {
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.db == nil {
		return nil, errors.New("database is not open")
	}
	var key []byte
	err := am.db.QueryRow("SELECT privkey FROM auth LIMIT 1").Scan(&key)
	return key, err
}

func (am *AuthManager) SetPrivKey(data []byte) error {
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.db == nil {
		return errors.New("database is not open")
	}
	if _, err := am.db.Exec("UPDATE auth SET privkey = ?", data); err != nil {
		return err
	}
	return am.saveLocked()
}

//TOX DISABLED!!!
//
//func (am *AuthManager) GetToxKey() ([]byte, error) {
//    if am.db == nil {
//        return nil, fmt.Errorf("database is not open")
//    }
//    if am.toxKey == nil {
//        return nil, nil
//    }
//    return am.toxKey, nil
//}//

//func (am *AuthManager) SetToxKey(data []byte) error {
//    if am.db == nil {
//        return fmt.Errorf("database is not open")
//    }
//    am.toxKey = data
//    _, err := am.db.Exec("UPDATE auth SET tox_key = ?", data)
//    return err
//}//

//func (am *AuthManager) GetToxSave() ([]byte, error) {
//    if am.db == nil {
//        return nil, fmt.Errorf("database is not open")
//    }
//    if am.toxSave == nil {
//        return nil, nil
//    }
//    return am.toxSave, nil
//}//

//func (am *AuthManager) SetToxSave(data []byte) error {
//    if am.db == nil {
//        return fmt.Errorf("database is not open")
//    }
//    am.toxSave = data
//    _, err := am.db.Exec("UPDATE auth SET tox_save = ?", data)
//    return err
//}
//
//TOX DISABLED!!!
