package core

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestMigrateOldDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	db, err := openMemory(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		baseSchema,
		"INSERT INTO auth (id, username) VALUES (1, 'me')",
		"INSERT INTO contacts (peer_id, username) VALUES ('p1', 'Bob'), ('p2', 'bob')",
		"INSERT INTO messages (contact_id, is_outgoing, message, timestamp, protocol) VALUES (1, 0, 'old', 1, 'gramium')",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	plain, err := image(db)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	am := NewAuthManager(path)
	salt := make([]byte, saltLength)
	rand.Read(salt)
	if err := writeEncrypted(path, plain, am.deriveKey("short", salt), salt); err != nil {
		t.Fatal(err)
	}

	// An old short password still opens, and the original file is kept.
	db, _, err = am.OpenDatabase("short")
	if err != nil {
		t.Fatal(err)
	}
	var second string
	if err := db.QueryRow("SELECT local_name FROM contacts WHERE peer_id = 'p2'").Scan(&second); err != nil || second != "bob_2" {
		t.Fatal(second, err)
	}
	if err := verifyChain(db); err != nil {
		t.Fatal(err)
	}
	// The loaded database must be able to grow, and the data must survive a reopen.
	if _, err := db.Exec("UPDATE auth SET bio = hex(randomblob(1048576))"); err != nil {
		t.Fatal(err)
	}
	if err := am.CloseDatabase(); err != nil {
		t.Fatal(err)
	}
	db, _, err = am.OpenDatabase("short")
	if err != nil {
		t.Fatal(err)
	}
	var size int
	if err := db.QueryRow("SELECT length(bio) FROM auth").Scan(&size); err != nil || size != 2<<20 {
		t.Fatal(size, err)
	}
	if err := am.CloseDatabase(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + backupSuffix); err != nil {
		t.Fatal(err)
	}
}
