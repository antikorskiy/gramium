package core

import (
	"path/filepath"
	"testing"
)

func TestBackupRestore(t *testing.T) {
	dir := t.TempDir()
	src := NewAuthManager(filepath.Join(dir, "a", "db"))
	if err := src.CreateDatabase("first password 123", &PeerMeta{Username: "alice"}, MethodPassword); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "x.grmbak")
	if err := src.ExportBackup("wrong password 123", "backup passphrase 1", file); err == nil {
		t.Fatal("wrong password accepted")
	}
	if err := src.ExportBackup("first password 123", "short", file); err == nil {
		t.Fatal("short passphrase accepted")
	}
	if err := src.ExportBackup("first password 123", "backup passphrase 1", file); err != nil {
		t.Fatal(err)
	}
	src.CloseDatabase()

	dst := NewAuthManager(filepath.Join(dir, "b", "db"))
	if err := dst.RestoreBackup(file, "wrong passphrase 1", "second password 123"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	if err := dst.RestoreBackup(file, "backup passphrase 1", "second password 123"); err != nil {
		t.Fatal(err)
	}
	if err := dst.RestoreBackup(file, "backup passphrase 1", "second password 123"); err == nil {
		t.Fatal("existing database overwritten")
	}
	db, meta, err := dst.OpenDatabase("second password 123")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.CloseDatabase()
	if meta.Username != "alice" || db == nil {
		t.Fatal(meta)
	}
}
