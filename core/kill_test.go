package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKillPassword(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	am := NewAuthManager(path)
	if err := am.CreateDatabase("real password 123", &PeerMeta{Username: "alice"}, MethodPassword); err != nil {
		t.Fatal(err)
	}
	if err := am.SetKillPassword("real password 123", "real password 123"); err == nil {
		t.Fatal("kill password equal to the real one accepted")
	}
	if err := am.SetKillPassword("real password 123", "abc"); err == nil {
		t.Fatal("short kill password accepted")
	}
	if err := am.SetKillPassword("wrong wrong wrong", "burn it all"); err == nil {
		t.Fatal("set with a wrong login secret")
	}
	if err := am.SetKillPassword("real password 123", "burn it all"); err != nil {
		t.Fatal(err)
	}
	if !am.HasKillPassword() {
		t.Fatal("not stored")
	}
	if data, _ := os.ReadFile(path + killSuffix); strings.Contains(string(data), "burn") {
		t.Fatal("stored in clear")
	}
	am.CloseDatabase()

	// Extra files the program keeps next to the database.
	os.MkdirAll(filepath.Join(dir, "files", "opened"), 0700)
	os.WriteFile(filepath.Join(dir, "files", "opened", "x.txt"), []byte("secret"), 0600)
	os.WriteFile(filepath.Join(dir, "gramium.log"), []byte("log"), 0600)
	os.MkdirAll(filepath.Join(dir, "backups"), 0700)
	os.WriteFile(filepath.Join(dir, "backups", "a.grmbak"), []byte("b"), 0600)
	unrelated := filepath.Join(dir, "notes.txt")
	os.WriteFile(unrelated, []byte("not ours"), 0600)

	// The real password still opens it, and does not wipe anything.
	am = NewAuthManager(path)
	if _, _, err := am.OpenDatabase("real password 123"); err != nil {
		t.Fatal(err)
	}
	am.CloseDatabase()

	called := false
	am = NewAuthManager(path)
	am.BeforeWipe = func() { called = true }
	_, _, err := am.OpenDatabase("burn it all")
	if err == nil || !strings.Contains(err.Error(), "failed to decrypt database") {
		t.Fatal("the kill password must look like a wrong password:", err)
	}
	if !called || !am.Wiped() {
		t.Fatal("no wipe")
	}
	for _, name := range []string{"db", "db" + authMetaSuffix, "db" + killSuffix, "gramium.log", "files", "backups"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s survived", name)
		}
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatal("deleted a file that is not ours")
	}
	if _, _, err := NewAuthManager(path).OpenDatabase("real password 123"); err == nil {
		t.Fatal("database still opens")
	}
	if err := am.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("a save brought the database back")
	}
}

func TestKillPasswordWhileOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	am := NewAuthManager(path)
	if err := am.CreateDatabase("real password 123", &PeerMeta{Username: "a"}, MethodPassword); err != nil {
		t.Fatal(err)
	}
	if err := am.SetKillPassword("real password 123", "burn it all"); err != nil {
		t.Fatal(err)
	}
	if err := am.VerifyPassword("real password 123"); err != nil {
		t.Fatal(err)
	}
	if err := am.VerifyPassword("burn it all"); err == nil || !am.Wiped() {
		t.Fatal("screen-lock style verification did not wipe", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("database survived")
	}
	if err := am.CloseDatabase(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("closing recreated the database")
	}
}
