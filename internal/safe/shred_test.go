package safe

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestShred(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	os.MkdirAll(filepath.Join(dir, "sub"), 0700)
	file := filepath.Join(dir, "sub", "a.txt")
	os.WriteFile(file, []byte("secret"), 0600)
	// Keep a second handle to see that the content is zeroed before the file is removed.
	// Windows cannot delete a file that another handle holds open, so only other systems check it.
	var f *os.File
	if runtime.GOOS != "windows" {
		f, _ = os.Open(file)
		defer f.Close()
	}
	if err := Shred(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("not removed")
	}
	if f != nil {
		buf := make([]byte, 6)
		if n, _ := f.Read(buf); n != 0 {
			t.Fatalf("content survived: %q", buf[:n])
		}
	}
	if err := Shred(filepath.Join(dir, "missing")); err != nil {
		t.Fatal(err)
	}
}
