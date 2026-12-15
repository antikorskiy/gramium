package filexfer

import (
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSafeName(t *testing.T) {
	for in, want := range map[string]string{
		"../../etc/passwd": "passwd", `C:\x\evil.exe`: "evil.exe", "..": "file", "": "file", ".bashrc": "bashrc",
		"a<b>.txt": "a_b_.txt", "CON": "_CON", "com1.txt": "_com1.txt", "name. ": "name", "отчёт.pdf": "отчёт.pdf",
		"a\x1b[2J.txt": "a[2J.txt",
	} {
		if got := SafeName(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	if got := SafeName(strings.Repeat("я", 500) + ".txt"); len(got) > maxNameBytes || !strings.HasSuffix(got, ".txt") {
		t.Fatal(len(got), got)
	}
}

func transfer(t *testing.T, dir, name string, data []byte) (string, error, error) {
	t.Helper()
	a, b := net.Pipe()
	sent := make(chan error, 1)
	go func() {
		defer a.Close()
		sent <- Send(a, name, int64(len(data)), bytes.NewReader(data), nil)
	}()
	path, size, err := Receive(b, dir, nil)
	b.Close()
	if err == nil && size != int64(len(data)) {
		t.Fatal(size)
	}
	return path, err, <-sent
}

func TestTransfer(t *testing.T) {
	dir := t.TempDir()
	data := bytes.Repeat([]byte("gramium"), 20000)
	for i, want := range []string{"a.bin", "a (1).bin"} {
		path, recvErr, sendErr := transfer(t, dir, "a.bin", data)
		if recvErr != nil || sendErr != nil || filepath.Base(path) != want {
			t.Fatal(i, path, recvErr, sendErr)
		}
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatal("content differs", err)
		}
	}
}

type script struct {
	io.Reader
	io.Writer
}

func TestBrokenTransferLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	for _, input := range []string{
		"{\"name\":\"x\",\"size\":10}\nshort",
		"{\"name\":\"x\",\"size\":2}\nab" + strings.Repeat("0", 32),
		"{\"name\":\"x\",\"size\":999999999999}\n",
		strings.Repeat("a", 5000),
	} {
		if _, _, err := Receive(script{strings.NewReader(input), io.Discard}, dir, nil); err == nil {
			t.Fatalf("accepted %.40q", input)
		}
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatal(left)
	}
}
