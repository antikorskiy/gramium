// Package filexfer sends one file over an already encrypted and authenticated
// stream: a JSON header line, the bytes, a SHA-256, then one byte of acknowledgement.
package filexfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"gramium/internal/safe"
)

const (
	MaxFileSize  = 100 << 20
	MaxDirSize   = 1 << 30 // received files kept in total
	maxHeader    = 1024
	maxNameBytes = 120
	ack          = 0x06
)

type header struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// SafeName turns a name chosen by a peer into a plain file name that is valid everywhere.
func SafeName(name string) string {
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	name = strings.Map(func(r rune) rune {
		if strings.ContainsRune(`<>:"|?*`, r) {
			return '_'
		}
		return r
	}, safe.Text(name, 4096))
	name = strings.TrimLeft(name, ". ")
	ext := filepath.Ext(name)
	if len(ext) > 16 {
		ext = ""
	}
	stem := strings.TrimSuffix(name, ext)
	for len(stem)+len(ext) > maxNameBytes {
		_, n := utf8.DecodeLastRuneInString(stem)
		stem = stem[:len(stem)-n]
	}
	name = strings.TrimRight(stem+ext, ". ")
	if name == "" {
		return "file"
	}
	// Windows treats these names, with any extension, as devices.
	base := strings.ToUpper(strings.TrimRight(strings.SplitN(name, ".", 2)[0], " "))
	switch {
	case base == "CON" || base == "PRN" || base == "AUX" || base == "NUL",
		len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '0' && base[3] <= '9':
		return "_" + name
	}
	return name
}

// Send writes a file of exactly size bytes and waits for the acknowledgement.
// progress is called after every chunk, for example to extend a deadline.
func Send(rw io.ReadWriter, name string, size int64, content io.Reader, progress func()) error {
	if size < 0 || size > MaxFileSize {
		return fmt.Errorf("file must be at most %d MiB", MaxFileSize>>20)
	}
	line, err := json.Marshal(header{Name: SafeName(name), Size: size})
	if err != nil {
		return err
	}
	if _, err := rw.Write(append(line, '\n')); err != nil {
		return err
	}
	sum := sha256.New()
	if err := copyChunks(io.MultiWriter(rw, sum), content, size, progress); err != nil {
		return err
	}
	if _, err := rw.Write(sum.Sum(nil)); err != nil {
		return err
	}
	var reply [1]byte
	if _, err := io.ReadFull(rw, reply[:]); err != nil || reply[0] != ack {
		return errors.New("the receiver did not accept the file")
	}
	return nil
}

func copyChunks(w io.Writer, r io.Reader, size int64, progress func()) error {
	buf := make([]byte, 32<<10)
	for size > 0 {
		chunk := buf[:min(int64(len(buf)), size)]
		if _, err := io.ReadFull(r, chunk); err != nil {
			return err
		}
		if _, err := w.Write(chunk); err != nil {
			return err
		}
		size -= int64(len(chunk))
		if progress != nil {
			progress()
		}
	}
	return nil
}

func dirSize(dir string) (total int64) {
	filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if info, err := d.Info(); err == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total
}

// Receive stores one file in dir and returns its path. Nothing existing is overwritten,
// and a broken or altered transfer leaves no file behind.
func Receive(rw io.ReadWriter, dir string, progress func()) (path string, size int64, err error) {
	return ReceiveWith(rw, dir, progress, Options{})
}

// Options changes how a file is stored.
type Options struct {
	// Wrap, if set, makes the stored bytes pass through the returned writer, for
	// example to encrypt them. It is closed before the file is finished.
	Wrap   func(io.Writer) (io.WriteCloser, error)
	Suffix string // added to the file name
}

// ReceiveWith is Receive with options. The checksum is over the file as sent.
func ReceiveWith(rw io.ReadWriter, dir string, progress func(), opt Options) (path string, size int64, err error) {
	var line bytes.Buffer
	var b [1]byte
	for {
		if _, err := io.ReadFull(rw, b[:]); err != nil {
			return "", 0, err
		}
		if b[0] == '\n' {
			break
		}
		if line.Len() >= maxHeader {
			return "", 0, errors.New("file header too long")
		}
		line.WriteByte(b[0])
	}
	var h header
	if err := json.Unmarshal(line.Bytes(), &h); err != nil {
		return "", 0, err
	}
	if h.Size < 0 || h.Size > MaxFileSize {
		return "", 0, errors.New("file is too large")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", 0, err
	}
	if dirSize(dir)+h.Size > MaxDirSize {
		return "", 0, errors.New("the folder for received files is full")
	}
	tmp, err := os.CreateTemp(dir, ".part-*")
	if err != nil {
		return "", 0, err
	}
	defer func() {
		tmp.Close()
		os.Remove(tmp.Name()) // gone already after a successful rename
	}()
	sum := sha256.New()
	var out io.Writer = tmp
	var wrapped io.WriteCloser
	if opt.Wrap != nil {
		if wrapped, err = opt.Wrap(tmp); err != nil {
			return "", 0, err
		}
		out = wrapped
	}
	if err := copyChunks(io.MultiWriter(out, sum), rw, h.Size, progress); err != nil {
		return "", 0, err
	}
	var want [sha256.Size]byte
	if _, err := io.ReadFull(rw, want[:]); err != nil {
		return "", 0, err
	}
	if !bytes.Equal(want[:], sum.Sum(nil)) {
		return "", 0, errors.New("file checksum does not match")
	}
	if wrapped != nil {
		if err := wrapped.Close(); err != nil {
			return "", 0, err
		}
	}
	if err := tmp.Close(); err != nil {
		return "", 0, err
	}
	path, err = reserve(dir, SafeName(h.Name)+opt.Suffix)
	if err != nil {
		return "", 0, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.Remove(path)
		return "", 0, err
	}
	if _, err := rw.Write([]byte{ack}); err != nil {
		return path, h.Size, nil // the file is complete; only the sender misses the news
	}
	return path, h.Size, nil
}

// reserve creates an empty file under a free name.
func reserve(dir, name string) (string, error) {
	ext := filepath.Ext(name)
	for i := 0; i < 1000; i++ {
		candidate := name
		if i > 0 {
			candidate = fmt.Sprintf("%s (%d)%s", strings.TrimSuffix(name, ext), i, ext)
		}
		path := filepath.Join(dir, candidate)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		return path, f.Close()
	}
	return "", errors.New("too many files with the same name")
}
