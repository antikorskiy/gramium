package safe

import (
	"io/fs"
	"os"
	"path/filepath"
)

// maxOverwrite bounds how much of one file is overwritten; larger files are truncated.
const maxOverwrite = 64 << 20

// Shred overwrites regular files under path with zeros (up to 64 MiB each), then
// deletes path. It is best effort: flash storage, journaling and snapshots can keep
// old blocks. It returns the first error but always keeps going.
func Shred(path string) error {
	var first error
	note := func(err error) {
		if err != nil && first == nil {
			first = err
		}
	}
	filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil // symlinks and devices are not followed, only removed with their parent
		}
		note(overwrite(p))
		return nil
	})
	if err := os.RemoveAll(path); err != nil {
		note(err)
	}
	return first
}

func overwrite(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	zeros := make([]byte, 64<<10)
	left := min(info.Size(), maxOverwrite)
	for left > 0 {
		n := min(left, int64(len(zeros)))
		if _, err := f.Write(zeros[:n]); err != nil {
			return err
		}
		left -= n
	}
	f.Sync()
	return f.Truncate(0)
}
