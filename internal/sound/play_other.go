//go:build !windows

package sound

import (
	"os"
	"os/exec"
	"runtime"
)

// players are tried in order; each takes the file name as its last argument.
func players() [][]string {
	if runtime.GOOS == "darwin" {
		return [][]string{{"afplay"}}
	}
	return [][]string{{"paplay"}, {"pw-play"}, {"aplay", "-q"}, {"play", "-q"}}
}

func play(wav []byte) bool {
	for _, p := range players() {
		path, err := exec.LookPath(p[0])
		if err != nil {
			continue
		}
		f, err := os.CreateTemp("", "gramium-*.wav")
		if err != nil {
			return false
		}
		_, werr := f.Write(wav)
		if cerr := f.Close(); werr != nil || cerr != nil {
			os.Remove(f.Name())
			return false
		}
		cmd := exec.Command(path, append(p[1:], f.Name())...)
		if cmd.Start() != nil {
			os.Remove(f.Name())
			continue
		}
		go func() {
			cmd.Wait()
			os.Remove(f.Name())
		}()
		return true
	}
	return false
}
