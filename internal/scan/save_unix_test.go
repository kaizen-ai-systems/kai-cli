//go:build unix

package scan

import (
	"os"
	"syscall"
	"testing"
)

func TestScanSaveModes(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	for _, umask := range []int{0o000, 0o077, 0o177} {
		syscall.Umask(0o022)
		t.Chdir(t.TempDir())
		if umask == 0o177 { // kai cannot make a usable directory with it
			if err := os.Mkdir(".kai", 0o755); err != nil {
				t.Fatal(err)
			}
		}
		syscall.Umask(umask)
		for range 2 {
			if _, _, err := save(t, ".kai", firstID); err != nil {
				t.Fatal(err)
			}
		}
		for name, want := range map[string]os.FileMode{".kai": 0o700, ".kai/" + suiteFile: 0o600, ".kai/" + reportFile: 0o600} {
			if umask == 0o177 && name == ".kai" {
				want = 0o755 // kai changes no directory that it did not make
			}
			info, err := os.Stat(name)
			if err != nil || info.Mode().Perm() != want {
				t.Errorf("umask %o: %s is %o, %v", umask, name, info.Mode().Perm(), err)
			}
		}
	}
}
