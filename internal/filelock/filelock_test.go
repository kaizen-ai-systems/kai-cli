package filelock

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const holdEnv = "KAI_TEST_HOLD_LOCK_IN"

// TestMain is also the second process of the test.
func TestMain(m *testing.M) {
	dir := os.Getenv(holdEnv)
	if dir == "" {
		os.Exit(m.Run())
	}
	root, err := os.OpenRoot(dir)
	if err == nil {
		_, err = Lock(context.Background(), root, ".scan.lock")
	}
	fmt.Println("locked:", err)
	time.Sleep(time.Minute) // until the test kills this process
}

func TestFileLockExcludes(t *testing.T) {
	if !Supported {
		t.Fatal("no lock on a system that the tests run on")
	}
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	holder := exec.Command(os.Args[0])
	holder.Env = append(os.Environ(), holdEnv+"="+dir)
	out, err := holder.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	killed := false
	kill := func() {
		if !killed {
			killed = true
			holder.Process.Kill()
			holder.Wait()
		}
	}
	defer kill()
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || strings.TrimSpace(line) != "locked: <nil>" {
		t.Fatalf("holder: %q %v", line, err)
	}
	before, err := root.Lstat(".scan.lock")
	if err != nil {
		t.Fatal(err)
	}

	defer func(old time.Duration) { Wait = old }(Wait)
	Wait = 100 * time.Millisecond
	if f, err := Lock(t.Context(), root, ".scan.lock"); f != nil || !errors.Is(err, ErrBusy) || !strings.Contains(err.Error(), ".scan.lock") {
		t.Fatalf("with a live holder: %v", err)
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Lock(stopped, root, ".scan.lock"); !errors.Is(err, context.Canceled) {
		t.Errorf("after an interrupt: %v", err)
	}

	Wait = time.Minute
	type result struct {
		f   *File
		err error
	}
	got := make(chan result, 1)
	go func() {
		f, err := Lock(context.Background(), root, ".scan.lock")
		got <- result{f, err}
	}()
	select {
	case r := <-got:
		t.Fatalf("granted while the holder lives: %v", r.err)
	case <-time.After(200 * time.Millisecond):
	}
	kill()
	r := <-got
	if r.err != nil {
		t.Fatal(r.err)
	}
	Wait = 100 * time.Millisecond
	if _, err := Lock(t.Context(), root, ".scan.lock"); !errors.Is(err, ErrBusy) {
		t.Errorf("a second lock in one process: %v", err)
	}
	if err := r.f.Close(); err != nil {
		t.Error(err)
	}
	again, err := Lock(t.Context(), root, ".scan.lock")
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
	if after, err := root.Lstat(".scan.lock"); err != nil || !os.SameFile(before, after) {
		t.Errorf("the lock file is another one: %v", err)
	}
}

// symlink makes a symbolic link, and a test that needs one does not go on without it.
// Only Windows refuses one to an ordinary user. In CI the test fails there too, so
// that no run looks as if it had tried a link.
func symlink(t *testing.T, target, link string) {
	t.Helper()
	err := os.Symlink(target, link)
	if info, statErr := os.Lstat(link); err == nil && (statErr != nil || info.Mode().Type() != os.ModeSymlink) {
		err = errors.New("the system reported a symbolic link and made none")
	}
	if err != nil && runtime.GOOS == "windows" && os.Getenv("CI") == "" {
		t.Skip("Windows did not let the test make a symbolic link:", err)
	}
	if err != nil {
		t.Fatal("cannot make a symbolic link:", err)
	}
}

func TestLockRefusesOtherFiles(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.Mkdir("dir", 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(t.Context(), root, "dir"); err == nil {
		t.Error("a directory was locked")
	}
}

func TestLockRefusesLinks(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.WriteFile("file", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	symlink(t, "file", filepath.Join(dir, "link"))
	if _, err := Lock(t.Context(), root, "link"); err == nil {
		t.Error("a symbolic link was locked")
	}
	f, err := Lock(t.Context(), root, "file")
	if err != nil {
		t.Fatal("its target:", err)
	}
	f.Close()
}
