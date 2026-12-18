//go:build unix && !solaris && !aix

package config

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func isolated(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	for _, k := range []string{"KAIZEN_PROFILE", "KAIZEN_API_KEY", "KAIZEN_API_BASE_URL"} {
		t.Setenv(k, "")
	}
	return filepath.Join(dir, "kai", "config.json")
}

func load(t *testing.T) *Config {
	t.Helper()
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAtomicProfilesAndPrecedence(t *testing.T) {
	path := isolated(t)
	c := load(t)
	if name, p, err := c.Resolve("", Profile{}); err != nil || name != "default" || p != (Profile{}) {
		t.Fatalf("%s %+v %v", name, p, err)
	}
	a := Profile{"first", "https://a.example"}
	b := Profile{"second", "https://b.example"}
	if err := c.Login(t.Context(), "a", a); err != nil {
		t.Fatal(err)
	}
	old, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := load(t).Login(t.Context(), "b", b); err != nil {
		t.Fatal(err)
	}
	file, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(old, file) || file.Mode().Perm() != 0600 || dir.Mode().Perm() != 0700 {
		t.Fatalf("replacement modes %v %v", file.Mode(), dir.Mode())
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 2 || entries[1].Name() != "config.json.lock" {
		t.Fatalf("leftover files: %v %v", entries, err)
	}
	if info, err := entries[1].Info(); err != nil || info.Mode() != 0600 {
		t.Fatalf("lock mode: %v %v", info, err)
	}
	c = load(t)
	check := func(name string, flags Profile, wantName string, want Profile) {
		t.Helper()
		got, p, err := c.Resolve(name, flags)
		if err != nil || got != wantName || p != want {
			t.Fatalf("resolved %s %+v %v", got, p, err)
		}
	}
	check("", Profile{}, "b", b)
	t.Setenv("KAIZEN_PROFILE", "a")
	check("", Profile{}, "a", a)
	t.Setenv("KAIZEN_API_BASE_URL", "https://env.example/")
	check("", Profile{}, "a", a)
	check("b", Profile{}, "b", b)
	t.Setenv("KAIZEN_API_KEY", "env")
	check("", Profile{}, "a", Profile{"env", "https://env.example"})
	check("b", Profile{}, "b", b)
	check("b", Profile{BaseURL: "https://cli.example/"}, "b", Profile{"second", "https://cli.example"})
	check("b", Profile{APIKey: "flag"}, "b", Profile{"flag", b.BaseURL})
	check("b", Profile{"flag", "https://cli.example"}, "b", Profile{"flag", "https://cli.example"})
	if err := c.Logout(t.Context(), "b"); err != nil {
		t.Fatal(err)
	}
	after := load(t)
	if len(after.Profiles) != 1 || after.Profiles["a"] != a || after.ActiveProfile != "" {
		t.Fatalf("logout: %+v", after)
	}
}

func TestRefuseWidePermissionsBeforeReading(t *testing.T) {
	path := isolated(t)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("bad json"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0400, 0601, 0610, 0620, 0644, 0666, 0700} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Fatalf("mode %o: %v", mode, err)
		}
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"null", "broken", `{"profiles":null}`, `{}{}`, `{"dsn":"private"}`} {
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "invalid kai config") {
			t.Fatalf("input %q: %v", s, err)
		}
	}
}

func TestHomeFallbackAndCredentials(t *testing.T) {
	isolated(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	c := load(t)
	if c.path != filepath.Join(home, ".config", "kai", "config.json") {
		t.Fatal(c.path)
	}
	for _, url := range []string{"postgres://user:password@db", "https://user:password@api", "https://example.org/?key=bad", "relative", "/", "http://remote", "http://localhost.example", "http://127.0.0.2", "http://[::2]", "https://bad:65536", "https://bad/#"} {
		if _, _, err := c.Resolve("", Profile{BaseURL: url}); err == nil {
			t.Fatalf("accepted %q", url)
		}
	}
	for _, base := range []string{"https://api.example", "http://localhost:8080", "http://127.0.0.1", "http://[::1]:8080"} {
		if _, p, err := c.Resolve("", Profile{BaseURL: base + "/"}); err != nil || p.BaseURL != base {
			t.Errorf("resolve %q: %+v %v", base, p, err)
		}
	}
	for _, key := range []string{"", "  ", "postgres://user:password@db", "user:secret@tcp(host)/db", "user:secret@unix(/tmp/db)/db", "PASSWORD=secret"} {
		if err := c.Login(t.Context(), "default", Profile{APIKey: key}); err == nil {
			t.Fatal("accepted invalid key")
		}
	}
	if _, err := os.Stat(c.path); !os.IsNotExist(err) {
		t.Fatalf("unexpected config: %v", err)
	}
}

func TestUnsafeConfigPaths(t *testing.T) {
	for _, kind := range []string{"directory link", "file link", "file pipe", "lock link", "lock pipe", "lock mode"} {
		t.Run(kind, func(t *testing.T) {
			path := isolated(t)
			c := load(t)
			dir := filepath.Dir(path)
			target := t.TempDir()
			if kind == "directory link" {
				if err := os.Symlink(target, dir); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if strings.HasPrefix(kind, "lock") {
					path += ".lock"
				}
				var err error
				switch {
				case strings.HasSuffix(kind, "link"):
					file := filepath.Join(target, "file")
					if err := os.WriteFile(file, []byte(`{"profiles":{}}`), 0600); err != nil {
						t.Fatal(err)
					}
					err = os.Symlink(file, path)
				case strings.HasSuffix(kind, "pipe"):
					err = syscall.Mkfifo(path, 0600)
				default:
					err = os.WriteFile(path, nil, 0700)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if !strings.HasPrefix(kind, "lock") {
				if _, err := Load(); err == nil {
					t.Error("unsafe config loaded")
				}
			}
			if err := c.Login(t.Context(), "work", Profile{APIKey: "key"}); err == nil {
				t.Error("unsafe write allowed")
			}
		})
	}
}

func TestConcurrentProfileUpdates(t *testing.T) {
	isolated(t)
	if err := load(t).Login(t.Context(), "old", Profile{APIKey: "old"}); err != nil {
		t.Fatal(err)
	}
	// Every caller starts with the same stale snapshot.
	const count = 12
	start := make(chan struct{})
	done := make(chan error, count+1)
	shared := load(t)
	for i := 0; i <= count; i++ {
		c := shared
		if i%2 == 0 {
			c = load(t)
		}
		go func() {
			<-start
			if i == count {
				done <- c.Logout(t.Context(), "old")
				return
			}
			name := fmt.Sprint(i)
			done <- c.Login(t.Context(), name, Profile{APIKey: "key" + name})
		}()
	}
	close(start)
	for i := 0; i <= count; i++ {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	after := load(t)
	if len(after.Profiles) != count || after.ActiveProfile == "old" {
		t.Fatalf("unexpected profiles: %+v", after)
	}
	for i := range count {
		name := fmt.Sprint(i)
		if after.Profiles[name].APIKey != "key"+name {
			t.Errorf("lost profile %d", i)
		}
	}
}

func TestInterruptedUpdate(t *testing.T) {
	path := isolated(t)
	c := load(t)
	if err := c.Login(t.Context(), "keep", Profile{APIKey: "original"}); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(path+".lock", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := c.Login(ctx, "keep", Profile{APIKey: "replacement"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting for config lock: %v", err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	// Cancellation just before rename must leave neither new data nor a temp file.
	if err := c.Logout(ctx, "keep"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("interrupted logout: %v", err)
	}
	if after := load(t); after.Profiles["keep"].APIKey != "original" {
		t.Fatal("interrupted update replaced profile")
	}
	if files, err := os.ReadDir(filepath.Dir(path)); err != nil || len(files) != 2 {
		t.Fatalf("unexpected files: %v %v", files, err)
	}
}
