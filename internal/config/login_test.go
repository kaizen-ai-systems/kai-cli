//go:build unix && !solaris && !aix

package config

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// swap replaces a package variable for one test.
func swap[T any](t *testing.T, variable *T, value T) {
	t.Helper()
	old := *variable
	t.Cleanup(func() { *variable = old })
	*variable = value
}

func contents(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// onlyFiles also finds a temporary file that was left behind.
func onlyFiles(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if strings.Join(names, " ") != strings.Join(want, " ") {
		t.Fatalf("files %q, want %q", names, want)
	}
}

// NormalizeBaseURL has to give what Resolve and Login each computed before.
func TestNormalizeBaseURL(t *testing.T) {
	for base, want := range map[string]string{
		"https://api.example":      "https://api.example",
		"https://api.example/":     "https://api.example",
		"https://api.example///":   "https://api.example",
		"https://api.example/v2/":  "https://api.example/v2",
		"HTTPS://API.example:443/": "HTTPS://API.example:443",
		"http://localhost:8080/":   "http://localhost:8080",
		"http://127.0.0.1":         "http://127.0.0.1",
		"http://[::1]:8080/":       "http://[::1]:8080",
		DefaultBaseURL + "/":       DefaultBaseURL,
		"":                         "",
		"https://":                 "",
		"relative":                 "",
		"http://example.com":       "",
		"https://user:canary@host": "",
		"https://host/?q=canary":   "",
		"https://host/#canary":     "",
		"https://host/a b":         "",
		"https://host\n":           "",
		"https://host/\x1b[2J":     "",
		"https://host:0":           "",
		"https://host:":            "",
		"https://host:65536":       "",
		"ftp://host":               "",
	} {
		got, err := NormalizeBaseURL(base)
		if got != want || (err == nil) != (want != "") || err != nil && err != ErrBaseURL {
			t.Errorf("NormalizeBaseURL(%q) = %q, %v", base, got, err)
		}
		if base == "" {
			continue // means no base URL to the two callers
		}
		isolated(t)
		c := load(t)
		_, resolved, resolveErr := c.Resolve("", Profile{BaseURL: base})
		loginErr := c.Login(t.Context(), "work", Profile{APIKey: "key", BaseURL: base})
		if resolved.BaseURL != want || resolveErr != err || loginErr != err || c.Profiles["work"].BaseURL != want {
			t.Errorf("%q: Resolve %q %v, Login %q %v", base, resolved.BaseURL, resolveErr, c.Profiles["work"].BaseURL, loginErr)
		}
	}
}

// The profile file is JSON, which has no bytes that are not UTF-8. So an endpoint
// with such a byte would come back as another one.
func TestNormalizedBaseURLSurvivesTheFile(t *testing.T) {
	for _, base := range []string{
		"https://host/\u00e9", "https://host/<a>&'b'", `https://host/"q"\`, "https://host/\u2028", "https://host/\ufffd", "https://host/@team/v2", "https://host/%ff",
	} {
		isolated(t)
		checked, err := NormalizeBaseURL(base + "/")
		if err != nil || checked != base {
			t.Fatalf("%q: %q %v", base, checked, err)
		}
		if _, err := load(t).LoginChecked(t.Context(), "work", false, Profile{APIKey: "key", BaseURL: checked}, checked); err != nil {
			t.Fatal(err)
		}
		if got := load(t).Profiles["work"].BaseURL; got != checked {
			t.Errorf("checked %q, saved %q", checked, got)
		}
	}
	for _, base := range []string{"https://host/canary\xff", "https://host/\xc3", "https://\xff.example", "https://host/\xed\xa0\x80"} {
		path := isolated(t)
		if got, err := NormalizeBaseURL(base); got != "" || err == nil || err.Error() != "base URL must be valid UTF-8" {
			t.Errorf("%q: %q %v", base, got, err)
		}
		if _, err := load(t).LoginChecked(t.Context(), "work", false, Profile{APIKey: "key", BaseURL: base}, base); err == nil {
			t.Errorf("%q: saved", base)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%q: there is a file", base)
		}
	}
	// The commands that are not interactive take what they have always taken.
	const base = "https://host/\xff"
	isolated(t)
	if _, resolved, err := load(t).Resolve("", Profile{BaseURL: base}); err != nil || resolved.BaseURL != base {
		t.Errorf("Resolve: %q %v", resolved.BaseURL, err)
	}
	if err := load(t).Login(t.Context(), "work", Profile{APIKey: "key", BaseURL: base}); err != nil {
		t.Errorf("Login: %v", err)
	}
}

// Another process can change the profile while the API is asked about the key.
func TestLoginChecked(t *testing.T) {
	const s, u = "https://s.example", "https://u.example"
	for name, tc := range map[string]struct {
		before string // the saved base URL when the flow starts
		given  string // from --base-url
		during string // the base URL that another process saves
		check  string
		want   string // the base URL afterwards
		err    error
	}{
		"default":                  {"", "", "", DefaultBaseURL, "", nil},
		"saved":                    {s, "", s, s, s, nil},
		"given":                    {s, u, s, u, u, nil},
		"given, changed meanwhile": {s, u, "https://x.example", u, u, nil},
		"default by name":          {DefaultBaseURL, "", DefaultBaseURL, DefaultBaseURL, DefaultBaseURL, nil},
		"saved with a slash":       {s, "", s + "/", s, s, nil},
		"default with slashes":     {DefaultBaseURL, "", DefaultBaseURL + "//", DefaultBaseURL, DefaultBaseURL, nil},
		"changed":                  {s, "", u, s, u, ErrProfileChanged},
		"given to a default one":   {"", "", s, DefaultBaseURL, s, ErrProfileChanged},
		"taken away":               {s, "", "", s, "", ErrProfileChanged},
		"broken":                   {s, "", "http://user:canary@s.example", s, "http://user:canary@s.example", ErrProfileChanged},
		"damaged":                  {s + "/\ufffd", "", s + "/\xff", s + "/\ufffd", "", ErrProfileChanged},
		"damaged, given":           {s + "/\xff", u, s + "/\xff", u, u, nil},
	} {
		t.Run(name, func(t *testing.T) {
			path := isolated(t)
			write := func(base string) {
				if err := os.WriteFile(path, []byte(`{"profiles":{"work":{"api_key":"old","base_url":"`+base+`"}}}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			write(tc.before)
			c := load(t)
			write(tc.during)
			before := contents(t, path)
			replaced, err := c.LoginChecked(t.Context(), "work", false, Profile{APIKey: "new", BaseURL: tc.given}, tc.check)
			if !errors.Is(err, tc.err) {
				t.Fatal(err)
			}
			if tc.err != nil {
				if replaced != "" || !bytes.Equal(contents(t, path), before) || strings.Contains(err.Error(), "canary") {
					t.Fatalf("replaced %q, %v, file %s", replaced, err, contents(t, path))
				}
				return
			}
			if after := load(t); replaced != "old" || after.Profiles["work"] != (Profile{"new", tc.want}) {
				t.Fatalf("replaced %q, saved %+v", replaced, after.Profiles)
			}
			if endpoint, err := c.LoginEndpoint("work", ""); err != nil || endpoint != tc.check {
				t.Fatalf("the next login uses %q, %v", endpoint, err)
			}
		})
	}
	t.Run("Login keeps what it inherits", func(t *testing.T) {
		path := isolated(t)
		if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(`{"profiles":{"work":{"api_key":"old","base_url":"`+s+`/"}}}`), 0600); err != nil {
			t.Fatal(err)
		}
		c := load(t)
		if err := c.Login(t.Context(), "work", Profile{APIKey: "new"}); err != nil || c.Profiles["work"] != (Profile{"new", s + "/"}) {
			t.Fatalf("%v, saved %+v", err, c.Profiles)
		}
	})
	t.Run("a name from the file", func(t *testing.T) {
		const damaged, intact = `{"active_profile":"wo\ud800rk","profiles":{"wo\ufffdrk":{"api_key":"old"}}}`, `{"active_profile":"wo\ufffdrk","profiles":{"wo\ufffdrk":{"api_key":"old"}}}`
		for _, file := range []string{damaged, intact} {
			for _, environment := range []string{"", "wo\ufffdrk"} {
				path := isolated(t)
				t.Setenv("KAIZEN_PROFILE", environment)
				if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(intact), 0600); err != nil {
					t.Fatal(err)
				}
				c := load(t)
				name, inherited := c.NameForUpdate("")
				if name != "wo\ufffdrk" || inherited != (environment == "") || c.ActiveProfileDamaged() {
					t.Fatalf("%q %t", name, inherited)
				}
				if err := os.WriteFile(path, []byte(file), 0600); err != nil { // during the check
					t.Fatal(err)
				}
				replaced, err := c.LoginChecked(t.Context(), name, inherited, Profile{APIKey: "new"}, DefaultBaseURL)
				if inherited && file == damaged {
					if err != ErrProfileChanged || replaced != "" || string(contents(t, path)) != damaged {
						t.Errorf("replaced %q, %v, file %s", replaced, err, contents(t, path))
					}
				} else if err != nil || replaced != "old" || load(t).Profiles[name].APIKey != "new" || c.ActiveProfileDamaged() || load(t).ActiveProfileDamaged() {
					t.Errorf("replaced %q, %v, file %s", replaced, err, contents(t, path))
				}
			}
		}
	})
	t.Run("the rules of Login", func(t *testing.T) {
		path := isolated(t)
		if _, err := load(t).LoginChecked(t.Context(), "work", false, Profile{APIKey: "user:pw@/db"}, DefaultBaseURL); !errors.Is(err, ErrDatabaseDSN) {
			t.Fatal(err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("saved")
		}
	})
}

func TestModesThroughCreationAndReplacement(t *testing.T) {
	check := func(t *testing.T, path, key string) {
		t.Helper()
		dir, err := os.Stat(filepath.Dir(path))
		if err != nil {
			t.Fatal(err)
		}
		file, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if dir.Mode() != os.ModeDir|0700 || file.Mode() != 0600 {
			t.Fatalf("modes %v and %v", dir.Mode(), file.Mode())
		}
		if got := load(t).Profiles["work"].APIKey; got != key {
			t.Fatalf("saved %q", got)
		}
	}
	for _, umask := range []int{0, 077} {
		path := isolated(t)
		old := syscall.Umask(umask)
		t.Cleanup(func() { syscall.Umask(old) })
		// The temporary file, at the two moments when a test can look at it.
		private := func(root *os.Root, name string) {
			t.Helper()
			if info, err := root.Lstat(name); err != nil || info.Mode() != 0600 {
				t.Errorf("temporary file: %v %v", info, err)
			}
		}
		swap(t, &renameFile, func(root *os.Root, from, to string) error {
			private(root, from)
			return root.Rename(from, to)
		})
		swap(t, &syncFile, func(f *os.File) error {
			if info, err := f.Stat(); err != nil || info.Mode() != 0600 {
				t.Errorf("temporary file: %v %v", info, err)
			}
			return f.Sync()
		})
		for _, key := range []string{"first", "second"} {
			if err := load(t).Login(t.Context(), "work", Profile{APIKey: key}); err != nil {
				t.Fatal(err)
			}
			check(t, path, key)
		}
		if err := os.Chmod(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := load(t).Login(t.Context(), "work", Profile{APIKey: "third"}); err != nil {
			t.Fatal(err)
		}
		check(t, path, "third")
		syscall.Umask(old)
	}

	t.Run("wide file", func(t *testing.T) {
		path := isolated(t)
		c := load(t)
		if err := c.Login(t.Context(), "work", Profile{APIKey: "original"}); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		before := contents(t, path)
		if err := c.Login(t.Context(), "work", Profile{APIKey: "new"}); err == nil || !strings.Contains(err.Error(), "run chmod 600") {
			t.Fatal(err)
		}
		if info, err := os.Stat(path); err != nil || info.Mode() != 0644 || !bytes.Equal(contents(t, path), before) {
			t.Fatal("the file was replaced")
		}
	})
	for _, link := range []string{"directory", "file"} {
		t.Run("linked "+link, func(t *testing.T) {
			path := isolated(t)
			c := load(t)
			target := t.TempDir()
			if link == "file" {
				if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				target = filepath.Join(target, "file")
				if err := os.WriteFile(target, []byte(`{"profiles":{}}`), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				path = filepath.Dir(path)
			}
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
			if err := c.Login(t.Context(), "work", Profile{APIKey: "new"}); err == nil {
				t.Fatal("saved through a link")
			}
			if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSymlink == 0 {
				t.Fatal("the link was replaced")
			}
			if link == "file" && string(contents(t, target)) != `{"profiles":{}}` {
				t.Fatal("the target was written")
			}
		})
	}
}

// A failure up to the rename leaves the old file, complete.
func TestReplaceFailsBeforeRename(t *testing.T) {
	for name, fail := range map[string]func(*testing.T) error{
		"write": func(t *testing.T) error {
			swap(t, &writeFile, func(f *os.File, data []byte) (int, error) { // the disk is full
				n, err := f.Write(data[:len(data)/2])
				if err != nil {
					t.Error(err)
				}
				return n, syscall.ENOSPC
			})
			return syscall.ENOSPC
		},
		"file sync": func(t *testing.T) error {
			swap(t, &syncFile, func(*os.File) error { return syscall.EIO })
			return syscall.EIO
		},
		"rename": func(t *testing.T) error {
			swap(t, &renameFile, func(*os.Root, string, string) error { return syscall.EXDEV })
			return syscall.EXDEV
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := isolated(t)
			c := load(t)
			if err := c.Login(t.Context(), "work", Profile{APIKey: "original"}); err != nil {
				t.Fatal(err)
			}
			before := contents(t, path)
			want := fail(t)
			if err := c.Login(t.Context(), "work", Profile{APIKey: "new"}); !errors.Is(err, want) || errors.Is(err, ErrNotSynced) {
				t.Fatal(err)
			}
			if !bytes.Equal(contents(t, path), before) {
				t.Fatal("the old file changed")
			}
			onlyFiles(t, filepath.Dir(path), "config.json", "config.json.lock")
		})
	}
}

// boundary counts the reads of a context, and can act before one of them.
type boundary struct {
	context.Context
	before func()
	events *[]string
}

func (b boundary) Err() error {
	*b.events = append(*b.events, "read")
	if b.before != nil {
		b.before()
	}
	return b.Context.Err()
}

// The one read of the context decides what a cancellation does.
func TestReplaceCancellationBoundary(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cancel string
		saved  bool
	}{
		{"before replace", "start", false},
		{"at the read", "read", false},
		{"before the rename", "rename", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, filename)
			if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			parent, cancel := context.WithCancel(t.Context())
			defer cancel()
			var events []string
			ctx := boundary{Context: parent, events: &events}
			swap(t, &syncFile, func(f *os.File) error { events = append(events, "sync"); return f.Sync() })
			swap(t, &renameFile, func(root *os.Root, from, to string) error {
				events = append(events, "rename")
				if tc.cancel == "rename" {
					cancel()
				}
				return root.Rename(from, to)
			})
			switch tc.cancel {
			case "start":
				cancel()
			case "read":
				ctx.before = cancel
			}
			err = replace(ctx, root, filename, []byte("new"))
			want, calls := "old", "sync read"
			if tc.saved {
				want, calls = "new", "sync read rename"
			}
			if tc.saved != (err == nil) || err != nil && !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if got := string(contents(t, path)); got != want {
				t.Fatalf("the file holds %q", got)
			}
			if got := strings.Join(events, " "); got != calls {
				t.Fatalf("calls %q, want %q", got, calls)
			}
			onlyFiles(t, dir, filename)
		})
	}
}

// After the rename the new file is in place, whatever the directory sync says.
func TestReplaceNotSynced(t *testing.T) {
	for _, cause := range []syscall.Errno{syscall.EIO, syscall.EINVAL, syscall.ENOTSUP} {
		t.Run(cause.Error(), func(t *testing.T) {
			path := isolated(t)
			c := load(t)
			// Another process saves two profiles after c was read.
			for _, name := range []string{"work", "previous"} {
				if err := load(t).Login(t.Context(), name, Profile{APIKey: "old"}); err != nil {
					t.Fatal(err)
				}
			}
			before := contents(t, path)
			swap(t, &syncDir, func(f *os.File) error {
				if load(t).Profiles["work"].APIKey != "new" {
					t.Error("synced before the rename")
				}
				return &os.PathError{Op: "sync", Path: f.Name(), Err: cause}
			})
			c.ActiveProfile = "stale"
			replaced, err := c.LoginChecked(t.Context(), "work", false, Profile{APIKey: "new"}, DefaultBaseURL)
			if cause != syscall.EIO && err != nil {
				t.Fatal(err)
			}
			// c has the file that can come back, as it was under the lock. The hints of
			// kai login rely on it.
			active, key, data := "work", "new", ""
			if cause == syscall.EIO {
				active, key, data = "previous", "old", string(before)
			}
			if c.ActiveProfile != active || len(c.Profiles) != 2 || c.Profiles["work"].APIKey != key || string(c.data) != data {
				t.Errorf("the active profile is %q, of %+v in %q", c.ActiveProfile, c.Profiles, c.data)
			}
			if cause == syscall.EIO && (!errors.Is(err, ErrNotSynced) || !errors.Is(err, syscall.EIO) ||
				!strings.HasPrefix(err.Error(), "the profile file was replaced, but its directory could not be synced")) {
				t.Fatal(err)
			}
			if replaced != "old" || load(t).Profiles["work"].APIKey != "new" {
				t.Fatalf("replaced %q, file %s", replaced, contents(t, path))
			}
		})
	}
}

// The files of kai ticket go through the same replace. Each error names its own
// file, and none of them is ErrNotSynced.
func TestTicketNotSynced(t *testing.T) {
	isolated(t)
	path := ticketFile(t, validTicket)
	f, err := LoadTicket(path)
	if err != nil {
		t.Fatal(err)
	}
	swap(t, &syncDir, func(*os.File) error { return syscall.EIO })
	check := func(err error, text string) {
		t.Helper()
		if err == nil || err.Error() != text+", but its directory could not be synced: input/output error" || !errors.Is(err, syscall.EIO) || errors.Is(err, ErrNotSynced) {
			t.Errorf("%v, want %s", err, text)
		}
	}
	setup := f.TicketSetup
	setup.PolicyRevision++
	returned, err := SaveTicket(t.Context(), path, setup)
	check(err, "the setup file was replaced")
	if !errors.Is(err, ErrTicketNotSynced) {
		t.Error(err)
	}
	saved, err := LoadTicket(path)
	if err != nil || saved.PolicyRevision != setup.PolicyRevision {
		t.Fatalf("%+v %v", saved, err)
	}
	if returned == nil || !bytes.Equal(returned.data, saved.data) { // the caller asks it whether it is trusted
		t.Fatalf("returned %+v", returned)
	}
	check(saved.Trust(t.Context()), "the trust record was replaced")
	if trusted, err := saved.Trusted(); !trusted || err != nil {
		t.Fatal(trusted, err)
	}
	check(RemoveTicket(t.Context(), path), "the trust record was replaced")
}
