//go:build unix && !solaris && !aix

package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const validTicket = `{
  "version": 1,
  "apiOrigin": "https://api.example",
  "sourceId": "aaaabbbb-1111-4222-8333-444455556666",
  "dialect": "postgres",
  "tenantCol": "org_id",
  "tenantType": "text",
  "tables": ["public.plans", "public.users"],
  "sharedTables": ["public.plans"],
  "rlsSetting": "app.current_tenant",
  "schemaFingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "policyRevision": 12
}
`

func ticketFile(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), TicketFilename)
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadTicket(t *testing.T) {
	isolated(t)
	f, err := LoadTicket(ticketFile(t, validTicket))
	if err != nil || f.PolicyRevision != 12 || !slices.Equal(f.SharedTables, []string{"public.plans"}) {
		t.Fatalf("%+v %v", f, err)
	}
	for _, change := range [][2]string{
		{`  "rlsSetting": "app.current_tenant",` + "\n", ""},
		{`"version": 1,`, `"version": 1, "apiPathSha256": "` + strings.Repeat("ab", 32) + `",`},
		{`"sharedTables": ["public.plans"]`, `"sharedTables": []`},
		{`"version": 1,`, `"version": 1, "columnFacts": "stored",`},
		{`"version": 1,`, `"version": 1, "columnFacts": "not_stored",`},
	} {
		if _, err := LoadTicket(ticketFile(t, strings.Replace(validTicket, change[0], change[1], 1))); err != nil {
			t.Fatal(change, err)
		}
	}
	for _, change := range [][3]string{
		{`"version": 1`, `"version": 2`, "version"},
		{`"version": 1,`, ``, "version"},
		{`"https://api.example"`, `"https://api.example/path"`, "apiOrigin"},
		{`"https://api.example"`, `"https://API.example"`, "apiOrigin"},
		{`"https://api.example"`, `"http://api.example"`, "apiOrigin"},
		{`"https://api.example"`, `"https://u:p@api.example"`, "apiOrigin"},
		{`"version": 1,`, `"version": 1, "apiPathSha256": "",`, "apiPathSha256"},
		{`aaaabbbb-`, `xaaabbbb-`, "sourceId"},
		{`"dialect": "postgres"`, `"dialect": "mariadb"`, "dialect"},
		{`"dialect": "postgres"`, `"dialect": "mysql"`, "rlsSetting"},
		{`"org_id"`, `"org-id"`, "tenantCol"},
		{`"text"`, `"int"`, "tenantType"},
		{`"public.users"]`, `"users"]`, "tables"},
		{`"public.users"]`, `"public.plans"]`, "tables"},
		{`["public.plans", "public.users"]`, `[]`, "tables"},
		{`"sharedTables": ["public.plans"]`, `"sharedTables": ["public.other"]`, "sharedTables"},
		{`  "sharedTables": ["public.plans"],` + "\n", ``, "sharedTables"},
		{`"app.current_tenant"`, `"search_path"`, "rlsSetting"},
		{`"0123`, `"X123`, "schemaFingerprint"},
		{`"policyRevision": 12`, `"policyRevision": 0`, "policyRevision"},
		{`"version": 1,`, `"version": 1, "columnFacts": "",`, "columnFacts"},
		{`"version": 1,`, `"version": 1, "columnFacts": "yes",`, "columnFacts"},
		{",\n  \"policyRevision\": 12", ``, "policyRevision"},
		{`"policyRevision": 12`, `"policyRevision": "12"`, "wrong type"},
		{`"policyRevision": 12`, `"policyRevision": null`, "valid JSON"},
		{`"version": 1,`, `"version": 1, "version": 1,`, "duplicate"},
		{`"version": 1,`, `"version": 1, "Version": 1,`, "duplicate"},
		{`"version": 1,`, `"sourceName": "x", "version": 1,`, "unknown member sourceName"},
		{`"version": 1,`, `"apiKey": "m4rker", "version": 1,`, "refusing a config with the secret-like member apiKey"},
		{`"version": 1,`, `"tenantToken": "m4rker", "version": 1,`, "secret-like member tenantToken"},
		{`"version": 1,`, `"dbDSN": "m4rker", "version": 1,`, "secret-like member dbDSN"},
		{`"version": 1,`, `"sampleRows": [], "version": 1,`, "secret-like member sampleRows"},
	} {
		if !strings.Contains(validTicket, change[0]) {
			t.Fatal("no", change[0])
		}
		contents := strings.Replace(validTicket, change[0], change[1], 1)
		path := ticketFile(t, contents)
		_, err := LoadTicket(path)
		if err == nil || !strings.Contains(err.Error(), change[2]) || !strings.HasPrefix(err.Error(), path+" exists and is not a kai ticket setup file. kai did not touch it.") || strings.Contains(err.Error(), "m4rker") {
			t.Fatalf("%v: %v", change, err)
		}
		// Nor is it replaced or removed.
		if _, err := SaveTicket(t.Context(), path, f.TicketSetup); err == nil {
			t.Fatal("replaced", change)
		}
		if err := RemoveTicket(t.Context(), path); err == nil {
			t.Fatal("removed", change)
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != contents {
			t.Fatal("changed", change)
		}
	}
	for _, contents := range []string{"", "[]", "1", "null", "\xff", `{"version":1}x`, strings.Repeat(" ", maxTicketFile) + validTicket} {
		if _, err := LoadTicket(ticketFile(t, contents)); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%.20q: %v", contents, err)
		}
	}
}

func TestTicketPaths(t *testing.T) {
	isolated(t)
	real := ticketFile(t, validTicket)
	setup, err := LoadTicket(real)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(real, filepath.Join(dir, "link.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(real), filepath.Join(dir, "linked")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "directory.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo.json"), 0600); err != nil {
		t.Fatal(err)
	}
	wide := ticketFile(t, validTicket)
	if err := os.Chmod(wide, 0644); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(dir, "link.json"), filepath.Join(dir, "linked", TicketFilename), filepath.Join(dir, "directory.json"), filepath.Join(dir, "fifo.json"),
		filepath.Join(dir, "missing", TicketFilename), wide, dir + "/..", "/",
	} {
		if _, err := LoadTicket(path); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: loaded, %v", path, err)
		}
		if _, err := SaveTicket(t.Context(), path, setup.TicketSetup); err == nil {
			t.Errorf("%s: saved", path)
		}
		if err := RemoveTicket(t.Context(), path); err == nil {
			t.Errorf("%s: removed", path)
		}
	}
	if _, err := LoadTicket(wide); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Error(err)
	}
	if info, err := os.Lstat(filepath.Join(dir, "link.json")); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Error("the link was replaced", err)
	}
	if data, err := os.ReadFile(real); err != nil || string(data) != validTicket {
		t.Error("the file behind the link changed")
	}
	if _, err := LoadTicket(filepath.Join(dir, "none.json")); !errors.Is(err, os.ErrNotExist) {
		t.Error(err)
	}
}

func TestSaveTicket(t *testing.T) {
	isolated(t)
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	setup, err := LoadTicket(ticketFile(t, validTicket))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "setup.json")
	files := func() []string {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		return names
	}
	for _, revision := range []int64{1, 2} {
		setup.PolicyRevision = revision
		saved, err := SaveTicket(t.Context(), path, setup.TicketSetup)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		loaded, loadErr := LoadTicket(path)
		if err != nil || loadErr != nil || info.Mode().Perm() != 0600 || loaded.PolicyRevision != revision || string(loaded.data) != string(saved.data) || !slices.Equal(files(), []string{"setup.json"}) {
			t.Fatalf("%v %v %v %v", info, err, loadErr, files())
		}
	}
	before, _ := os.ReadFile(path)
	bad := setup.TicketSetup
	bad.PolicyRevision = 0
	if _, err := SaveTicket(t.Context(), path, bad); err == nil {
		t.Fatal("saved without a revision")
	}
	if os.Geteuid() != 0 {
		if err := os.Chmod(dir, 0500); err != nil {
			t.Fatal(err)
		}
		_, err := SaveTicket(t.Context(), path, setup.TicketSetup)
		if chmodErr := os.Chmod(dir, 0700); chmodErr != nil || err == nil {
			t.Fatal("saved into a read-only directory", chmodErr)
		}
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) || !slices.Equal(files(), []string{"setup.json"}) {
		t.Fatal("changed", files())
	}
	if err := RemoveTicket(t.Context(), path); err != nil || len(files()) != 0 {
		t.Fatal(err, files())
	}
}

func TestTicketTrust(t *testing.T) {
	record := filepath.Join(filepath.Dir(isolated(t)), "ticket-trust.json")
	path := ticketFile(t, validTicket)
	f, err := LoadTicket(path)
	if err != nil {
		t.Fatal(err)
	}
	trusted := func(want bool) {
		t.Helper()
		if got, err := f.Trusted(); err != nil || got != want {
			t.Fatal(got, err)
		}
	}
	trusted(false)
	for range 2 {
		if err := f.Trust(t.Context()); err != nil {
			t.Fatal(err)
		}
		trusted(true)
	}
	data, err := os.ReadFile(record)
	if err != nil || !regexp.MustCompile(`^\{"version":1,"trusted":\["[0-9a-f]{64}"\]\}\n$`).Match(data) {
		t.Fatalf("%s %v", data, err)
	}
	if info, err := os.Stat(record); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	// The digest covers the bytes, not the meaning.
	f, err = LoadTicket(ticketFile(t, validTicket+" "))
	if err != nil {
		t.Fatal(err)
	}
	trusted(false)

	// The 257th entry drops the oldest.
	full := ticketTrust{Version: 1}
	for i := range maxTicketTrust {
		full.Trusted = append(full.Trusted, fmt.Sprintf("%064x", i))
	}
	data, _ = json.Marshal(full)
	if err := os.WriteFile(record, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := f.Trust(t.Context()); err != nil {
		t.Fatal(err)
	}
	trusted(true)
	data, _ = os.ReadFile(record)
	if json.Unmarshal(data, &full) != nil || len(full.Trusted) != maxTicketTrust || full.Trusted[0] != fmt.Sprintf("%064x", 1) {
		t.Fatalf("%d entries, first %s", len(full.Trusted), full.Trusted[0])
	}

	// A record that is damaged or readable by others trusts nothing.
	for _, bad := range []string{"", `{"version":2,"trusted":[]}`, `{"version":1,"trusted":["x"]}`, `{"version":1,"trusted":null}`} {
		if err := os.WriteFile(record, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := f.Trusted(); got || err == nil {
			t.Fatalf("%q: %t %v", bad, got, err)
		}
		if f.Trust(t.Context()) == nil {
			t.Fatalf("%q was replaced", bad)
		}
	}
	if err := os.WriteFile(record, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(record, 0644); err != nil {
		t.Fatal(err)
	}
	if got, err := f.Trusted(); got || err == nil {
		t.Fatal(got, err)
	}
}

// Two setups in two projects write one record. Each must keep what the other
// added in the meantime, and a removal must not bring an entry back.
func TestConcurrentTicketTrust(t *testing.T) {
	record := filepath.Join(filepath.Dir(isolated(t)), "ticket-trust.json")
	const count = 24
	projects := make([]*TicketFile, count)
	paths := make([]string, count)
	for i := range projects {
		paths[i] = ticketFile(t, strings.Replace(validTicket, `"policyRevision": 12`, fmt.Sprintf(`"policyRevision": %d`, i+1), 1))
		var err error
		if projects[i], err = LoadTicket(paths[i]); err != nil {
			t.Fatal(err)
		}
	}
	const removed = 4 // these are trusted first, and removed while the others are added
	for _, project := range projects[:removed] {
		if err := project.Trust(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	start, done := make(chan struct{}), make(chan error, count)
	for i, project := range projects {
		go func() {
			<-start
			if i < removed {
				done <- RemoveTicket(t.Context(), paths[i])
			} else {
				done <- project.Trust(t.Context())
			}
		}()
	}
	close(start)
	for range projects {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	for i, project := range projects {
		if got, err := project.Trusted(); err != nil || got != (i >= removed) {
			t.Errorf("project %d: trusted %t, %v", i, got, err)
		}
	}
	var after ticketTrust
	if data, err := os.ReadFile(record); err != nil || json.Unmarshal(data, &after) != nil || len(after.Trusted) != count-removed {
		t.Errorf("%d entries, %v", len(after.Trusted), err)
	}
}

// While another process holds the lock, an update waits and changes nothing.
func TestTicketTrustLock(t *testing.T) {
	dir := filepath.Dir(isolated(t))
	first, err := LoadTicket(ticketFile(t, validTicket))
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Trust(t.Context()); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(dir, "ticket-trust.json")
	before, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(record + ".lock"); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	lock, err := os.OpenFile(record+".lock", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	second, err := LoadTicket(ticketFile(t, validTicket+" "))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := second.Trust(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(record); string(after) != string(before) {
		t.Fatalf("changed: %s", after)
	}
	// It goes on when the other process is done.
	done := make(chan error, 1)
	go func() { done <- second.Trust(t.Context()) }()
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, f := range []*TicketFile{first, second} {
		if got, err := f.Trusted(); !got || err != nil {
			t.Fatal(got, err)
		}
	}
}

func TestTicketEndpoint(t *testing.T) {
	for base, want := range map[string][2]string{
		"https://API.Example:8443/v1/": {"https://api.example:8443", "/v1"}, "https://api.example": {"https://api.example", ""},
		"https://api.example//": {"https://api.example", ""}, "https://api.example/a%2Fb": {"https://api.example", "/a%2Fb"}, "http://127.0.0.1:8080": {"http://127.0.0.1:8080", ""},
	} {
		if origin, path, err := TicketEndpoint(base); err != nil || origin != want[0] || path != want[1] {
			t.Errorf("%s: %s %s %v", base, origin, path, err)
		}
	}
	for _, base := range []string{"http://api.example", "https://u:p@api.example", "https://api.example?x", "ftp://x", ""} {
		if _, _, err := TicketEndpoint(base); !errors.Is(err, ErrBaseURL) {
			t.Errorf("%s: %v", base, err)
		}
	}
}

func TestTicketInGit(t *testing.T) {
	top := t.TempDir()
	dir := filepath.Join(top, "a", "b")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, TicketFilename)
	check := func(want bool) {
		t.Helper()
		if TicketInGit(path) != want {
			t.Fatal("not", want)
		}
	}
	write := func(name, contents string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check(false)
	write(filepath.Join(top, ".git"), "gitdir: elsewhere\n") // a worktree
	check(true)
	write(filepath.Join(top, "a", ".gitignore"), TicketFilename+"\n") // read by git, and not looked at here
	check(true)
	write(filepath.Join(top, ".gitignore"), "x\n#"+TicketFilename+"\n")
	check(true)
	write(filepath.Join(top, ".gitignore"), "x\r\n/"+TicketFilename)
	check(false)
	write(filepath.Join(top, ".gitignore"), "")
	write(filepath.Join(dir, ".gitignore"), TicketFilename+"\n")
	check(false)
}
