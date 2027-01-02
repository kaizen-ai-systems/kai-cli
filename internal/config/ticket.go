//go:build unix && !solaris && !aix

package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/kaizen-ai-systems/kai-cli/internal/strictjson"
)

// The saved setup of kai ticket and the record of the setups this user trusts.
//
// Invariants:
//  1. A setup file is regular, has mode 0600 and is read and replaced through a
//     handle on its directory. Neither is a symlink. Directories further up the
//     path are not checked.
//  2. A file that is not a setup is never replaced and never removed.
//  3. A setup is trusted for its exact bytes. Only Trust adds an entry,
//     and the record holds digests and nothing else.
//  4. All projects of a user share the record. It is read, changed and replaced
//     under one lock, so that no run drops the entry of another one.

const (
	ticketTrustFile = "ticket-trust.json"
	maxTicketTrust  = 256
)

func openTicketDir(path string) (*os.Root, string, error) {
	dir, name := filepath.Split(filepath.Clean(path))
	if name == "" || name == "." || name == ".." {
		return nil, "", fmt.Errorf("%s is not a file name", path)
	}
	root, err := openDir(filepath.Clean(dir)) // "" becomes "."
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("the directory of %s does not exist", path)
	}
	return root, name, err
}

// LoadTicket reads and checks a setup. A path without a file gives
// os.ErrNotExist, and only that does.
func LoadTicket(path string) (*TicketFile, error) {
	root, name, err := openTicketDir(path)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return readTicket(root, name, path)
}

func readTicket(root *os.Root, name, path string) (*TicketFile, error) {
	other := func(reason string) error {
		return fmt.Errorf("%s exists and is not a kai ticket setup file. kai did not touch it. Reason: %s. Move it away, or pass another --config", path, reason)
	}
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, other("it is not a regular file")
	}
	data, err := readPrivate(root, name, maxTicketFile)
	if err != nil {
		return nil, err
	}
	f, err := parseTicketSetup(data)
	if err != nil {
		return nil, other(err.Error())
	}
	return f, nil
}

// readPrivate returns up to one byte more than limit.
func readPrivate(root *os.Root, name string, limit int64) ([]byte, error) {
	f, err := openPrivate(root, name, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit+1))
}

// SaveTicket replaces a setup, or creates the file. It checks the target again,
// because time has passed since the caller did. With ErrTicketNotSynced it also
// returns the setup, which is in the file then.
func SaveTicket(ctx context.Context, path string, setup TicketSetup) (*TicketFile, error) {
	data, err := setup.encode()
	if err != nil {
		return nil, err
	}
	root, name, err := openTicketDir(path)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if _, err := readTicket(root, name, path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := parseTicketSetup(data)
	if err != nil {
		return nil, err
	}
	err = nameFile(ErrTicketNotSynced, replace(ctx, root, name, data))
	if err != nil && !errors.Is(err, ErrTicketNotSynced) {
		return nil, err
	}
	return f, err
}

// RemoveTicket removes a setup and its entry in the trust record.
func RemoveTicket(ctx context.Context, path string) error {
	root, name, err := openTicketDir(path)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := readTicket(root, name, path)
	if err != nil {
		return err
	}
	if err := root.Remove(name); err != nil {
		return err
	}
	return updateTrust(ctx, func(entries []string) []string {
		return slices.DeleteFunc(entries, func(entry string) bool { return entry == ticketTrustDigest(f.data) })
	})
}

var errTrustNotSynced = errors.New("the trust record was replaced, but its directory could not be synced")

type ticketTrust struct {
	Version int      `json:"version"`
	Trusted []string `json:"trusted"`
}

func readTrust(root *os.Root) ([]string, error) {
	data, err := readPrivate(root, ticketTrustFile, maxTicketFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var record ticketTrust
	if len(data) > maxTicketFile || !strictjson.Check(data, nil, nil) || json.Unmarshal(data, &record) != nil || record.Version != 1 ||
		slices.ContainsFunc(record.Trusted, func(entry string) bool { return !ticketDigest.MatchString(entry) }) {
		return nil, fmt.Errorf("%s is not a valid trust record. Remove it, then run kai ticket --verify-setup", filepath.Join(root.Name(), ticketTrustFile))
	}
	return record.Trusted, nil
}

// Trusted reports whether this user trusted these exact bytes.
func (f *TicketFile) Trusted() (bool, error) {
	dir, err := userDir()
	if err != nil {
		return false, err
	}
	root, err := openDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer root.Close()
	entries, err := readTrust(root)
	return slices.Contains(entries, ticketTrustDigest(f.data)), err
}

// Trust records the bytes of f. Call it only after a completed setup or after a
// comparison with the live policy that the user accepted.
func (f *TicketFile) Trust(ctx context.Context) error {
	return updateTrust(ctx, func(entries []string) []string {
		digest := ticketTrustDigest(f.data)
		entries = append(slices.DeleteFunc(entries, func(entry string) bool { return entry == digest }), digest)
		return entries[max(0, len(entries)-maxTicketTrust):]
	})
}

func updateTrust(ctx context.Context, change func([]string) []string) error {
	dir, err := userDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	root, err := openDir(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	lock, err := lockFile(ctx, root, ticketTrustFile)
	if err != nil {
		return err
	}
	defer lock.Close()
	entries, err := readTrust(root)
	if err != nil {
		return err
	}
	changed := change(slices.Clone(entries))
	if slices.Equal(changed, entries) {
		return nil
	}
	data, err := json.Marshal(ticketTrust{Version: 1, Trusted: append([]string{}, changed...)})
	if err != nil {
		return err
	}
	return nameFile(errTrustNotSynced, replace(ctx, root, ticketTrustFile, append(data, '\n')))
}

// TicketInGit reports whether the setup lies in a git repository whose
// .gitignore, next to the file or at the root, does not name it. It reads files
// only: git can run programs that a repository's configuration names.
func TicketInGit(path string) bool {
	path, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	dir, name := filepath.Split(path)
	dir = filepath.Clean(dir)
	for top := dir; ; top = filepath.Dir(top) {
		if _, err := os.Lstat(filepath.Join(top, ".git")); err == nil {
			return !ignored(filepath.Join(dir, ".gitignore"), name) && !ignored(filepath.Join(top, ".gitignore"), name)
		}
		if top == filepath.Dir(top) {
			return false
		}
	}
}

func ignored(gitignore, name string) bool {
	if info, err := os.Stat(gitignore); err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return false
	}
	data, err := os.ReadFile(gitignore)
	if err != nil {
		return false
	}
	for line := range strings.Lines(string(data)) {
		if line = strings.TrimRight(line, "\r\n"); line == name || line == "/"+name {
			return true
		}
	}
	return false
}
