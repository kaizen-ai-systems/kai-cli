//go:build unix && !solaris && !aix

package config

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const filename = "config.json"

func userDir() (string, error) {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("find home directory: %w", err)
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "kai"), nil
}

func Load() (*Config, error) {
	dir, err := userDir()
	if err != nil {
		return nil, err
	}
	root, err := openDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return &Config{path: filepath.Join(dir, filename), Profiles: make(map[string]Profile)}, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return read(root)
}

// Pin reads, lock, temp file and rename to the same real directory.
func openDir(dir string) (*os.Root, error) {
	before, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !before.IsDir() {
		return nil, fmt.Errorf("%s must be a directory, not a symlink", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	after, err := root.Stat(".")
	if err != nil || !os.SameFile(before, after) {
		root.Close()
		return nil, fmt.Errorf("config directory changed while opening %s", dir)
	}
	return root, nil
}

func openPrivate(root *os.Root, name string, flags int) (*os.File, error) {
	for {
		before, err := root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) && flags&os.O_CREATE != 0 {
			f, err := createPrivate(root, name)
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return f, err
		}
		if err != nil {
			return nil, err
		}
		if !before.Mode().IsRegular() {
			return nil, fmt.Errorf("%s must be a regular file", name)
		}
		if before.Mode() != 0600 {
			return nil, fmt.Errorf("insecure config permissions: run chmod 600 %q", filepath.Join(root.Name(), name))
		}
		f, err := root.OpenFile(name, flags&^os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		after, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, err
		}
		if os.SameFile(before, after) && after.Mode() == 0600 {
			return f, nil
		}
		// A concurrent save can atomically replace the file between checks.
		f.Close()
	}
}

func createPrivate(root *os.Root, name string) (*os.File, error) {
	f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	// A restrictive umask may have stripped owner permissions.
	if err := f.Chmod(0600); err != nil {
		f.Close()
		root.Remove(name)
		return nil, err
	}
	return f, nil
}

func read(root *os.Root) (*Config, error) {
	c := &Config{path: filepath.Join(root.Name(), filename), Profiles: make(map[string]Profile)}
	f, err := openPrivate(root, filename, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if !json.Valid(data) || dec.Decode(&c) != nil || c == nil || c.Profiles == nil {
		return nil, fmt.Errorf("invalid kai config in %s", f.Name())
	}
	c.data = data
	return c, nil
}

// lockFile takes the lock for a read, change and replace of name. Closing the
// result releases it. The lock has an inode of its own, which must survive the
// replacement of name.
func lockFile(ctx context.Context, root *os.Root, name string) (*os.File, error) {
	lock, err := openPrivate(root, name+".lock", os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	for {
		err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return lock, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			lock.Close()
			return nil, fmt.Errorf("lock config: %w", err)
		}
		select {
		case <-ctx.Done():
			lock.Close()
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// Reload under the lock, as another invocation may have saved profiles while
// this one waited for input. check sees what the file has now and the profile
// that is about to replace the one in it, which it may change. Its error stops
// the update.
//
// Afterwards c is what the file has. With ErrNotSynced it is the file that was
// replaced, because a crash can bring that one back.
func (c *Config) update(ctx context.Context, name string, p *Profile, check func(fresh *Config, next *Profile) error) error {
	dir := filepath.Dir(c.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	root, err := openDir(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Chmod(".", 0700); err != nil {
		return err
	}
	lock, err := lockFile(ctx, root, filename)
	if err != nil {
		return err
	}
	defer lock.Close() // releases flock after rename and cleanup
	fresh, err := read(root)
	if err != nil {
		return err
	}
	replaced := &Config{ActiveProfile: fresh.ActiveProfile, Profiles: maps.Clone(fresh.Profiles), data: fresh.data}
	if p == nil {
		if _, ok := fresh.Profiles[name]; !ok {
			return ErrProfileNotFound
		}
		delete(fresh.Profiles, name)
		if fresh.ActiveProfile == name {
			fresh.ActiveProfile = ""
		}
	} else {
		if p.BaseURL == "" {
			p.BaseURL = fresh.Profiles[name].BaseURL
		}
		if check != nil {
			if err := check(fresh, p); err != nil {
				return err
			}
		}
		fresh.ActiveProfile = name
		fresh.Profiles[name] = *p
	}
	fresh.data = nil // which save replaces
	err = fresh.save(ctx, root)
	if errors.Is(err, ErrNotSynced) {
		fresh = replaced
	} else if err != nil {
		return err
	}
	c.mu.Lock()
	c.ActiveProfile, c.Profiles, c.data = fresh.ActiveProfile, fresh.Profiles, fresh.data
	c.mu.Unlock()
	return err
}

func (c *Config) save(ctx context.Context, root *os.Root) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return nameFile(ErrNotSynced, replace(ctx, root, filename, append(data, '\n')))
}

// Tests replace these calls to make one step fail, or to act between two steps.
var (
	writeFile  = (*os.File).Write
	syncFile   = (*os.File).Sync
	renameFile = (*os.Root).Rename
	syncDir    = (*os.File).Sync
)

// errDirNotSynced is the error of replace after the rename. It names no file:
// replace also writes the setup and the trust record of kai ticket, and each
// caller says which file it is.
type errDirNotSynced struct{ cause error }

func (e errDirNotSynced) Error() string {
	return "the file was replaced, but its directory could not be synced: " + e.cause.Error()
}

func (e errDirNotSynced) Unwrap() error { return e.cause }

// nameFile turns errDirNotSynced into named, which says which file was replaced,
// and keeps the cause. It leaves every other error as it is.
func nameFile(named, err error) error {
	var notSynced errDirNotSynced
	if !errors.As(err, &notSynced) {
		return err
	}
	return fmt.Errorf("%w: %w", named, notSynced.cause)
}

// replace writes a complete private file and renames it into place.
//
// The one read of ctx, just before the rename, decides what a cancellation
// does. Cancelled at that read: the old file stays, complete, and nothing is
// saved. Not cancelled at that read: the rename runs whatever happens to ctx
// afterwards. An error after the rename is errDirNotSynced, and every other
// error means that the old file is in place.
func replace(ctx context.Context, root *os.Root, name string, data []byte) error {
	tmp := ".kai-" + rand.Text()
	f, err := createPrivate(root, tmp)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	if _, err = writeFile(f, data); err == nil {
		err = syncFile(f)
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := renameFile(root, tmp, name); err != nil {
		return err
	}
	// Some filesystems support atomic rename but cannot sync directories.
	err = syncDir(dir)
	if err == nil || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) {
		return nil
	}
	return errDirNotSynced{err}
}
