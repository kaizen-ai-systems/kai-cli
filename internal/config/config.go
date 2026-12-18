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
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const filename = "config.json"

func Load() (*Config, error) {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("find home directory: %w", err)
		}
		dir = filepath.Join(home, ".config")
	}
	dir = filepath.Join(dir, "kai")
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
	return c, nil
}

// The lock inode must survive config replacement. Reload under the lock, as
// another invocation may have saved profiles while this one waited for input.
func (c *Config) update(ctx context.Context, name string, p *Profile) error {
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
	lock, err := openPrivate(root, filename+".lock", os.O_CREATE|os.O_RDWR)
	if err != nil {
		return err
	}
	defer lock.Close() // releases flock after rename and cleanup
	for {
		err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return fmt.Errorf("lock config: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	fresh, err := read(root)
	if err != nil {
		return err
	}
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
		fresh.ActiveProfile = name
		fresh.Profiles[name] = *p
	}
	if err := fresh.save(ctx, root); err != nil {
		return err
	}
	c.mu.Lock()
	c.ActiveProfile, c.Profiles = fresh.ActiveProfile, fresh.Profiles
	c.mu.Unlock()
	return nil
}

func (c *Config) save(ctx context.Context, root *os.Root) error {
	tmp := ".config-" + rand.Text()
	f, err := createPrivate(root, tmp)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	if err = json.NewEncoder(f).Encode(c); err == nil {
		err = f.Sync()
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
	if err := root.Rename(tmp, filename); err != nil {
		return err
	}
	// Some filesystems support atomic rename but cannot sync directories.
	err = dir.Sync()
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) {
		return nil
	}
	return err
}
