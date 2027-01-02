// Package filelock takes an exclusive lock on a file, on every system where kai
// can save. The system releases a lock when its process ends, whatever ended it,
// so there is no stale lock.
package filelock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
)

// Wait is how long Lock waits for another process. Tests shorten it.
var Wait = 10 * time.Second

var (
	// ErrBusy says that another process still had the lock after Wait.
	ErrBusy = errors.New("locked by another process")
	// ErrUnsupported says that this system has no lock that kai can use.
	ErrUnsupported = errors.New("file locks are not supported on this system")
)

// File is a locked file. Close releases the lock.
type File struct{ *os.File }

func (f *File) Close() error {
	unlock(f.File)
	return f.File.Close()
}

// Lock creates the file when it is missing and locks it. The file must never be
// renamed or deleted: two processes could then hold locks on two files.
func Lock(ctx context.Context, root *os.Root, name string) (*File, error) {
	if !Supported {
		return nil, ErrUnsupported
	}
	f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	// The name must be this file, and not a link to it or to another one.
	opened, err := f.Stat()
	if err == nil {
		var named os.FileInfo
		if named, err = root.Lstat(name); err == nil && (!named.Mode().IsRegular() || !os.SameFile(named, opened)) {
			err = fmt.Errorf("%s is not a regular file", name)
		}
	}
	timeout := time.NewTimer(Wait)
	defer timeout.Stop()
	for err == nil {
		var locked bool
		if locked, err = tryLock(f); locked {
			return &File{f}, nil
		} else if err != nil {
			break
		}
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case <-timeout.C:
			err = fmt.Errorf("%s: %w", name, ErrBusy)
		case <-time.After(10 * time.Millisecond):
		}
	}
	f.Close()
	return nil, err
}
