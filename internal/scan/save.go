package scan

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"syscall"

	"github.com/kaizen-ai-systems/kai-cli/internal/filelock"
)

const (
	suiteFile  = "tenant-tests.json"
	reportFile = "kai-scan.md"
	lockFile   = ".scan.lock"

	maxSavedBytes = 16 << 20 // more than any file that kai writes here
)

var temporaryFile = regexp.MustCompile(`^\.kai-scan-[A-Z2-7]{26}\.tmp$`)

// FileError is about a file or a directory that kai does not write to. The user
// has to move it or to choose another place.
type FileError string

func (e FileError) Error() string { return string(e) }

// Files is the place of the two files of a scan, as it was before the request.
// kai replaces a file only while it is the unedited one that kai wrote.
type Files struct {
	dir             string
	suiteWas, mdWas identity
}

// identity is a target as it was read: absent, or the digest of its bytes.
type identity struct {
	exists bool
	sum    [sha256.Size]byte
}

// SaveStep runs before every read and rename of a target under the lock, and its
// error stops that step. Only tests replace it.
var SaveStep = func(op, file string) error { return nil }

var syncDir = func(root *os.Root) error {
	if runtime.GOOS == "windows" { // which has no sync of a directory
		return nil
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	err = dir.Sync()
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) {
		return nil
	}
	return err
}

// path is how every output names a file of the directory.
func (f *Files) path(name string) string { return filepath.ToSlash(filepath.Join(f.dir, name)) }

// reason is an error without the path in it.
func reason(err error) error {
	var path *fs.PathError
	var link *os.LinkError
	switch {
	case errors.As(err, &path):
		return path.Err
	case errors.As(err, &link):
		return link.Err
	}
	return err
}

// CheckFiles looks at the targets before anything is sent.
func CheckFiles(dir string) (*Files, error) {
	if !filelock.Supported {
		return nil, FileError("saving the scan files is not supported on " + runtime.GOOS + ". Pass --no-save")
	}
	f := &Files{dir: filepath.Clean(dir)}
	root, err := f.open()
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	for _, target := range []struct {
		name string
		was  *identity
		own  func([]byte) bool
	}{
		{suiteFile, &f.suiteWas, func(data []byte) bool { _, err := ReadSuite(data); return err == nil }},
		{reportFile, &f.mdWas, func(data []byte) bool { _, ok := reportID(data); return ok }},
	} {
		was, data, err := identify(root, target.name)
		if err != nil || was.exists && !target.own(data) {
			return nil, FileError(f.path(target.name) + " is not an unedited file of kai. Move it, or pass --out-dir or --no-save")
		}
		*target.was = was
	}
	return f, nil
}

// open pins the directory, which must not be a symbolic link.
func (f *Files) open() (*os.Root, error) {
	before, err := os.Lstat(f.dir)
	if err != nil {
		return nil, err
	}
	refused := FileError(filepath.ToSlash(f.dir) + " is not a directory, or is a symbolic link. Pass --out-dir or --no-save")
	if !before.IsDir() {
		return nil, refused
	}
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		return nil, err
	}
	if after, err := root.Stat("."); err != nil || !os.SameFile(before, after) {
		root.Close()
		return nil, refused
	}
	return root, nil
}

func identify(root *os.Root, name string) (identity, []byte, error) {
	before, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return identity{}, nil, nil
	}
	if err != nil {
		return identity{}, nil, err
	}
	other := errors.New("not a regular file")
	if !before.Mode().IsRegular() {
		return identity{}, nil, other
	}
	file, err := root.Open(name)
	if err != nil {
		return identity{}, nil, err
	}
	defer file.Close()
	if after, err := file.Stat(); err != nil || !os.SameFile(before, after) {
		return identity{}, nil, other
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSavedBytes+1))
	if err != nil || len(data) > maxSavedBytes {
		return identity{}, nil, other
	}
	return identity{true, sha256.Sum256(data)}, data, nil
}

// unchanged reports whether a target still is what CheckFiles saw.
func unchanged(root *os.Root, name string, was identity) bool {
	if SaveStep("read", name) != nil {
		return false
	}
	now, _, err := identify(root, name)
	return err == nil && now == was
}

// Save writes both files. saved has the paths of those that are in place, also
// next to an error, and notes are lines for the user.
func (f *Files) Save(ctx context.Context, suite, report []byte) (saved, notes []string, err error) {
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("cannot create %s: %w. No file was replaced", filepath.ToSlash(f.dir), reason(err))
	}
	root, err := f.open()
	if err != nil {
		return nil, nil, fmt.Errorf("%w. No file was replaced", reason(err))
	}
	defer root.Close()
	lock, err := filelock.Lock(ctx, root, lockFile)
	if errors.Is(err, filelock.ErrBusy) {
		return nil, nil, errors.New("another kai scan is saving in this directory. No file was replaced")
	}
	if err != nil {
		return nil, nil, fmt.Errorf("cannot lock %s: %w. No file was replaced", f.path(lockFile), reason(err))
	}
	defer lock.Close()
	notes = f.sweep(root)

	var temporary [2]string
	for i, data := range [][]byte{suite, report} {
		temporary[i] = ".kai-scan-" + rand.Text() + ".tmp"
		defer root.Remove(temporary[i]) // is gone after its rename
		if err := write(root, temporary[i], data); err != nil {
			return nil, notes, fmt.Errorf("cannot write in %s: %w. No file was replaced", filepath.ToSlash(f.dir), reason(err))
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, notes, fmt.Errorf("%w. No file was replaced", err)
	}

	// Both targets are checked before either is replaced, the tests file last, so
	// that nothing is read between its check and its rename.
	for _, target := range []struct {
		name string
		was  identity
	}{{reportFile, f.mdWas}, {suiteFile, f.suiteWas}} {
		if !unchanged(root, target.name, target.was) {
			return nil, notes, fmt.Errorf("%s changed while the scan ran, so kai did not replace it. No file was replaced. Run again, or pass --out-dir.", f.path(target.name))
		}
		if err := ctx.Err(); err != nil {
			return nil, notes, fmt.Errorf("%w. No file was replaced", err)
		}
	}
	if err := rename(ctx, root, temporary[0], suiteFile); err != nil {
		return nil, notes, fmt.Errorf("could not replace %s: %w. No file was replaced", f.path(suiteFile), reason(err))
	}
	saved = append(saved, f.path(suiteFile))
	move := " Move or remove " + f.path(reportFile) + " and run again, or pass --out-dir."
	problem := ""
	if !unchanged(root, reportFile, f.mdWas) {
		problem = "Did not replace " + f.path(reportFile) + ", which changed while the scan ran." + move
	} else if err := rename(ctx, root, temporary[1], reportFile); err == nil {
		saved = append(saved, f.path(reportFile))
	} else if ctx.Err() != nil {
		problem = "Did not replace " + f.path(reportFile) + ", because the scan was interrupted. Run again to replace both."
	} else {
		problem = "Could not replace " + f.path(reportFile) + "." + move
	}
	if err := syncDir(root); err != nil {
		notes = append(notes, fmt.Sprintf("Warning: the directory could not be synced (%v). The saved files are in place, but a power loss in the next moments can undo that.", reason(err)))
	}
	if problem != "" {
		return saved, notes, fmt.Errorf("Saved %s. %s", f.path(suiteFile), problem)
	}
	return saved, notes, nil
}

// rename does nothing after an interrupt. Reading the targets takes time, so this
// is the last look before a file is replaced.
func rename(ctx context.Context, root *os.Root, from, to string) error {
	if err := SaveStep("rename", to); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return root.Rename(from, to)
}

// write makes a complete private file.
func write(root *os.Root, name string, data []byte) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" { // where the directory decides who can read it
		err = f.Chmod(0o600) // a umask can take the owner's bits away
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// sweep removes what a killed kai left. The lock says that no other is running.
func (f *Files) sweep(root *os.Root) (notes []string) {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if temporaryFile.MatchString(e.Name()) && e.Type().IsRegular() && root.Remove(e.Name()) == nil {
			notes = append(notes, "Removed "+f.path(e.Name())+", which an interrupted scan left.")
		}
	}
	return notes
}
