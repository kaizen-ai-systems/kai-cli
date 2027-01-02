//go:build !windows && (!unix || solaris || aix)

package filelock

import "os"

// Supported reports whether Lock works on this system.
const Supported = false

func tryLock(*os.File) (bool, error) { return false, ErrUnsupported }

func unlock(*os.File) {}
