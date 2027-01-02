//go:build unix && !solaris && !aix

package config

import (
	"os"
	"testing"
)

// FailSyncDir makes the sync of the directory fail for one test.
func FailSyncDir(t *testing.T, err error) {
	swap(t, &syncDir, func(*os.File) error { return err })
}
