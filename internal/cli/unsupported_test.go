//go:build !unix || solaris || aix

package cli

import (
	"strings"
	"testing"
)

// Where the config package has no saved profile, help, the version and kai scan
// work. Every command that needs a key says why it stops, and sends nothing, also
// when the key comes from the environment.
func TestCommandsWithoutProfiles(t *testing.T) {
	setup(t) // every request fails the test
	if out, _ := run(t, 0, "", "--version"); out != "kai test-version\n" {
		t.Error(out)
	}
	for _, args := range []string{"--help", "scan --help", "query --help"} {
		if out, _ := run(t, 0, "", strings.Fields(args)...); !strings.Contains(out, "Usage") {
			t.Errorf("%s: %s", args, out)
		}
	}
	for _, args := range []string{"auth status", "auth logout", "sources list", "explain SELECT"} {
		if _, diag := run(t, 1, "", strings.Fields(args)...); !strings.Contains(diag, "kai configuration is unsupported on ") {
			t.Errorf("%s: %s", args, diag)
		}
	}
}
