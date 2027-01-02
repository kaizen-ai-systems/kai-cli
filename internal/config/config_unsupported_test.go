//go:build !unix || solaris || aix

package config

import (
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
)

// Without the file modes and the lock of config.go there is no safe place for a
// key, so everything that reads or writes one says so and creates no file.
func TestUnsupported(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"XDG_CONFIG_HOME", "HOME", "APPDATA", "LOCALAPPDATA", "USERPROFILE"} {
		t.Setenv(name, dir)
	}
	t.Chdir(dir)
	_, load := Load()
	_, save := SaveTicket(t.Context(), TicketFilename, TicketSetup{})
	_, trusted := (&TicketFile{}).Trusted()
	for name, err := range map[string]error{
		"Load":         load,
		"Login":        (&Config{}).Login(t.Context(), "", Profile{APIKey: "kz_secret"}),
		"Logout":       (&Config{}).Logout(t.Context(), ""),
		"SaveTicket":   save,
		"RemoveTicket": RemoveTicket(t.Context(), TicketFilename),
		"Trusted":      trusted,
		"Trust":        (&TicketFile{}).Trust(t.Context()),
	} {
		if !errors.Is(err, errUnsupported) || !strings.Contains(err.Error(), "unsupported on "+runtime.GOOS) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A dry run of kai ticket works, so a missing setup is no error of the system.
	if _, err := LoadTicket(TicketFilename); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("LoadTicket: %v", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Errorf("files: %v, %v", files, err)
	}
}
