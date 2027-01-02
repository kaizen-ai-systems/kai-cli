//go:build unix && !solaris && !aix

package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/kaizen-ai-systems/kai-cli/internal/cli"
	"github.com/kaizen-ai-systems/kai-cli/internal/config"
)

// The three login paths that ask nobody still fail when the directory cannot be
// synced, and no longer read as if nothing was saved.
func TestLoginWithoutPromptNotSynced(t *testing.T) {
	for name, args := range map[string]string{
		"stdin":       "auth login --api-key-stdin",
		"flag":        "auth login --api-key new",
		"environment": "login",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("XDG_CONFIG_HOME", dir)
			t.Setenv("KAIZEN_PROFILE", "")
			t.Setenv("KAIZEN_API_KEY", "new")
			config.FailSyncDir(t, syscall.EIO)
			var out, diag strings.Builder
			code := cli.Run(t.Context(), strings.Fields(args), strings.NewReader("new\n"), &out, &diag, "dev")
			if code != 1 || out.Len() != 0 || diag.String() != "kai: the profile file was replaced, but its directory could not be synced: input/output error\n" {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, &out, &diag)
			}
			if saved, err := os.ReadFile(filepath.Join(dir, "kai", "config.json")); err != nil || !strings.Contains(string(saved), `"new"`) {
				t.Fatalf("saved %s %v", saved, err)
			}
		})
	}
}

// kai ticket writes no profile file, so none of its errors names one.
func TestTicketNotSyncedNamesItsFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("KAIZEN_PROFILE", "")
	t.Setenv("KAIZEN_API_KEY", "owner")
	path := filepath.Join(dir, "setup.json")
	file, err := config.SaveTicket(t.Context(), path, config.TicketSetup{
		Version: 1, APIOrigin: "https://api.example", SourceID: "aaaabbbb-1111-4222-8333-444455556666", Dialect: "mysql",
		TenantCol: "org_id", TenantType: "text", Tables: []string{"app.users"}, SchemaFingerprint: strings.Repeat("ab", 32), PolicyRevision: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Trust(t.Context()); err != nil {
		t.Fatal(err)
	}
	config.FailSyncDir(t, syscall.EIO)
	var out, diag strings.Builder
	code := cli.Run(t.Context(), []string{"ticket", "--reset", "--config", path}, strings.NewReader(""), &out, &diag, "dev")
	if code != 1 || out.Len() != 0 || diag.String() != "kai: the trust record was replaced, but its directory could not be synced: input/output error\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, &out, &diag)
	}
}
