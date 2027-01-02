package cli

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These helpers are shared with the tests of kai scan. kai scan works on Windows,
// so this file and scan_test.go build on every system. The other commands read a
// saved profile, which the config package does not have on Windows, and their test
// files have the build constraint of its config.go.

const localDSN = "postgres://user:privatePassword@vpc.internal/db"

type transport func(*http.Request) (*http.Response, error)

func (fn transport) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

// The SDK uses http.Client with nil Transport. Swap the default only in
// serial tests so requests exercise the real SDK without opening listeners.
func setup(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("KAIZEN_PROFILE", "")
	t.Setenv("KAIZEN_API_KEY", "kz_ownersecret")
	t.Setenv("KAIZEN_API_BASE_URL", "https://api.example")
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = transport(func(req *http.Request) (*http.Response, error) {
		t.Errorf("unexpected request: %v", req.URL)
		return nil, errors.New("unexpected HTTP")
	})
	return filepath.Join(dir, "kai", "config.json")
}

func response(status int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
}

func run(t *testing.T, code int, stdin string, args ...string) (string, string) {
	t.Helper()
	var out, diag strings.Builder
	got := Run(context.Background(), args, strings.NewReader(stdin), &out, &diag, "test-version")
	if got != code || code != 0 && !strings.Contains(strings.Join(args, " "), "--json") && out.Len() != 0 {
		t.Fatalf("%v: exit %d (want %d), stdout %q, stderr %q", args, got, code, out.String(), diag.String())
	}
	return out.String(), diag.String()
}

func interactive(t *testing.T, yes bool) {
	old := terminalSession
	t.Cleanup(func() { terminalSession = old })
	terminalSession = func(*command) bool { return yes }
}

func writeTicketFile(t *testing.T, name, contents string) string {
	t.Helper()
	if err := os.WriteFile(name, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	return name
}

// packageDir is the directory of this package. newAPI changes to another one.
var packageDir, _ = os.Getwd()
