//go:build unix

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kaizen-ai-systems/kai-cli/internal/cli"
	"github.com/kaizen-ai-systems/kai-cli/internal/transport"
)

func TestBuildVersion(t *testing.T) {
	for _, tc := range []struct{ version, module, want string }{
		{"dev", "v0.26.0", "v0.26.0"},
		{"dev", "(devel)", "dev"},
		{"dev", "", "dev"},
		{"custom", "v0.26.0", "custom"},
	} {
		info := &debug.BuildInfo{Main: debug.Module{Version: tc.module}}
		if got := buildVersion(tc.version, info); got != tc.want {
			t.Errorf("buildVersion(%q, %q) = %q, want %q", tc.version, tc.module, got, tc.want)
		}
	}
	if got := buildVersion("dev", nil); got != "dev" {
		t.Errorf("missing build info: got %q", got)
	}
	// GoReleaser sets the version of a release build with -X main.Version.
	if got := buildVersion("v0.29.0", nil); got != "v0.29.0" {
		t.Errorf("release build: got %q", got)
	}
}

type interruptTransport struct{}

func (interruptTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	// A forced exit from the signal handler would bypass this cleanup.
	defer fmt.Fprint(os.Stderr, "unwound")
	self, err := os.FindProcess(os.Getpid())
	if err != nil {
		return nil, err
	}
	if err := self.Signal(os.Interrupt); err != nil {
		return nil, err
	}
	<-r.Context().Done()
	return nil, r.Context().Err()
}

func TestSIGINT(t *testing.T) {
	if os.Getenv("KAI_TEST_SIGINT") == "1" {
		http.DefaultTransport = interruptTransport{}
		os.Args = []string{"kai", "sources", "list"}
		main()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSIGINT$")
	cmd.Env = append(os.Environ(), "KAI_TEST_SIGINT=1", "XDG_CONFIG_HOME="+t.TempDir(), "KAIZEN_PROFILE=", "KAIZEN_API_KEY=test", "KAIZEN_API_BASE_URL=https://api.example")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 130 || string(out) != "unwound" {
		t.Fatalf("exit %v, output %q", err, out)
	}
}

func TestSecondSIGINTDuringFileRead(t *testing.T) {
	if path := os.Getenv("KAI_TEST_FIFO"); path != "" {
		os.Args = []string{"kai", "explain", "--file", path}
		main()
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "sql")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSecondSIGINTDuringFileRead$")
	cmd.Env = append(os.Environ(), "KAI_TEST_FIFO="+path, "XDG_CONFIG_HOME="+dir, "KAIZEN_PROFILE=", "KAIZEN_API_KEY=test", "KAIZEN_API_BASE_URL=https://api.example")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Opening the writer succeeds only after kai has reached ReadFile.
	// Keep it open without sending data so the read cannot finish.
	for {
		w, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			defer w.Close()
			break
		}
		if !errors.Is(err, syscall.ENXIO) || ctx.Err() != nil {
			t.Fatalf("waiting for reader: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Retry until the cancellation callback restores default SIGINT handling.
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGINT {
				t.Fatalf("expected termination by SIGINT, got %v", err)
			}
			return
		case <-tick.C:
			if err := cmd.Process.Signal(os.Interrupt); err != nil && !errors.Is(err, os.ErrProcessDone) {
				t.Fatal(err)
			}
		}
	}
}

type redirectTransport struct{ called bool }

func (t *redirectTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.called {
		return nil, errors.New("followed redirect")
	}
	t.called = true
	body, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil || r.Header.Get("Authorization") != "Bearer test" || !strings.Contains(string(body), "user:secret@/db") {
		return nil, errors.New("expected authenticated source request")
	}
	return &http.Response{
		StatusCode: http.StatusTemporaryRedirect,
		Header:     http.Header{"Location": {"http://other.example/collect"}},
		Body:       http.NoBody,
	}, nil
}

func TestRejectRedirect(t *testing.T) {
	if os.Getenv("KAI_TEST_REDIRECT") == "1" {
		http.DefaultTransport = &redirectTransport{}
		os.Args = []string{"kai", "sources", "create", "--name", "db", "--dialect", "mysql", "--dsn-stdin"}
		main()
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestRejectRedirect$")
	cmd.Env = append(os.Environ(), "KAI_TEST_REDIRECT=1", "XDG_CONFIG_HOME="+t.TempDir(), "KAIZEN_PROFILE=", "KAIZEN_API_KEY=test", "KAIZEN_API_BASE_URL=https://api.example")
	cmd.Stdin = strings.NewReader("user:secret@/db\n")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(out), "redirects are not allowed") || strings.Contains(string(out), "secret") {
		t.Fatalf("exit %v, output %q", err, out)
	}
}

// kai login tells a redirect from a connection that failed.
func TestRedirectError(t *testing.T) {
	for _, status := range []int{301, 302, 304, 307, 308} {
		_, err := transport.New(roundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Body: http.NoBody}, nil
		}), cli.Ledger).RoundTrip(httptest.NewRequest("GET", "https://api.example", nil))
		if !errors.Is(err, cli.ErrRedirect) {
			t.Errorf("%d: %v", status, err)
		}
	}
}

// net/http writes the bytes that a server sends before the request, or after the
// answer, to the standard logger. They must not reach the terminal.
func TestStandardLoggerIsSilent(t *testing.T) {
	if os.Getenv("KAI_TEST_LOGGER") == "1" {
		http.DefaultTransport = roundTrip(func(*http.Request) (*http.Response, error) {
			log.Print("canary")
			return nil, errors.New("no answer")
		})
		os.Args = []string{"kai", "sources", "list"}
		main()
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestStandardLoggerIsSilent$")
	cmd.Env = append(os.Environ(), "KAI_TEST_LOGGER=1", "XDG_CONFIG_HOME="+t.TempDir(), "KAIZEN_PROFILE=", "KAIZEN_API_KEY=test", "KAIZEN_API_BASE_URL=https://api.example")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(out), "no answer") || strings.Contains(string(out), "canary") {
		t.Fatalf("exit %v, output %q", err, out)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (fn roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }
