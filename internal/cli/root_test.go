package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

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

func checkRequest(t *testing.T, r *http.Request, method, path, key, body string) {
	t.Helper()
	if r.Method != method || r.URL.RequestURI() != path || r.Header.Get("Authorization") != "Bearer "+key || !strings.HasPrefix(r.UserAgent(), "kaizen-go/") {
		t.Fatalf("request %s %s headers %v", r.Method, r.URL, r.Header)
	}
	if body == "" {
		if r.Body != nil {
			t.Fatal("unexpected request body")
		}
		return
	}
	if r.Body == nil {
		t.Fatal("missing request body")
	}
	data, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	equalJSON(t, string(data), body)
}

func equalJSON(t *testing.T, got, want string) {
	t.Helper()
	var g, w any
	if json.Unmarshal([]byte(got), &g) != nil || json.Unmarshal([]byte(want), &w) != nil || !reflect.DeepEqual(g, w) {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func inputFile(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAuth(t *testing.T) {
	path := setup(t)
	out, diag := run(t, 0, " kz_login.secret123456  \n", "--profile", "work", "auth", "login", "--api-key-stdin", "--base-url", "https://work.example/")
	if strings.Contains(out+diag, "kz_") {
		t.Fatal("key printed on login")
	}
	t.Setenv("KAIZEN_API_KEY", "")
	t.Setenv("KAIZEN_API_BASE_URL", "")
	calls := 0
	http.DefaultTransport = transport(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != "GET" || req.URL.RequestURI() != "/health" || req.Header.Values("Authorization") != nil || req.Body != nil {
			t.Fatal("expected an unauthenticated health request")
		}
		deadline, ok := req.Context().Deadline()
		if req.URL.Host != "work.example" || !ok || time.Until(deadline) > 3*time.Second || time.Until(deadline) < 2*time.Second {
			t.Errorf("host %s deadline %v", req.URL.Host, deadline)
		}
		return response(200, `{"status":"ok"}`)
	})
	out, diag = run(t, 0, "", "auth", "--json", "status", "--timeout=3s")
	equalJSON(t, out, `{"profile":"work","baseUrl":"https://work.example","keyConfigured":true,"keyPrefix":"***","apiReachable":true,"authenticationChecked":false,"health":{"status":"ok"}}`)
	if calls != 1 || diag != "" {
		t.Fatalf("health: %d calls, %s", calls, diag)
	}
	run(t, 2, " \n", "auth", "login", "--api-key-stdin")
	run(t, 2, "key", "auth", "login", "--api-key-stdin", "--api-key", "both")
	t.Setenv("KAIZEN_API_BASE_URL", "://invalid")
	run(t, 0, "", "auth", "logout")
	saved, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(saved), "kz_login") {
		t.Fatalf("logout: %s %v", saved, err)
	}
	run(t, 2, "", "auth", "login")
}

func TestAuthStatusNeverSendsEnvironmentKey(t *testing.T) {
	setup(t)
	http.DefaultTransport = transport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/health" || req.Header.Values("Authorization") != nil {
			t.Fatal("expected a keyless health request")
		}
		return response(200, `{"status":"ok"}`)
	})
	for _, key := range []string{"", "kz_live_" + strings.Repeat("01234567", 8)} {
		t.Setenv("KAIZEN_API_KEY", key)
		out, _ := run(t, 0, "", "auth", "status")
		var status map[string]any
		if err := json.Unmarshal([]byte(out), &status); err != nil {
			t.Fatal(err)
		}
		if status["keyConfigured"] != (key != "") || status["authenticationChecked"] != false || status["apiReachable"] != true {
			t.Fatal(out)
		}
		if key == "" && status["keyPrefix"] != "(unset)" || key != "" && status["keyPrefix"] != "kz_live_01234567…" {
			t.Fatal(out)
		}
	}
}

func TestMissingKeyFailsBeforeRequest(t *testing.T) {
	setup(t)
	t.Setenv("KAIZEN_API_KEY", "")
	for _, cmd := range []string{"sources list", "query count --source s", "query --clarification-token opaque --option orders", "meanings list s", "mint-token s --tenant-value org"} {
		_, diag := run(t, 1, "", strings.Fields(cmd)...)
		if !strings.Contains(diag, "no API key configured") || !strings.Contains(diag, "KAIZEN_API_KEY") || !strings.Contains(diag, "kai auth login --api-key-stdin") {
			t.Fatal(diag)
		}
	}
}

func TestSecretStdinRejectsCharacterDevice(t *testing.T) {
	path := setup(t)
	// Use a character device that works on CI without a controlling terminal.
	in, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	for _, args := range []string{
		"auth login --api-key-stdin",
		"sources create --name db --dialect mysql --dsn-stdin",
	} {
		var diag strings.Builder
		code := Run(t.Context(), strings.Fields(args), in, io.Discard, &diag, "dev")
		if code != 2 || !strings.Contains(diag.String(), "terminal") || !strings.Contains(diag.String(), "Pipe") {
			t.Fatalf("%s: code %d, %s", args, code, &diag)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("login wrote credentials")
	}
}

func TestLoginRequiresNewKey(t *testing.T) {
	path := setup(t)
	run(t, 0, "", "auth", "login", "--profile", "work", "--api-key", "saved", "--base-url", "https://work.example")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"", " \t "} {
		t.Setenv("KAIZEN_API_KEY", key)
		for _, args := range []string{"auth login", "auth login --base-url https://other.example", "--profile work auth login"} {
			_, diag := run(t, 2, "", strings.Fields(args)...)
			if !strings.Contains(diag, "KAIZEN_API_KEY") {
				t.Fatal(diag)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("%s changed saved credentials: %v", args, err)
			}
			if file, err := os.Stat(path); err != nil || !os.SameFile(original, file) {
				t.Fatalf("%s replaced config: %v", args, err)
			}
		}
	}
}

func TestUnknownProfileFailsBeforeRequest(t *testing.T) {
	setup(t) // includes both an environment key and an endpoint
	run(t, 0, "", "auth", "login", "--profile", "work")
	_, diag := run(t, 1, "", "--profile", "typo", "sources", "list")
	if !strings.Contains(diag, `unknown profile "typo"`) {
		t.Fatal(diag)
	}
	t.Setenv("KAIZEN_PROFILE", "typo")
	_, diag = run(t, 1, "", "auth", "status")
	if !strings.Contains(diag, `unknown profile "typo"`) {
		t.Fatal(diag)
	}
	run(t, 0, "", "auth", "logout")
	run(t, 0, "", "auth", "login")
}

func TestInsecureConfigFailsEvenWithFlag(t *testing.T) {
	path := setup(t)
	run(t, 0, "", "auth", "login")
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	_, diag := run(t, 1, "", "--api-key", "kz_override", "sources", "list")
	if !strings.Contains(diag, "chmod 600") {
		t.Fatal(diag)
	}
}

func TestUsageAndLocalCommands(t *testing.T) {
	setup(t)
	out, _ := run(t, 0, "", "--version")
	if out != "kai test-version\n" {
		t.Fatal(out)
	}
	run(t, 0, "", "sources", "delete", "s", "--version")
	for _, cmd := range []string{"--json --help", "query --json --help"} {
		out, diag := run(t, 0, "", strings.Fields(cmd)...)
		var obj map[string]string
		if diag != "" || json.Unmarshal([]byte(out), &obj) != nil || !strings.Contains(obj["help"], "Usage: kai") || strings.HasPrefix(cmd, "query") && !strings.Contains(obj["help"], "idempotency-key") {
			t.Fatalf("invalid help: %s %s", out, diag)
		}
	}
	out, _ = run(t, 0, "", "query", "--help")
	if !strings.Contains(out, "source") {
		t.Fatal(out)
	}
	for _, args := range []string{
		"", "unknown", "auth", "auth unknown", "sources delete", "sources sync ../id", "sources list extra", "--timeout 0 auth status", "--timeout kz_hidden auth status",
		"sources create --dialect mysql --name db --dsn-env DSN --dsn-stdin", "sources create --name db --dsn-stdin",
		"query x", "query x --source s --mode test", "query x --source s --dialect oracle", "query x --source s --max-rows 0",
		"query x --source s --tenant-token-env TOKEN --tenant-token tok", "query --option a", "query --clarification-token t",
		"explain", "explain SELECT --file file", "metrics forget", "meanings list s extra", "meanings confirm s --verification-id v",
		"meanings confirm s --expected-version 0 --verification-id v --idempotency-key bad", "meanings revoke s d --expected-version 0",
		"meanings check s", "meanings check s --lookup-file a --inline-file b", "meanings check s --pair A=one --pair A=two",
		"meanings check s --lookup-file a --source-table b", "tenant-policy set s", "mint-token s --tenant-value v --tenant-schema a",
		"mint-token s --tenant-schema a --max-rows 10", "mint-token s --tenant-value a --ttl 59", "unanswered s --window 1d", "unanswered s --scope bad", "unanswered s --limit 101",
	} {
		_, diag := run(t, 2, "", strings.Fields(args)...)
		if diag == "" || strings.Contains(diag, "kz_hidden") {
			t.Errorf("%s: %s", args, diag)
		}
	}
}

func TestTransportAndAPIErrors(t *testing.T) {
	setup(t)
	const secrets = "kz_API-secret kzt_v1.PAYLOAD.sig Bearer TOKEN postgres://user:pass@host"
	for _, status := range []int{0, 400, 401, 429, 500} {
		http.DefaultTransport = transport(func(req *http.Request) (*http.Response, error) {
			if status == 0 {
				return nil, errors.New(secrets)
			}
			return response(status, `{"error":"`+secrets+`","code":"denied"}`)
		})
		_, diag := run(t, 1, "", "sources", "list")
		out, jsonDiag := run(t, 1, "", "--json", "sources", "list")
		if status != 0 && (!json.Valid([]byte(out)) || !strings.Contains(out, "denied")) || status == 0 && out != "" {
			t.Fatalf("%d %s", status, out)
		}
		if !strings.Contains(diag, "[REDACTED]") {
			t.Fatal(diag)
		}
		for _, s := range []string{"API-secret", "PAYLOAD", "TOKEN", "user:pass"} {
			if strings.Contains(diag+jsonDiag+out, s) {
				t.Fatalf("leaked %q", s)
			}
		}
	}
}

func TestInterrupt(t *testing.T) {
	setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	http.DefaultTransport = transport(func(req *http.Request) (*http.Response, error) {
		cancel()
		return nil, req.Context().Err()
	})
	var out strings.Builder
	if code := Run(ctx, []string{"sources", "list"}, strings.NewReader(""), &out, io.Discard, "dev"); code != 130 || out.Len() != 0 {
		t.Fatalf("exit=%d output=%q", code, out.String())
	}
}

func TestAuthEndpointPairing(t *testing.T) {
	path := setup(t)
	for _, base := range []string{"/", "http://api.example", "https://", "://bad", "   "} {
		run(t, 2, "", "auth", "status", "--base-url", base)
		t.Setenv("KAIZEN_API_BASE_URL", base)
		run(t, 2, "", "sources", "list")
	}
	for _, base := range []string{"", "https://env.example"} {
		t.Setenv("KAIZEN_API_BASE_URL", base)
		run(t, 0, "", "auth", "login", "--profile", "work")
		data, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(data), "base_url") {
			t.Fatalf("unexpected saved base URL: %s %v", data, err)
		}
	}
	run(t, 0, "", "auth", "login", "--profile", "work", "--base-url", "https://work.example/")
	t.Setenv("KAIZEN_API_KEY", "kz_rotated")
	run(t, 0, "", "auth", "login", "--profile", "work")
	t.Setenv("KAIZEN_API_KEY", "other")
	http.DefaultTransport = transport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "work.example" {
			t.Errorf("sent saved key to %s", req.URL.Host)
		}
		checkRequest(t, req, "GET", "/v1/akuma/sources", "kz_rotated", "")
		return response(200, `{"sources":[],"sampleAvailable":true}`)
	})
	run(t, 0, "", "--profile", "work", "sources", "list")
	t.Setenv("KAIZEN_API_KEY", "")
	run(t, 0, "", "sources", "list")
	out, _ := run(t, 0, "", "--profile", "missing", "auth", "logout")
	if !strings.Contains(out, "No saved credentials for missing") {
		t.Fatal(out)
	}
}

func TestLoginRejectsDSNs(t *testing.T) {
	path := setup(t)
	for _, dsn := range []string{
		"user:secret@/db", "user:secret@tcp(db)/test", "user:secret@tcp4(db:3306)/test",
		"user:secret@tcp6([::1]:3306)/db", "user:secret@unix(/mysql.sock)/test",
		"/db", "user:secret@tcp/db", "user:secret@custom(host)/db", "user:secret@tcp4(db:3306)",
		"postgres://user:secret@db", "password=secret", "passwd=secret", "sslpassword=secret",
	} {
		out, diag := run(t, 2, dsn, "auth", "login", "--api-key-stdin")
		if strings.Contains(out+diag, "secret") || !strings.Contains(diag, "API key cannot be a database DSN") {
			t.Fatalf("unexpected DSN diagnostic: %q", diag)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("invalid credential saved")
	}
}

func TestRejectDSNBeforeRequest(t *testing.T) {
	path := setup(t) // Any HTTP request fails the test, including /health.
	const dsn = "user:secret@tcp(db)/test"
	check := func(args ...string) {
		t.Helper()
		out, diag := run(t, 2, "", args...)
		if out != "" || strings.Contains(diag, "secret") || !strings.Contains(diag, "database DSN") {
			t.Fatalf("unexpected DSN output: %q %q", out, diag)
		}
	}
	for _, args := range [][]string{{"auth", "status"}, {"--json", "auth", "status"}, {"sources", "list"}, {"auth", "login"}} {
		t.Setenv("KAIZEN_API_KEY", dsn)
		check(args...)
		t.Setenv("KAIZEN_API_KEY", "override")
		check(append(args, "--api-key", dsn)...)
	}

	// Simulate a profile saved before login rejected DSNs.
	t.Setenv("KAIZEN_API_KEY", "")
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"profiles":{"default":{"api_key":"`+dsn+`"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	check("auth", "status")
	check("--json", "auth", "status")
	check("sources", "list")
}

func TestInterruptDuringLoginInput(t *testing.T) {
	path := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	done := make(chan int, 1)
	go func() {
		done <- Run(ctx, []string{"auth", "login", "--api-key-stdin"}, r, io.Discard, io.Discard, "dev")
	}()
	if _, err := io.WriteString(w, "partial"); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case code := <-done:
		if code != 130 {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("still waiting for login input")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("interrupted login wrote credentials")
	}
}
