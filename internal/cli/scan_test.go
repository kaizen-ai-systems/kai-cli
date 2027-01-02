package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/kaizen-ai-systems/kai-cli/internal/scan"
)

const (
	scanURL = "https://api.kaizenaisystems.com/v1/akuma/try"
	// The upload.sha256 of shopDDL for scanURL.
	shopSHA256 = "681bde1056a400ebdc920c5a218c8c3a3e07bab73d1191ba5e5dfa02bf6f4dc4"
)

// shopDDL gives the request of full.postgres.request.json.
const shopDDL = `CREATE TABLE public.customers (id bigint PRIMARY KEY, org_id text, full_name text, email text, country text);
CREATE TABLE public.invoices (id bigint PRIMARY KEY, org_id text NOT NULL, customer_id bigint NOT NULL REFERENCES public.customers(id), amount numeric(12,2), status text, currency_code character varying(3), issued_at date);
CREATE TABLE public.line_items (id bigint PRIMARY KEY, org_id text NOT NULL, invoice_id bigint NOT NULL REFERENCES public.invoices(id), sku text, quantity integer, unit_price numeric(12,2));
`

// scanAPI answers a scan as the server does. It fails on a credential.
type scanAPI struct {
	t      *testing.T
	urls   []string
	bodies [][]byte
	reply  func(*http.Request) (*http.Response, error)
}

// newScanAPI starts in an empty directory that has shop.sql.
func newScanAPI(t *testing.T) *scanAPI {
	t.Helper()
	golden := scanFixture(t, "full.postgres.response.json")
	setup(t)
	t.Setenv("KAIZEN_API_BASE_URL", "")
	t.Chdir(t.TempDir())
	writeTicketFile(t, "shop.sql", shopDDL)
	a := &scanAPI{t: t, reply: func(*http.Request) (*http.Response, error) { return response(200, golden) }}
	http.DefaultTransport = transport(a.serve)
	return a
}

func scanFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(packageDir, "..", "scan", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func (a *scanAPI) serve(r *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		a.t.Error(err)
	}
	a.urls, a.bodies = append(a.urls, r.URL.String()), append(a.bodies, body)
	for name := range r.Header {
		if name != "Content-Type" && name != "Accept" {
			a.t.Errorf("the request has the header %s", name)
		}
	}
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || r.ContentLength != int64(len(body)) {
		a.t.Errorf("%s %v %d", r.Method, r.Header, r.ContentLength)
	}
	return a.reply(r)
}

// sent requires n requests since the last call.
func (a *scanAPI) sent(n int) {
	a.t.Helper()
	if len(a.bodies) != n {
		a.t.Fatalf("%d requests, want %d", len(a.bodies), n)
	}
	a.urls, a.bodies = nil, nil
}

// runScan also applies what holds for the output of every scan.
func runScan(t *testing.T, code int, stdin string, args ...string) (string, string) {
	t.Helper()
	var out, diag strings.Builder
	got := Run(context.Background(), append([]string{"scan"}, args...), strings.NewReader(stdin), &out, &diag, "v0.29.0")
	if got != code {
		t.Fatalf("%v: exit %d, want %d\n%s\n%s", args, got, code, out.String(), diag.String())
	}
	for _, secret := range []string{"kz_ownersecret", "privatePassword", "shop.sql"} {
		if strings.Contains(out.String()+diag.String(), secret) {
			t.Fatalf("%v: the output has %s\n%s\n%s", args, secret, out.String(), diag.String())
		}
	}
	return out.String(), diag.String()
}

func scanJSON(t *testing.T, out string) scanValue {
	t.Helper()
	var v scanValue
	dec := json.NewDecoder(strings.NewReader(out))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil || v.Schema != "kaizen.scan/v1" || v.Findings == nil || v.Saved == nil || strings.Count(out, "\n") != 1 {
		t.Fatalf("%v in %s", err, out)
	}
	return v
}

// files are the names in the working directory, without the input.
func scanFiles(t *testing.T) (names []string) {
	t.Helper()
	err := filepath.WalkDir(".", func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && path != "shop.sql" {
			names = append(names, filepath.ToSlash(path))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return names
}

const savedBoth = "Saved: .kai/tenant-tests.json, .kai/kai-scan.md\n"

func TestScanFlagMatrix(t *testing.T) {
	a := newScanAPI(t)
	t.Setenv("LOCAL_DB", localDSN)
	// Every usage error comes before the file is opened: this one does not exist.
	for _, tc := range []struct{ args, want string }{
		{"", "choose exactly one of --ddl, --db-env, --db-stdin"},
		{"--ddl no.sql --db-env LOCAL_DB", "choose exactly one of"},
		{"--ddl no.sql --schema no.sql", "choose exactly one of"},
		{"--db-stdin --db-env LOCAL_DB", "choose exactly one of"},
		{"--ddl no.sql --db postgres://user:privatePassword@host/db", "flag provided but not defined: -db"},
		{"--ddl no.sql extra", "expects 0 positional"},
		{"--ddl no.sql --dialect oracle", "--dialect must be postgres, mysql or mariadb"},
		{"--ddl no.sql --database shop", "--database names the database of a MySQL or MariaDB dump"},
		{"--db-env LOCAL_DB --dialect mysql --database shop", "--database names the database of a MySQL or MariaDB dump"},
		{"--ddl no.sql --tables a --schemas b", "choose --tables or --schemas"},
		{"--ddl no.sql --tables a.b.c", "expected --tables table or schema.table"},
		{"--ddl no.sql --schemas pg_catalog", "non-system schema"},
		{"--ddl no.sql --json --md", "choose --json or --md"},
		{"--ddl no.sql --dry-run --json --md", "choose --json or --md"},
		{"--ddl no.sql --out-dir x --no-save", "choose --out-dir or --no-save"},
		{"--ddl no.sql --redact-names --no-save", "--redact-names needs a Markdown report"},
		{"--ddl no.sql --expect-sha256 abc", "--expect-sha256 must be the upload.sha256"},
		{"--ddl no.sql --profile work", "no profile and no API key"},
		{"--ddl no.sql --api-key kz_other", "no profile and no API key"},
		{"--ddl no.sql --base-url http://api.example", "base URL must use HTTPS"},
		{"--ddl no.sql --base-url https://api.example/kz_live_0123456789", "looks like a credential"},
		{"--ddl no.sql --timeout 0s", "--timeout must be positive"},
		{"--ddl no.sql", "cannot read the file of --ddl: "}, // the control
	} {
		args := strings.Fields(tc.args)
		out, diag := runScan(t, 2, "", args...)
		if out != "" || !strings.Contains(diag, tc.want) || strings.Contains(diag, "no.sql") || strings.Contains(tc.want, "--ddl: ") != strings.Contains(diag, "cannot read") {
			t.Errorf("%s: %q, %q", tc.args, out, diag)
		}
	}
	// --json and --md also stand before the command, and --md is for a scan only.
	var out, diag strings.Builder
	if code := Run(context.Background(), []string{"--md", "scan", "--ddl", "shop.sql", "--dry-run"}, strings.NewReader(""), &out, &diag, "dev"); code != 0 || !strings.HasPrefix(out.String(), "<!-- kaizen.scan_report/v1 scan:") {
		t.Errorf("exit %d: %s %s", code, out.String(), diag.String())
	}
	if _, diag := run(t, 2, "", "--md", "sources", "list"); !strings.Contains(diag, "--md is for kai scan") {
		t.Error(diag)
	}

	// A dry run makes no request and writes nothing, whatever else is set.
	wrong := strings.Repeat("0", 64)
	for _, more := range []string{"", "--approve-metadata", "--expect-sha256 " + wrong, "--json", "--md", "--no-save", "--out-dir build", "--redact-names", "--json --no-save", "--md --redact-names --no-save", "--tables invoices", "--schemas public", "--tenant-col org_id", "--base-url https://other.example", "--json --approve-metadata --expect-sha256 " + wrong} {
		out, diag := runScan(t, 0, "", append([]string{"--ddl", "shop.sql", "--dry-run"}, strings.Fields(more)...)...)
		report := out
		if strings.Contains(more, "--json") || strings.Contains(more, "--md") {
			report = diag
		}
		if !strings.HasPrefix(report, "Dry run: nothing is sent, and no file is written.\n") || !strings.Contains(report, "\nSTRUCTURAL FINDINGS  (read on this machine, nothing sent)\n") {
			t.Errorf("%s: %s", more, report)
		}
		switch {
		case strings.Contains(more, "--json"):
			if v := scanJSON(t, out); v.Upload == nil || v.Upload.Sent || len(v.Upload.Body) != v.Upload.Bytes || string(v.Report) != "null" || len(v.Saved) != 0 || v.Error != nil {
				t.Errorf("%s: %s", more, out)
			}
		case strings.Contains(more, "--md"):
			if !strings.Contains(out, "\n## Structural findings\n") || !strings.Contains(out, "\n## What would be sent\n") || strings.Contains(out, "Escape bench") {
				t.Errorf("%s: %s", more, out)
			}
		}
	}
	runScan(t, 0, shopDDL, "--ddl", "-", "--dry-run")
	a.sent(0)
	if files := scanFiles(t); files != nil {
		t.Fatal(files)
	}

	// Standard input is the data, so nobody can answer a question on it.
	interactive(t, true)
	if _, diag := runScan(t, 5, shopDDL, "--ddl", "-"); !strings.Contains(diag, "kai: Not a terminal. Run again with --approve-metadata") {
		t.Error(diag)
	}
	a.sent(0)
	runScan(t, 0, shopDDL, "--ddl", "-", "--approve-metadata", "--no-save")
	a.sent(1)
	if files := scanFiles(t); files != nil {
		t.Fatal(files)
	}

	// A byte order mark is refused by its name, and not as a statement kai does not know.
	const marked = "\uFEFF" + shopDDL
	writeTicketFile(t, "marked.sql", marked)
	for source, stdin := range map[string]string{"marked.sql": "", "-": marked} {
		for _, dialect := range []string{"postgres", "mysql", "mariadb"} {
			if out, diag := runScan(t, 2, stdin, "--ddl", source, "--dialect", dialect, "--approve-metadata"); out != "" || !strings.Contains(diag, "it starts with a byte order mark. Save it as UTF-8 without BOM") {
				t.Errorf("%s %s: %q, %q", source, dialect, out, diag)
			}
		}
	}
	a.sent(0)
	if err := os.Remove("marked.sql"); err != nil {
		t.Fatal(err)
	}
	if files := scanFiles(t); files != nil {
		t.Fatal(files)
	}

	// The one document is on stdout, and the paths of the files are on stderr.
	for _, format := range []string{"--json", "--md"} {
		out, diag := runScan(t, 0, "", "--ddl", "shop.sql", "--approve-metadata", "--no-save", format)
		if strings.Contains(diag, "Saved") || scanFiles(t) != nil {
			t.Errorf("%s --no-save: %s", format, diag)
		}
		if out, diag = runScan(t, 0, "", "--ddl", "shop.sql", "--approve-metadata", format); !strings.HasSuffix(diag, savedBoth) || len(scanFiles(t)) != 3 {
			t.Errorf("%s: %s", format, diag)
		}
		if format == "--md" {
			if file, err := os.ReadFile(".kai/kai-scan.md"); err != nil || string(file) != out {
				t.Errorf("stdout is not the file: %v", err)
			}
		}
		if err := os.RemoveAll(".kai"); err != nil {
			t.Fatal(err)
		}
	}
}

// printed is the plan that a dry run prints.
var printedPlan = regexp.MustCompile(`(?m)^  to            (.+)\n(?:  .+\n)+  upload\.sha256 ([0-9a-f]{64})\n  upload\.body   the next line\n(.+)\n\z`)

func TestScanPlan(t *testing.T) {
	a := newScanAPI(t)
	out, _ := runScan(t, 0, "", "--ddl", "shop.sql", "--dry-run")
	plan := printedPlan.FindStringSubmatch(out)
	if plan == nil || plan[1] != scanURL || plan[2] != shopSHA256 || plan[3] != scanFixture(t, "full.postgres.request.json") {
		t.Fatalf("%q in %s", plan, out)
	}
	hash := func(destination string, body []byte) string {
		sum := sha256.Sum256(append([]byte(destination+"\n"), body...))
		return hex.EncodeToString(sum[:])
	}
	if got := hash(plan[1], []byte(plan[3])); got != plan[2] {
		t.Fatalf("the printed plan hashes to %s", got)
	}
	out, _ = runScan(t, 0, "", "--ddl", "shop.sql", "--dry-run", "--json")
	if v := scanJSON(t, out); v.Upload.SHA256 != hash(v.Upload.Destination, v.Upload.Body) || v.Upload.SHA256 != shopSHA256 {
		t.Fatalf("%+v", v.Upload)
	}
	a.sent(0)

	// The real run sends the plan of the dry run, and the hash of the plan allows it.
	runScan(t, 0, "", "--ddl", "shop.sql", "--approve-metadata", "--expect-sha256", plan[2], "--no-save")
	if len(a.bodies) != 1 || hash(a.urls[0], a.bodies[0]) != plan[2] {
		t.Fatalf("sent %q to %q", a.bodies, a.urls)
	}
	a.sent(1)

	// An approval for one API is none for another.
	t.Setenv("KAIZEN_API_BASE_URL", "https://other.example")
	out, diag := runScan(t, 5, "", "--ddl", "shop.sql", "--approve-metadata", "--expect-sha256", plan[2], "--json")
	other := hash("https://other.example/v1/akuma/try", []byte(plan[3]))
	if v := scanJSON(t, out); !strings.Contains(diag, plan[2]) || !strings.Contains(diag, other) || v.Error == nil || v.Error.Code != "plan_mismatch" || v.Upload.Sent || v.Upload.SHA256 != other {
		t.Fatalf("%s\n%s", out, diag)
	}
	a.sent(0)
	if files := scanFiles(t); files != nil {
		t.Fatal(files)
	}
}

func TestScanConsentMatrix(t *testing.T) {
	a := newScanAPI(t)
	scanShop := []string{"--ddl", "shop.sql", "--no-save"}
	question := "\nSend this metadata to " + scanURL + "? [y/N] "

	interactive(t, true)
	for _, yes := range []string{"y\n", "Y\n", "yes\n", " YES \n"} {
		out, diag := runScan(t, 0, yes, scanShop...)
		if strings.Count(diag, question) != 1 || !strings.Contains(diag, "\n  upload.sha256 "+shopSHA256+"\n") || !strings.Contains(out, "\nESCAPE BENCH ON YOUR TABLES") {
			t.Errorf("%q: %s", yes, diag)
		}
		a.sent(1)
	}
	for _, no := range []string{"n\n", "\n", "yess\n", "y", "", "да\n"} {
		out, diag := runScan(t, 5, no, scanShop...)
		if !strings.Contains(diag, question) || !strings.HasSuffix(diag, "kai: No consent: nothing was sent.\n") || !strings.Contains(out, "STRUCTURAL FINDINGS") || strings.Contains(out, "ESCAPE BENCH") {
			t.Errorf("%q: %s", no, diag)
		}
		a.sent(0)
	}
	// The hash is checked before the question.
	wrong := strings.Repeat("0", 64)
	if _, diag := runScan(t, 5, "y\n", append(scanShop, "--expect-sha256", wrong)...); strings.Contains(diag, "[y/N]") || !strings.Contains(diag, wrong) || !strings.Contains(diag, shopSHA256) {
		t.Error(diag)
	}
	a.sent(0)
	runScan(t, 0, "y\n", append(scanShop, "--expect-sha256", shopSHA256)...)
	a.sent(1)

	interactive(t, false)
	if _, diag := runScan(t, 5, "y\n", scanShop...); !strings.HasSuffix(diag, "kai: Not a terminal. Run again with --approve-metadata to send what --dry-run shows, or with --dry-run to inspect it.\n") || strings.Contains(diag, "[y/N]") {
		t.Error(diag)
	}
	a.sent(0)
	out, _ := runScan(t, 5, "", append(scanShop, "--json")...)
	if v := scanJSON(t, out); v.Error == nil || *v.Error != (scanFailure{"no_consent", "Not a terminal. Run again with --approve-metadata to send what --dry-run shows, or with --dry-run to inspect it."}) || v.Counts.Tables != 3 || v.Upload.Sent || string(v.Report) != "null" {
		t.Error(out)
	}
	a.sent(0)
	if _, diag := runScan(t, 0, "", append(scanShop, "--approve-metadata")...); strings.Contains(diag, "[y/N]") {
		t.Error(diag)
	}
	a.sent(1)

	// The preview would mask this name, so no path may send it or print it.
	const key = "kz_live_00000000000000000000000000000000"
	writeTicketFile(t, "masked.sql", shopDDL+"CREATE TABLE public."+key+" (id bigint PRIMARY KEY, org_id text);")
	for _, more := range []string{"", "--approve-metadata", "--dry-run", "--dry-run --json", "--approve-metadata --json", "--approve-metadata --md"} {
		interactive(t, true)
		out, diag := runScan(t, 5, "y\n", append([]string{"--ddl", "masked.sql", "--no-save"}, strings.Fields(more)...)...)
		if out != "" || strings.Contains(diag, key) || !strings.HasPrefix(diag, "kai: 1 of the names to send") || !strings.Contains(diag, "--tables") {
			t.Errorf("%s: %q, %q", more, out, diag)
		}
	}
	a.sent(0)
	runScan(t, 0, "", "--ddl", "masked.sql", "--no-save", "--approve-metadata", "--tables", "invoices,customers,line_items")
	a.sent(1)

	// A request that kai's own check refuses is never shown for consent.
	t.Cleanup(func() { analyzeSchema = scan.Analyze })
	analyzeSchema = func(s scan.Schema, column string) *scan.Analysis {
		broken := scan.Analyze(s, column)
		broken.Request().TenantColumn = "org-id"
		return broken
	}
	for _, more := range []string{"", "--approve-metadata", "--dry-run"} {
		out, diag := runScan(t, 1, "y\n", append(scanShop, strings.Fields(more)...)...)
		if diag != "kai: kai built a scan request that its own check refuses (/tenantColumn: value). Nothing was sent\n" || strings.Contains(out, "upload.sha256") || !strings.Contains(out, "STRUCTURAL FINDINGS") {
			t.Errorf("%s: %s %s", more, out, diag)
		}
	}
	a.sent(0)
}

type writerFunc func(text string) error

func (f writerFunc) Write(p []byte) (int, error) {
	if err := f(string(p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Nobody can agree to what was not shown. One write fails here and the others do
// not, so that an answer could still be read.
func TestScanConsentNeedsThePreview(t *testing.T) {
	a := newScanAPI(t)
	interactive(t, true)
	for _, tc := range []struct {
		part       string
		code, left int
	}{{"upload.sha256", 1, len("yes\n")}, {"[y/N]", 1, len("yes\n")}, {"no part of the output", 0, 0}} {
		failed := 0
		diag := writerFunc(func(text string) error {
			if strings.Contains(text, tc.part) {
				failed++
				return errors.New("no space left on device")
			}
			return nil
		})
		in, out := strings.NewReader("yes\n"), &strings.Builder{}
		code := Run(context.Background(), []string{"scan", "--ddl", "shop.sql"}, in, out, diag, "dev")
		if code != tc.code || failed != tc.code || in.Len() != tc.left || strings.Contains(out.String(), "ESCAPE BENCH") != (code == 0) {
			t.Errorf("%s: exit %d, %d failed writes, %d bytes of the answer are left\n%s", tc.part, code, failed, in.Len(), out)
		}
		a.sent(1 - tc.code)
		if files := scanFiles(t); (files == nil) != (tc.code == 1) {
			t.Errorf("%s: %v", tc.part, files)
		}
	}
}

// A schema with nothing to send gives its findings, and that is all.
func TestScanNothingToSend(t *testing.T) {
	a := newScanAPI(t)
	interactive(t, true)
	writeTicketFile(t, "none.sql", "CREATE TABLE public.orders (id bigint PRIMARY KEY, total numeric);")
	const reason = "No tenant column found. Run again with --tenant-col NAME. Nothing was sent."
	out, diag := runScan(t, 0, "y\n", "--ddl", "none.sql")
	if !strings.HasSuffix(out, "\n"+reason+"\n") || diag != "" {
		t.Errorf("%s\n%s", out, diag)
	}
	out, _ = runScan(t, 0, "", "--ddl", "none.sql", "--approve-metadata", "--json")
	if v := scanJSON(t, out); v.Upload != nil || v.Tenant.Column != nil || v.Tenant.ValueType != nil || v.Error != nil || v.Counts.Tables != 1 || !strings.Contains(out, `"upload":null,"report":null,"saved":[],"error":null`) {
		t.Error(out)
	}
	if out, _ = runScan(t, 0, "", "--ddl", "none.sql", "--md"); !strings.Contains(out, reason) {
		t.Error(out)
	}
	a.sent(0)
	if files := scanFiles(t); len(files) != 1 {
		t.Fatal(files)
	}
}

func TestScanSendsNoCredential(t *testing.T) {
	a := newScanAPI(t) // which refuses every other header
	profile := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "kai", "config.json")
	if err := os.MkdirAll(filepath.Dir(profile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profile, []byte("not a profile"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KAIZEN_PROFILE", "work")
	runScan(t, 0, "", "--ddl", "shop.sql", "--approve-metadata")
	t.Setenv("XDG_CONFIG_HOME", "")
	for _, home := range []string{"HOME", "USERPROFILE", "AppData"} {
		t.Setenv(home, "")
		os.Unsetenv(home)
	}
	runScan(t, 0, "", "--ddl", "shop.sql", "--approve-metadata")
	a.sent(2)
}

func TestScanRedirect(t *testing.T) {
	a := newScanAPI(t)
	for name, reply := range map[string]func(*http.Request) (*http.Response, error){
		"answer": func(*http.Request) (*http.Response, error) {
			r, err := response(307, "canary")
			r.Header.Set("Location", "https://canary.example/")
			return r, err
		},
		"transport": func(*http.Request) (*http.Response, error) { return nil, ErrRedirect }, // as in main
	} {
		a.reply = reply
		out, diag := runScan(t, 1, "", "--ddl", "shop.sql", "--approve-metadata")
		if !strings.Contains(diag, "redirects are not allowed") || strings.Contains(out+diag, "canary") {
			t.Errorf("%s: %s", name, diag)
		}
		a.sent(1)
	}
	if files := scanFiles(t); files != nil {
		t.Fatal(files)
	}
}

func TestScanRefusals(t *testing.T) {
	a := newScanAPI(t)
	answer := func(code, more string) string { return `{"error":"canary prose","code":"` + code + `"` + more + `}` }
	const notAService = "This API did not answer as a scan service (HTTP %d)."
	for _, tc := range []struct {
		status           int
		body, retryAfter string
		code, want       string
	}{
		{400, answer("try_request_invalid", `,"problems":[{"path":"/tables/3/name","code":"value"},{"path":"","code":"syntax"}]`), "", "try_request_invalid",
			"The Kaizen API refused the scan request.\n  /tables/3/name: value\n  the request: syntax\nNothing is claimed about these tables."},
		{400, answer("try_request_invalid", `,"problems":[{"path":"/tables/canary","code":"value"}]`), "", "", notAService},
		{400, answer("try_request_invalid", `,"problems":[{"path":"/schemaVersion","code":"value"}]`), "", "try_request_invalid",
			"The Kaizen API refused the scan request.\n  /schemaVersion: value\nNothing is claimed about these tables."},
		{400, answer("try_request_invalid", `,"problems":[{"path":"/schema","code":"value"}]`), "", "", notAService},
		{400, answer("try_request_invalid", `,"problems":[{"path":"/tables","code":"canary"}]`), "", "", notAService},
		{400, answer("try_request_invalid", `,"problems":[]`), "", "", notAService},
		{400, answer("try_request_invalid", ""), "", "", notAService},
		{400, answer("canary", `,"problems":[{"path":"","code":"syntax"}]`), "", "", notAService},
		{405, answer("try_method_not_allowed", ""), "", "try_method_not_allowed", "The Kaizen API did not accept the scan request (try_method_not_allowed)."},
		{408, answer("try_body_timeout", ""), "", "try_body_timeout", "The Kaizen API did not accept the scan request (try_body_timeout)."},
		{413, answer("try_body_too_large", ""), "", "try_body_too_large", "The Kaizen API did not accept the scan request (try_body_too_large)."},
		{415, answer("try_content_type", ""), "", "try_content_type", "The Kaizen API did not accept the scan request (try_content_type)."},
		{415, answer("try_body_timeout", ""), "", "", notAService},
		{429, answer("try_rate_limited", ""), "30", "try_rate_limited", "Too many scans from this network address. Try again in 30 seconds."},
		{429, answer("try_rate_limited", ""), "3600", "try_rate_limited", "Too many scans from this network address. Try again in 3600 seconds."},
		{429, answer("try_rate_limited", ""), "1", "try_rate_limited", "Too many scans from this network address. Try again in 1 second."},
		{429, answer("try_rate_limited", ""), "0", "try_rate_limited", "Too many scans from this network address."},
		{429, answer("try_rate_limited", ""), "3601", "try_rate_limited", "Too many scans from this network address."},
		{429, answer("try_rate_limited", ""), "canary", "try_rate_limited", "Too many scans from this network address."},
		{429, answer("try_rate_limited", ""), "", "try_rate_limited", "Too many scans from this network address."},
		{429, answer("try_already_running", ""), "5", "try_already_running", "Another scan from this network address is still running."},
		{503, answer("try_overloaded", ""), "1", "try_overloaded", "The scan service is at capacity. Try again in a moment."},
		{503, answer("try_unavailable", ""), "", "try_unavailable", "The Kaizen API could not complete the scan. Nothing is claimed about these tables."},
		{503, answer("try_unavailable", `,"canary":1`), "", "", notAService},
		{503, "<html>canary</html>", "", "", notAService},
		{404, answer("try_unavailable", ""), "", "", notAService},
		{401, answer("canary", ""), "", "", notAService},
		{500, "", "", "", notAService},
		{204, "", "", "", notAService},
		{400, answer("try_request_invalid", `,"problems":[{"path":"/schemaVersion","code":"value"}]`) + strings.Repeat(" ", scan.MaxAnswerBytes) + `{"canary":true}`, "", "", notAService},
		{200, `{"canary":true}`, "", "invalid_report", "The API answer was not a valid scan report."},
		{200, scanFixture(t, "one_table.mysql.response.json"), "", "invalid_report", "The API answer was not a valid scan report."},
	} {
		a.reply = func(*http.Request) (*http.Response, error) {
			r, err := response(tc.status, tc.body)
			if r.Header.Set("X-Canary", "canary"); tc.retryAfter != "" {
				r.Header.Set("Retry-After", tc.retryAfter)
			}
			return r, err
		}
		if tc.code == "" {
			tc.code, tc.want = "not_a_scan_service", fmt.Sprintf(tc.want, tc.status)
		}
		out, diag := runScan(t, 1, "", "--ddl", "shop.sql", "--approve-metadata", "--json")
		v := scanJSON(t, out)
		if !strings.HasSuffix(diag, "\nkai: "+tc.want+"\n") || strings.Contains(out+diag, "canary") {
			t.Errorf("%d %.300s: %s", tc.status, tc.body, diag)
		}
		if v.Error == nil || *v.Error != (scanFailure{tc.code, tc.want}) || !v.Upload.Sent || string(v.Report) != "null" || v.Upload.Body != nil && string(v.Upload.Body) != "null" {
			t.Errorf("%d %.300s: %s", tc.status, tc.body, out)
		}
		a.sent(1) // and never a second one
	}

	// The transport of net/http reads a short body to this error.
	short := errors.Join(io.ErrUnexpectedEOF)
	for _, tc := range []struct {
		err  error
		body bool
		want string
	}{
		{short, true, "the answer stopped early"},
		{&net.DNSError{Err: "canary", Name: "canary.example"}, false, "its host name was not found"},
		{context.DeadlineExceeded, false, "the request took longer than --timeout"},
		{context.DeadlineExceeded, true, "the request took longer than --timeout"},
		{errors.New("canary"), false, "the connection failed"},
	} {
		a.reply = func(*http.Request) (*http.Response, error) {
			if !tc.body {
				return nil, tc.err
			}
			r, _ := response(200, "")
			r.Body = io.NopCloser(io.MultiReader(strings.NewReader(scanFixture(t, "full.postgres.response.json")[:900]), failingReader{tc.err}))
			return r, nil
		}
		out, diag := runScan(t, 1, "", "--ddl", "shop.sql", "--approve-metadata")
		if !strings.HasSuffix(diag, "kai: No answer from the Kaizen API: "+tc.want+". Nothing is claimed about these tables.\n") || strings.Contains(out+diag, "canary") {
			t.Errorf("%v: %s", tc.err, diag)
		}
		if !strings.Contains(out, "STRUCTURAL FINDINGS") || strings.Contains(out, "ESCAPE BENCH") {
			t.Error(out)
		}
		a.sent(1)
	}
	if files := scanFiles(t); files != nil {
		t.Fatal(files)
	}
}

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

// The value of --json has the answer as it came.
func TestScanJSON(t *testing.T) {
	a := newScanAPI(t)
	out, diag := runScan(t, 0, "", "--ddl", "shop.sql", "--approve-metadata", "--json")
	v := scanJSON(t, out)
	if golden := scanFixture(t, "full.postgres.response.json"); string(v.Report) != strings.TrimSpace(golden) {
		t.Error("the report is not the answer")
	}
	if v.Tool != (scan.SuiteTool{Name: "kai", Version: "v0.29.0"}) || v.Input.Kind != "ddl" || v.Input.Dialect != "postgres" || v.Input.Server != nil || *v.Tenant.Column != "org_id" || *v.Tenant.ValueType != "text" || !v.Tenant.Inferred {
		t.Error(out)
	}
	if c := v.Counts; c.Tables != 3 || c.ForeignKeys != 2 || c.Direct != 3 || c.ViaFK+c.Roots+c.Unscoped != 0 || c.NotSent != (scan.NotSent{}) {
		t.Errorf("%+v", c)
	}
	if u := v.Upload; u.Destination != scanURL || u.Bytes != 1114 || u.SHA256 != shopSHA256 || !u.Sent || string(u.Body) != "null" || strings.Join(v.Saved, " ") != ".kai/tenant-tests.json .kai/kai-scan.md" || v.Error != nil {
		t.Error(out)
	}
	if len(v.Findings) != 1 || v.Findings[0].ID != "nullable_tenant_column" || !strings.Contains(diag, "customers.org_id is nullable") {
		t.Error(v.Findings, diag)
	}
	a.sent(1)
}

// An interrupt ends a scan at every point with 130. What was saved is said.
func TestScanInterrupt(t *testing.T) {
	a := newScanAPI(t)
	golden := a.reply
	ctx, cancel := context.WithCancel(context.Background())
	scanShop := func(args ...string) (string, string) {
		t.Helper()
		var out, diag strings.Builder
		if code := Run(ctx, append([]string{"scan", "--ddl", "shop.sql", "--approve-metadata"}, args...), strings.NewReader(""), &out, &diag, "dev"); code != 130 {
			t.Fatalf("exit %d: %s", code, diag.String())
		}
		ctx, cancel = context.WithCancel(context.Background())
		return out.String(), diag.String()
	}
	a.reply = func(r *http.Request) (*http.Response, error) {
		cancel()
		<-r.Context().Done()
		return nil, r.Context().Err()
	}
	if out, _ := scanShop("--json"); out != "" || scanFiles(t) != nil {
		t.Errorf("%q, %v", out, scanFiles(t))
	}
	a.reply = golden
	// The save has five steps (TestScanSaveRefusesBeforeAnyRename). An interrupt in one
	// of them stops the next rename, and nothing else fails here.
	old := scan.SaveStep
	t.Cleanup(func() { scan.SaveStep = old })
	for step := 1; step <= 5; step++ {
		scan.SaveStep = old
		runScan(t, 0, "", "--ddl", "shop.sql", "--approve-metadata")
		before, _ := savedIDs(t, ".kai")
		n := 0
		scan.SaveStep = func(string, string) error {
			if n++; n == step {
				cancel()
			}
			return nil
		}
		out, diag := scanShop()
		suite, report := savedIDs(t, ".kai")
		want := "No file was replaced\n"
		if step > 3 {
			want = "kai: Saved .kai/tenant-tests.json. Did not replace .kai/kai-scan.md, because the scan was interrupted. Run again to replace both.\n"
		}
		if !strings.HasSuffix(diag, want) || strings.Contains(out, "Saved") || report != before || (suite == before) != (step <= 3) {
			t.Errorf("step %d: %s and %s after %s\n%s", step, suite, report, before, diag)
		}
	}
	// After the last rename, the files are saved and the exit is the one of an interrupt.
	scan.SaveStep = old
	var saved strings.Builder
	code := Run(ctx, []string{"scan", "--ddl", "shop.sql", "--approve-metadata"}, strings.NewReader(""), writerFunc(func(text string) error {
		if saved.WriteString(text); strings.Contains(text, savedBoth) {
			cancel()
		}
		return nil
	}), io.Discard, "dev")
	if suite, report := savedIDs(t, ".kai"); code != 130 || !strings.HasSuffix(saved.String(), savedBoth) || suite != report {
		t.Errorf("exit %d, %s and %s: %s", code, suite, report, saved.String())
	}
	cancel()
}

func TestScanTenantColFlag(t *testing.T) {
	a := newScanAPI(t)
	const want = "kai: --tenant-col must be a plain column name: letters, digits and _, at most 63\n"
	for _, name := range []string{"org-id", `"OrgId"`, "org id", "public.org_id", "órg_id", "1org", "", " ", strings.Repeat("a", 64)} {
		// No file is read: this one does not exist.
		if out, diag := runScan(t, 2, "", "--ddl", "no.sql", "--tenant-col", name); out != "" || diag != want {
			t.Errorf("%q: %q, %q", name, out, diag)
		}
	}
	out, _ := runScan(t, 0, "", "--ddl", "shop.sql", "--tenant-col", strings.Repeat("a", 63), "--approve-metadata")
	if !strings.Contains(out, "No table has a column named ") || !strings.HasSuffix(out, "Nothing was sent.\n") {
		t.Error(out)
	}
	a.sent(0)

	// A valid name that the API cannot bind is sent, and the answer says so.
	writeTicketFile(t, "quoted.sql", `CREATE TABLE public.orders ("OrgId" text NOT NULL, id bigint PRIMARY KEY);`)
	a.reply = func(*http.Request) (*http.Response, error) {
		return response(200, strings.ReplaceAll(scanFixture(t, "no_binding.names.response.json"), `"dialect":"mysql"`, `"dialect":"postgres"`))
	}
	out, _ = runScan(t, 0, "", "--ddl", "quoted.sql", "--tenant-col", "OrgId", "--approve-metadata")
	if !strings.Contains(strings.Join(strings.Fields(out), " "), "No test statement could be built: the tenant column or every tenant table has a name that needs quoting or is a word of the test statements. Nothing was evaluated, and nothing is claimed.") {
		t.Error(out)
	}
	a.sent(1)
	if suite := savedSuite(t, ".kai"); suite.Status != "no_binding" || suite.NoBindingCode != "names_not_bindable" || suite.Runnable {
		t.Errorf("%+v", suite)
	}
}

func savedSuite(t *testing.T, dir string) *scan.Suite {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "tenant-tests.json"))
	if err != nil {
		t.Fatal(err)
	}
	suite, err := scan.ReadSuite(data)
	if err != nil {
		t.Fatal(err)
	}
	return suite
}

var reportMarker = regexp.MustCompile(`\A<!-- kaizen\.scan_report/v1 scan:([0-9a-f]{16}) -->\n`)

// savedIDs are the scan ids of the two files, empty for a report that kai did not write.
func savedIDs(t *testing.T, dir string) (suite, report string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "kai-scan.md"))
	if err != nil {
		t.Fatal(err)
	}
	if found := reportMarker.FindSubmatch(data); found != nil {
		report = string(found[1])
	}
	return savedSuite(t, dir).ScanID, report
}

// The save of the real command. internal/scan tests each of its steps.
func TestScanSaveDefault(t *testing.T) {
	a := newScanAPI(t)
	golden := a.reply
	scanShop := func(code int, args ...string) (string, string) {
		t.Helper()
		return runScan(t, code, "", append([]string{"--ddl", "shop.sql", "--approve-metadata"}, args...)...)
	}
	edit := func(path, text string) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(data, text...), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	remove := func(dir string) {
		t.Helper()
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
	}

	var earlier string
	for range 2 { // the second scan replaces the files of the first
		out, diag := scanShop(0)
		suite, report := savedIDs(t, ".kai")
		if !strings.HasSuffix(out, "\n"+savedBoth) || diag != "" || suite != report || suite == "" || suite == earlier {
			t.Fatalf("%q %q %q\n%s\n%s", suite, report, earlier, out, diag)
		}
		earlier = suite
	}
	if runtime.GOOS != "windows" { // where the directory decides who can read a file
		for path, mode := range map[string]os.FileMode{".kai": 0o700, ".kai/tenant-tests.json": 0o600, ".kai/kai-scan.md": 0o600} {
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != mode {
				t.Errorf("%s: %v %v", path, info.Mode(), err)
			}
		}
	}
	a.sent(2)

	// What kai did not write stops the scan before the request.
	for _, name := range []string{"tenant-tests.json", "kai-scan.md"} {
		edit(".kai/"+name, "\n")
		if out, diag := scanShop(2, "--json"); out != "" || !strings.HasSuffix(diag, "kai: .kai/"+name+" is not an unedited file of kai. Move it, or pass --out-dir or --no-save\n") {
			t.Errorf("%s: %q, %s", name, out, diag)
		}
		remove(".kai")
		scanShop(0)
		a.sent(1)
	}

	for _, dir := range []string{".kai", "build/scan"} {
		out := []string{"--out-dir", dir}
		if dir == ".kai" {
			out = nil
		}
		for _, name := range []string{"tenant-tests.json", "kai-scan.md"} {
			// A target that changes during the request: nothing is replaced.
			remove(dir)
			scanShop(0, out...)
			before, _ := savedIDs(t, dir)
			a.reply = func(r *http.Request) (*http.Response, error) {
				edit(dir+"/"+name, "edited")
				return golden(r)
			}
			stdout, diag := scanShop(1, append(out, "--json")...)
			a.reply = golden
			want := dir + "/" + name + " changed while the scan ran, so kai did not replace it. No file was replaced. Run again, or pass --out-dir."
			v := scanJSON(t, stdout)
			if !strings.HasSuffix(diag, "\nkai: "+want+"\n") || len(v.Saved) != 0 || v.Error == nil || *v.Error != (scanFailure{"save_failed", want}) || string(v.Report) != "null" || !v.Upload.Sent || len(v.Findings) != 1 {
				t.Errorf("%s: %s\n%s", name, diag, stdout)
			}
			data, err := os.ReadFile(dir + "/tenant-tests.json")
			if err != nil || !bytes.Contains(data, []byte(`"`+before+`"`)) {
				t.Errorf("%s: the tests file is not the earlier one", name)
			}
			if data, err = os.ReadFile(dir + "/" + name); err != nil || !bytes.HasSuffix(data, []byte("edited")) {
				t.Errorf("%s: the edit is gone", name)
			}
		}

		// Between the renames: the tests file is new, and the report is not.
		for _, tc := range []struct {
			name, message string
			step          func() error
		}{
			{"edited report", "Did not replace ", func() error { edit(dir+"/kai-scan.md", "edited"); return nil }},
			{"failed rename", "Could not replace ", nil},
		} {
			remove(dir)
			scanShop(0, out...)
			before, _ := savedIDs(t, dir)
			old, renamed := scan.SaveStep, false
			scan.SaveStep = func(op, file string) error {
				switch {
				case op == "rename" && file == "tenant-tests.json":
					renamed = true
				case op == "rename" && tc.step == nil:
					return errors.New("no rename")
				case op == "read" && renamed && tc.step != nil:
					return tc.step()
				}
				return nil
			}
			stdout, diag := scanShop(1, append(out, "--json")...)
			scan.SaveStep = old
			v := scanJSON(t, stdout)
			if !strings.Contains(diag, "\nkai: Saved "+dir+"/tenant-tests.json. "+tc.message+dir+"/kai-scan.md") || len(v.Saved) != 1 || v.Saved[0] != dir+"/tenant-tests.json" ||
				strings.Contains(diag+stdout, "No file was replaced") || dir != ".kai" && strings.Contains(diag, ".kai/") ||
				string(v.Report) != "null" || !v.Upload.Sent || len(v.Findings) != 1 || v.Error == nil || v.Error.Code != "save_failed" || !strings.HasSuffix(diag, "\nkai: "+v.Error.Message+"\n") {
				t.Errorf("%s: %s\n%s", tc.name, diag, v.Saved)
			}
			if suite, report := savedIDs(t, dir); suite == before || report != before {
				t.Errorf("%s: %s, then %s and %s", tc.name, before, suite, report)
			}
			if tc.step == nil { // both files are kai's, so the next scan replaces them
				scanShop(0, out...)
				if suite, report := savedIDs(t, dir); suite != report || suite == before {
					t.Errorf("%s: %s and %s", tc.name, suite, report)
				}
			}
		}
	}
}

// A constant cannot hold input, and the files of the command have no query at all.
func TestScanSourceBuildsNoQuery(t *testing.T) {
	query := regexp.MustCompile("(?i)[\"`]\\s*(select|with|show|set|begin|start transaction|insert|update|delete|create|drop|alter)\\s")
	for _, name := range []string{"scan.go", "scan_api.go", "../introspect/scan.go", "../introspect/postgres.go", "../introspect/mysql.go"} {
		src, err := os.ReadFile(filepath.Join(packageDir, name))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			if !query.MatchString(line) || strings.HasPrefix(line, "const ") && !strings.HasPrefix(name, "scan") {
				continue
			}
			if strings.HasPrefix(name, "scan") || strings.Contains(line, "Sprintf") || strings.Contains(line, `" +`) || strings.Contains(line, "` +") || strings.Contains(line, "+ `") {
				t.Errorf("%s:%d: %s", name, i+1, line)
			}
		}
	}
}
