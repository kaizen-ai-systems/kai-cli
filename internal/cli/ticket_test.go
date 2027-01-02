//go:build unix && !solaris && !aix

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	egress "github.com/kaizen-ai-systems/kai-cli/internal/transport"
)

const (
	ownerKey    = "kz_ownersecret"
	ticketToken = "kzt_v1.tenant.sig"
	otherSource = "bbbbcccc-1111-4222-8333-444455556666"
	tenantA     = "org_4f1c9e"
	ticketDDL   = `CREATE TABLE public.users (
    id uuid NOT NULL,
    org_id text NOT NULL,
    email text
);
CREATE TABLE public.teams (
    id integer NOT NULL,
    org_id text NOT NULL
);
CREATE TABLE public.plans (
    code text NOT NULL
);
`
	pgScope  = `"tenantScope":{"mode":"column_ast","verified":true,"scopedTables":2,"sharedReferenceTables":0,"rlsArmed":false,"checker":"sql_parser_pg"}`
	pgBound  = `"rowBound":{"cap":1000,"sqlLimit":1000,"source":"injected","probe":false,"probeRequested":false}`
	ticketQL = `SELECT count(*) AS n FROM public.users AS u WHERE u.org_id = 'org_4f1c9e' LIMIT 1000`
)

func completedReply(sql, scope, bound string) string {
	quoted, _ := json.Marshal(sql)
	return `{"status":"completed","result":{"sql":` + string(quoted) + `},` + scope + `,` + bound + `}`
}

// The kinds of request that kai ticket makes.
const (
	getSources = "GET /v1/akuma/sources"
	getPolicy  = "GET policy"
	postSchema = "POST /v1/akuma/schema"
	putPolicy  = "PUT policy"
	postMint   = "POST mint"
	postQuery  = "POST /v1/akuma/queries/interactive"
)

type apiCall struct{ kind, source, body, key string }

type apiReply struct {
	status int
	body   string
	header map[string]string
	err    error
}

// fakeAPI answers by kind of request. The last reply of a kind is repeated.
type fakeAPI struct {
	t       *testing.T
	calls   []apiCall
	replies map[string][]apiReply
	prefix  string // the path of the base URL
	before  func(kind string)
}

func newAPI(t *testing.T) *fakeAPI {
	t.Helper()
	setup(t)
	a := &fakeAPI{t: t, replies: map[string][]apiReply{
		getSources: {{body: `{"sampleAvailable":true,"sources":[]}`}},
		getPolicy:  {{status: 404, body: `{"error":"tenant policy or source not found"}`}},
		postMint:   {{body: mintReply(sourceID, 1, "column_scope")}},
		postQuery:  {{body: completedReply(ticketQL, pgScope, pgBound)}},
	}}
	t.Chdir(t.TempDir())
	http.DefaultTransport = egress.New(transport(a.serve), Ledger)
	return a
}

func (a *fakeAPI) serve(r *http.Request) (*http.Response, error) {
	path, ok := strings.CutPrefix(r.URL.EscapedPath(), a.prefix)
	if !ok {
		a.t.Errorf("request outside the base URL: %s", r.URL)
	}
	call := apiCall{kind: r.Method + " " + path, key: strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")}
	if rest, ok := strings.CutPrefix(path, "/v1/akuma/sources/"); ok {
		var what string
		call.source, what, _ = strings.Cut(rest, "/")
		call.kind = r.Method + " " + map[string]string{"tenant-policy": "policy", "tenant-tokens": "mint", "reporting-contract": "contract", "reporting-contract/validate": "validate"}[what]
	}
	if r.Body != nil {
		data, _ := io.ReadAll(r.Body)
		call.body = string(data)
	}
	a.calls = append(a.calls, call)
	if a.before != nil {
		a.before(call.kind)
	}
	replies := a.replies[call.kind]
	var reply apiReply
	switch {
	case len(replies) > 0:
		reply = replies[0]
		if len(replies) > 1 {
			a.replies[call.kind] = replies[1:]
		}
	case call.kind == postSchema:
		reply.body = schemaReply(call.body, sourceID)
	case call.kind == putPolicy:
		reply.body = policyFrom(call, 1)
	default:
		a.t.Errorf("unexpected request %s", call.kind)
		return nil, errors.New("unexpected request")
	}
	if reply.err != nil {
		return nil, reply.err
	}
	if reply.status == 0 {
		reply.status = 200
	}
	resp, _ := response(reply.status, reply.body)
	for name, value := range reply.header {
		resp.Header.Set(name, value)
	}
	return resp, nil
}

func (a *fakeAPI) set(kind string, replies ...apiReply) { a.replies[kind] = replies }

func (a *fakeAPI) kinds() []string {
	var out []string
	for _, call := range a.calls {
		out = append(out, call.kind)
	}
	return out
}

func (a *fakeAPI) want(kinds ...string) {
	a.t.Helper()
	if !slices.Equal(a.kinds(), kinds) {
		a.t.Fatalf("requests %v, want %v", a.kinds(), kinds)
	}
}

func (a *fakeAPI) body(kind string) string {
	a.t.Helper()
	for _, call := range a.calls {
		if call.kind == kind {
			return call.body
		}
	}
	a.t.Fatalf("no request %s in %v", kind, a.kinds())
	return ""
}

func (a *fakeAPI) reset() { a.calls = nil }

func schemaReply(request, id string) string {
	var req struct {
		SourceID string `json:"sourceId"`
		Tables   []any  `json:"tables"`
	}
	_ = json.Unmarshal([]byte(request), &req)
	if req.SourceID != "" {
		id = req.SourceID
	}
	return fmt.Sprintf(`{"status":"updated","sourceId":%q,"tables":%d}`, id, len(req.Tables))
}

// policyReply is a stored policy. Empty strings are null.
type policyReply struct {
	source, mode, column, valueType, rls string
	allowed, shared                      []string
	revision                             int64
	more                                 string // further members
}

func (p policyReply) String() string {
	null := func(s string) string {
		if s == "" {
			return "null"
		}
		return fmt.Sprintf("%q", s)
	}
	list := func(names []string) string {
		if names == nil {
			names = []string{}
		}
		data, _ := json.Marshal(names)
		return string(data)
	}
	if p.source == "" {
		p.source = sourceID
	}
	if p.mode == "" {
		p.mode = "column_scope"
	}
	prefix := "null"
	if p.mode == "schema_per_tenant" {
		prefix = `"tenant_"`
	}
	return fmt.Sprintf(`{"sourceId":%q,"mode":%q,"tenantColumn":%s,"tenantValueType":%s,"rlsSessionSetting":%s,"tenantSchemaPrefix":%s,"allowedTables":%s,"sharedReferenceTables":%s,"sharedReferenceSchemas":[],"policyRevision":%d,"createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"%s}`,
		p.source, p.mode, null(p.column), null(p.valueType), null(p.rls), prefix, list(p.allowed), list(p.shared), p.revision, p.more)
}

func policyFrom(call apiCall, revision int64) string {
	var p struct {
		TenantColumn, TenantValueType, RLSSessionSetting string
		AllowedTables, SharedReferenceTables             []string
	}
	_ = json.Unmarshal([]byte(call.body), &p)
	return policyReply{source: call.source, column: p.TenantColumn, valueType: p.TenantValueType, rls: p.RLSSessionSetting, allowed: p.AllowedTables, shared: p.SharedReferenceTables, revision: revision}.String()
}

func mintReply(source string, revision int64, mode string) string {
	return fmt.Sprintf(`{"token":%q,"expiresAt":"2026-12-30T00:10:00Z","policyRevision":%d,"mode":%q,"sourceId":%q}`, ticketToken, revision, mode, source)
}

func sourceReply(id string, manual, sample bool, dialect string) string {
	return fmt.Sprintf(`{"id":%q,"name":"reports","dialect":%q,"isManual":%t,"isSample":%t,"targetSchemas":[],"status":"ready","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"}`, id, dialect, manual, sample)
}

func sourcesReply(sources ...string) string {
	return `{"sampleAvailable":true,"sources":[` + strings.Join(sources, ",") + `]}`
}

// live is the policy that the standard setup flags compute.
func livePolicy(revision int64) policyReply {
	return policyReply{column: "org_id", valueType: "text", allowed: []string{"public.teams", "public.users"}, revision: revision}
}

// existing makes sourceID a manual source with the policy.
func (a *fakeAPI) existing(policy policyReply) {
	a.set(getSources, apiReply{body: sourcesReply(sourceReply(sourceID, true, false, "postgres"))})
	a.set(getPolicy, apiReply{body: policy.String()})
	a.set(postMint, apiReply{body: mintReply(sourceID, policy.revision, "column_scope")})
}

const ticketQuestion = "active seats by team, monthly, 2026"

// setupArgs is the standard Mode 1 setup run.
func setupArgs(t *testing.T, more ...string) []string {
	t.Helper()
	writeTicketFile(t, "schema.sql", ticketDDL)
	return append([]string{"ticket", "--schema", "schema.sql", "--tables", "users,teams", "--tenant-col", "org_id", "--tenant", tenantA, "--force", ticketQuestion}, more...)
}

// runTicket also applies what holds for the output of every run.
func runTicket(t *testing.T, code int, stdin string, args ...string) (string, string) {
	t.Helper()
	out, diag := run(t, code, stdin, args...)
	for _, secret := range []string{ownerKey, ticketToken, "privatePassword"} {
		if strings.Contains(out+diag, secret) && !strings.Contains(strings.Join(args, " "), "--dry-run") {
			t.Fatalf("%v: the output has %s: %s %s", args, secret, out, diag)
		}
	}
	if strings.ContainsAny(out+diag, "\u2013\u2014") {
		t.Fatalf("%v: dash in the output: %s %s", args, out, diag)
	}
	return out, diag
}

func contains(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if !strings.Contains(text, part) {
			t.Fatalf("no %q in:\n%s", part, text)
		}
	}
}

func lacks(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if strings.Contains(text, part) {
			t.Fatalf("%q in:\n%s", part, text)
		}
	}
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	return lines[len(lines)-1]
}

func trustFile() string {
	return filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "kai", "ticket-trust.json")
}

func trustEntries(t *testing.T) int {
	t.Helper()
	data, err := os.ReadFile(trustFile())
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	var record struct{ Trusted []string }
	if err != nil || json.Unmarshal(data, &record) != nil {
		t.Fatalf("trust record %s: %v", data, err)
	}
	return len(record.Trusted)
}

func absent(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s exists: %v", name, err)
		}
	}
}

func fileText(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// saved runs a complete setup and forgets its requests.
func (a *fakeAPI) saved() string {
	a.t.Helper()
	runTicket(a.t, 0, "", setupArgs(a.t, "--yes")...)
	a.want(getSources, postSchema, putPolicy, postMint, postQuery)
	a.reset()
	return fileText(a.t, config.TicketFilename)
}

var fastRun = []string{"ticket", "--tenant", tenantA, "--force", ticketQuestion}

func TestTicketDecisionTable(t *testing.T) {
	writes := []string{postSchema, putPolicy, postMint, postQuery}
	setupRun := append([]string{getSources}, writes...)

	t.Run("1 dry run", func(t *testing.T) {
		a := newAPI(t)
		t.Setenv("KAIZEN_API_KEY", "")
		blocked := filepath.Join(t.TempDir(), "blocked")
		if err := os.Mkdir(blocked, 0); err != nil {
			t.Fatal(err)
		}
		t.Setenv("XDG_CONFIG_HOME", blocked)
		out, diag := runTicket(t, 0, "", setupArgs(t, "--dry-run")...)
		a.want()
		var got map[string]any
		if json.Unmarshal([]byte(out), &got) != nil || len(got) != 2 || got["schema"] == nil || got["tenantPolicy"] == nil {
			t.Fatal(out)
		}
		contains(t, diag, "requestSha256: ", "expectedRevision is not shown. A live run reads it from the API.\n",
			"This policy may not be sent at all. A live run sends no policy request when the live policy already equals it.\n",
			"The API may refuse this target. A live run checks the source and its policy before it sends anything.\n")
		lacks(t, out, "expectedRevision", "\u001b")
	})
	for _, answer := range []string{"y\n", "YES\n", " yes \r\n"} {
		t.Run("2 consent "+strings.TrimSpace(answer), func(t *testing.T) {
			a := newAPI(t)
			interactive(t, true)
			a.before = func(kind string) {
				if kind == postSchema {
					absent(t, config.TicketFilename)
				}
			}
			_, diag := runTicket(t, 0, answer, setupArgs(t)...)
			a.want(setupRun...)
			contains(t, diag, "Send this and continue? [y/N] ")
			if lastLine(diag) != "Run it with a read-only role. kai did not run it." {
				t.Fatal(diag)
			}
		})
	}
	for name, answer := range map[string]string{"no": "n\n", "empty line": "\n", "end of input": "", "no newline": "y", "other": "yep\n"} {
		t.Run("3 "+name, func(t *testing.T) {
			a := newAPI(t)
			interactive(t, true)
			_, diag := runTicket(t, 5, answer, setupArgs(t)...)
			a.want(getSources)
			if !strings.HasSuffix(diag, "kai: No schema or policy was sent.\n") {
				t.Fatal(diag)
			}
			absent(t, config.TicketFilename)
		})
	}
	t.Run("3 dev null", func(t *testing.T) {
		a := newAPI(t)
		interactive(t, true) // stderr of a test is no terminal
		null, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		defer null.Close()
		var diag strings.Builder
		if code := Run(t.Context(), setupArgs(t), null, io.Discard, &diag, "test"); code != 5 {
			t.Fatalf("exit %d: %s", code, &diag)
		}
		a.want(getSources)
	})
	masked := strings.ReplaceAll(ticketDDL, "public.teams", "public.kz_events")
	maskedArgs := func(t *testing.T, more ...string) []string {
		writeTicketFile(t, "masked.sql", masked)
		return append([]string{"ticket", "--schema", "masked.sql", "--tables", "users,kz_events", "--tenant-col", "org_id", "--tenant", tenantA, "--force", ticketQuestion}, more...)
	}
	t.Run("4 masked preview", func(t *testing.T) {
		a := newAPI(t)
		interactive(t, true)
		_, diag := runTicket(t, 5, "y\n", maskedArgs(t)...)
		a.want(getSources)
		lacks(t, diag, "[y/N]", "kz_events")
		if !regexp.MustCompile(`kai: kai's secret filter changed 2 places in this preview, so it does not show exactly what would be sent\. kai will not ask\. .*It does not show the policy's expectedRevision, a number that kai reads from the API on a live run\. Inspect that output, then run again with --yes\.\n$`).MatchString(diag) {
			t.Fatal(diag)
		}
		out, _ := runTicket(t, 0, "", maskedArgs(t, "--dry-run")...)
		if strings.Count(out, `"public.kz_events"`) != 2 { // in both members
			t.Fatal(out)
		}
	})
	t.Run("5 yes", func(t *testing.T) {
		a := newAPI(t)
		interactive(t, false)
		_, diag := runTicket(t, 0, "", setupArgs(t, "--yes")...)
		a.want(setupRun...)
		lacks(t, diag, "[y/N]", "secret filter")
	})
	t.Run("5 yes, masked", func(t *testing.T) {
		a := newAPI(t)
		_, diag := runTicket(t, 0, "", maskedArgs(t, "--yes")...)
		a.want(setupRun...)
		contains(t, diag, "kai's secret filter changed 2 places in the preview above. --yes sends the request as computed.\n")
		contains(t, a.body(postSchema), `"public.kz_events"`)
		contains(t, a.body(putPolicy), `"public.kz_events"`)
	})
	t.Run("6 not a terminal", func(t *testing.T) {
		a := newAPI(t)
		_, diag := runTicket(t, 5, "y\n", setupArgs(t)...)
		a.want()
		if lastLine(diag) != "kai: Not a terminal. Run again with --yes to send what this run computes, or with --dry-run to inspect it." {
			t.Fatal(diag)
		}
	})
	verify := []string{"ticket", "--verify-setup"}
	t.Run("7 verify", func(t *testing.T) {
		a := newAPI(t)
		a.saved()
		a.existing(livePolicy(1))
		if err := os.Remove(trustFile()); err != nil {
			t.Fatal(err)
		}
		interactive(t, true)
		for _, answer := range []string{"n\n", "", "y"} {
			_, diag := runTicket(t, 5, answer, verify...)
			if trustEntries(t) != 0 || !strings.HasSuffix(diag, "kai: The setup was not trusted. Nothing was changed.\n") {
				t.Fatal(diag)
			}
		}
		a.reset()
		_, diag := runTicket(t, 0, "y\n", verify...)
		a.want(getSources, getPolicy)
		contains(t, diag, "kai cannot read the schema that is stored for this source. If someone else may have uploaded one, run a setup instead.\n")
		if trustEntries(t) != 1 {
			t.Fatal("not trusted")
		}
	})
	t.Run("8 and 9 masked comparison", func(t *testing.T) {
		a := newAPI(t)
		runTicket(t, 0, "", maskedArgs(t, "--yes")...)
		policy := livePolicy(1)
		policy.allowed = []string{"public.kz_events", "public.users"}
		a.existing(policy)
		if err := os.Remove(trustFile()); err != nil {
			t.Fatal(err)
		}
		interactive(t, true)
		a.reset()
		_, diag := runTicket(t, 5, "y\n", verify...)
		a.want(getSources, getPolicy)
		lacks(t, diag, "[y/N]")
		contains(t, diag, "places in this comparison, so it does not show the saved setup exactly. kai will not ask. Read .kai-ticket.json itself, then run kai ticket --verify-setup --yes.\n")
		if trustEntries(t) != 0 {
			t.Fatal("trusted")
		}
		interactive(t, false)
		_, diag = runTicket(t, 0, "", append(verify, "--yes")...)
		contains(t, diag, "places in the comparison above. --yes trusts the setup as the file states it.\n")
		if trustEntries(t) != 1 {
			t.Fatal("not trusted")
		}
	})
	t.Run("10 verify, not a terminal", func(t *testing.T) {
		a := newAPI(t)
		a.saved()
		_, diag := runTicket(t, 5, "", verify...)
		a.want()
		contains(t, diag, "Not a terminal.")
	})
	t.Run("11 fast", func(t *testing.T) {
		a := newAPI(t)
		a.saved()
		for _, terminal := range []bool{false, true} {
			interactive(t, terminal)
			a.reset()
			_, diag := runTicket(t, 0, "", fastRun...)
			a.want(postMint, postQuery)
			contains(t, diag, "Sending the tenant ID and the question to https://api.example.\n")
			lacks(t, diag, "[y/N]")
		}
	})
	t.Run("12 stdin is taken", func(t *testing.T) {
		a := newAPI(t)
		interactive(t, true)
		_, diag := runTicket(t, 2, localDSN+"\n", "ticket", "--db-stdin", "--tenant-col", "org_id", "--tenant", tenantA, ticketQuestion)
		contains(t, diag, "Add --yes")
		a.saved()
		_, diag = runTicket(t, 2, localDSN+"\n", "ticket", "--db-stdin", "--verify-setup")
		contains(t, diag, "Add --yes")
		a.want()
	})
	t.Run("interrupt", func(t *testing.T) {
		a := newAPI(t)
		ctx, cancel := context.WithCancel(t.Context())
		a.before = func(kind string) {
			if kind == postSchema {
				cancel()
			}
		}
		a.set(postSchema, apiReply{err: context.Canceled})
		var out, diag strings.Builder
		if code := Run(ctx, setupArgs(t, "--yes"), strings.NewReader(""), &out, &diag, "test"); code != 130 || out.Len() != 0 {
			t.Fatalf("exit %d, %s", code, &out)
		}
		a.want(getSources, postSchema)
		contains(t, diag.String(), "It may or may not have been stored.", "Nothing was saved on this machine.")
		absent(t, config.TicketFilename)
	})
}

func TestTicketRealTerminalCheck(t *testing.T) {
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	c := &command{in: null}
	c.diag.W = null
	if !terminalSession(c) {
		t.Fatal("a character device is a terminal here")
	}
	c.diag.W = io.Discard
	if terminalSession(c) {
		t.Fatal("stderr is not checked")
	}
	c.in, c.diag.W = strings.NewReader("y\n"), null
	if terminalSession(c) {
		t.Fatal("stdin is not checked")
	}
}

func TestTicketPreview(t *testing.T) {
	blocks := func(diag string) []string {
		return regexp.MustCompile(`(?ms)^   \{$.*?^   \}$`).FindAllString(diag, -1)
	}
	const rebindLine = "If this source has a reporting contract, the new policy can end its coverage of some tables. kai ticket reports that after the write."

	t.Run("new source", func(t *testing.T) {
		a := newAPI(t)
		_, diag := runTicket(t, 0, "", setupArgs(t, "--yes")...)
		got := blocks(diag)
		if len(got) != 2 {
			t.Fatal(diag)
		}
		equalJSON(t, got[0], a.body(postSchema))
		equalJSON(t, got[1], a.body(putPolicy))
		equalJSON(t, a.body(putPolicy), `{"mode":"column_scope","tenantColumn":"org_id","tenantValueType":"text","allowedTables":["public.teams","public.users"],"expectedRevision":0}`)
		contains(t, diag, "Reading your source list from https://api.example. This one request carries your API key and nothing else.\n",
			"kai ticket will send this to https://api.example.\nSo far it has read your source list. No schema, policy, tenant ID or question has been sent.\n",
			fmt.Sprintf("1. Schema metadata: 2 tables, 5 columns, %d bytes, request sha256 %s\n   CREATE manual source \"kai-ticket\"\n", len(a.body(postSchema)), sha256Hex([]byte(a.body(postSchema)))),
			"2. Tenant policy: CREATE\n", "3. Tenant ID: org_4f1c9e  (mints a 10-minute token)\n4. Question: "+ticketQuestion+"\n",
			"\nNever sent: database credentials, the DSN, table rows.\n")
		lacks(t, diag, rebindLine, "These two requests")
		if strings.Count(diag, hygieneLine+"\n") != 1 || strings.Index(diag, hygieneLine) > strings.Index(diag, "1. Schema") {
			t.Fatal(diag)
		}
	})
	t.Run("replace", func(t *testing.T) {
		a := newAPI(t)
		old := livePolicy(4)
		old.allowed = []string{"public.users"}
		old.more = `,"warnings":[{"code":"policy_column_missing","table":"public.users"}]`
		a.existing(old)
		a.set(putPolicy, apiReply{body: livePolicy(5).String()})
		a.set(postMint, apiReply{body: mintReply(sourceID, 5, "column_scope")})
		_, diag := runTicket(t, 0, "", setupArgs(t, "--yes", "--source-id", sourceID)...)
		a.want(getSources, getPolicy, postSchema, putPolicy, postMint, postQuery)
		contains(t, diag, "Reading your source list and the tenant policy of source "+sourceID+" from https://api.example. These two requests carry your API key and that source ID, nothing else.\n",
			"So far it has read your source list and the tenant policy of source "+sourceID+".",
			"   REPLACE the schema of source \"reports\" ("+sourceID+")\n   The source keeps its name.\n   Saved queries that were verified against the old schema will need to be verified again.\n",
			"drift warnings: policy_column_missing on public.users\n",
			"2. Tenant policy: REPLACE revision 4 (every tenant token minted for this source stops working)\n   "+rebindLine)
		lacks(t, diag, "This one request")
		if !strings.Contains(a.body(putPolicy), `"expectedRevision":4`) || strings.Contains(a.body(postSchema), `"name":"kai-ticket"`) || !strings.Contains(a.body(postSchema), sourceID) {
			t.Fatal(a.calls)
		}
		var file map[string]any
		_ = json.Unmarshal([]byte(fileText(t, config.TicketFilename)), &file)
		if file["policyRevision"] != 5.0 {
			t.Fatal(file)
		}
	})
	t.Run("equal policy", func(t *testing.T) {
		a := newAPI(t)
		a.existing(livePolicy(7))
		_, diag := runTicket(t, 0, "", setupArgs(t, "--yes", "--source-id", sourceID)...)
		a.want(getSources, getPolicy, postSchema, postMint, postQuery)
		contains(t, diag, "2. Tenant policy: unchanged (revision 7). No policy request will be sent.\n3. Tenant ID")
		lacks(t, diag, rebindLine)
		if len(blocks(diag)) != 1 {
			t.Fatal(diag)
		}
	})
	t.Run("shared tables and RLS", func(t *testing.T) {
		a := newAPI(t)
		writeTicketFile(t, "schema.sql", ticketDDL)
		runTicket(t, 0, "", "ticket", "--schema", "schema.sql", "--tenant-col", "org_id", "--shared-tables", "plans", "--rls-setting", "app.tenant", "--tenant", tenantA, "--yes", "--name", "reports", ticketQuestion)
		equalJSON(t, a.body(putPolicy), `{"mode":"column_scope","tenantColumn":"org_id","tenantValueType":"text","rlsSessionSetting":"app.tenant","allowedTables":["public.plans","public.teams","public.users"],"sharedReferenceTables":["public.plans"],"expectedRevision":0}`)
		contains(t, a.body(postSchema), `"name":"reports"`)
	})
}

func TestTicketFastRun(t *testing.T) {
	a := newAPI(t)
	a.saved()
	t.Setenv("KAIZEN_API_KEY", "kz_mint_"+strings.Repeat("ab", 32))
	for _, args := range [][]string{
		fastRun,
		append(slices.Clone(fastRun), "--source-id", strings.ToUpper(sourceID)),
		append(slices.Clone(fastRun), "--tenant-col", "org_id", "--tables", "teams,public.users", "--dialect", "postgres", "--tenant-type", "text"),
		{"ticket", "--schema", "schema.sql", "--tenant", tenantA, "--force", ticketQuestion}, // the saved tables select the dump's
		{"ticket", "--schema", "schema.sql", "--tenant", tenantA, "--force", ticketQuestion, "--source-id", strings.ToUpper(sourceID)},
	} {
		a.reset()
		out, diag := runTicket(t, 0, "", args...)
		a.want(postMint, postQuery)
		if a.calls[0].source != sourceID || !strings.HasPrefix(a.calls[0].key, "kz_mint_") || a.calls[1].key != ticketToken || out != ticketQL+"\n" {
			t.Fatalf("%+v %s", a.calls, out)
		}
		equalJSON(t, a.calls[0].body, `{"tenantValue":"org_4f1c9e","ttlSeconds":600}`)
		equalJSON(t, a.calls[1].body, `{"prompt":"`+ticketQuestion+`","dialect":"postgres","mode":"sql-only"}`)
		if strings.Count(diag, hygieneLine+"\n") != 1 || strings.Count(diag, "Sending the tenant ID and the question to https://api.example.\n") != 1 {
			t.Fatal(diag)
		}
	}

	// A difference is a setup run with a schema, and an error without one.
	a.reset()
	for _, more := range [][]string{{"--source-id", otherSource}, {"--tenant-col", "tenant"}, {"--tables", "users"}, {"--shared-tables", "plans"}, {"--dialect", "mysql"}, {"--tenant-type", "uuid"}, {"--rls-setting", "app.x"}} {
		_, diag := runTicket(t, 2, "", append(slices.Clone(fastRun), more...)...)
		contains(t, diag, "changing the setup needs the schema again", more[0])
		a.want()
	}
	t.Setenv("KAIZEN_API_KEY", ownerKey)
	a.set(getSources, apiReply{body: sourcesReply(sourceReply(sourceID, true, false, "postgres"), sourceReply(otherSource, true, false, "postgres"))})
	a.set(postMint, apiReply{body: mintReply(otherSource, 1, "column_scope")})
	runTicket(t, 0, "", "ticket", "--schema", "schema.sql", "--tenant", tenantA, "--force", ticketQuestion, "--source-id", otherSource, "--yes")
	a.want(getSources, getPolicy, postSchema, putPolicy, postMint, postQuery)
	for _, call := range a.calls[1:5] {
		if call.source != otherSource && call.kind != postSchema || call.kind == postSchema && !strings.Contains(call.body, otherSource) {
			t.Fatalf("%+v", call)
		}
	}
}

func TestTicketVerifyKeepsTarget(t *testing.T) {
	for _, trusted := range []bool{true, false} {
		for _, ask := range []bool{true, false} {
			a := newAPI(t)
			file := a.saved()
			if !trusted {
				if err := os.Remove(trustFile()); err != nil {
					t.Fatal(err)
				}
			}
			entries := trustEntries(t)
			args := []string{"ticket", "--verify-setup", "--yes"}
			if ask {
				args = append(args, "--tenant", tenantA, "--force", ticketQuestion)
			}
			_, diag := runTicket(t, 2, "", append(slices.Clone(args), "--source-id", otherSource)...)
			contains(t, diag, "--verify-setup checks the saved setup, which is for source "+sourceID+". --source-id names another source. Leave --source-id out to verify the saved setup, or run a setup on the other source without --verify-setup.")
			_, diag = runTicket(t, 2, "", append(slices.Clone(args), "--tenant-col", "other_col")...)
			contains(t, diag, "--tenant-col", "org_id")
			a.want()
			if trustEntries(t) != entries || fileText(t, config.TicketFilename) != file {
				t.Fatal("changed")
			}
			a.existing(livePolicy(1))
			runTicket(t, 0, "", append(args, "--source-id", strings.ToUpper(sourceID))...)
			if want := []string{getSources, getPolicy, postMint, postQuery}; ask {
				a.want(want...)
			} else {
				a.want(want[:2]...)
			}
		}
	}
}

func TestTicketVerify(t *testing.T) {
	for name, change := range map[string]func(*policyReply){
		"policy mode":     func(p *policyReply) { *p = policyReply{mode: "schema_per_tenant", revision: 2} },
		"tenant column":   func(p *policyReply) { p.column = "ORG_ID" },
		"tenant type":     func(p *policyReply) { p.valueType = "uuid" },
		"RLS setting":     func(p *policyReply) { p.rls = "app.tenant" },
		"allowed tables":  func(p *policyReply) { p.allowed = append(p.allowed, "public.plans") },
		"shared tables":   func(p *policyReply) { p.shared = []string{"public.users"} },
		"table scopes":    func(p *policyReply) { p.more = `,"tableScopes":{"public.users":{"tenantColumn":"owner"}}` },
		"policy warnings": func(p *policyReply) { p.more = `,"warnings":[{"code":"policy_table_missing","table":"public.users"}]` },
	} {
		t.Run(name, func(t *testing.T) {
			a := newAPI(t)
			a.saved()
			policy := livePolicy(1) // the revision of the file, which does not help it
			change(&policy)
			a.existing(policy)
			_ = os.Remove(trustFile())
			_, diag := runTicket(t, 7, "", "ticket", "--verify-setup", "--yes", "--tenant", tenantA, "--force", ticketQuestion)
			a.want(getSources, getPolicy)
			contains(t, diag, "this file does not describe the live source. Run a setup with --reset, or ask whoever gave you the file.", "Different: "+name)
			if trustEntries(t) != 0 {
				t.Fatal("trusted")
			}
		})
	}
	for name, source := range map[string]string{
		"source kind": sourceReply(sourceID, false, false, "postgres"), "dialect": sourceReply(sourceID, true, false, "mysql"),
	} {
		a := newAPI(t)
		a.saved()
		a.existing(livePolicy(1))
		a.set(getSources, apiReply{body: sourcesReply(source)})
		_, diag := runTicket(t, 7, "", "ticket", "--verify-setup", "--yes")
		contains(t, diag, "Different: "+name)
	}
	t.Run("missing", func(t *testing.T) {
		a := newAPI(t)
		a.saved()
		_, diag := runTicket(t, 7, "", "ticket", "--verify-setup", "--yes")
		a.want(getSources)
		contains(t, diag, "does not exist in this account")
		a.existing(livePolicy(1))
		a.set(getPolicy, apiReply{status: 404, body: `{"error":"tenant policy or source not found"}`})
		runTicket(t, 7, "", "ticket", "--verify-setup", "--yes")
	})
	t.Run("another source in the reply", func(t *testing.T) {
		a := newAPI(t)
		a.saved()
		_ = os.Remove(trustFile())
		policy := livePolicy(1)
		a.existing(policy)
		policy.source = otherSource
		a.set(getPolicy, apiReply{body: policy.String()})
		_, diag := runTicket(t, 1, "", "ticket", "--verify-setup", "--yes")
		contains(t, diag, "the API answered for another source")
		if trustEntries(t) != 0 {
			t.Fatal("trusted")
		}
	})
	// A source that changes its dialect between the reads. On MySQL the column
	// ORG_ID is the policy's org_id, and on PostgreSQL it is another column.
	t.Run("column in another case", func(t *testing.T) {
		verify := []string{"ticket", "--verify-setup", "--yes"}
		for name, tc := range map[string]struct {
			column string // of the setup
			third  apiReply
			code   int
			reads  []string
		}{
			"now PostgreSQL":   {"ORG_ID", apiReply{body: sourcesReply(sourceReply(sourceID, true, false, "postgres"))}, 2, threeReads},
			"still MySQL":      {"ORG_ID", apiReply{body: sourcesReply(sourceReply(sourceID, true, false, "mysql"))}, 0, threeReads},
			"third read fails": {"ORG_ID", apiReply{status: 500, body: `{"error":"boom"}`}, 1, threeReads},
			"the same name":    {"org_id", apiReply{err: errors.New("no third read")}, 0, twoReads},
		} {
			t.Run(name, func(t *testing.T) {
				a := newAPI(t)
				a.mysqlCreated()
				if tc.column == "org_id" {
					if err := os.Remove(config.TicketFilename); err != nil {
						t.Fatal(err)
					}
					writeTicketFile(t, policyFilename, policyYAML("org_id", mysqlTables, nil))
					runTicket(t, 0, "", mysqlInit...)
				}
				file := fileText(t, config.TicketFilename)
				contains(t, file, `"tenantCol": "`+tc.column+`"`, `"policyRevision": 1`)
				if err := os.Remove(trustFile()); err != nil {
					t.Fatal(err)
				}
				a.existing(mysqlPolicy("org_id", 9))
				a.set(getSources, apiReply{body: sourcesReply(sourceReply(sourceID, true, false, "mysql"))}, tc.third)
				a.reset()
				out, diag := runTicket(t, tc.code, "", verify...)
				a.want(tc.reads...)
				if tc.code != 0 {
					if trustEntries(t) != 0 || fileText(t, config.TicketFilename) != file || out != "" {
						t.Fatalf("trusted or changed: %s", out)
					}
					if got := strings.Contains(diag, "tenant_column_change: "); got != (tc.code == 2) {
						t.Fatal(diag)
					}
					return
				}
				if trustEntries(t) != 1 || fileText(t, config.TicketFilename) != strings.Replace(file, `"policyRevision": 1`, `"policyRevision": 9`, 1) {
					t.Fatal(fileText(t, config.TicketFilename))
				}
			})
		}
	})
	t.Run("new revision, copied file", func(t *testing.T) {
		a := newAPI(t)
		file := a.saved()
		_ = os.Remove(trustFile())
		_, diag := runTicket(t, 7, "", fastRun...)
		a.want()
		contains(t, diag, "not trusted on this machine", "kai ticket --verify-setup", "--reset")
		a.existing(livePolicy(9))
		out, _ := runTicket(t, 0, "", "--json", "ticket", "--verify-setup", "--yes")
		equalJSON(t, out, `{"sourceId":"`+sourceID+`","policyRevision":9,"verified":true,"trusted":true}`)
		if got := fileText(t, config.TicketFilename); got == file || got != strings.Replace(file, `"policyRevision": 1`, `"policyRevision": 9`, 1) {
			t.Fatalf("%s\n%s", file, got)
		}
		a.reset()
		runTicket(t, 0, "", fastRun...)
		a.want(postMint, postQuery)
		// One changed byte ends the trust.
		if err := os.WriteFile(config.TicketFilename, []byte(strings.Replace(fileText(t, config.TicketFilename), "\n", " \n", 1)), 0600); err != nil {
			t.Fatal(err)
		}
		a.reset()
		runTicket(t, 7, "", fastRun...)
		a.want()
	})
	t.Run("schema input", func(t *testing.T) {
		a := newAPI(t)
		a.saved()
		a.existing(livePolicy(1))
		runTicket(t, 0, "", "ticket", "--verify-setup", "--yes", "--schema", "schema.sql")
		writeTicketFile(t, "schema.sql", strings.Replace(ticketDDL, "email text", "email uuid", 1))
		_, diag := runTicket(t, 7, "", "ticket", "--verify-setup", "--yes", "--schema", "schema.sql")
		contains(t, diag, "Different: schema")
	})
	t.Run("no file", func(t *testing.T) {
		a := newAPI(t)
		runTicket(t, 7, "", "ticket", "--verify-setup", "--yes")
		a.want()
	})
}

// The JSON of --verify-setup says what is true on this machine afterwards. A
// comparison that fails has no result, so stdout stays empty.
func TestTicketVerifyJSON(t *testing.T) {
	verify := []string{"ticket", "--verify-setup", "--yes", "--json"}
	body := func(revision int, trusted bool) string {
		return fmt.Sprintf(`{"sourceId":%q,"policyRevision":%d,"verified":true,"trusted":%t}`, sourceID, revision, trusted)
	}
	readOnlyHome := func(t *testing.T) {
		t.Helper()
		if os.Geteuid() == 0 {
			t.Skip("root ignores the mode of a directory")
		}
		home := filepath.Join(t.TempDir(), "readonly")
		if err := os.Mkdir(home, 0500); err != nil {
			t.Fatal(err)
		}
		t.Setenv("XDG_CONFIG_HOME", home)
	}
	t.Run("different", func(t *testing.T) {
		a := newAPI(t)
		a.saved()
		_ = os.Remove(trustFile())
		policy := livePolicy(1)
		policy.column = "other"
		a.existing(policy)
		out, diag := runTicket(t, 7, "", verify...)
		if out != "" || trustEntries(t) != 0 {
			t.Fatal(out)
		}
		contains(t, diag, "Different: tenant column")
	})
	t.Run("API error", func(t *testing.T) {
		a := newAPI(t)
		a.saved()
		a.set(getSources, apiReply{status: 500, body: `{"error":"boom"}`})
		out, _ := runTicket(t, 1, "", verify...)
		equalJSON(t, out, `{"error":"boom","status":500}`)
	})
	t.Run("trust record not written", func(t *testing.T) {
		a := newAPI(t)
		a.saved()
		a.existing(livePolicy(1))
		readOnlyHome(t)
		out, diag := runTicket(t, 0, "", verify...)
		equalJSON(t, out, body(1, false))
		contains(t, diag, "Warning: the trust record could not be written", "The setup is trusted for this run only.")
		// The JSON told the truth: the next run does not trust the file.
		a.reset()
		runTicket(t, 7, "", fastRun...)
		a.want()
		// A question in the same run still gets its answer.
		out, _ = runTicket(t, 0, "", "ticket", "--verify-setup", "--yes", "--tenant", tenantA, "--force", ticketQuestion)
		if out != ticketQL+"\n" {
			t.Fatal(out)
		}
		a.want(getSources, getPolicy, postMint, postQuery)
	})
	t.Run("new revision not saved", func(t *testing.T) {
		a := newAPI(t)
		file := a.saved()
		a.existing(livePolicy(9))
		a.before = func(kind string) {
			if kind == getPolicy {
				writeTicketFile(t, config.TicketFilename, "someone else's")
			}
		}
		out, diag := runTicket(t, 0, "", verify...)
		equalJSON(t, out, body(9, false))
		contains(t, diag, "Warning: The setup matches the live source, but policy revision 9 was not saved here (", "Run kai ticket --verify-setup again to save it.\n")
		lacks(t, diag, "Run again with", "The setup is complete")
		// What the warning says works once the file is there again.
		a.before = nil
		writeTicketFile(t, config.TicketFilename, file)
		out, _ = runTicket(t, 0, "", verify...)
		equalJSON(t, out, body(9, true))
		a.reset()
		runTicket(t, 0, "", fastRun...)
		a.want(postMint, postQuery)
	})
	t.Run("new revision saved, trust record not written", func(t *testing.T) {
		a := newAPI(t)
		a.saved()
		a.existing(livePolicy(9))
		readOnlyHome(t)
		out, _ := runTicket(t, 0, "", verify...)
		equalJSON(t, out, body(9, false))
		contains(t, fileText(t, config.TicketFilename), `"policyRevision": 9`)
		runTicket(t, 7, "", fastRun...)
	})
	t.Run("already trusted", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores the mode of a directory")
		}
		a := newAPI(t)
		a.saved()
		a.existing(livePolicy(1))
		// Without its lock file the record can be read and not updated.
		dir := filepath.Dir(trustFile())
		if err := os.Remove(trustFile() + ".lock"); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0500); err != nil {
			t.Fatal(err)
		}
		out, diag := runTicket(t, 0, "", verify...)
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		equalJSON(t, out, body(1, true))
		lacks(t, diag, "for this run only")
		a.reset()
		runTicket(t, 0, "", fastRun...)
		a.want(postMint, postQuery)
	})
}

func TestTicketDryRunRoundTrip(t *testing.T) {
	a := newAPI(t)
	runTicket(t, 0, "", setupArgs(t, "--yes", "--no-save")...)
	direct := a.body(postSchema)
	absent(t, config.TicketFilename, trustFile())

	out, diag := runTicket(t, 0, "", setupArgs(t, "--dry-run")...)
	contains(t, diag, "requestSha256: "+sha256Hex([]byte(direct))+"\n")
	fromJSON := []string{"ticket", "--schema", "upload.json", "--tenant-col", "org_id", "--tenant", tenantA, "--force", "--yes", "--no-save", ticketQuestion}
	writeTicketFile(t, "upload.json", out)
	a.reset()
	_, diag = runTicket(t, 0, "", fromJSON...)
	if a.body(postSchema) != direct {
		t.Fatal(a.body(postSchema))
	}
	contains(t, diag, "kai ticket does not use the sourceId and the name in upload.json.")

	var parts map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &parts); err != nil {
		t.Fatal(err)
	}
	schema, policy := string(parts["schema"]), string(parts["tenantPolicy"])
	writeTicketFile(t, "upload.json", schema) // what kai schema export --dry-run prints
	runTicket(t, 0, "", fromJSON...)

	a.reset()
	table := `{"name":"public.users","columns":[{"name":"org_id","type":"text"%s}]%s}`
	for name, tc := range map[string]struct{ file, want string }{
		"other policy":       {`{"schema":` + schema + `,"tenantPolicy":` + strings.Replace(policy, "public.teams", "public.plans", 1) + `}`, "the tenantPolicy in this file is not the policy this run would send. These members differ: allowedTables"},
		"extra policy field": {`{"schema":` + schema + `,"tenantPolicy":` + strings.Replace(policy, "{", `{"expectedRevision":0,`, 1) + `}`, "differ: expectedRevision"},
		"schema alone":       {`{"schema":` + schema + `}`, "exactly the members"},
		"policy alone":       {`{"tenantPolicy":` + policy + `}`, "exactly the members"},
		"third member":       {`{"schema":` + schema + `,"tenantPolicy":` + policy + `,"x":1}`, "exactly the members"},
		"examples":           {`{"dialect":"postgres","tables":[` + fmt.Sprintf(table, `,"examples":["rowmarker"]`, "") + `]}`, "examples are row values, and kai ticket never uploads them"},
		"description":        {`{"dialect":"postgres","tables":[` + fmt.Sprintf(table, "", `,"description":"rowmarker"`) + `]}`, "unexpected members"},
		"duplicate":          {`{"dialect":"postgres","dialect":"postgres","tables":[]}`, "unexpected members"},
		"null":               {`{"dialect":"postgres","tables":null}`, "unexpected members"},
		"bad dialect":        {`{"dialect":"sqlite","tables":[` + fmt.Sprintf(table, "", "") + `]}`, "must be postgres or mysql"},
		"no tables":          {`{"dialect":"postgres","tables":[]}`, "no "},
		"not JSON":           {`{"dialect"`, "invalid JSON"},
	} {
		writeTicketFile(t, "upload.json", tc.file)
		_, diag := runTicket(t, 2, "", fromJSON...)
		if !strings.Contains(diag, tc.want) || strings.Contains(diag, "rowmarker") {
			t.Fatalf("%s: %s", name, diag)
		}
	}
	writeTicketFile(t, "upload.json", schema)
	_, diag = runTicket(t, 2, "", append(slices.Clone(fromJSON), "--dialect", "mysql")...)
	contains(t, diag, "is not the one of --dialect")
	a.want()

	// A dry run uses a trusted setup and says when it ignores another one.
	runTicket(t, 0, "", setupArgs(t, "--yes")...)
	a.reset()
	out, _ = runTicket(t, 0, "", "ticket", "--dry-run", "--schema", "schema.sql", "--json")
	contains(t, out, `"sourceId":"`+sourceID+`"`, `"tenantColumn":"org_id"`)
	_ = os.Remove(trustFile())
	_, diag = runTicket(t, 2, "", "ticket", "--dry-run", "--schema", "schema.sql")
	contains(t, diag, "is not trusted on this machine, so this dry run does not use it")
	a.want()
}

func TestTicketRefusesTargetBeforeUpload(t *testing.T) {
	policy := func(change func(*policyReply)) string {
		p := livePolicy(3)
		change(&p)
		return p.String()
	}
	warning := func(code string) string {
		return policy(func(p *policyReply) { p.more = `,"warnings":[{"code":"` + code + `"}]` })
	}
	for name, tc := range map[string]struct {
		sources, policy string
		status, exit    int
		want            string
	}{
		"missing":           {sources: sourcesReply(), exit: 6, want: "does not exist in this account"},
		"connected":         {sources: sourcesReply(sourceReply(sourceID, false, false, "postgres")), exit: 6, want: "not manual. Use another source"},
		"sample":            {sources: sourcesReply(sourceReply(sourceID, true, true, "postgres")), exit: 6, want: "is a sample source"},
		"dialect":           {sources: sourcesReply(sourceReply(sourceID, true, false, "mysql")), exit: 6, want: "has the dialect mysql"},
		"schema per tenant": {policy: policy(func(p *policyReply) { *p = policyReply{mode: "schema_per_tenant", revision: 3} }), exit: 7, want: "this source uses schema_per_tenant, which kai ticket does not manage"},
		"table scopes":      {policy: policy(func(p *policyReply) { p.more = `,"tableScopes":{"public.users":{"tenantColumn":"owner"}}` }), exit: 7, want: "table scopes that kai ticket does not manage"},
		"integrity":         {policy: warning("table_scopes_integrity"), exit: 7, want: "table_scopes_integrity"},
		"suspended":         {policy: warning("tenant_policy_suspended"), exit: 7, want: "tenant_policy_suspended"},
		"unreadable":        {policy: warning("table_scopes_unreadable"), exit: 7, want: "table_scopes_unreadable"},
		"unknown warning":   {policy: warning("a_new_code"), exit: 7, want: "a_new_code"},
		"plain 404":         {policy: "404 page not found\n", status: 404, exit: 1, want: "tenant scoping is not enabled on this API endpoint"},
		"other source":      {policy: policy(func(p *policyReply) { p.source = otherSource }), exit: 1, want: "the API answered for another source"},
		"no source list":    {sources: `{}`, exit: 1, want: "not valid"},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAPI(t)
			a.existing(livePolicy(3))
			if tc.sources != "" {
				a.set(getSources, apiReply{body: tc.sources})
			}
			if tc.policy != "" {
				a.set(getPolicy, apiReply{status: tc.status, body: tc.policy})
			}
			_, diag := runTicket(t, tc.exit, "", setupArgs(t, "--yes", "--source-id", sourceID)...)
			contains(t, diag, tc.want)
			lacks(t, diag, "1. Schema metadata")
			for _, kind := range a.kinds() {
				if kind != getSources && kind != getPolicy {
					t.Fatal(a.kinds())
				}
			}
			absent(t, config.TicketFilename)
		})
	}
	t.Run("a source is never chosen by name", func(t *testing.T) {
		a := newAPI(t)
		a.set(getSources, apiReply{body: sourcesReply(strings.Replace(sourceReply(otherSource, true, false, "postgres"), "reports", "kai-ticket", 1))})
		runTicket(t, 0, "", setupArgs(t, "--yes")...)
		lacks(t, a.body(postSchema), "sourceId")
	})
	t.Run("saved target is gone", func(t *testing.T) {
		a := newAPI(t)
		a.saved()
		writeTicketFile(t, "schema.sql", strings.Replace(ticketDDL, "email text", "email uuid", 1))
		runTicket(t, 7, "", "ticket", "--schema", "schema.sql", "--tenant", tenantA, "--force", "--yes", ticketQuestion)
		a.want(getSources)
	})
}

func TestTicketStops(t *testing.T) {
	const end = "\nNothing was saved on this machine.\nTo finish, run the same command with --source-id " + sourceID + ".\n"
	const created = "The schema of source " + sourceID + " was created."
	upload := []string{getSources, postSchema}
	policy := append(slices.Clone(upload), putPolicy)
	mint := append(slices.Clone(policy), postMint)
	warn := func(code string) string {
		p := livePolicy(1)
		p.more = `,"warnings":[{"code":"` + code + `","table":"public.users","problem":"why"}]`
		return p.String()
	}
	badPolicy := livePolicy(1)
	badPolicy.allowed = []string{"public.users"}
	otherReply := livePolicy(1)
	otherReply.source = otherSource
	uncertain := "It may or may not have been stored. Check with kai sources list. If a source named \"kai-ticket\" is there now, pass its id with --source-id on the next run, without --name, so that no second source is created.\nNothing was saved on this machine.\n"
	for name, tc := range map[string]struct {
		kind     string
		reply    apiReply
		exit     int
		requests []string
		want     string
	}{
		"S1 400":            {postSchema, apiReply{status: 400, body: `{"error":"bad table"}`}, 2, upload, "the API refused the schema (HTTP 400: bad table).\nNothing was stored.\n"},
		"S1 429":            {postSchema, apiReply{status: 429, body: `{"error":"slow"}`, header: map[string]string{"Retry-After": "7"}}, 1, upload, "rate limited. Retry after 7 seconds.\nNothing was stored.\n"},
		"S2 500":            {postSchema, apiReply{status: 500, body: `{"error":"x"}`}, 1, upload, uncertain},
		"S2 reset":          {postSchema, apiReply{err: errors.New("connection reset")}, 1, upload, uncertain},
		"S2 tables":         {postSchema, apiReply{body: `{"status":"updated","sourceId":"` + sourceID + `","tables":9}`}, 1, upload, uncertain},
		"S2 status":         {postSchema, apiReply{body: `{"status":"queued","sourceId":"` + sourceID + `","tables":2}`}, 1, upload, uncertain},
		"S2 id":             {postSchema, apiReply{body: `{"status":"updated","sourceId":"x","tables":2}`}, 1, upload, uncertain},
		"S2 not JSON":       {postSchema, apiReply{body: `<html>`}, 1, upload, uncertain},
		"S3 400":            {putPolicy, apiReply{status: 400, body: `{"error":"bad policy"}`}, 2, policy, created + " Its tenant policy was refused (HTTP 400: bad policy), so this run did not change the policy." + end},
		"S3 conflict":       {putPolicy, apiReply{status: 409, body: `{"error":"x","code":"tenant_policy_conflict"}`}, 7, policy, created + " Its tenant policy was refused (the policy changed while kai was running), so this run did not change the policy." + end},
		"S3 scopes":         {putPolicy, apiReply{status: 409, body: `{"error":"x","code":"tenant_policy_table_scopes_required"}`}, 7, policy, "a policy with table scopes was saved while kai was running"},
		"S4 500":            {putPolicy, apiReply{status: 500, body: `{"error":"x"}`}, 1, policy, "The policy may or may not have been saved." + end},
		"S4 other source":   {putPolicy, apiReply{body: otherReply.String()}, 1, policy, created + " kai sent the tenant policy and got no valid answer (the API answered for another source). The policy may or may not have been saved." + end},
		"S4 other policy":   {putPolicy, apiReply{body: badPolicy.String()}, 1, policy, "The policy may or may not have been saved." + end},
		"S5":                {putPolicy, apiReply{body: warn("a_new_code")}, 7, policy, created + " Its tenant policy was saved by this run at revision 1. The API attached this to it: a_new_code on public.users (why). kai ticket does not go on with a policy in that state." + end},
		"S6 503":            {postMint, apiReply{status: 503, body: `{"error":"tenant policy unavailable"}`}, 7, mint, created + " Its tenant policy was saved by this run at revision 1. The token request that completes the setup did not succeed: the tenant policy is stored but not in force." + end},
		"S6 revision":       {postMint, apiReply{body: mintReply(sourceID, 2, "column_scope")}, 7, mint, "someone changed the source or its policy in the meantime, and revision 1 may no longer be the live one." + end},
		"S6 mode":           {postMint, apiReply{body: mintReply(sourceID, 1, "schema_per_tenant")}, 7, mint, end},
		"S6 other source":   {postMint, apiReply{body: mintReply(otherSource, 1, "column_scope")}, 7, mint, end},
		"S6 tenant binding": {postMint, apiReply{status: 400, body: `{"error":"invalid tenant binding"}`}, 2, mint, end},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAPI(t)
			a.set(tc.kind, tc.reply)
			_, diag := runTicket(t, tc.exit, "", setupArgs(t, "--yes")...)
			a.want(tc.requests...)
			contains(t, diag, tc.want)
			lacks(t, diag, "was not written", "--verify-setup")
			absent(t, config.TicketFilename, trustFile())
			if left, _ := filepath.Glob("*-org_4f1c9e.*"); left != nil {
				t.Fatal(left)
			}
		})
	}
	t.Run("S5 without a policy write", func(t *testing.T) {
		a := newAPI(t)
		a.existing(livePolicy(4))
		a.set(postSchema, apiReply{body: `{"status":"updated","sourceId":"` + sourceID + `","tables":2,"policyWarnings":[{"code":"policy_column_missing","table":"public.users"}]}`})
		_, diag := runTicket(t, 7, "", setupArgs(t, "--yes", "--source-id", sourceID)...)
		a.want(getSources, getPolicy, postSchema)
		contains(t, diag, "The schema of source "+sourceID+" was replaced. Its tenant policy was left unchanged at revision 4. The API attached this to it: policy_column_missing on public.users.", end)
	})
	t.Run("retry", func(t *testing.T) {
		for _, named := range []bool{false, true} {
			a := newAPI(t)
			a.set(putPolicy, apiReply{status: 409, body: `{"error":"x","code":"tenant_policy_conflict"}`}, apiReply{body: livePolicy(1).String()})
			args := setupArgs(t, "--yes")
			want := end
			if named {
				args = append(args, "--name", "reports")
				want = "\nTo finish, run the same command without --name and with --source-id " + sourceID + ".\n"
			}
			_, diag := runTicket(t, 7, "", args...)
			contains(t, diag, want)
			a.set(getSources, apiReply{body: sourcesReply(sourceReply(sourceID, true, false, "postgres"))})
			a.reset()
			if named {
				_, diag = runTicket(t, 2, "", append(args, "--source-id", sourceID)...)
				contains(t, diag, "--name is only for a new source. kai ticket never renames a source. Leave --name out.")
				a.want()
			}
			runTicket(t, 0, "", setupArgs(t, "--yes", "--source-id", sourceID)...)
			a.want(getSources, getPolicy, postSchema, putPolicy, postMint, postQuery)
			if trustEntries(t) != 1 {
				t.Fatal("not saved")
			}
		}
	})
	t.Run("retry after S6", func(t *testing.T) {
		a := newAPI(t)
		a.existing(livePolicy(4))
		a.set(postMint, apiReply{status: 500, body: `{}`}, apiReply{body: mintReply(sourceID, 4, "column_scope")})
		args := setupArgs(t, "--yes", "--source-id", sourceID)
		_, diag := runTicket(t, 1, "", args...)
		contains(t, diag, "was replaced. Its tenant policy was left unchanged at revision 4.")
		a.reset()
		runTicket(t, 0, "", args...)
		a.want(getSources, getPolicy, postSchema, postMint, postQuery)
	})
}

func TestTicketContractRebind(t *testing.T) {
	const review = "kai ticket did not change the contract and does not manage it. Review the contract before you rely on reports that use it.\n"
	for name, tc := range map[string]struct{ warnings, diag, json string }{
		"table":          {`{"code":"contract_rebind","table":"public.users","problem":"p"}`, "Tenant queries can no longer be proven on these tables of the contract: public.users.\n" + review, `[{"code":"contract_rebind","table":"public.users"}]`},
		"whole contract": {`{"code":"contract_rebind"}`, "Warning: this source has a reporting contract. Under the new policy no tenant query can be proven with it.\n" + review, `[{"code":"contract_rebind"}]`},
		"hostile name":   {`{"code":"contract_rebind","table":"public.\u001b[31mx` + ownerKey + `"}`, "of the contract: public.x", `[{"code":"contract_rebind","table":"public.x[REDACTED]"}]`},
	} {
		t.Run(name, func(t *testing.T) {
			for _, asJSON := range []bool{false, true} {
				a := newAPI(t)
				policy := livePolicy(1)
				policy.more = `,"warnings":[` + tc.warnings + `]`
				a.set(putPolicy, apiReply{body: policy.String()})
				args := setupArgs(t, "--yes")
				if asJSON {
					args = append(args, "--json")
				}
				out, diag := runTicket(t, 0, "", args...)
				a.want(getSources, postSchema, putPolicy, postMint, postQuery)
				contains(t, diag, "The tenant policy was saved (revision 1).\n", tc.diag)
				lacks(t, out+diag, "was not written", "The API notes", "earlier revision", "\x1b", `\u001b`)
				if trustEntries(t) != 1 {
					t.Fatal("not saved")
				}
				if asJSON {
					var got struct{ PolicyWarnings json.RawMessage }
					_ = json.Unmarshal([]byte(out), &got)
					equalJSON(t, string(got.PolicyWarnings), tc.json)
				}
			}
		})
	}
}

// The policy is stored when a later request fails, so the JSON of the failure
// still says what it did to the reporting contract.
func TestTicketRebindBeforeFailure(t *testing.T) {
	const rebind = `{"code":"contract_rebind","table":"public.\u001b[31musers` + ownerKey + `","problem":"m4rker"}`
	const want = `[{"code":"contract_rebind","table":"public.users[REDACTED]"}]`
	setupRun := []string{getSources, postSchema, putPolicy, postMint}
	asked := append(slices.Clone(setupRun), postQuery)
	for name, tc := range map[string]struct {
		warnings string
		kind     string
		reply    apiReply
		exit     int
		requests []string
		body     string // the members besides policyWarnings
	}{
		"mint HTTP":       {rebind, postMint, apiReply{status: 503, body: `{"error":"maintenance"}`}, 1, setupRun, `{"error":"maintenance","status":503}`},
		"mint rate limit": {rebind, postMint, apiReply{status: 429, body: `{"error":"slow","code":"rate"}`}, 1, setupRun, `{"error":"slow","status":429,"code":"rate"}`},
		"mint transport":  {rebind, postMint, apiReply{err: errors.New("m4rker reset")}, 1, setupRun, ""},
		"mint revision":   {rebind, postMint, apiReply{body: mintReply(sourceID, 2, "column_scope")}, 7, setupRun, ""},
		"another warning": {rebind + `,{"code":"a_new_code"}`, getSources, apiReply{body: sourcesReply()}, 7, setupRun[:3], ""},
		"question HTTP":   {rebind, postQuery, apiReply{status: 500, body: `{"error":"boom"}`}, 1, asked, `{"error":"boom","status":500,"sourceId":"` + sourceID + `","policyRevision":1}`},
		"question reset":  {rebind, postQuery, apiReply{err: errors.New("m4rker reset")}, 1, asked, ""},
		"failed check":    {rebind, postQuery, apiReply{body: completedReply(ticketQL, pgScope, `"x":1`)}, 1, asked, ""},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAPI(t)
			policy := livePolicy(1)
			policy.more = `,"warnings":[` + tc.warnings + `]`
			a.set(putPolicy, apiReply{body: policy.String()})
			a.set(tc.kind, tc.reply)
			out, diag := runTicket(t, tc.exit, "", setupArgs(t, "--yes", "--json")...)
			a.want(tc.requests...)
			var got map[string]json.RawMessage
			if json.Unmarshal([]byte(out), &got) != nil {
				t.Fatalf("%q", out)
			}
			equalJSON(t, string(got["policyWarnings"]), want)
			var reason string
			if json.Unmarshal(got["error"], &reason) != nil || reason == "" {
				t.Fatal(out)
			}
			lacks(t, out+diag, "m4rker", "\x1b", `\u001b`)
			if tc.body != "" {
				delete(got, "policyWarnings")
				rest, _ := json.Marshal(got)
				equalJSON(t, string(rest), tc.body)
			}
		})
	}
	// Without a warning the contract is the old one: a failure that is not an
	// HTTP error leaves stdout empty.
	a := newAPI(t)
	a.set(postMint, apiReply{err: errors.New("reset")})
	if out, _ := runTicket(t, 1, "", setupArgs(t, "--yes", "--json")...); out != "" {
		t.Fatal(out)
	}
	a = newAPI(t)
	a.set(postMint, apiReply{status: 503, body: `{"error":"maintenance"}`})
	out, _ := runTicket(t, 1, "", setupArgs(t, "--yes", "--json")...)
	equalJSON(t, out, `{"error":"maintenance","status":503}`)
}

func TestTicketReset(t *testing.T) {
	a := newAPI(t)
	out, _ := runTicket(t, 0, "", "ticket", "--reset")
	contains(t, out, "No saved setup")
	a.saved()
	t.Setenv("KAIZEN_API_KEY", "")
	out, _ = runTicket(t, 0, "", "ticket", "--reset")
	contains(t, out, sourceID, "on the API are unchanged")
	absent(t, config.TicketFilename)
	if trustEntries(t) != 0 {
		t.Fatal("still trusted")
	}
	profile := `{"active":"default","profiles":{}}`
	writeTicketFile(t, "profile.json", profile)
	_, diag := runTicket(t, 1, "", "ticket", "--reset", "--config", "profile.json")
	contains(t, diag, "profile.json exists and is not a kai ticket setup file. kai did not touch it.")
	if fileText(t, "profile.json") != profile {
		t.Fatal("changed")
	}
	runTicket(t, 2, "", "ticket", "--reset", "--tenant-col", "org_id")
	a.want()

	// With a setup, nothing of an untrusted file is used, and the file is replaced.
	t.Setenv("KAIZEN_API_KEY", ownerKey)
	a.saved()
	_ = os.Remove(trustFile())
	runTicket(t, 0, "", setupArgs(t, "--yes", "--reset", "--name", "fresh")...)
	lacks(t, a.body(postSchema), "sourceId")
	if trustEntries(t) != 1 {
		t.Fatal("not trusted")
	}
	runTicket(t, 1, "", setupArgs(t, "--yes", "--reset", "--config", "profile.json")...)
	if fileText(t, "profile.json") != profile {
		t.Fatal("changed")
	}
}

func TestTicketSaveProblems(t *testing.T) {
	newAPI(t)
	_, diag := runTicket(t, 0, "", setupArgs(t, "--yes", "--no-save")...)
	contains(t, diag, sourceID, "--no-save")
	absent(t, config.TicketFilename, trustFile())

	// The answer is still produced when the setup cannot be saved. The hint is
	// a command that works: the flags of this run, changed as it says.
	const file = "active-seats-by-team-monthly-2026-org_4f1c9e.sql"
	writeTicketFile(t, "schema.sql", ticketDDL)
	base := []string{"ticket", "--schema", "schema.sql", "--tables", "users,teams", "--tenant-col", "org_id", "--tenant", tenantA, "--yes", ticketQuestion}
	source := []string{"--source-id", sourceID}
	toFile := with(source, "--out", "x.sql")
	for name, tc := range map[string]struct {
		run, again []string // more flags of the run, and of the next one
		hint       string
		exists     []string // flags that meet the file of the first run
	}{
		"plain":        {nil, with(source, "--force"), "Run again with --source-id " + sourceID + " to save it. If this run writes " + file + ", also pass --force or another --out.", source},
		"another file": {nil, with(source, "--out", "other.sql"), "Run again with --source-id " + sourceID + " to save it. If this run writes " + file + ", also pass --force or another --out.", source},
		"named":        {[]string{"--name", "reports"}, with(source, "--force"), "Run again without --name and with --source-id " + sourceID + " to save it. If this run writes " + file + ", also pass --force or another --out.", source},
		"--out": {[]string{"--name", "reports", "--out", "x.sql"}, with(toFile, "--force"),
			"Run again without --name and with --source-id " + sourceID + " to save it. If this run writes x.sql, also pass --force or another --out.", toFile},
		"--force": {[]string{"--name", "reports", "--force"}, with(source, "--force"), "Run again without --name and with --source-id " + sourceID + " to save it.", nil},
		"--out -": {[]string{"--out", "-"}, with(source, "--out", "-"), "Run again with --source-id " + sourceID + " to save it.", nil},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAPI(t)
			writeTicketFile(t, "schema.sql", ticketDDL)
			a.before = func(kind string) {
				if kind == postMint {
					writeTicketFile(t, config.TicketFilename, "someone else's")
				}
			}
			out, diag := runTicket(t, 0, "", with(base, tc.run...)...)
			contains(t, diag, "Warning: The setup is complete on the server but was not saved here (", "). "+tc.hint+"\n")
			if !slices.Contains(tc.run, "x.sql") && out != ticketQL+"\n" || fileText(t, config.TicketFilename) != "someone else's" {
				t.Fatal(out)
			}
			_ = os.Remove(config.TicketFilename)
			a.before = nil

			a.existing(livePolicy(1))
			a.reset()
			if tc.run != nil && tc.run[0] == "--name" { // what the hint warns about
				_, diag = runTicket(t, 2, "", with(with(base, tc.run...), source...)...)
				contains(t, diag, "Leave --name out.")
			}
			if tc.exists != nil {
				_, diag = runTicket(t, 2, "", with(base, tc.exists...)...)
				contains(t, diag, ".sql exists")
			}
			a.want()
			runTicket(t, 0, "", with(base, tc.again...)...)
			a.want(getSources, getPolicy, postSchema, postMint, postQuery)
			if trustEntries(t) != 1 {
				t.Fatal("not saved")
			}
		})
	}
	newAPI(t)

	// A trust record that cannot be written leaves this run trusted only.
	home := filepath.Join(t.TempDir(), "readonly")
	if err := os.Mkdir(home, 0500); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", home)
	_, diag = runTicket(t, 0, "", setupArgs(t, "--yes")...)
	contains(t, diag, "the trust record could not be written", "The setup is trusted for this run only.")
	runTicket(t, 7, "", fastRun...)
}

// The setup is in its file, and only the directory could not be synced. The
// warning names the file, a command that works in that state, and whether the
// bytes are trusted, which they can be from an earlier run.
func TestTicketSetupNotSynced(t *testing.T) {
	const (
		inFile    = "Warning: The setup is in .kai-ticket.json, but kai could not confirm that the change is on disk (EIO)"
		untrusted = inFile + ", so it is not trusted on this machine yet. Run kai ticket --verify-setup to check it and trust it.\n"
		trusted   = inFile + ". It is already trusted on this machine. If a crash or a power loss brings the previous file back, run kai ticket --verify-setup.\n"
	)
	old := saveTicket
	t.Cleanup(func() { saveTicket = old })
	notSynced := func(ctx context.Context, path string, setup config.TicketSetup) (*config.TicketFile, error) {
		file, err := old(ctx, path, setup)
		if err != nil {
			t.Error(err)
		}
		return file, fmt.Errorf("%w: %w", config.ErrTicketNotSynced, syscall.EIO)
	}
	verify := []string{"ticket", "--verify-setup", "--yes", "--json"}
	body := func(trusted bool) string {
		return fmt.Sprintf(`{"sourceId":%q,"policyRevision":9,"verified":true,"trusted":%t}`, sourceID, trusted)
	}

	a := newAPI(t)
	saveTicket = notSynced
	out, diag := runTicket(t, 0, "", setupArgs(t, "--yes")...)
	contains(t, diag, untrusted)
	lacks(t, diag, "profile", "not saved", "Run again", "Saved the setup", "already trusted")
	if out != ticketQL+"\n" {
		t.Fatal(out)
	}
	absent(t, trustFile())
	first := fileText(t, config.TicketFilename)

	a.existing(livePolicy(9)) // another revision, so this run writes the file too
	out, diag = runTicket(t, 0, "", verify...)
	equalJSON(t, out, body(false))
	contains(t, diag, untrusted)
	lacks(t, diag, "profile", "not saved here", "already trusted")
	absent(t, trustFile())
	runTicket(t, 7, "", fastRun...)

	saveTicket = old
	runTicket(t, 0, "", verify...)
	if trustEntries(t) != 1 {
		t.Fatal("not trusted")
	}

	// The same bytes again, over a file with the earlier revision.
	writeTicketFile(t, config.TicketFilename, first)
	saveTicket = notSynced
	out, diag = runTicket(t, 0, "", verify...)
	equalJSON(t, out, body(true))
	contains(t, diag, trusted)
	lacks(t, diag, "not trusted", "profile", "not saved")
	a.reset()
	runTicket(t, 0, "", fastRun...) // the next run agrees
	a.want(postMint, postQuery)

	// The same for a setup, which has no such JSON.
	newAPI(t)
	saveTicket = old
	runTicket(t, 0, "", setupArgs(t, "--yes")...)
	saveTicket = notSynced
	_, diag = runTicket(t, 0, "", setupArgs(t, "--yes", "--reset")...)
	contains(t, diag, trusted)
	lacks(t, diag, "not trusted")
}

func TestTicketGitNote(t *testing.T) {
	const note = "Note: .kai-ticket.json is inside a git repository. It holds no credentials, but it names your tables, your source ID and your API host. Add it to .gitignore unless you mean to share it. Anyone who gets it through git must run kai ticket --verify-setup before it works. kai did not check whether git tracks it.\n"
	newAPI(t)
	_, diag := runTicket(t, 0, "", setupArgs(t, "--yes")...)
	lacks(t, diag, "git repository")
	if err := os.Mkdir(".git", 0700); err != nil {
		t.Fatal(err)
	}
	_, diag = runTicket(t, 0, "", setupArgs(t, "--yes", "--reset")...)
	contains(t, diag, note)
	writeTicketFile(t, ".gitignore", "node_modules\n/.kai-ticket.json\n")
	_, diag = runTicket(t, 0, "", setupArgs(t, "--yes", "--reset")...)
	lacks(t, diag, "git repository")
}

func TestTicketUsage(t *testing.T) {
	a := newAPI(t)
	writeTicketFile(t, "schema.sql", ticketDDL)
	t.Setenv("LOCAL_DB", localDSN)
	for flags, want := range map[string]string{
		"--schema schema.sql --db-env LOCAL_DB":                  "choose --schema or a database",
		"--schema schema.sql --out x.csv":                        "needs a database",
		"--schema schema.sql --out x.txt":                        "--out must name a .sql file",
		"--schema schema.sql --out .sql":                         "--out must name a .sql file",
		"--schema schema.sql --allow-truncated":                  "--allow-truncated needs a database",
		"--schema schema.sql --no-row-probe":                     "--no-row-probe needs a database",
		"--schema schema.sql --db-ca-file x":                     "--db-ca-file needs a database",
		"--schema schema.sql --db-plaintext-host x":              "--db-plaintext-host needs a database",
		"--db-env LOCAL_DB --out -":                              "--out - is for Mode 1",
		"--tenant-col org_id --db-env LOCAL_DB --db " + localDSN: "exactly one",
		"--tenant-col org_id --schema schema.sql --database app": "--dialect mysql",
		"--database app":                                         "needs --schema",
		"--dialect mysql --rls-setting app.x":                    "PostgreSQL only",
		"--rls-setting APP.x":                                    "lower-case name in two parts",
		"--dialect oracle":                                       "--dialect must be",
		"--tenant-type int":                                      "--tenant-type must be",
		"--tenant-col a.b":                                       "--tenant-col must be",
		"--source-id 1":                                          "must be a UUID",
		"--source-id " + sourceID + " --name x":                  "Leave --name out.",
		"--verify-setup --reset":                                 "cannot be combined",
		"--verify-setup --dry-run":                               "cannot be combined",
		"--verify-setup --no-save":                               "cannot be combined",
		"--sql-timeout 1500us":                                   "whole number of milliseconds",
		"--sql-timeout 0":                                        "whole number of milliseconds",
		"--sql-timeout 6m":                                       "whole number of milliseconds",
		"--schema missing.sql --tenant-col org_id":               "cannot read --schema",
		"--schema schema.sql":                                    "the first run needs --schema or --db-env, and --tenant-col",
		"--tenant-col org_id":                                    "the first run needs --schema or --db-env, and --tenant-col",
		"--sql-timeout 1ms":                                      "the first run needs",
		"--sql-timeout 5m":                                       "the first run needs",
		"--schema schema.sql --out missing/dir/x.sql":            "does not exist",
	} {
		_, diag := runTicket(t, 2, "", append([]string{"ticket", "--tenant", tenantA, ticketQuestion}, strings.Fields(flags)...)...)
		if !strings.Contains(diag, want) {
			t.Errorf("%s: no %q in %s", flags, want, diag)
		}
	}
	for _, args := range [][]string{
		{"ticket"}, {"ticket", "--tenant", tenantA}, {"ticket", "--schema", "schema.sql", "--tenant-col", "org_id", ticketQuestion}, {"ticket", "a", "b"},
		{"ticket", "--dry-run"}, {"ticket", "--test-isolation"}, {"ticket", "--test-isolation", "--tenant", tenantA, "--out", "x.sql"}, {"ticket", "bad \xff"},
	} {
		runTicket(t, 2, "", args...)
	}
	for _, tenant := range []string{" ", "a\\b", "a\nb", "a\u200bb", "a\xffb", strings.Repeat("a", 257)} {
		runTicket(t, 2, "", "ticket", "--schema", "schema.sql", "--tenant-col", "org_id", "--tenant", tenant, ticketQuestion)
	}
	a.want()
	t.Setenv("KAIZEN_API_KEY", "kz_mint_x")
	_, diag := runTicket(t, 2, "", setupArgs(t, "--yes")...)
	contains(t, diag, "a setup run needs an owner key. A mint-only key is enough for later runs")
	a.want()
}

func TestTicketHelp(t *testing.T) {
	newAPI(t)
	out, _ := runTicket(t, 0, "", "ticket", "--help")
	contains(t, out, hygieneLine, forceSentence, "--schema FILE", "--db-env NAME",
		"kai shows what it will upload and asks before it sends a schema or a policy. Use --dry-run to look without contacting Kaizen.",
		"A CSV is not written when the result has more than 1,000 rows, or may have, unless you pass --allow-truncated.",
		"pg_dump --schema-only --no-owner --no-privileges \\\n    -h replica.internal -U readonly -d appdb \\\n    -t public.users -t public.teams -t public.seats > schema.sql",
		"mysqldump --no-data --skip-triggers --skip-add-drop-table --no-tablespaces \\\n    --skip-lock-tables --skip-column-statistics \\\n",
		"mariadb-dump --no-data --skip-triggers --skip-add-drop-table --no-tablespaces \\\n    --skip-lock-tables \\\n")
	if strings.Count(out, "Do not run kai ticket --force while another kai ticket run uses the same --out.") != 2 {
		t.Fatal("the help of --force lacks its warning")
	}
	for _, code := range []string{"5", "6", "7", "8", "9"} {
		contains(t, out, "\n  "+code+"  ")
	}
	lacks(t, out, "minutes to", "seconds to")
	// The README and the generator of the dump fixtures have the same commands.
	readme := fileText(t, filepath.Join(packageDir, "..", "..", "README.md"))
	commands := regexp.MustCompile(`(?m)^  ((?:pg_dump|mysqldump|mariadb-dump|kai ticket) (?:.*\\\n)*.*)$`).FindAllStringSubmatch(out, -1)
	if len(commands) != 6 {
		t.Fatalf("%d commands in the help", len(commands))
	}
	for i, command := range commands {
		contains(t, readme, "\n"+strings.ReplaceAll(command[1], "\n  ", "\n")+"\n")
		if i%2 == 0 {
			directory := []string{"pg_dump-16", "mysqldump-8.0", "mariadb-dump-10.6"}[i/2]
			record := fileText(t, filepath.Join(packageDir, "..", "introspect", "testdata", "ddl", directory, "record.txt"))
			contains(t, record, "\n"+strings.Replace(regexp.MustCompile(`\s*\\\n\s*`).ReplaceAllString(command[1], " "), "schema.sql", "three-tables.sql", 1)+"\n")
		}
	}
	contains(t, strings.ReplaceAll(readme, "\n", " "), forceSentence, "What a fast run does not re-check")
	// --schema takes a file. Only the two flags that say so read stdin.
	for _, text := range []string{out, strings.ReplaceAll(readme, "\n", " ")} {
		lacks(t, text, "--schema -", "`-` reads", "- reads stdin")
	}
	contains(t, out, "-schema string\n    \tschema file: a schema-only dump, or the JSON of a --dry-run\n")
	runTicket(t, 2, ticketDDL, "ticket", "--schema", "-", "--tenant-col", "org_id", "--dry-run")
	root, _ := run(t, 0, "", "--help")
	contains(t, root, `  ticket "question" --tenant ID [--schema FILE | --db-env NAME] [--tenant-col NAME] [--out FILE]`)
}

func unsetenv(t *testing.T, name string) {
	t.Helper()
	if err := os.Unsetenv(name); err != nil {
		t.Fatal(err)
	}
}
