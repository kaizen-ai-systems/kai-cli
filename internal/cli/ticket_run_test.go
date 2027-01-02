//go:build unix && !solaris && !aix

package cli

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lib/pq"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// ticketDB is a database that keeps every statement it is asked to run. Its
// catalog has two tenant tables.
type ticketDB struct {
	driver.Conn
	mysql      bool
	statements []string
	tenantType string // PostgreSQL: the uploaded type
	table      string // the second table
	compat     []compatFacts
	columns    []string
	rows       [][]driver.Value
	err        error // of the reply's SQL
	begins     int   // with beginErr: the transactions that start before one fails
	beginErr   error
	version    string
	readOnly   []bool
}

type compatFacts struct {
	kind          string
	typeID        int64
	deterministic bool
	child         []driver.Value // a reached relation
}

func (d *ticketDB) Driver() driver.Driver                        { return nil }
func (d *ticketDB) Connect(context.Context) (driver.Conn, error) { return d, nil }
func (d *ticketDB) Close() error                                 { return nil }
func (d *ticketDB) Commit() error                                { return nil }
func (d *ticketDB) Rollback() error                              { return nil }
func (d *ticketDB) BeginTx(_ context.Context, o driver.TxOptions) (driver.Tx, error) {
	d.readOnly = append(d.readOnly, o.ReadOnly)
	if d.beginErr != nil && len(d.readOnly) > d.begins {
		return nil, d.beginErr
	}
	return d, nil
}

// The runner prepares the SQL on a driver that it does not know.
func (d *ticketDB) Prepare(q string) (driver.Stmt, error) { return ticketStmt{d, q}, nil }

type ticketStmt struct {
	db  *ticketDB
	sql string
}

func (s ticketStmt) Close() error                               { return nil }
func (s ticketStmt) NumInput() int                              { return -1 }
func (s ticketStmt) Exec([]driver.Value) (driver.Result, error) { return nil, errors.New("exec") }
func (s ticketStmt) Query([]driver.Value) (driver.Rows, error) {
	return s.db.QueryContext(context.Background(), s.sql, nil)
}
func (d *ticketDB) ExecContext(_ context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	for _, arg := range args {
		q += fmt.Sprintf(" [%v]", arg.Value)
	}
	d.statements = append(d.statements, q)
	return driver.RowsAffected(0), nil
}

type namedRows struct {
	exportRows
	columns []string
}

func (r *namedRows) Columns() []string { return r.columns }

func (d *ticketDB) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	d.statements = append(d.statements, q)
	facts := compatFacts{kind: "r", typeID: 25, deterministic: true}
	if len(d.compat) > 0 {
		facts = d.compat[0]
	}
	rows := func(data ...[]driver.Value) (driver.Rows, error) { return &exportRows{data: data}, nil }
	switch {
	case strings.Contains(q, "relkind::text") && strings.Contains(q, "row_security_active"):
		return rows([]driver.Value{"public." + d.table, true, facts.kind, false, facts.typeID, facts.deterministic, false},
			[]driver.Value{"public.users", true, "r", false, int64(25), true, false})
	case strings.Contains(q, "WITH RECURSIVE"):
		if len(d.compat) > 1 {
			d.compat = d.compat[1:]
		}
		if facts.child != nil {
			return rows(facts.child)
		}
		return rows()
	case strings.Contains(q, "att.attnotnull"): // the columns with their facts
		return rows([]driver.Value{"public", d.table, "org_id", d.tenantType, "NO", true, "base", "default", true}, []driver.Value{"public", "users", "org_id", "text", "NO", true, "base", "default", true})
	case d.mysql && strings.Contains(q, "table_type FROM information_schema.tables"):
		return rows([]driver.Value{"app", d.table, "BASE TABLE"}, []driver.Value{"app", "users", "BASE TABLE"})
	case d.mysql && strings.Contains(q, "column_name = ?"):
		return rows([]driver.Value{"app", d.table, "ORG_ID", "varchar(64)", "utf8mb4"}, []driver.Value{"app", "users", "org_id", "varchar(64)", "utf8mb4"})
	case d.mysql && strings.Contains(q, "information_schema.tables"):
		return rows([]driver.Value{"app", d.table}, []driver.Value{"app", "users"})
	case d.mysql && strings.Contains(q, "information_schema.columns"):
		return rows([]driver.Value{"app", d.table, "ORG_ID", "varchar(64)", "utf8mb4", "NO"}, []driver.Value{"app", "users", "org_id", "varchar(64)", "utf8mb4", "NO"})
	case q == "SELECT VERSION()":
		return &namedRows{exportRows{data: [][]driver.Value{{d.version}}}, []string{"v"}}, nil
	case strings.HasPrefix(q, "SELECT @@session.sql_mode"):
		return &namedRows{exportRows{data: [][]driver.Value{{"", "utf8mb4", "utf8mb4", "0"}}}, []string{"a", "b", "c", "d"}}, nil
	case strings.Contains(q, "information_schema.tables"):
		return rows([]driver.Value{"public", d.table}, []driver.Value{"public", "users"})
	case strings.Contains(q, "information_schema.columns"):
		return rows([]driver.Value{"public", d.table, "org_id", d.tenantType, "NO"}, []driver.Value{"public", "users", "org_id", "text", "NO"})
	case strings.Contains(q, "contype") || strings.Contains(q, "information_schema."):
		return rows()
	}
	if d.err != nil {
		return nil, d.err
	}
	return &namedRows{exportRows{data: d.rows}, d.columns}, nil
}

// ran reports whether a statement of the reply reached the driver.
func (d *ticketDB) ran() bool {
	return slices.ContainsFunc(d.statements, func(q string) bool { return strings.Contains(q, "u.org_id") })
}

func newTicketDB(t *testing.T) *ticketDB {
	t.Helper()
	d := &ticketDB{tenantType: "text", table: "teams", version: "8.0.40", columns: []string{"team", "n"}, rows: [][]driver.Value{{"blue", int64(3)}, {"red", int64(4)}}}
	t.Setenv("LOCAL_DB", localDSN)
	old := openTicketDB
	t.Cleanup(func() { openTicketDB = old })
	openTicketDB = func(driver.Connector) *sql.DB { return sql.OpenDB(d) }
	return d
}

const (
	probeScope = `"tenantScope":{"mode":"column_ast","verified":true,"scopedTables":2,"sharedReferenceTables":0,"rlsArmed":false,"checker":"sql_parser_pg+row_probe"}`
	probeBound = `"rowBound":{"cap":1000,"sqlLimit":1001,"source":"injected","probe":true,"probeRequested":true}`
)

var dbArgs = []string{"ticket", "--db-env", "LOCAL_DB", "--tenant-col", "org_id", "--tenant", tenantA, "--out", "report.csv", ticketQuestion}

func (a *fakeAPI) probed() {
	a.set(postQuery, apiReply{body: completedReply(ticketQL, probeScope, probeBound)})
}

func with(args []string, more ...string) []string { return append(slices.Clone(args), more...) }

func TestTicketDatabaseRun(t *testing.T) {
	a, d := newAPI(t), newTicketDB(t)
	a.probed()
	out, diag := runTicket(t, 0, "", with(dbArgs, "--yes")...)
	a.want(getSources, postSchema, putPolicy, postMint, postQuery)
	equalJSON(t, a.body(postQuery), `{"prompt":"`+ticketQuestion+`","dialect":"postgres","mode":"sql-only","execution":{"rowProbe":true}}`)
	if out != "" || fileText(t, "report.sql") != ticketQL+"\n" || fileText(t, "report.csv") != "n,team\n3,blue\n4,red\n" {
		t.Fatal(out, fileText(t, "report.csv"))
	}
	contains(t, diag, "Connecting to vpc.internal with sslmode=verify-full.\n", "Wrote report.sql and report.csv\n", "This is kai's own check, not the API's.\n", "a table altered between this check and the run")
	lacks(t, diag+out, "blue", "It holds only if", "Row-level security")
	if lastLine(diag) != "2 rows. The result is complete." {
		t.Fatal(diag)
	}
	for _, body := range a.calls {
		lacks(t, body.body, "privatePassword", "vpc.internal")
	}
	saved := fileText(t, config.TicketFilename) + fileText(t, trustFile())
	lacks(t, saved, "privatePassword", "vpc.internal", "LOCAL_DB", tenantA)
	// Only fixed statements and the verified SQL reach the database.
	verified := 0
	for _, q := range d.statements {
		switch {
		case q == ticketQL:
			verified++
		case strings.Contains(q, tenantA), strings.Contains(q, ticketQuestion):
			t.Fatalf("statement with an input: %s", q)
		}
	}
	if verified != 1 || !slices.Contains(d.readOnly, true) || slices.Contains(d.readOnly, false) {
		t.Fatalf("%d runs, read-only %v", verified, d.readOnly)
	}
	contains(t, strings.Join(d.statements, "\n"), "30000")

	// The same catalog again is a fast run, which a mint-only key can do.
	t.Setenv("KAIZEN_API_KEY", "kz_mint_"+strings.Repeat("ab", 32))
	for _, more := range [][]string{nil, {"--source-id", strings.ToUpper(sourceID)}} {
		a.reset()
		runTicket(t, 0, "", with(dbArgs, append(more, "--force")...)...)
		a.want(postMint, postQuery)
	}
	a.reset()
	out, _ = runTicket(t, 0, "", "ticket", "--db-env", "LOCAL_DB", "--tenant", tenantA, ticketQuestion, "--json", "--sql-timeout", "1500ms")
	var got map[string]any
	if json.Unmarshal([]byte(out), &got) != nil {
		t.Fatal(out)
	}
	for name, want := range map[string]any{"status": "completed", "sql": ticketQL, "rowCount": 2.0, "truncation": "none", "truncated": false, "csvWritten": true, "sourceId": sourceID, "policyRevision": 1.0} {
		if got[name] != want {
			t.Fatalf("%s = %v in %s", name, got[name], out)
		}
	}
	if got["databaseChecks"] == nil || got["assumptions"] != nil || got["rows"] != nil || got["files"].(map[string]any)["csv"] != "active-seats-by-team-monthly-2026-org_4f1c9e.csv" {
		t.Fatal(out)
	}
	contains(t, strings.Join(d.statements, "\n"), "1500")

	// A changed catalog is a setup run again.
	t.Setenv("KAIZEN_API_KEY", ownerKey)
	a.existing(livePolicy(1))
	d.table = "team"
	a.reset()
	d.statements = nil
	runTicket(t, 2, "", with(dbArgs, "--force", "--yes")...) // the saved list names public.teams
	runTicket(t, 0, "", with(dbArgs, "--force", "--yes", "--tables", "users,team")...)
	a.want(getSources, getPolicy, postSchema, putPolicy, postMint, postQuery)
}

func TestTicketDatabaseRunMySQL(t *testing.T) {
	a, d := newAPI(t), newTicketDB(t)
	d.mysql = true
	t.Setenv("LOCAL_DB", "user:privatePassword@tcp(vpc.internal:3306)/app")
	scope := strings.Replace(probeScope, "sql_parser_pg", "sql_parser_mysql", 1)
	sql := "SELECT `u`.`org_id` FROM `app`.`users` AS `u` LIMIT 1001"
	a.set(postQuery, apiReply{body: completedReply(sql, scope, probeBound)})
	_, diag := runTicket(t, 0, "", with(dbArgs, "--yes", "--dialect", "mariadb")...)
	contains(t, diag, "Connecting to vpc.internal with verified TLS.\n", "(M1 to M5)")
	equalJSON(t, a.body(putPolicy), `{"mode":"column_scope","tenantColumn":"org_id","tenantValueType":"text","allowedTables":["app.teams","app.users"],"expectedRevision":0}`)
	contains(t, a.body(postSchema), `"dialect":"mysql"`)
	if !slices.Contains(d.statements, sql) || fileText(t, "report.csv") != "n,team\n3,blue\n4,red\n" {
		t.Fatal(d.statements)
	}
	// A bare table name is in the database of the DSN, also in a check of the
	// saved setup, and the DSN on stdin is read once.
	a.set(getSources, apiReply{body: sourcesReply(sourceReply(sourceID, true, false, "mysql"))})
	policy := livePolicy(1)
	policy.allowed = []string{"app.teams", "app.users"}
	a.set(getPolicy, apiReply{body: policy.String()})
	verify := []string{"ticket", "--verify-setup", "--yes"}
	fromEnv, fromStdin := with(verify, "--db-env", "LOCAL_DB"), with(verify, "--db-stdin")
	for _, tables := range []string{"users,teams", "app.users,teams", "app.teams,app.users"} {
		runTicket(t, 0, "", with(fromEnv, "--tables", tables)...)
		runTicket(t, 0, os.Getenv("LOCAL_DB")+"\n", with(fromStdin, "--tables", tables)...)
	}
	a.reset()
	for _, args := range [][]string{{"--tables", "users"}, {"--tables", "other.users,teams"}, {"--tables", "users,teams", "--shared-tables", "teams"}} {
		_, diag = runTicket(t, 2, "", with(fromEnv, args...)...)
		contains(t, diag, "differs from the saved value, which is: ")
	}
	t.Setenv("LOCAL_DB", "user:privatePassword@tcp(vpc.internal:3306)/other")
	_, diag = runTicket(t, 2, "", with(fromEnv, "--tables", "users,teams")...)
	contains(t, diag, "--tables differs from the saved value, which is: app.teams, app.users.")
	t.Setenv("LOCAL_DB", "user:privatePassword@tcp(vpc.internal:3306)/")
	runTicket(t, 2, "", with(fromEnv, "--tables", "users,teams")...)
	a.want()
	runTicket(t, 0, "", with(fromEnv, "--tables", "app.users,app.teams")...)
	t.Setenv("LOCAL_DB", "user:privatePassword@tcp(vpc.internal:3306)/app")

	// A reply for the other engine never runs.
	a.probed()
	d.statements = nil
	runTicket(t, 1, "", with(dbArgs, "--force")...)
	if slices.Contains(d.statements, ticketQL) {
		t.Fatal("ran")
	}
	// The runner's own refusals, before the SQL runs.
	for _, bad := range []string{sql + " -- x", strings.Replace(sql, "LIMIT", `= '\' LIMIT`, 1)} {
		d.statements = nil
		a.set(postQuery, apiReply{body: completedReply(bad, scope, probeBound)})
		_, diag = runTicket(t, 1, "", with(dbArgs, "--force")...)
		contains(t, diag, "The SDK runner refused the API's reply before running it. kai removed report.sql. Report this to Kaizen.")
		if slices.Contains(d.statements, bad) {
			t.Fatal("ran")
		}
		absent(t, "report.sql", "report.csv")
	}
	a.set(postQuery, apiReply{body: completedReply(sql, scope, probeBound)})
	d.version = "5.7.40"
	_, diag = runTicket(t, 1, "", with(dbArgs, "--force")...)
	contains(t, diag, "The runner also refuses a server older than MySQL 8.0")
}

func TestTicketDatabaseRefusals(t *testing.T) {
	good := compatFacts{kind: "r", typeID: 25, deterministic: true}
	for name, tc := range map[string]struct {
		facts compatFacts
		want  string
	}{
		"C1": {compatFacts{kind: "v", typeID: 25, deterministic: true}, "(check C1): public.teams is not a table"},
		"C2": {compatFacts{kind: "r", typeID: 99999, deterministic: true}, "(check C2)"},
		"C3": {compatFacts{kind: "r", typeID: 25}, "(check C3)"},
		"C4": {compatFacts{kind: "r", typeID: 25, deterministic: true, child: []driver.Value{"public.teams", true, "public.leaf", "f", true, false}}, "(check C4)"},
		"C5": {compatFacts{kind: "p", typeID: 25, deterministic: true, child: []driver.Value{"public.teams", true, "public.p1", "r", true, false}}, "(check C5): public.teams has partitions."},
	} {
		for _, second := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s second=%t", name, second), func(t *testing.T) {
				a, d := newAPI(t), newTicketDB(t)
				a.probed()
				d.compat = []compatFacts{tc.facts}
				if second {
					d.compat = []compatFacts{good, tc.facts}
				}
				old := executeVerified
				t.Cleanup(func() { executeVerified = old })
				executeVerified = func(context.Context, *kaizen.AkumaClient, *sql.Conn, *kaizen.AkumaInteractiveQueryResponse, kaizen.VerifiedRunOptions) (*kaizen.VerifiedResult, error) {
					t.Error("the runner was called")
					return nil, errors.New("called")
				}
				_, diag := runTicket(t, 2, "", with(dbArgs, "--yes")...)
				contains(t, diag, "kai will not run verified SQL on this database "+tc.want)
				if second {
					a.want(getSources, postSchema, putPolicy, postMint, postQuery)
				} else {
					a.want()
				}
				if d.ran() {
					t.Fatal("ran")
				}
				absent(t, "report.sql", "report.csv")
			})
		}
	}
	t.Run("dry run checks too", func(t *testing.T) {
		a, d := newAPI(t), newTicketDB(t)
		_, diag := runTicket(t, 0, "", with(dbArgs, "--dry-run")...)
		if !strings.HasPrefix(diag, "Dry run: kai reads the catalog of your database and sends no request to the Kaizen API.\n") {
			t.Fatal(diag)
		}
		d.compat = []compatFacts{{kind: "r", typeID: 25}}
		runTicket(t, 2, "", with(dbArgs, "--dry-run")...)
		a.want()
	})
	t.Run("password as a table name", func(t *testing.T) {
		a, d := newAPI(t), newTicketDB(t)
		d.table = "privatePassword"
		interactive(t, true)
		_, diag := runTicket(t, 5, "y\n", dbArgs...)
		a.want(getSources)
		contains(t, diag, "kai's secret filter changed 2 places in this preview")
		out, _ := run(t, 0, "", with(dbArgs, "--dry-run")...)
		if strings.Count(out, `"public.privatePassword"`) != 2 {
			t.Fatal(out)
		}
	})
}

func TestTicketRunnerErrors(t *testing.T) {
	twoColumns := [][]driver.Value{{"x", "y"}}
	manyRows := make([][]driver.Value, 1002)
	for i := range manyRows {
		manyRows[i] = []driver.Value{"x", int64(i)}
	}
	for name, tc := range map[string]struct {
		sql   string
		set   func(*ticketDB)
		exit  int
		ran   bool
		text  string
		code  string // what the pinned SDK returns
		kept  bool
		inner error
	}{
		"two statements": {sql: ticketQL + "; SELECT 1", exit: 1, text: "The SDK runner refused the API's reply before running it. kai removed report.sql. Report this to Kaizen.", code: "INVALID_REQUEST"},
		"duplicate columns": {set: func(d *ticketDB) { d.columns, d.rows = []string{"n", "n"}, twoColumns }, exit: 8, ran: true, kept: true, code: "INVALID_RESPONSE",
			text: "The verified SQL is in report.sql. It ran, and the SDK runner rejected the result: either two result columns have the same name, or the database returned more rows than the SQL's limit allows. kai wrote no CSV. If the question can give two columns the same name, ask again with distinct names."},
		"excess rows": {set: func(d *ticketDB) { d.rows = manyRows }, exit: 8, ran: true, kept: true, code: "INVALID_RESPONSE", text: "It ran, and the SDK runner rejected the result"},
		"new code": {inner: &kaizen.KaizenError{Code: "A_NEW_CODE", Message: "marker"}, exit: 8, kept: true,
			text: "The verified SQL is in report.sql. The SDK runner stopped with A_NEW_CODE. kai cannot tell whether the SQL ran."},
		"timeout": {set: func(d *ticketDB) { d.err = &pq.Error{Code: "57014", Message: "marker"} }, exit: 8, ran: true, kept: true,
			text: "The verified SQL is in report.sql. Running it failed: SQLSTATE 57014, a timeout or a cancel request."},
		"permission": {set: func(d *ticketDB) { d.err = &pq.Error{Code: "42501", Message: "marker"} }, exit: 8, ran: true, kept: true, text: "Running it failed: SQLSTATE 42501."},
		"plain":      {set: func(d *ticketDB) { d.err = errors.New("marker") }, exit: 8, ran: true, kept: true, text: "Running it failed: an error without a code."},
	} {
		t.Run(name, func(t *testing.T) {
			a, d := newAPI(t), newTicketDB(t)
			reply := completedReply(ticketQL, probeScope, probeBound)
			if tc.sql != "" {
				reply = completedReply(tc.sql, probeScope, probeBound)
			}
			a.set(postQuery, apiReply{body: reply})
			if tc.set != nil {
				tc.set(d)
			}
			old := executeVerified
			t.Cleanup(func() { executeVerified = old })
			code := ""
			executeVerified = func(ctx context.Context, client *kaizen.AkumaClient, conn *sql.Conn, reply *kaizen.AkumaInteractiveQueryResponse, opts kaizen.VerifiedRunOptions) (*kaizen.VerifiedResult, error) {
				if tc.inner != nil {
					return nil, tc.inner
				}
				result, err := old(ctx, client, conn, reply, opts)
				var api *kaizen.KaizenError
				if errors.As(err, &api) {
					code = api.Code
				}
				return result, err
			}
			writeTicketFile(t, "report.sql", "old")
			writeTicketFile(t, "report.csv", "old")
			_, diag := runTicket(t, tc.exit, "", with(dbArgs, "--yes", "--force")...)
			contains(t, diag, tc.text, "Removed report.csv from an earlier run.\n")
			lacks(t, diag, "marker")
			if d.ran() != tc.ran || code != tc.code {
				t.Fatalf("ran %t, code %q", d.ran(), code)
			}
			absent(t, "report.csv")
			if tc.kept {
				if fileText(t, "report.sql") != ticketQL+"\n" {
					t.Fatal("other SQL")
				}
			} else {
				absent(t, "report.sql")
			}
			if left, _ := filepath.Glob(".kai-ticket-*"); left != nil {
				t.Fatal(left)
			}

			// The isolation question is sent, and the exit code stays.
			a.reset()
			a.set(postMint, apiReply{body: mintReply(sourceID, 1, "column_scope")})
			a.set(postQuery, apiReply{body: reply}, apiReply{body: completedReply("SELECT 1 FROM kai_isolation_fixture_7f3a", strings.Replace(pgScope, ":2", ":1", 1), pgBound)})
			d.statements = nil
			out, _ := runTicket(t, tc.exit, "", with(dbArgs, "--force", "--test-isolation", "--json")...)
			a.want(postMint, postQuery, postQuery)
			contains(t, out, `"class":"scoped"`)
			lacks(t, out+strings.Join(d.statements, "\n"), "kai_isolation_fixture_7f3a", "marker")
		})
	}
}

func TestTicketDatabaseReplyChecks(t *testing.T) {
	for name, reply := range map[string]string{
		"V2": completedReply(" ", probeScope, probeBound),
		"V3": completedReply(ticketQL, strings.Replace(probeScope, `"scopedTables":2`, `"scopedTables":0`, 1), probeBound),
		"V4": completedReply(ticketQL, pgScope, pgBound), // no word about the probe that was requested
		"V5": completedReply(ticketQL, strings.Replace(probeScope, "sql_parser_pg", "sql_parser_mysql", 1), probeBound),
	} {
		a, d := newAPI(t), newTicketDB(t)
		a.set(postQuery, apiReply{body: reply})
		_, diag := runTicket(t, 1, "", with(dbArgs, "--yes")...)
		if !strings.Contains(diag, "did not pass kai's checks ("+name) || d.ran() {
			t.Fatalf("%s: ran %t, %s", name, d.ran(), diag)
		}
		absent(t, "report.sql", "report.csv")
	}
}

func TestTicketTruncation(t *testing.T) {
	bound := func(limit, sqlLimit int, source string, probe, requested bool) string {
		return fmt.Sprintf(`"rowBound":{"cap":%d,"sqlLimit":%d,"source":%q,"probe":%t,"probeRequested":%t}`, limit, sqlLimit, source, probe, requested)
	}
	for _, limit := range []int{5, 1000} {
		below := map[int]int{5: 3, 1000: 10}[limit]
		for _, tc := range []struct {
			name       string
			bound      string
			rows       int
			args       []string
			truncation string
			exit, csv  int // rows in the CSV, or -1
			last       string
		}{
			{"fewer", bound(limit, limit+1, "injected", true, true), limit - 1, nil, "none", 0, limit - 1, fmt.Sprintf("%d rows. The result is complete.", limit-1)},
			{"probed, exactly the cap", bound(limit, limit+1, "injected", true, true), limit, nil, "none", 0, limit, fmt.Sprintf("%d rows. The result is complete.", limit)},
			{"probed, more", bound(limit, limit+1, "injected", true, true), limit + 1, nil, "exact", 9, -1,
				fmt.Sprintf("kai: The result has more than %d rows, so kai wrote no CSV. The verified SQL is in report.sql. Narrow the question, for example to one month, or pass --allow-truncated to write the first %d rows.", limit, limit)},
			{"probed, more, allowed", bound(limit, limit+1, "injected", true, true), limit + 1, []string{"--allow-truncated"}, "exact", 0, limit,
				fmt.Sprintf("WARNING: this CSV has the first %d rows only. More rows exist and are not in the file.", limit)},
			{"own limit below the cap", bound(limit, below, "query", false, true), below, nil, "limit_reached", 0, below,
				fmt.Sprintf("Note: %d rows. The query itself has LIMIT %d, and it was reached. Read the SQL to see whether that limit is what you asked for.", below, below)},
			{"own limit, no probe", bound(limit, below, "query", false, false), below, []string{"--no-row-probe"}, "limit_reached", 0, below, fmt.Sprintf("Note: %d rows. The query itself has LIMIT %d, and it was reached. Read the SQL to see whether that limit is what you asked for.", below, below)},
			{"own limit at the cap", bound(limit, limit, "query", false, true), limit, nil, "possible", 9, -1,
				fmt.Sprintf("kai: The result reached the limit of %d rows and may be incomplete, so kai wrote no CSV. The verified SQL is in report.sql. Narrow the question, or pass --allow-truncated.", limit)},
			{"no probe", bound(limit, limit, "injected", false, false), limit, []string{"--no-row-probe"}, "possible", 9, -1,
				fmt.Sprintf("kai: The result reached the limit of %d rows and may be incomplete, so kai wrote no CSV. The verified SQL is in report.sql. Narrow the question, or pass --allow-truncated.", limit)},
			{"no probe, allowed", bound(limit, limit, "injected", false, false), limit, []string{"--no-row-probe", "--allow-truncated"}, "possible", 0, limit,
				fmt.Sprintf("WARNING: this CSV has %d rows, the limit. More rows may exist. kai cannot tell.", limit)},
			{"no probe, fewer", bound(limit, limit, "injected", false, false), 0, []string{"--no-row-probe"}, "none", 0, 0, "0 rows. The result is complete."},
		} {
			t.Run(fmt.Sprintf("%s at %d", tc.name, limit), func(t *testing.T) {
				a, d := newAPI(t), newTicketDB(t)
				d.rows = nil
				for i := range tc.rows {
					d.rows = append(d.rows, []driver.Value{"t", int64(i)})
				}
				data := d.rows
				scope := pgScope
				if strings.Contains(tc.bound, `"probe":true`) {
					scope = probeScope
				}
				a.set(postQuery, apiReply{body: completedReply(ticketQL, scope, tc.bound)})
				_, diag := runTicket(t, tc.exit, "", with(dbArgs, append(tc.args, "--yes")...)...)
				if lastLine(diag) != tc.last {
					t.Fatalf("%q", lastLine(diag))
				}
				if tc.truncation == "none" {
					lacks(t, diag, "incomplete", "truncated")
				}
				if strings.Contains(a.body(postQuery), "rowProbe") == slices.Contains(tc.args, "--no-row-probe") {
					t.Fatal(a.body(postQuery))
				}
				if fileText(t, "report.sql") != ticketQL+"\n" {
					t.Fatal("no SQL")
				}
				if tc.csv < 0 {
					absent(t, "report.csv")
				} else if n := strings.Count(fileText(t, "report.csv"), "\n"); n != tc.csv+min(tc.csv, 1) {
					t.Fatalf("%d lines", n)
				}
				if left, _ := filepath.Glob(".kai-ticket-*"); left != nil {
					t.Fatal(left)
				}
				d.rows = data
				out, _ := runTicket(t, tc.exit, "", with(dbArgs, append(tc.args, "--json", "--force")...)...)
				var got struct {
					Truncation            string
					Truncated, CSVWritten bool
				}
				if json.Unmarshal([]byte(out), &got) != nil || got.Truncation != tc.truncation || got.CSVWritten != (tc.csv >= 0) || got.Truncated != (tc.truncation == "exact" || tc.truncation == "possible") {
					t.Fatal(out)
				}
			})
		}
	}
}

// The pinned SDK reports the state "unknown" when it ran SQL whose reply has no
// row bound. No reply can reach it today, because V4 refuses one first. If that
// ever changes, kai must keep the SQL and write no CSV that looks complete.
func TestTicketUnknownTruncation(t *testing.T) {
	const last = "kai: The verified SQL is in report.sql. It ran, and kai cannot tell whether the result is complete. kai wrote no CSV."
	for _, more := range [][]string{nil, {"--allow-truncated"}} {
		a, d := newAPI(t), newTicketDB(t)
		a.probed()
		old := executeVerified
		t.Cleanup(func() { executeVerified = old })
		runs := 0
		executeVerified = func(ctx context.Context, client *kaizen.AkumaClient, conn *sql.Conn, reply *kaizen.AkumaInteractiveQueryResponse, opts kaizen.VerifiedRunOptions) (*kaizen.VerifiedResult, error) {
			without, scope := *reply, *reply.TenantScope
			scope.Checker = strings.TrimSuffix(scope.Checker, "+row_probe")
			without.TenantScope, without.RowBound = &scope, nil
			result, err := old(ctx, client, conn, &without, opts)
			if err != nil || result.Truncation != kaizen.AkumaTruncationUnknown || len(result.Rows) != 2 {
				t.Errorf("the SDK returned %+v, %v", result, err)
			}
			runs++
			return result, err
		}
		_, diag := runTicket(t, 8, "", with(dbArgs, append(slices.Clone(more), "--yes")...)...)
		if lastLine(diag) != last {
			t.Fatalf("%q", lastLine(diag))
		}
		lacks(t, diag, "The result is complete", "Wrote report.sql and report.csv")
		absent(t, "report.csv")
		if fileText(t, "report.sql") != ticketQL+"\n" {
			t.Fatal("no SQL")
		}
		out, _ := runTicket(t, 8, "", with(dbArgs, append(slices.Clone(more), "--json", "--force")...)...)
		var got struct {
			Truncation string
			CSVWritten bool
		}
		if json.Unmarshal([]byte(out), &got) != nil || got.Truncation != "unknown" || got.CSVWritten {
			t.Fatal(out)
		}
		absent(t, "report.csv")
		if runs != 2 || !d.ran() {
			t.Fatalf("%d runs", runs)
		}
	}
}

func TestTicketDatabaseFiles(t *testing.T) {
	// The names are the given one and its counterpart, letter for letter. Asking
	// the directory shows the case also on a disk that ignores it.
	t.Run("spelling", func(t *testing.T) {
		names := func() []string {
			entries, err := os.ReadDir(".")
			if err != nil {
				t.Fatal(err)
			}
			var out []string
			for _, entry := range entries {
				if ext := strings.ToLower(filepath.Ext(entry.Name())); ext == ".sql" || ext == ".csv" {
					out = append(out, entry.Name())
				}
			}
			return out
		}
		for given, want := range map[string][2]string{
			"report.csv": {"report.sql", "report.csv"}, "report.sql": {"report.sql", "report.csv"},
			"Report.CSV": {"Report.SQL", "Report.CSV"}, "Report.SQL": {"Report.SQL", "Report.CSV"},
			"r.Csv": {"r.Sql", "r.Csv"}, "r.sQl": {"r.sQl", "r.cSv"}, "a.SQL.CSV": {"a.SQL.SQL", "a.SQL.CSV"}, "\u00dcber Q1.CSV": {"\u00dcber Q1.SQL", "\u00dcber Q1.CSV"},
		} {
			a, _ := newAPI(t), newTicketDB(t)
			a.probed()
			out, diag := runTicket(t, 0, "", with(dbArgs, "--yes", "--json", "--out", given)...)
			contains(t, diag, "Wrote "+want[0]+" and "+want[1]+"\n")
			got, expected := names(), []string{want[0], want[1]}
			slices.Sort(expected)
			if !slices.Equal(got, expected) {
				t.Errorf("--out %s: files %q, want %q", given, got, expected)
			}
			var result struct{ Files map[string]string }
			if json.Unmarshal([]byte(out), &result) != nil || result.Files["sql"] != want[0] || result.Files["csv"] != want[1] {
				t.Errorf("--out %s: %s", given, out)
			}
			_, diag = runTicket(t, 2, "", with(dbArgs, "--out", given)...)
			contains(t, diag, want[0]+" exists")
		}
		// Mode 1 writes the SQL file only, and removes a CSV of the same pair.
		a := newAPI(t)
		a.saved()
		for _, name := range names() {
			_ = os.Remove(name)
		}
		for _, given := range []string{"Report.SQL", "Report.Sql"} {
			writeTicketFile(t, "Report"+sameCase(".csv", filepath.Ext(given)), "old")
			_, diag := runTicket(t, 0, "", "ticket", "--tenant", tenantA, "--force", "--out", given, ticketQuestion)
			contains(t, diag, "Wrote "+given+"\n")
			if got := names(); !slices.Equal(got, []string{given}) {
				t.Errorf("--out %s: files %q", given, got)
			}
			_ = os.Remove(given)
		}
	})

	t.Run("notes", func(t *testing.T) {
		a, d := newAPI(t), newTicketDB(t)
		a.probed()
		d.columns, d.rows = []string{"=x"}, [][]driver.Value{{"+cmd"}, {nil}, {[]byte("a\xff")}, {""}, {"-5.20"}}
		_, diag := runTicket(t, 0, "", with(dbArgs, "--yes")...)
		if got, want := fileText(t, "report.csv"), "\"'=x\"\n\"'+cmd\"\n\"\"\n\\x61ff\n\"\"\n-5.20\n"; got != want {
			t.Fatalf("%q", got)
		}
		contains(t, diag, "2 cells start like a spreadsheet formula", `1 cells were binary or not valid UTF-8 and are written as \x hex.`, `1 NULL values are written as "" because this result has one column.`)
		d.rows = [][]driver.Value{{"+cmd"}}
		_, diag = runTicket(t, 0, "", with(dbArgs, "--csv-raw", "--force")...)
		contains(t, diag, "Warning: cells that start with =, +, - or @ can run as formulas in a spreadsheet.\n")
		if fileText(t, "report.csv") != "=x\n+cmd\n" {
			t.Fatal(fileText(t, "report.csv"))
		}
		d.rows = nil
		_, diag = runTicket(t, 0, "", with(dbArgs, "--force")...)
		contains(t, diag, "0 rows. The CSV is empty and has no header, because the column names come from the rows.\n")
	})
	t.Run("existing", func(t *testing.T) {
		a, _ := newAPI(t), newTicketDB(t)
		for _, name := range []string{"report.sql", "report.csv"} {
			writeTicketFile(t, name, "old")
			_, diag := runTicket(t, 2, "", with(dbArgs, "--yes")...)
			contains(t, diag, name+" exists")
			_ = os.Remove(name)
			if err := os.Symlink("elsewhere", name); err != nil {
				t.Fatal(err)
			}
			_, diag = runTicket(t, 2, "", with(dbArgs, "--yes", "--force")...)
			contains(t, diag, name+" is not a regular file")
			_ = os.Remove(name)
		}
		a.want()
	})
	t.Run("two runs", func(t *testing.T) {
		a, d := newAPI(t), newTicketDB(t)
		a.probed()
		runTicket(t, 0, "", with(dbArgs, "--yes", "--out", "first.csv")...)
		d.rows = nil
		second := 0
		old := beforePublish
		t.Cleanup(func() { beforePublish = old })
		beforePublish = func(name string) {
			if name != "report.sql" || second > 0 {
				return
			}
			second++
			d.rows = [][]driver.Value{{"second", int64(1)}}
			runTicket(t, 0, "", dbArgs...)
			d.rows = [][]driver.Value{{"first", int64(1)}}
		}
		_, diag := runTicket(t, 1, "", dbArgs...)
		contains(t, diag, "report.sql was created by another run. kai replaced nothing.")
		if second != 1 || !strings.Contains(fileText(t, "report.csv"), "second") {
			t.Fatal(fileText(t, "report.csv"))
		}
	})
	t.Run("a foreign csv", func(t *testing.T) {
		a, _ := newAPI(t), newTicketDB(t)
		a.probed()
		old := beforePublish
		t.Cleanup(func() { beforePublish = old })
		beforePublish = func(name string) {
			if name == "report.csv" {
				writeTicketFile(t, name, "foreign")
			}
		}
		_, diag := runTicket(t, 1, "", with(dbArgs, "--yes")...)
		contains(t, diag, "report.csv was created during this run and is not from it.", "The verified SQL is in report.sql")
		if fileText(t, "report.csv") != "foreign" || fileText(t, "report.sql") != ticketQL+"\n" {
			t.Fatal("replaced")
		}
	})
	t.Run("interrupt while the SQL runs", func(t *testing.T) {
		a, _ := newAPI(t), newTicketDB(t)
		a.probed()
		ctx, cancel := context.WithCancel(t.Context())
		old := executeVerified
		t.Cleanup(func() { executeVerified = old })
		executeVerified = func(context.Context, *kaizen.AkumaClient, *sql.Conn, *kaizen.AkumaInteractiveQueryResponse, kaizen.VerifiedRunOptions) (*kaizen.VerifiedResult, error) {
			cancel()
			return nil, ctx.Err()
		}
		var diag strings.Builder
		if code := Run(ctx, with(dbArgs, "--yes"), strings.NewReader(""), io.Discard, &diag, "test"); code != 130 {
			t.Fatal(code)
		}
		contains(t, diag.String(), "The verified SQL is in report.sql. Running it failed: canceled.")
		absent(t, "report.csv")
	})
}
