//go:build unix && !solaris && !aix

// kaizen-gated-suite: postgres_integration mysql_integration
package cli

import (
	"context"
	"crypto/rand"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// executions counts what reaches the SDK's runner, and still runs it.
func executions(t *testing.T) *int {
	n := new(int)
	old := executeVerified
	t.Cleanup(func() { executeVerified = old })
	executeVerified = func(ctx context.Context, a *kaizen.AkumaClient, conn *sql.Conn, reply *kaizen.AkumaInteractiveQueryResponse, opts kaizen.VerifiedRunOptions) (*kaizen.VerifiedResult, error) {
		*n++
		return old(ctx, a, conn, reply, opts)
	}
	return n
}

// Every check comes before the run: of the source, of the token, of the reply and
// of the database.
func TestLocalRunChecksFirst(t *testing.T) {
	local := []string{"--db-env", "LOCAL_DB"}
	commands := map[string][]string{"ask": with(askArgs, local...), "preview": with(previewArgs, local...), "ticket": with(fastRun, local...)}
	fine := func(reply apiReply) []apiReply {
		return []apiReply{{body: completedReply(ticketQL, pgScope, pgBound)}, reply}
	}
	moved, other := apiReply{body: mintReply(sourceID, 2, "column_scope")}, apiReply{body: mintReply(otherSource, 1, "column_scope")}
	minted := apiReply{body: mintReply(sourceID, 1, "column_scope")}
	dialect400 := apiReply{status: 400, body: `{"error":"source dialect mismatch"}`}
	foreign := apiReply{body: completedReply(ticketQL, strings.Replace(pgScope, "sql_parser_pg", "sql_parser_mysql", 1), pgBound)}
	for name, tc := range map[string]struct {
		change  func(a *fakeAPI, d *ticketDB, second bool)
		code    int
		want    string
		checked bool // the database was reached
		ticket  string
	}{
		"missing table": {func(_ *fakeAPI, d *ticketDB, _ bool) { d.compat = []compatFacts{{}} }, 2, "(check C1): public.teams does not exist", true, "(check C1)"},
		"nondeterministic collation": {func(_ *fakeAPI, d *ticketDB, _ bool) {
			d.compat = []compatFacts{{kind: "r", typeID: 25}}
		}, 2, "(check C3)", true, "(check C3)"},
		"policy moved before the token": {func(a *fakeAPI, _ *ticketDB, second bool) {
			a.set(postMint, moved)
			if second {
				a.set(postMint, minted, moved)
			}
		}, 7, "the token is not for the policy that kai just read", false, "is not the one this setup was saved for"},
		"token for another source": {func(a *fakeAPI, _ *ticketDB, second bool) {
			a.set(postMint, other)
			if second {
				a.set(postMint, minted, other)
			}
		}, 7, "the token is not for the policy that kai just read", false, "is not the one this setup was saved for"},
		// The API refused the dialect of the request, so there is no reply to check.
		"another dialect, 400": {func(a *fakeAPI, _ *ticketDB, second bool) {
			a.set(postQuery, dialect400)
			if second {
				a.set(postQuery, fine(dialect400)...)
			}
		}, 1, "source dialect mismatch", false, "source dialect mismatch"},
		// The API answered under the checker of the other dialect.
		"another dialect, reply": {func(a *fakeAPI, _ *ticketDB, second bool) {
			a.set(postQuery, foreign)
			if second {
				a.set(postQuery, fine(foreign)...)
			}
		}, 1, "did not pass kai's checks (V5, the checker)", false, "did not pass kai's checks (V5, the checker)"},
	} {
		for command, args := range commands {
			for _, second := range []bool{false, true} {
				if second && command != "preview" {
					continue
				}
				t.Run(fmt.Sprintf("%s/%s second=%t", name, command, second), func(t *testing.T) {
					a, d := newAPI(t), newTicketDB(t)
					// The setup of the fake catalog, so that kai ticket makes a fast run.
					a.probed()
					runTicket(t, 0, "", with(dbArgs, "--yes", "--out", "first.csv", "--no-row-probe=false")...)
					a.set(postQuery, apiReply{body: completedReply(ticketQL, pgScope, pgBound)})
					a.existing(livePolicy(1))
					a.reset()
					d.statements = nil
					tc.change(a, d, second)
					n := executions(t)
					want := tc.want
					if command == "ticket" {
						args, want = with(args, "--no-row-probe"), tc.ticket
					}
					_, diag := runTicket(t, tc.code, "", args...)
					contains(t, diag, want)
					if name == "another dialect, 400" {
						lacks(t, diag, "did not pass")
					}
					if *n != 0 || d.ran() {
						t.Errorf("%d executions, ran %t", *n, d.ran())
					}
					if command != "ticket" && !tc.checked && len(d.statements) != 0 {
						t.Errorf("the database was read: %v", d.statements)
					}
				})
			}
		}
	}
	t.Run("without a database", func(t *testing.T) {
		a, _ := asked(t)
		openTicketDB = nil // a call panics
		runTicket(t, 0, "", askArgs...)
		a.set(postQuery, apiReply{body: completedReply(ticketQL, pgScope, pgBound)})
		runTicket(t, 0, "", previewArgs...)
		runTicket(t, 0, "", fastRun...)
	})

	t.Run("PostgreSQL", func(t *testing.T) {
		db, dsn := ticketPostgres(t)
		role, password := "kai_local_"+strings.ToLower(rand.Text()), rand.Text()
		ticketExec(t, db, "CREATE ROLE "+role+" LOGIN PASSWORD '"+password+"'")
		t.Cleanup(func() { ticketExec(t, db, "DROP OWNED BY "+role+"; DROP ROLE "+role) })
		limited := *dsn
		limited.User = url.UserPassword(role, password)
		l := &localRuns{db: db, dialect: "postgres", schema: "public", owner: dsn.String(), limited: limited.String(), role: role,
			noColumn: "C2", hasColumn: "C6", hidden: "C6"}
		l.test(t)
	})
	for name, variable := range map[string]string{"MySQL": "KZ_MYSQL_TEST_DSN", "MariaDB": "KZ_MARIADB_TEST_DSN"} {
		t.Run(name, func(t *testing.T) {
			if os.Getenv(variable) == "" {
				t.Skip("KZ_MYSQL_TEST_DSN or KZ_MARIADB_TEST_DSN is not set")
			}
			db, dsn := mysqlDatabase(t, os.Getenv(variable))
			cfg, err := mysql.ParseDSN(dsn)
			if err != nil {
				t.Fatal("cannot read the test DSN")
			}
			role, password := "kai_"+strings.ToLower(rand.Text())[:12], rand.Text()
			ticketExec(t, db, "CREATE USER "+role+" IDENTIFIED BY '"+password+"'")
			t.Cleanup(func() { ticketExec(t, db, "DROP USER "+role) })
			cfg.User, cfg.Passwd = role, password
			l := &localRuns{db: db, dialect: strings.ToLower(name), schema: cfg.DBName, owner: dsn, limited: cfg.FormatDSN(), role: role,
				noColumn: "M2", hasColumn: "M4", hidden: "M5"}
			l.test(t)
		})
	}
}

// localRuns has the live cases, which are the same for each server. The checks that
// refuse a table differ.
type localRuns struct {
	db                                    *sql.DB
	dialect, schema, owner, limited, role string
	noColumn                              string // a scoped table without the tenant column
	hasColumn                             string // a shared table with it
	hidden                                string // a shared table with it, for a role that may not read it
}

func (l *localRuns) mysql() bool { return l.dialect != "postgres" }

// ddl writes the tables as a dump does.
func (l *localRuns) ddl(tables ...string) string {
	s := strings.ReplaceAll(strings.Join(tables, ""), "int PRIMARY KEY", "int NOT NULL")
	if l.mysql() {
		return strings.ReplaceAll(s, "varchar(64)", "varchar(64) CHARACTER SET utf8mb4")
	}
	return strings.NewReplacer("id int", "id integer", "varchar(64)", "character varying(64)").Replace(s)
}

const (
	usersTable = "CREATE TABLE users (id int PRIMARY KEY, org_id varchar(64) NOT NULL, email varchar(64));\n"
	plansTable = "CREATE TABLE plans (id int PRIMARY KEY, name varchar(64));\n"
	plansOwned = "CREATE TABLE plans (id int PRIMARY KEY, name varchar(64), org_id varchar(64));\n"
	localRowsA = "INSERT INTO users VALUES (1, 'org_4f1c9e', 'a@example.test'), (2, 'org_b', 'b@example.test');\n"
	localRowsB = "INSERT INTO plans VALUES (1, 'mine', 'org_4f1c9e'), (2, 'canary_theirs', 'org_b');\n"
)

func (l *localRuns) names(tables ...string) []string {
	for i, table := range tables {
		tables[i] = l.schema + "." + table
	}
	return tables
}

// ticket is a setup run from a schema file, or from the database.
func (l *localRuns) ticket(ddl, tables, shared, column string) []string {
	args := []string{"ticket", "--dialect", l.dialect, "--tables", tables, "--tenant-col", column, "--tenant", tenantA, "--yes", "--force", ticketQuestion}
	if ddl == "" {
		args = append(args, "--db-env", "LOCAL_DB", "--no-row-probe")
	} else {
		args = append(args, "--schema", "schema.sql")
		if l.mysql() {
			args = append(args, "--database", l.schema)
		}
	}
	if shared != "" {
		args = append(args, "--shared-tables", shared)
	}
	return args
}

// saved makes the setup, and the source and the policy that fit it.
func (l *localRuns) saved(t *testing.T, a *fakeAPI, ddl, tables, shared, column string) {
	t.Helper()
	if ddl != "" {
		writeTicketFile(t, "schema.sql", ddl)
	}
	runTicket(t, 0, "", l.ticket(ddl, tables, shared, column)...)
	l.live(a, 1, column, tables, shared)
}

func (l *localRuns) live(a *fakeAPI, revision int64, column, tables, shared string) {
	policy := policyReply{column: column, valueType: "text", allowed: l.names(strings.Split(tables, ",")...), revision: revision}
	if shared != "" {
		policy.shared = l.names(strings.Split(shared, ",")...)
	}
	a.existing(policy)
	dialect := "postgres"
	if l.mysql() {
		dialect = "mysql"
	}
	a.set(getSources, apiReply{body: sourcesReply(sourceReply(sourceID, true, false, dialect))})
	a.reset()
}

// answers makes the API answer each question with the SQL. {db} is the schema.
func (l *localRuns) answers(a *fakeAPI, sql string, scoped, shared int) {
	scope := fmt.Sprintf(`"tenantScope":{"mode":"column_ast","verified":true,"scopedTables":%d,"sharedReferenceTables":%d,"rlsArmed":false,"checker":"sql_parser_pg"}`, scoped, shared)
	if l.mysql() {
		scope = strings.Replace(scope, "sql_parser_pg", "sql_parser_mysql", 1)
	}
	a.set(postQuery, apiReply{body: completedReply(strings.ReplaceAll(sql, "{db}", l.schema), scope, pgBound)})
}

const (
	joinedSQL = "SELECT p.name, p.org_id AS owner FROM {db}.users AS u JOIN {db}.plans AS p ON p.id <> 0 WHERE u.org_id = 'org_4f1c9e' LIMIT 1000"
	sharedSQL = "SELECT p.name FROM {db}.plans AS p LIMIT 1000" // does not name the column
)

// localCommands are those that run on the saved setup without a catalog read.
var localCommands = map[string][]string{"ask": with(askArgs, "--db-env", "LOCAL_DB"), "preview": with(previewArgs, "--db-env", "LOCAL_DB")}

// refused runs both commands and wants one of the checks, and no execution.
func (l *localRuns) refused(t *testing.T, checks ...string) {
	t.Helper()
	for command, args := range localCommands {
		n := executions(t)
		out, diag := runTicket(t, 2, "", args...)
		if *n != 0 || !slices.ContainsFunc(checks, func(check string) bool { return strings.Contains(diag, "(check "+check+")") }) {
			t.Errorf("%s: %d executions, want a refusal by %v: %s", command, *n, checks, diag)
		}
		lacks(t, out+diag, "canary")
	}
}

func (l *localRuns) runs(t *testing.T) {
	t.Helper()
	for command, args := range localCommands {
		n := executions(t)
		out, _ := runTicket(t, 0, "", args...)
		contains(t, out, "mine")
		if want := map[string]int{"ask": 1, "preview": 2}[command]; *n != want {
			t.Errorf("%s: %d executions, want %d", command, *n, want)
		}
	}
}

func (l *localRuns) test(t *testing.T) {
	// fresh is a new directory and a new database content.
	fresh := func(t *testing.T, tables string) *fakeAPI {
		a := newAPI(t)
		t.Setenv("LOCAL_DB", l.owner)
		ticketExec(t, l.db, "DROP TABLE IF EXISTS users; DROP TABLE IF EXISTS plans; DROP TABLE IF EXISTS teams; DROP TABLE IF EXISTS invoices")
		ticketExec(t, l.db, tables)
		l.answers(a, sharedSQL, 0, 1)
		return a
	}
	unmigrated := usersTable + plansOwned + localRowsA + localRowsB
	migrate := "ALTER TABLE plans DROP COLUMN org_id"
	dump := l.ddl(usersTable, plansTable)
	for statement, counts := range map[string][2]int{sharedSQL: {0, 1}, joinedSQL: {1, 1}} {
		t.Run(fmt.Sprintf("unmigrated, %d scoped tables", counts[0]), func(t *testing.T) {
			a := fresh(t, unmigrated)
			l.saved(t, a, dump, "users,plans", "plans", "org_id")
			l.answers(a, statement, counts[0], counts[1])
			l.refused(t, l.hasColumn)
			ticketExec(t, l.db, migrate)
			l.answers(a, sharedSQL, 0, 1)
			l.runs(t)
		})
	}
	t.Run("scoped table without the column", func(t *testing.T) {
		a := fresh(t, strings.ReplaceAll(usersTable, "org_id", "old_id")+plansTable)
		l.saved(t, a, dump, "users,plans", "plans", "org_id")
		l.refused(t, l.noColumn)
		// kai ticket reads the catalog and refuses it before its check.
		a.reset()
		_, diag := runTicket(t, 2, "", with(fastRun, "--db-env", "LOCAL_DB", "--no-row-probe")...)
		contains(t, diag, l.schema+".users has no column org_id.")
		lacks(t, diag, "(check ")
		a.want()
	})
	t.Run("grants", func(t *testing.T) {
		a := fresh(t, unmigrated)
		l.saved(t, a, dump, "users,plans", "plans", "org_id")
		ticketExec(t, l.db, "GRANT SELECT ON users TO "+l.role+"; GRANT SELECT (id, name) ON plans TO "+l.role)
		t.Setenv("LOCAL_DB", l.limited)
		l.refused(t, l.hidden)
		ticketExec(t, l.db, migrate)
		if l.mysql() { // the server answers alike for a hidden and for a missing column
			l.refused(t, l.hidden)
		} else {
			l.runs(t)
		}
		ticketExec(t, l.db, "ALTER TABLE plans ADD COLUMN org_id varchar(64); GRANT SELECT ON plans TO "+l.role)
		l.refused(t, l.hasColumn)
		ticketExec(t, l.db, migrate)
		l.runs(t)
		ticketExec(t, l.db, "REVOKE SELECT ON plans FROM "+l.role) // MySQL keeps it for a later table of this name
	})
	t.Run("kai ticket", func(t *testing.T) {
		a := fresh(t, unmigrated)
		l.saved(t, a, dump, "users,plans", "plans", "org_id")
		n := executions(t)
		_, diag := runTicket(t, 2, "", with(fastRun, "--db-env", "LOCAL_DB", "--no-row-probe")...)
		contains(t, diag, l.schema+".plans has the tenant column org_id, so it cannot be in --shared-tables")
		lacks(t, diag, "(check ")
		a.want()

		// The catalog fits when kai reads it and changes while the API answers.
		for check, change := range map[string]string{l.hasColumn: "ALTER TABLE plans ADD COLUMN org_id varchar(64)", l.noColumn: "ALTER TABLE users DROP COLUMN org_id"} {
			a := fresh(t, usersTable+plansTable+localRowsA)
			a.before = func(kind string) {
				if kind == postQuery {
					ticketExec(t, l.db, change)
				}
			}
			_, diag := runTicket(t, 2, "", l.ticket("", "users,plans", "plans", "org_id")...)
			a.want(getSources, postSchema, putPolicy, postMint, postQuery)
			contains(t, diag, "(check "+check+")")
		}
		if *n != 0 {
			t.Errorf("%d executions", *n)
		}
	})
	t.Run("live plan", func(t *testing.T) {
		a := fresh(t, unmigrated)
		ticketExec(t, l.db, "GRANT SELECT ON users TO "+l.role+"; GRANT SELECT (id, name) ON plans TO "+l.role)
		n := executions(t)
		initialize := []string{"init", "--db-env", "LOCAL_DB", "--dialect", l.dialect, "--approve-metadata"}
		policy := func(shared []string) {
			writeTicketFile(t, policyFilename, policyYAML("org_id", l.names("plans", "users"), shared))
		}
		policy(l.names("plans"))
		_, diag := runTicket(t, 2, "", initialize...)
		contains(t, diag, "policy_shared_has_tenant_column")
		lacks(t, diag, "(check ")
		_, diag = runTicket(t, 2, "", l.ticket("", "users,plans", "plans", "org_id")...)
		contains(t, diag, "so it cannot be in --shared-tables")
		lacks(t, diag, "(check ")
		t.Setenv("LOCAL_DB", l.limited) // the reader's list lacks the column
		for _, args := range [][]string{initialize, l.ticket("", "users,plans", "plans", "org_id")} {
			_, diag = runTicket(t, 2, "", args...)
			contains(t, diag, "(check "+l.hidden+")")
		}
		t.Setenv("LOCAL_DB", l.owner)
		ticketExec(t, l.db, migrate)
		policy(nil)
		_, diag = runTicket(t, 2, "", initialize...)
		contains(t, diag, "policy_table_unscoped")
		lacks(t, diag, "(check ")
		_, diag = runTicket(t, 2, "", l.ticket("", "users,plans", "", "org_id")...)
		contains(t, diag, l.schema+".plans has no column org_id.")
		lacks(t, diag, "(check ")
		a.want()
		absent(t, config.TicketFilename)
		if *n != 0 {
			t.Errorf("%d executions", *n)
		}
	})
	l.partial(t, fresh)
}

// partial has a database whose migration did not reach one table: the others have
// account_id, and invoices still has org_id over the rows of two tenants. No order
// of setups may end in a run that reads invoices without a filter.
func (l *localRuns) partial(t *testing.T, fresh func(*testing.T, string) *fakeAPI) {
	const (
		teams    = "CREATE TABLE teams (id int PRIMARY KEY, org_id varchar(64) NOT NULL);\n"
		invoices = "CREATE TABLE invoices (id int PRIMARY KEY, org_id varchar(64) NOT NULL, name varchar(64));\n"
		shared   = "CREATE TABLE invoices (id int PRIMARY KEY, name varchar(64));\n"
		all      = "users,teams,invoices"
	)
	renamed := strings.ReplaceAll(usersTable+teams, "org_id", "account_id")
	start := func(t *testing.T) *fakeAPI {
		a := fresh(t, renamed+invoices+localRowsA+"INSERT INTO invoices VALUES (1, 'org_4f1c9e', 'mine'), (2, 'org_b', 'canary_theirs')")
		l.saved(t, a, l.ddl(usersTable, teams, invoices), all, "", "org_id")
		l.answers(a, "SELECT i.name FROM {db}.invoices AS i LIMIT 1000", 0, 1)
		l.refused(t, l.noColumn)
		a.reset()
		return a
	}
	change := func(t *testing.T, a *fakeAPI, ddl, tables, shared string) {
		t.Helper()
		before := fileText(t, config.TicketFilename)
		if ddl != "" {
			writeTicketFile(t, "schema.sql", ddl)
		}
		a.reset()
		_, diag := runTicket(t, 2, "", l.ticket(ddl, tables, shared, "account_id")...)
		contains(t, diag, "tenant_column_change")
		a.want(twoReads...)
		if fileText(t, config.TicketFilename) != before {
			t.Error("the saved setup changed")
		}
	}
	t.Run("share, then rename", func(t *testing.T) {
		a := start(t)
		writeTicketFile(t, "schema.sql", l.ddl(usersTable, teams, shared))
		a.set(putPolicy, apiReply{body: policyReply{column: "org_id", valueType: "text", allowed: l.names("invoices", "teams", "users"), shared: l.names("invoices"), revision: 2}.String()})
		a.set(postMint, apiReply{body: mintReply(sourceID, 2, "column_scope")})
		runTicket(t, 0, "", l.ticket("dump", all, "invoices", "org_id")...)
		a.want(getSources, getPolicy, postSchema, putPolicy, postMint, postQuery)
		l.live(a, 2, "org_id", all, "invoices")
		l.refused(t, l.noColumn, l.hasColumn)
		change(t, a, l.ddl(renamed, shared), all, "invoices")
		l.refused(t, l.noColumn, l.hasColumn)
	})
	t.Run("rename, then share", func(t *testing.T) {
		a := start(t)
		change(t, a, l.ddl(renamed, strings.ReplaceAll(invoices, "org_id", "account_id")), all, "")
		l.refused(t, l.noColumn)
		change(t, a, l.ddl(renamed, shared), all, "invoices")
		l.refused(t, l.noColumn)
	})
	t.Run("leave out, rename and share", func(t *testing.T) {
		a := start(t)
		change(t, a, "", "users,teams", "")
		l.refused(t, l.noColumn)
		change(t, a, "", all, "invoices")
		l.refused(t, l.noColumn)
	})
}
