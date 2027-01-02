//go:build unix && !solaris && !aix

// kaizen-gated-suite: postgres_integration mysql_integration
package cli

import (
	"crypto/rand"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// These tests run kai ticket against a real database. The API is the fake one
// and its SQL is fixed, so they show the plumbing and the database's part, not
// the hosted proof.

func ticketExec(t *testing.T, db *sql.DB, statement string) {
	t.Helper()
	if _, err := db.Exec(statement); err != nil {
		t.Fatalf("%v\n%.300s", err, statement)
	}
}

// ticketPostgres creates a database of its own. It returns a connection for the
// test's own statements and the URL that kai gets.
func ticketPostgres(t *testing.T) (*sql.DB, *url.URL) {
	t.Helper()
	dsn := os.Getenv("KZ_POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("KZ_POSTGRES_TEST_DSN is not set")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal("KZ_POSTGRES_TEST_DSN must be a URL")
	}
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	name := "kai_ticket_" + strings.ToLower(rand.Text())
	ticketExec(t, admin, "CREATE DATABASE "+name)
	t.Cleanup(func() { ticketExec(t, admin, "DROP DATABASE "+name+" WITH (FORCE)") })
	query := u.Query()
	query.Del("dbname")
	query.Del("database")
	u.Path, u.RawQuery = "/"+name, query.Encode()
	db, err := sql.Open("postgres", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	var current, version string
	if err := db.QueryRow("SELECT current_database(), version()").Scan(&current, &version); err != nil || current != name {
		t.Fatalf("connected to %q: %v", current, err)
	}
	t.Log(version)
	return db, u
}

// Two tenants whose rows differ in every value that a report shows.
const twoTenants = `CREATE TABLE teams (id int PRIMARY KEY, org_id varchar(64) NOT NULL, name varchar(64) NOT NULL);
CREATE TABLE users (id int PRIMARY KEY, org_id varchar(64) NOT NULL, team_id int NOT NULL, email varchar(64));
INSERT INTO teams VALUES (1, 'org_4f1c9e', 'blue'), (2, 'org_4f1c9e', '=red'), (3, 'org_b', 'theirs');
INSERT INTO users VALUES (1, 'org_4f1c9e', 1, 'a@example.test'), (2, 'org_4f1c9e', 1, NULL), (3, 'org_4f1c9e', 2, ''), (4, 'org_b', 3, 'secret@example.test'), (5, 'org_b', 1, 'secret2@example.test');`

const (
	ticketReport = `SELECT t.name AS team, count(*) AS n, count(u.email) AS emails FROM public.users AS u JOIN public.teams AS t ON t.id = u.team_id AND t.org_id = 'org_4f1c9e' WHERE u.org_id = 'org_4f1c9e' GROUP BY t.name ORDER BY n DESC LIMIT 1001`
	ticketCSV    = "emails,n,team\n1,2,blue\n1,1,\"'=red\"\n"
)

func TestLiveTicketPostgres(t *testing.T) {
	db, dsn := ticketPostgres(t)
	ticketExec(t, db, twoTenants)
	a := newAPI(t)
	t.Setenv("LOCAL_DB", dsn.String())
	a.set(postQuery, apiReply{body: completedReply(ticketReport, probeScope, probeBound)})
	_, diag := runTicket(t, 0, "", with(dbArgs, "--yes")...)
	a.want(getSources, postSchema, putPolicy, postMint, postQuery)
	if fileText(t, "report.sql") != ticketReport+"\n" || fileText(t, "report.csv") != ticketCSV {
		t.Fatal(fileText(t, "report.csv"))
	}
	if lastLine(diag) != "2 rows. The result is complete." {
		t.Fatal(diag)
	}
	for _, call := range a.calls {
		lacks(t, call.body, "secret", "example.test", dsn.Path[1:], "invented")
	}
	a.reset()
	runTicket(t, 0, "", with(dbArgs, "--force")...)
	a.want(postMint, postQuery)

	t.Run("dump of the same schema", func(t *testing.T) {
		// The same tables from a dump are the same setup, so this is a fast run.
		a.reset()
		writeTicketFile(t, "schema.sql", `CREATE TABLE public.teams (id integer NOT NULL, org_id character varying(64) NOT NULL, name character varying(64) NOT NULL);
CREATE TABLE public.users (id integer NOT NULL, org_id character varying(64) NOT NULL, team_id integer NOT NULL, email character varying(64));
ALTER TABLE ONLY public.teams ADD CONSTRAINT teams_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.users ADD CONSTRAINT users_pkey PRIMARY KEY (id);
`)
		a.set(postQuery, apiReply{body: completedReply(ticketQL, pgScope, pgBound)})
		runTicket(t, 0, "", "ticket", "--schema", "schema.sql", "--tenant", tenantA, ticketQuestion)
		a.want(postMint, postQuery)
	})
	t.Run("timeout", func(t *testing.T) {
		slow := `SELECT u.id, pg_sleep(30) AS s FROM public.users AS u WHERE u.org_id = 'org_4f1c9e' LIMIT 1001`
		a.set(postQuery, apiReply{body: completedReply(slow, probeScope, probeBound)})
		start := time.Now()
		_, diag := runTicket(t, 8, "", with(dbArgs, "--force", "--sql-timeout", "1s")...)
		if took := time.Since(start); took < time.Second || took > 15*time.Second {
			t.Fatal(took)
		}
		contains(t, diag, "SQLSTATE 57014, a timeout or a cancel request")
		if fileText(t, "report.sql") != slow+"\n" {
			t.Fatal("the SQL that ran is not in report.sql")
		}
		absent(t, "report.csv")
	})
	t.Run("read-only", func(t *testing.T) {
		ticketExec(t, db, `CREATE FUNCTION public.wipe() RETURNS int LANGUAGE sql AS 'DELETE FROM public.users RETURNING id'`)
		a.set(postQuery, apiReply{body: completedReply(`SELECT public.wipe() AS n FROM public.users AS u WHERE u.org_id = 'org_4f1c9e' LIMIT 1001`, probeScope, probeBound)})
		_, diag := runTicket(t, 8, "", with(dbArgs, "--force")...)
		contains(t, diag, "SQLSTATE 25006")
		var n int
		if err := db.QueryRow("SELECT count(*) FROM public.users").Scan(&n); err != nil || n != 5 {
			t.Fatal(n, err)
		}
	})
}

// Each case changes the database before the run, or after the first check while
// the question is with the API.
func TestLiveTicketCheckPoints(t *testing.T) {
	db, dsn := ticketPostgres(t)
	ticketExec(t, db, `CREATE COLLATION public.fold (provider = icu, locale = 'und-u-ks-level2', deterministic = false);
		CREATE EXTENSION file_fdw; CREATE SERVER files FOREIGN DATA WRAPPER file_fdw`)
	for _, tc := range []struct{ name, change, check, text string }{
		{"view", `ALTER TABLE public.teams RENAME TO old; CREATE VIEW public.teams AS SELECT * FROM public.old`, "C1", "public.teams is not a table"},
		{"type", `ALTER TABLE public.teams ALTER org_id TYPE char(64)`, "C2", "public.teams.org_id"},
		{"collation", `ALTER TABLE public.teams ALTER org_id TYPE varchar(64) COLLATE public.fold`, "C3", "public.teams.org_id"},
		{"inherited child", `CREATE TABLE public.more () INHERITS (public.teams)`, "C5", "public.more"},
		{"partition", `CREATE TABLE public.part PARTITION OF public.days DEFAULT`, "C5", "public.days has partitions"},
		{"foreign partition", `CREATE FOREIGN TABLE public.leaf PARTITION OF public.days DEFAULT SERVER files OPTIONS (filename '/dev/null')`, "C4", "public.leaf"},
		{"foreign leaf two levels down", `CREATE TABLE public.middle PARTITION OF public.days DEFAULT PARTITION BY LIST (org_id);
			CREATE FOREIGN TABLE public.leaf PARTITION OF public.middle DEFAULT SERVER files OPTIONS (filename '/dev/null')`, "C4", "public.leaf"},
	} {
		for _, second := range []bool{false, true} {
			name := tc.name + " before the run"
			if second {
				name = tc.name + " after the first check"
			}
			t.Run(name, func(t *testing.T) {
				ticketExec(t, db, twoTenants+`CREATE TABLE public.days (org_id text, day date) PARTITION BY LIST (org_id)`)
				defer ticketExec(t, db, `DROP VIEW IF EXISTS public.teams; DROP TABLE IF EXISTS public.old CASCADE`)
				defer ticketExec(t, db, `DROP TABLE public.users, public.days CASCADE; DO $$ BEGIN
					IF (SELECT relkind FROM pg_class WHERE oid = 'public.teams'::regclass) = 'r' THEN DROP TABLE public.teams CASCADE; END IF; END $$`)
				a := newAPI(t)
				t.Setenv("LOCAL_DB", dsn.String())
				a.set(postQuery, apiReply{body: completedReply(ticketReport, probeScope, probeBound)})
				args := with(dbArgs, "--yes", "--tables", "users,teams,days")
				if second {
					a.before = func(kind string) {
						if kind == postQuery {
							ticketExec(t, db, tc.change)
						}
					}
				} else {
					ticketExec(t, db, tc.change)
				}
				_, diag := runTicket(t, 2, "", args...)
				switch {
				case second:
					a.want(getSources, postSchema, putPolicy, postMint, postQuery)
					contains(t, diag, "(check "+tc.check+")", tc.text)
				case tc.check == "C1" || tc.check == "C2":
					// The catalog read and the type table refuse these first.
					a.want()
					contains(t, diag, "public.teams")
				default:
					a.want()
					contains(t, diag, "(check "+tc.check+")", tc.text)
				}
				absent(t, "report.sql", "report.csv")
			})
		}
	}
}

// The role does not own the tables and cannot bypass row-level security. The
// SQL is the same in every case and filters on tenant A.
func TestLiveTicketRowSecurity(t *testing.T) {
	db, dsn := ticketPostgres(t)
	role, password := "kai_ticket_"+strings.ToLower(rand.Text()), rand.Text()
	ticketExec(t, db, twoTenants+`CREATE ROLE `+role+` LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '`+password+`';`)
	t.Cleanup(func() { ticketExec(t, db, `DROP OWNED BY `+role+`; DROP ROLE `+role) })
	for _, table := range []string{"teams", "users"} {
		ticketExec(t, db, `ALTER TABLE public.`+table+` ENABLE ROW LEVEL SECURITY; GRANT SELECT ON public.`+table+` TO `+role+`;
			CREATE POLICY own ON public.`+table+` USING (org_id = current_setting('app.current_tenant'))`)
	}
	limited := *dsn
	limited.User = url.UserPassword(role, password)
	const setting = "app.current_tenant"
	const active = "Row-level security is active for this role on all 2 tenant tables."
	const inactive = "Row-level security is not active for this role on 2 of 2 tenant tables. --rls-setting changes nothing there."
	for name, tc := range map[string]struct {
		dsn, tenant, rls string
		code             int
		csv, want        string
	}{
		"1 tenant A":            {limited.String(), tenantA, setting, 0, ticketCSV, active},
		"2 tenant B":            {limited.String(), "org_b", setting, 0, "", active},
		"3 no setting":          {limited.String(), tenantA, "", 8, "", "SQLSTATE 42704"},
		"4 tenant B, superuser": {dsn.String(), "org_b", setting, 0, ticketCSV, inactive},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAPI(t)
			t.Setenv("LOCAL_DB", tc.dsn)
			a.set(postQuery, apiReply{body: completedReply(ticketReport, probeScope, probeBound)})
			args := []string{"ticket", "--db-env", "LOCAL_DB", "--tenant-col", "org_id", "--tenant", tc.tenant, "--out", "report.csv", "--yes", ticketQuestion}
			if tc.rls != "" {
				args = append(args, "--rls-setting", tc.rls)
			}
			out, diag := runTicket(t, tc.code, "", args...)
			contains(t, diag, tc.want)
			lacks(t, out+diag, password)
			if tc.code != 0 {
				absent(t, "report.csv")
				return
			}
			if got := fileText(t, "report.csv"); got != tc.csv {
				t.Fatalf("%q, want %q", got, tc.csv)
			}
		})
	}
}

func TestLiveTicketMySQL(t *testing.T) {
	dsn := os.Getenv("KZ_MYSQL_TEST_DSN")
	if dsn == "" {
		t.Skip("KZ_MYSQL_TEST_DSN is not set")
	}
	ticketMySQL(t, dsn, "mysql")
}

func TestLiveTicketMariaDB(t *testing.T) {
	dsn := os.Getenv("KZ_MARIADB_TEST_DSN")
	if dsn == "" {
		t.Skip("KZ_MARIADB_TEST_DSN is not set")
	}
	ticketMySQL(t, dsn, "mariadb")
}

// An own database, a handle that takes several statements, and its DSN.
func mysqlDatabase(t *testing.T, dsn string) (*sql.DB, string) {
	t.Helper()
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatal("cannot read the test DSN")
	}
	admin, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	name := "kai_ticket_" + strings.ToLower(rand.Text())
	ticketExec(t, admin, "CREATE DATABASE "+name+" CHARACTER SET utf8mb4")
	t.Cleanup(func() { ticketExec(t, admin, "DROP DATABASE "+name) })
	cfg.DBName = name
	own := cfg.FormatDSN()
	cfg.MultiStatements = true
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var version string
	if err := db.QueryRow("SELECT version()").Scan(&version); err != nil {
		t.Fatal(err)
	}
	t.Log(version)
	return db, own
}

func ticketMySQL(t *testing.T, dsn, dialect string) {
	db, own := mysqlDatabase(t, dsn)
	ticketExec(t, db, twoTenants)
	var name string
	if err := db.QueryRow("SELECT database()").Scan(&name); err != nil {
		t.Fatal(err)
	}

	report := strings.ReplaceAll(ticketReport, "public.", name+".")
	scope := strings.Replace(probeScope, "sql_parser_pg", "sql_parser_mysql", 1)
	a := newAPI(t)
	t.Setenv("LOCAL_DB", own)
	reply := func(sql string) { a.set(postQuery, apiReply{body: completedReply(sql, scope, probeBound)}) }
	reply(report)
	args := with(dbArgs, "--dialect", dialect)
	_, diag := runTicket(t, 0, "", with(args, "--yes")...)
	a.want(getSources, postSchema, putPolicy, postMint, postQuery)
	contains(t, a.body(postSchema), `"dialect":"mysql"`)
	if fileText(t, "report.sql") != report+"\n" || fileText(t, "report.csv") != ticketCSV || lastLine(diag) != "2 rows. The result is complete." {
		t.Fatal(fileText(t, "report.csv"), diag)
	}
	for _, call := range a.calls {
		lacks(t, call.body, "secret", "example.test")
	}
	a.reset()
	runTicket(t, 0, "", with(args, "--force")...)
	a.want(postMint, postQuery)

	// The driver gives a FLOAT as a float32, which must not become 1.234567e+06.
	ticketExec(t, db, "CREATE TABLE readings (org_id varchar(64), f float, d double)")
	ticketExec(t, db, "INSERT INTO readings VALUES ('org_4f1c9e', 1234567, 1234567.25), ('org_4f1c9e', 0.1, 1e21)")
	reply("SELECT u.d, u.f FROM " + name + ".readings AS u WHERE u.org_id = 'org_4f1c9e' ORDER BY u.f LIMIT 1001")
	runTicket(t, 0, "", with(args, "--force")...)
	if got := fileText(t, "report.csv"); got != "d,f\n1000000000000000000000,0.1\n1234567.25,1234567\n" {
		t.Fatalf("%q", got)
	}

	// SLEEP() returns 1 instead of an error when MySQL's timeout ends it, so the
	// slow statement is a join.
	ticketExec(t, db, "CREATE TABLE numbers (org_id varchar(64), n int)")
	ticketExec(t, db, "INSERT INTO numbers SELECT 'org_4f1c9e', a.id * 100 + b.id * 10 + c.id FROM users a, users b, users c")
	for range 2 {
		ticketExec(t, db, "INSERT INTO numbers SELECT 'org_4f1c9e', a.n FROM numbers a, users b, users c")
	}
	reply("SELECT count(*) AS n FROM " + name + ".numbers AS u, " + name + ".numbers AS v, " + name + ".numbers AS w WHERE u.org_id = 'org_4f1c9e' AND v.org_id = 'org_4f1c9e' AND w.org_id = 'org_4f1c9e' AND u.n + v.n * w.n = 7 LIMIT 1001")
	start := time.Now()
	_, diag = runTicket(t, 8, "", with(args, "--force", "--yes", "--sql-timeout", "1s")...)
	if took := time.Since(start); took < time.Second || took > 15*time.Second {
		t.Fatal(took, diag)
	}
	contains(t, diag, "timeout")
	if fileText(t, "report.sql") == report+"\n" {
		t.Fatal("report.sql has the old SQL")
	}
	absent(t, "report.csv")

	// A table that is gone when the question comes back.
	reply(report)
	a.before = func(kind string) {
		if kind == postQuery {
			ticketExec(t, db, "ALTER TABLE teams MODIFY org_id char(64) NOT NULL")
		}
	}
	_, diag = runTicket(t, 2, "", with(args, "--force", "--yes")...)
	contains(t, diag, "(check M2)", name+".teams.org_id")
	absent(t, "report.csv")
}
