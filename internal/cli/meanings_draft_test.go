//go:build unix && !solaris && !aix

// kaizen-gated-suite: postgres_integration mysql_integration
package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
)

// values of a code column, n of them.
func codeRows(n int, format string) string {
	rows := make([]string, n)
	for i := range rows {
		rows[i] = fmt.Sprintf("("+format+")", i)
	}
	return strings.Join(rows, ",")
}

// The canaries stand in columns that the gate leaves out.
const draftTables = `CREATE TABLE plans (id int PRIMARY KEY, code varchar(20) NOT NULL UNIQUE);
INSERT INTO plans VALUES (1, 'canary_unique');
CREATE TABLE orders (id int PRIMARY KEY, org_id varchar(20), company_code varchar(20), plan_code varchar(20), email varchar(60), status int, note varchar(20), twenty_type int, many_type int,
 case_state varchar(20) %[1]s, odd_kind varchar(20), empty_mode int, level_tier int CHECK (level_tier IN (1, 2, 3)), grade varchar(5) CHECK (grade IN ('A', 'B')),
 FOREIGN KEY (plan_code) REFERENCES plans (code));
INSERT INTO orders (id, org_id, company_code, plan_code, email, status, note, case_state, odd_kind, level_tier, grade) VALUES
 (1, 'canary_org', 'canary_company', 'canary_unique', 'canary@example.test', 1, 'canary_note', 'Open', 'plain', 1, 'A'),
 (2, 'canary_org', 'canary_company', NULL, 'canary@example.test', -2, 'canary_note', 'open', %[2]s, 2, 'B'),
 (3, 'canary_org', 'canary_company', NULL, 'canary@example.test', NULL, 'canary_note', 'shut ', 'two -- dashes', 1, 'A');
`

const draftPolicyFile = `version: 1
policy:
  mode: column_scope
  tenantColumn: company_code
  tenantValueType: text
  allowedTables: [public.orders]
`

// blocks compiles a draft with its labels filled in and returns the keys of each
// enum. It also shows that the draft itself does not compile.
func blocks(t *testing.T, file string) map[string]string {
	t.Helper()
	draft := fileText(t, file)
	if _, err := compileMeanings([]byte(draft)); err == nil || !strings.Contains(err.Error(), "the label is empty") {
		t.Fatalf("the draft compiles: %v\n%s", err, draft)
	}
	f, err := compileMeanings([]byte(strings.ReplaceAll(draft, `: ""`, ": label")))
	if err != nil {
		t.Fatalf("%v\n%s", err, draft)
	}
	out := make(map[string]string)
	for _, tables := range f.contract.Tables {
		for name, table := range tables {
			for column, c := range table.Columns {
				out[name+"."+column] = c.Enum.Type + " " + strings.Join((&yamlWriter{}).codes(c.Enum), "|")
			}
		}
	}
	return out
}

// testDraft runs on draftTables in the given schema.
func testDraft(t *testing.T, db *sql.DB, dsn, schema string, more ...string) {
	setup(t) // every request fails the test
	t.Chdir(t.TempDir())
	t.Setenv("KAIZEN_API_KEY", "")
	t.Setenv("LOCAL_DB", dsn)
	draft := append([]string{"meanings", "--db-env", "LOCAL_DB", "--out", "draft.yaml"}, more...)
	clear := func() {
		if err := os.Remove("draft.yaml"); err != nil {
			t.Fatal(err)
		}
	}
	for _, statement := range []string{"DELETE FROM orders WHERE id > 9", "INSERT INTO orders (id, twenty_type, many_type) VALUES " + codeRows(21, "%[1]d + 10, CASE WHEN %[1]d < 20 THEN %[1]d END, %[1]d"),
		"INSERT INTO orders (id) VALUES " + codeRows(30, "%d + 100")} {
		ticketExec(t, db, statement)
	}
	writeTicketFile(t, policyFilename, strings.ReplaceAll(draftPolicyFile, "public.", "app."))
	out, diag := runTicket(t, 0, "", draft...)
	contains(t, out, "Wrote draft.yaml with the codes of 6 columns.", "Nothing was sent.")
	contains(t, diag, ".orders.many_type: not a code column.", ".orders.empty_mode: not drafted: the column has no value yet.")
	got := blocks(t, "draft.yaml")
	twenty := strings.TrimSuffix(strings.Repeat("%d|", 20), "|")
	numbers := make([]any, 20)
	for i := range numbers {
		numbers[i] = i
	}
	for column, want := range map[string]string{"orders.status": "integer -2|1", "orders.twenty_type": "integer " + fmt.Sprintf(twenty, numbers...), "orders.case_state": "string Open|open",
		"orders.odd_kind": "string plain", "orders.level_tier": "integer 1|2|3", "orders.grade": "string A|B"} {
		if got[column] != want {
			t.Errorf("%s: %q, want %q", column, got[column], want)
		}
		delete(got, column)
	}
	if len(got) != 0 {
		t.Errorf("also %v", got)
	}
	text := fileText(t, "draft.yaml")
	lacks(t, text+out+diag, "canary", "dashes", "statistics")
	contains(t, text, "# 2 more values not listed", "# 1 more value not listed")
	lacks(t, text, "10 rows")

	// The file is never replaced, and nothing is read for a draft that cannot be written.
	t.Setenv("LOCAL_DB", "")
	_, diag = runTicket(t, 2, "", draft...)
	contains(t, diag, "draft.yaml exists, and a draft never replaces a file.")
	if fileText(t, "draft.yaml") != text {
		t.Error("the draft changed")
	}
	t.Setenv("LOCAL_DB", dsn)
	clear()

	// The tenant column has the name of a code column. Without the policy file, kai
	// reads no value before it knows that column, and then never one of its own.
	suggest := append([]string{"meanings", "suggest", "--table", schema + ".orders", "--column", "company_code", "--db-env", "LOCAL_DB", "--file", "draft.yaml", "--write"}, more...)
	runTicket(t, 0, "", suggest...)
	lacks(t, fileText(t, "draft.yaml"), "canary")
	clear()
	if err := os.Remove(policyFilename); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{append(slices.Clone(draft), "--tables", "orders"), suggest} {
		for given, want := range map[string]string{"": "kai does not know your tenant column", "compny_code": "no column in " + schema + " has the name of the tenant column. kai read no value."} {
			refused := slices.Clone(args)
			if given != "" {
				refused = append(refused, "--tenant-col", given)
			}
			out, diag := runTicket(t, 2, "", refused...)
			contains(t, diag, want, "--tenant-col")
			lacks(t, out+diag, "canary")
			absent(t, "draft.yaml")
		}
		for _, given := range []string{"company_code", "COMPANY_CODE"} {
			out, diag := runTicket(t, 0, "", append(slices.Clone(args), "--tenant-col", given)...)
			lacks(t, fileText(t, "draft.yaml")+out+diag, "canary")
			clear()
		}
	}
	_, diag = runTicket(t, 2, "", append(slices.Clone(draft), "--tables", "nothing", "--tenant-col", "company_code")...)
	contains(t, diag, "requested tables not found or not visible")
	absent(t, "draft.yaml")
}

// kai opens no database before it knows the tenant column.
func TestMeaningsNeedTenantColumn(t *testing.T) {
	a := newAPI(t)
	a.created()
	saved := fileText(t, config.TicketFilename)
	if err := os.Remove(config.TicketFilename); err != nil {
		t.Fatal(err)
	}
	policy := fileText(t, policyFilename)
	if err := os.Remove(policyFilename); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KAIZEN_API_KEY", "")
	dials := 0
	swap(t, &dialDatabase, func(context.Context, string, string) (net.Conn, error) {
		dials++
		return nil, errors.New("no database here")
	})
	forms := [][]string{{"meanings"}, {"meanings", "draft", "--exact"}, {"meanings", "--dialect", "mysql"},
		{"meanings", "suggest", "--table", "public.orders", "--column", "company_code"}, {"meanings", "suggest", "--table", "public.orders", "--column", "status", "--exact", "--write"}}
	run := func(want string, dialed bool, more ...string) {
		t.Helper()
		for _, form := range forms {
			t.Setenv("LOCAL_DB", "postgres://u:p@localhost:1/db")
			if slices.Contains(form, "mysql") {
				t.Setenv("LOCAL_DB", "u:p@tcp(localhost:1)/db")
			}
			dials = 0
			_, diag := runTicket(t, 2, "", append(append(slices.Clone(form), "--db-env", "LOCAL_DB"), more...)...)
			contains(t, diag, want)
			if dialed != (dials > 0) {
				t.Errorf("%v %v: %d dials", form, more, dials)
			}
			absent(t, meaningsFilename)
		}
	}
	const unreachable = "cannot connect to the database"
	run("kai does not know your tenant column, so it did not open the database", false)
	run("--tenant-col must be a plain column name", false, "--tenant-col", "a b")
	run(unreachable, true, "--tenant-col", "company_code")
	writeTicketFile(t, policyFilename, policy)
	run(unreachable, true)
	run(unreachable, true, "--tenant-col", "org_id")
	run("--tenant-col names another column than "+policyFilename+", which has org_id", false, "--tenant-col", "company_code")
	writeTicketFile(t, config.TicketFilename, saved)
	if err := os.Remove(policyFilename); err != nil {
		t.Fatal(err)
	}
	run(unreachable, true)
	run("--tenant-col names another column than "+config.TicketFilename+", which has org_id", false, "--tenant-col", "company_code")

	// Each source counts, also when another one has an answer. With two names, one of them
	// can be the real tenant column, whose values kai would read as codes.
	writeTicketFile(t, policyFilename, policy)
	run(unreachable, true)
	run(unreachable, true, "--tenant-col", "ORG_ID")
	run("--tenant-col names another column than ", false, "--tenant-col", "company_code")
	writeTicketFile(t, policyFilename, strings.Replace(policy, "tenantColumn: org_id", "tenantColumn: ORG_ID", 1))
	run(unreachable, true)
	writeTicketFile(t, policyFilename, strings.Replace(policy, "tenantColumn: org_id", "tenantColumn: company_code", 1))
	const conflict = config.TicketFilename + " has the tenant column org_id, and " + policyFilename + " has company_code. kai did not open the database"
	run(conflict, false)
	run(conflict, false, "--tenant-col", "org_id")
	run(conflict, false, "--tenant-col", "company_code")
	writeTicketFile(t, policyFilename, "version: 1\n")
	run(policyFilename+":", false)
	// Without a database kai reads no value, so the files do not matter.
	runTicket(t, 0, "", "meanings", "suggest", "--table", "public.orders", "--column", "status")
	a.want()
}

func TestMeaningsDraftMakesNoRequest(t *testing.T) {
	t.Run("PostgreSQL", func(t *testing.T) {
		db, dsn := ticketPostgres(t)
		ticketExec(t, db, `CREATE COLLATION folded (provider = icu, locale = 'und-u-ks-level2', deterministic = false);`+fmt.Sprintf(draftTables, `COLLATE folded`, `'h\u00e9'`))
		ticketExec(t, db, `UPDATE orders SET odd_kind = U&'h\00e9' WHERE id = 2`)
		testDraft(t, db, dsn.String(), "public", "--exact")

		// By default the values are those of the statistics.
		draft := []string{"meanings", "draft", "--db-env", "LOCAL_DB", "--tenant-col", "company_code"}
		t.Setenv("LOCAL_DB", dsn.String())
		ticketExec(t, db, `CREATE TYPE mood AS ENUM ('canary_low', 'canary_high');
CREATE TABLE events (id int PRIMARY KEY, kind varchar(9), stage int, mood mood, serial_code int);
INSERT INTO events SELECT i, CASE WHEN i % 3 = 0 THEN 'a' ELSE 'b' END, i % 30, 'canary_low', i FROM generate_series(1, 3000) i;
CREATE TABLE fresh (status int); INSERT INTO fresh VALUES (1), (2);
ALTER TABLE fresh SET (autovacuum_enabled = off); ANALYZE events`)
		out, diag := runTicket(t, 0, "", append(slices.Clone(draft), "--tables", "events,fresh")...)
		contains(t, out, "the codes of 1 column.")
		contains(t, diag, "public.fresh.status: not drafted: no statistics", "public.events.stage: not a code column (estimate)", "public.events.serial_code: not a code column (estimate)",
			"public.events.mood: not eligible: a contract cannot describe a native PostgreSQL enum")
		contains(t, fileText(t, meaningsFilename), "        # from planner statistics, may be incomplete\n        kind:\n")
		if got := blocks(t, meaningsFilename); len(got) != 1 || got["events.kind"] != "string a|b" {
			t.Error(got)
		}
		lacks(t, fileText(t, meaningsFilename)+out+diag, "canary")

		// A column that takes too long does not end the others. Another session
		// holds the lock that the read needs.
		if err := os.Remove(meaningsFilename); err != nil {
			t.Fatal(err)
		}
		ticketExec(t, db, `BEGIN; LOCK TABLE events IN ACCESS EXCLUSIVE MODE`)
		defer ticketExec(t, db, "ROLLBACK")
		start := time.Now()
		_, diag = runTicket(t, 0, "", append(slices.Clone(draft), "--tables", "events,fresh", "--exact")...)
		contains(t, diag, "public.events.kind: skipped: timeout.", "public.events.stage: skipped: timeout.", "public.events.serial_code: skipped: timeout.")
		// Three columns at 2 s each, and not at the 15 s of the transaction.
		if took := time.Since(start); took < 6*time.Second || took > 14*time.Second {
			t.Errorf("three columns took %s", took)
		}
		if got := blocks(t, meaningsFilename); len(got) != 1 || got["fresh.status"] != "integer 1|2" {
			t.Error(got)
		}
	})
	t.Run("PostgreSQL row security", func(t *testing.T) {
		db, dsn := ticketPostgres(t)
		role := "kai_draft_" + strings.ToLower(dsn.Path[len(dsn.Path)-8:])
		ticketExec(t, db, `CREATE TABLE t (org_id text, status int, kind int); INSERT INTO t VALUES ('a', 1, 1), ('b', 2, 2);
CREATE TABLE u (status int, kind int); INSERT INTO u VALUES (1, 1);
ALTER TABLE t ENABLE ROW LEVEL SECURITY; CREATE POLICY p ON t USING (org_id = 'a');
CREATE ROLE `+role+` LOGIN PASSWORD 'pw'; GRANT SELECT ON t TO `+role+`; GRANT SELECT (status) ON u TO `+role)
		t.Cleanup(func() { ticketExec(t, db, "DROP OWNED BY "+role+"; DROP ROLE "+role) })
		setup(t)
		t.Chdir(t.TempDir())
		dsn.User = url.UserPassword(role, "pw")
		t.Setenv("LOCAL_DB", dsn.String())
		_, diag := runTicket(t, 0, "", "meanings", "--db-env", "LOCAL_DB", "--exact", "--tenant-col", "org_id")
		contains(t, diag, "public.t.status: skipped: this role may not read the column, or row-level security hides rows from it", "public.u.kind: skipped: this role may not read")
		if got := blocks(t, meaningsFilename); len(got) != 1 || got["u.status"] != "integer 1" {
			t.Error(got)
		}
	})
	for name, variable := range map[string]string{"MySQL": "KZ_MYSQL_TEST_DSN", "MariaDB": "KZ_MARIADB_TEST_DSN"} {
		t.Run(name, func(t *testing.T) {
			if os.Getenv(variable) == "" {
				t.Skip("KZ_MYSQL_TEST_DSN or KZ_MARIADB_TEST_DSN is not set")
			}
			db, dsn := mysqlDatabase(t, os.Getenv(variable))
			ticketExec(t, db, fmt.Sprintf(draftTables, "COLLATE utf8mb4_general_ci", "'h\u00e9'"))
			cfg, err := mysql.ParseDSN(dsn)
			if err != nil {
				t.Fatal(err)
			}
			testDraft(t, db, dsn, cfg.DBName, "--dialect", "mysql")
			ticketExec(t, db, "CREATE TABLE tickets (id int PRIMARY KEY, severity enum('low','high','it''s'), labels set('canary_a','b'), phase enum('one') NOT NULL)")
			t.Setenv("LOCAL_DB", dsn)
			out, _ := runTicket(t, 0, "", "--json", "meanings", "--db-env", "LOCAL_DB", "--dialect", "mysql", "--tables", "tickets", "--tenant-col", "company_code")
			contains(t, out, `"origin":"declared"`, `"status":"drafted"`)
			text := fileText(t, meaningsFilename)
			if got := blocks(t, meaningsFilename); len(got) != 2 || got["tickets.severity"] != "string high|low" || got["tickets.phase"] != "string one" {
				t.Error(got)
			}
			lacks(t, text, "canary")
			contains(t, text, "# 1 more value not listed")
		})
	}
}

// The first form asks the API about a source. The second works on a file.
func TestMeaningsSuggestForms(t *testing.T) {
	a := newAPI(t)
	suggest := func(code int, args ...string) (string, string) {
		t.Helper()
		return runTicket(t, code, "", append([]string{"meanings", "suggest"}, args...)...)
	}
	for want, args := range map[string][]string{
		"takes no source ID":                    {sourceID, "--table", "public.t", "--column", "status"},
		"expects 1 positional argument(s)":      {"--table", "public.t"},
		"--table is schema.table":               {"--table", "t", "--column", "status"},
		"with --column, --table is":             {"--column", "status"},
		"--table is schema.table. A bare name":  {"--table", "a.b.c", "--column", "status"},
		"--column is one column name":           {"--table", "public.t", "--column", "status;"},
		"--write needs --column":                {sourceID, "--write"},
		"--db-env needs --column":               {sourceID, "--db-env", "X"},
		"--tenant-col needs --column":           {sourceID, "--tenant-col", "org_id"},
		"--tenant-col, --db-ca-file":            {"--table", "public.t", "--column", "status", "--tenant-col", "org_id"},
		"need a database: --db-env":             {"--table", "public.t", "--column", "status", "--exact"},
		"--dialect must be":                     {"--table", "public.t", "--column", "status", "--dialect", "x"},
		"kai.meanings.yaml:1:1: document_empty": {"--table", "public.t", "--column", "kind", "--file", "kai.meanings.yaml"},
	} {
		writeTicketFile(t, meaningsFilename, "")
		_, diag := suggest(2, args...)
		contains(t, diag, want)
	}
	if err := os.Remove(meaningsFilename); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KAIZEN_API_KEY", "")

	// No file yet, no database, no change without --write.
	args := []string{"--table", "crm.leads", "--column", "stage"}
	out, diag := suggest(0, args...)
	contains(t, out, "--- /dev/null\n+++ b/kai.meanings.yaml\n@@ -0,0 +1,9 @@\n+version: 1\n", "+          enum:\n", `+            type: ""`, "+            values: {}\n")
	contains(t, diag, "Without --db-env kai knows no value of crm.leads.stage")
	absent(t, meaningsFilename)
	suggest(0, append(args, "--write")...)
	if _, err := compileMeanings([]byte(fileText(t, meaningsFilename))); err == nil {
		t.Error("the suggestion compiles")
	}
	out, _ = suggest(0, append(args, "--write")...)
	if out != "Nothing to add.\n" {
		t.Error(out)
	}
	before := fileText(t, meaningsFilename)
	out, _ = suggest(0, "--table", "crm.leads", "--column", "kind", "--json")
	contains(t, out, `"written":false`, `+        kind:`)
	if fileText(t, meaningsFilename) != before {
		t.Error("the file changed without --write")
	}
	a.want()

	t.Run("with a database", func(t *testing.T) {
		db, dsn := ticketPostgres(t)
		ticketExec(t, db, `CREATE TABLE orders (id int PRIMARY KEY, status int, email text, total numeric, org_id text); INSERT INTO orders VALUES (1, 1, 'canary', 1, 'canary'), (2, 2, 'canary', 2, 'canary')`)
		t.Setenv("LOCAL_DB", dsn.String())
		writeTicketFile(t, meaningsFilename, strings.ReplaceAll(meaningsYAML, "invoices", "orders"))
		live := func(column string, more ...string) (string, string) {
			t.Helper()
			return suggest(0, append([]string{"--table", "public.orders", "--column", column, "--db-env", "LOCAL_DB", "--tenant-col", "org_id", "--exact"}, more...)...)
		}
		out, _ := live("status", "--write")
		contains(t, out, `+            values: {0: draft, 1: open, 2: ""}`)
		contains(t, fileText(t, meaningsFilename), `values: {0: draft, 1: open, 2: ""}`)
		out, diag := live("email")
		contains(t, out, "+            type: string\n+            values: {}\n")
		contains(t, diag, "public.orders.email: not read: the name is not one of a code column", "The block has no values.")
		lacks(t, out+diag, "canary")
		out, diag = live("total")
		if contains(t, diag, "public.orders.total: not eligible"); out != "Nothing to add.\n" {
			t.Error(out)
		}
		_, diag = suggest(2, "--table", "public.orders", "--column", "nothing", "--db-env", "LOCAL_DB", "--tenant-col", "org_id")
		contains(t, diag, "the table public.orders has no column nothing that this database role can see")
	})
	a.want()
}

func TestMeaningsHelp(t *testing.T) {
	setup(t)
	t.Chdir(t.TempDir())
	for _, args := range [][]string{{"meanings", "--help"}, {"meanings", "draft", "--help"}, {"meanings", "--json=false", "-h"}} {
		out, _ := runTicket(t, 0, "", args...)
		contains(t, out, "Usage: kai meanings --db-env NAME", "-exact", "-out", "-tenant-col", "Without it kai opens no database")
	}
	for _, name := range []string{"push", "pull"} {
		out, _ := runTicket(t, 0, "", "meanings", name, "--help")
		contains(t, out, "Usage: kai meanings "+name)
	}
	_, diag := runTicket(t, 2, "", "meanings")
	contains(t, diag, "kai meanings --db-env NAME")
	_, diag = runTicket(t, 2, "", "meanings", "--out", "x", "--db-env", "UNSET_DB", "--tenant-col", "org_id")
	contains(t, diag, "DSN input is empty or unset")
	absent(t, config.TicketFilename, "x")
}
