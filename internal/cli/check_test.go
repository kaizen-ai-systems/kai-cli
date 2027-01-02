//go:build unix && !solaris && !aix

package cli

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// checked runs kai check, whose findings are on stdout on any exit.
func checked(t *testing.T, code int, args ...string) (string, string) {
	t.Helper()
	var out, diag strings.Builder
	got := Run(context.Background(), append([]string{"check"}, args...), strings.NewReader(""), &out, &diag, "test-version")
	if got != code || strings.ContainsAny(out.String()+diag.String(), "\u2013\u2014") {
		t.Fatalf("%v: exit %d, want %d\n%s\n%s", args, got, code, out.String(), diag.String())
	}
	return out.String(), diag.String()
}

// checkPolicy has 42 tables: one is shared and one is denied.
func checkPolicy() string {
	allowed := []string{"public.invoices", "public.plans"}
	for i := range 40 {
		allowed = append(allowed, fmt.Sprintf("public.t%d", i))
	}
	return policyYAML("org_id", allowed, []string{"public.plans"}, "denied:\n  - {table: public.secrets, reason: no_tenant_column}\n")
}

func TestCheckFindings(t *testing.T) {
	setup(t) // every request fails the test
	t.Chdir(t.TempDir())
	t.Setenv("KAIZEN_API_KEY", "")
	writeTicketFile(t, policyFilename, checkPolicy())
	const (
		denied   = "+ table public.support_notes has no org_id and is not in kai.policy.yaml -> denied by default\n"
		until    = "+ table public.support_notes has org_id and is not in kai.policy.yaml -> denied until added\n"
		unscoped = "- table public.invoices is tenant-scoped in kai.policy.yaml and is created without org_id -> tenant queries on it will be refused\n"
		shared   = "- table public.plans is shared in kai.policy.yaml and has org_id -> every tenant reads it unfiltered\n"
		loses    = "- table public.invoices loses org_id -> tenant queries on it will be refused\n"
		gone     = "- table public.invoices is gone and is still in kai.policy.yaml\n"
		plans    = "- table public.plans is gone and is still in kai.policy.yaml\n"
		one      = "1 statement was not read\n"
	)
	postgres := map[string]string{ // the file: all findings
		"CREATE TABLE support_notes (id int, body text);":                                                                         denied,
		"CREATE UNLOGGED TABLE IF NOT EXISTS public.support_notes (id int, PRIMARY KEY (id))":                                     denied,
		"CREATE TABLE support_notes (id int, org_id text);":                                                                       until,
		`CREATE TABLE "support_notes" ("ORG_ID" text, ORG_ID text);`:                                                              until,
		`CREATE TABLE support_notes ("ORG_ID" text);`:                                                                             denied,
		"CREATE TABLE support_notes (id int); ALTER TABLE support_notes ADD org_id text;":                                         until,
		"CREATE TABLE support_notes (id int); DROP TABLE support_notes;":                                                          "",
		"CREATE TABLE invoices (id int);":                                                                                         unscoped,
		"CREATE TABLE invoices (id int, org_id text);":                                                                            "",
		"CREATE TABLE invoices (id int, org_id text); ALTER TABLE invoices DROP COLUMN org_id;":                                   unscoped,
		"CREATE TABLE invoices (id int, org_id text); ALTER TABLE invoices ALTER org_id TYPE uuid;":                               loses,
		"CREATE TABLE invoices (id int, org_id text); ALTER TABLE invoices ALTER org_id TYPE uuid, DROP org_id;":                  unscoped,
		"CREATE TABLE invoices (id int, org_id text); ALTER TABLE invoices ALTER id TYPE bigint;":                                 "",
		"CREATE TABLE bills (org_id text); ALTER TABLE bills ALTER org_id TYPE uuid; ALTER TABLE bills RENAME TO invoices;":       loses,
		"ALTER TABLE invoices ALTER org_id TYPE uuid; DROP TABLE invoices; CREATE TABLE invoices (org_id text);":                  "",
		"CREATE TABLE support_notes (org_id text); ALTER TABLE support_notes ALTER org_id TYPE uuid;":                             until,
		"CREATE TABLE plans (code text);":                                                                                         "",
		"CREATE TABLE plans (code text, org_id text);":                                                                            shared,
		"ALTER TABLE plans ADD COLUMN IF NOT EXISTS org_id text, ADD COLUMN x int;":                                               shared,
		"ALTER TABLE plans ADD COLUMN org_id text; ALTER TABLE plans DROP COLUMN org_id;":                                         "",
		"ALTER TABLE plans RENAME COLUMN owner TO org_id;":                                                                        shared,
		"ALTER TABLE invoices ADD COLUMN org_id text;":                                                                            "",
		"ALTER TABLE invoices ADD COLUMN note text, DROP COLUMN IF EXISTS org_id CASCADE;":                                        loses,
		"ALTER TABLE ONLY public.invoices DROP org_id;":                                                                           loses,
		"ALTER TABLE invoices RENAME org_id TO account_id;":                                                                       loses,
		"ALTER TABLE invoices ALTER COLUMN org_id TYPE uuid USING org_id::uuid;":                                                  loses,
		"ALTER TABLE invoices ALTER COLUMN org_id SET DATA TYPE bigint;":                                                          loses,
		"ALTER TABLE invoices ALTER COLUMN org_id SET NOT NULL, ALTER note TYPE text;":                                            "",
		"ALTER TABLE invoices ADD new_org text; ALTER TABLE invoices DROP org_id; ALTER TABLE invoices RENAME new_org TO org_id;": loses,
		"DROP TABLE invoices;": gone,
		"DROP TABLE IF EXISTS other, public.invoices, plans CASCADE;":                                            gone + plans,
		"ALTER TABLE invoices RENAME TO bills;":                                                                  gone,
		"ALTER TABLE plans SET SCHEMA old;":                                                                      plans,
		"DROP TABLE plans; CREATE TABLE plans (code text);":                                                      "",
		"CREATE TABLE plans2 (code text, org_id text); DROP TABLE plans; ALTER TABLE plans2 RENAME TO plans;":    shared,
		"CREATE TABLE bills (id int); ALTER TABLE invoices RENAME TO old; ALTER TABLE bills RENAME TO invoices;": unscoped,
		"CREATE TABLE secrets (id int);":                                                                         "", // denied in the file
		"ALTER TABLE other DROP org_id; DROP TABLE another;":                                                     "",
		"CREATE TEMP TABLE invoices (id int); DROP TABLE invoices;":                                              "",
		"CREATE TABLE invoices_2026 PARTITION OF invoices FOR VALUES IN (1);":                                    "",
		"CREATE TABLE support_notes (LIKE invoices);":                                                            one,
		"CREATE TABLE support_notes (LIKE invoices, org_id text);":                                               until,
		"CREATE TABLE support_notes AS SELECT 1 AS org_id;":                                                      one,
		"CREATE TABLE support_notes (id int) INHERITS (invoices);":                                               one,
		"DO $$ BEGIN DROP TABLE invoices; END $$;":                                                               one,
		"DROP SCHEMA public CASCADE;":                                                                            one,
		"DROP TYPE mood CASCADE;":                                                                                one,
		"SELECT create_hypertable('invoices', 'at');":                                                            one,
		"ROLLBACK;": one,
		"CREATE TABLE invoices (id int, org_id text;":                                                    one,
		"SET search_path = app; CREATE TABLE invoices (id int);":                                         one,
		"SET search_path TO \"$user\", public; CREATE TABLE invoices (id int);":                          unscoped,
		"SELECT pg_catalog.set_config('search_path', '', false); CREATE TABLE public.invoices (id int);": unscoped,
		"CREATE FUNCTION f() RETURNS int BEGIN ATOMIC SELECT 1; END; DROP TABLE invoices;":               one,
		"COPY invoices FROM stdin;\n1\t2\n\\.\n":                                                         one,
		"\\i other.sql\n":                                                                                one,
		"BEGIN; INSERT INTO invoices VALUES (1, 'DROP TABLE x;'); UPDATE plans SET code = 'a'; CREATE INDEX CONCURRENTLY i ON invoices (org_id); COMMENT ON TABLE plans IS 'x'; GRANT SELECT ON plans TO r; WITH a AS (SELECT 1) DELETE FROM plans; COMMIT;": "",
		"-- DROP TABLE invoices;\n/* DROP TABLE plans; */": "",
	}
	for file, want := range postgres {
		writeTicketFile(t, "m.sql", file)
		code := 0
		if strings.HasPrefix(want, "- ") {
			code = 1
		}
		out, _ := checked(t, code, "m.sql", "--dialect", "postgres")
		if got := withoutPlaces(out); got != want {
			t.Errorf("%s\ngot  %q\nwant %q", file, got, want)
		}
		if want == one { // and the rest of a file that cannot be read is no finding
			checked(t, 2, "m.sql", "--dialect", "postgres", "--strict")
		}
	}

	writeTicketFile(t, "mysql.yaml", strings.ReplaceAll(strings.Replace(checkPolicy(), "tenantColumn: org_id", "tenantColumn: Org_ID", 1), "public.", "app."))
	for file, want := range map[string]string{
		"CREATE TABLE `support_notes` (`id` int, `org_id` varchar(64), KEY `k` (`org_id`)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;": until,
		"CREATE TABLE support_notes (id int, INDEX org_id (id));":                                                                  denied,
		"CREATE TABLE support_notes LIKE invoices;":                                                                                one,
		"CREATE TABLE support_notes (id int) SELECT * FROM invoices;":                                                              one,
		"CREATE OR REPLACE TABLE invoices (id int);":                                                                               unscoped,
		"ALTER TABLE plans ADD COLUMN (x int, ORG_ID varchar(64));":                                                                shared,
		"ALTER TABLE invoices DROP COLUMN `ORG_ID`, ADD INDEX i (x), ENGINE=InnoDB;":                                               loses,
		"ALTER TABLE invoices CHANGE org_id account_id varchar(64);":                                                               loses,
		"ALTER TABLE invoices CHANGE COLUMN org_id ORG_ID varchar(64);":                                                            one,
		"ALTER TABLE invoices MODIFY note text;":                                                                                   "",
		"ALTER TABLE invoices CONVERT TO CHARACTER SET latin1;":                                                                    one,
		"RENAME TABLE invoices TO old, plans TO invoices;":                                                                         plans,
		"ALTER TABLE invoices RENAME bills;":                                                                                       gone,
		"DROP TEMPORARY TABLE invoices; CREATE TEMPORARY TABLE plans (org_id int); DROP TABLE plans;":                              "",
		"USE other; DROP TABLE invoices; CREATE TABLE app.plans (org_id int);":                                                     shared,
		"DELIMITER //\nCREATE TRIGGER x BEFORE INSERT ON invoices FOR EACH ROW BEGIN DROP TABLE invoices; END//":                   one,
		"CREATE DEFINER=`root`@`localhost` PROCEDURE p() BEGIN DROP TABLE invoices; END;":                                          one,
		"CREATE PROCEDURE p() DROP TABLE invoices;":                                                                                "",
		"SET sql_mode = 'ANSI_QUOTES'; DROP TABLE \"invoices\";":                                                                   one,
		"/*!40101 SET NAMES utf8 */; INSERT INTO invoices VALUES (1); REPLACE INTO plans VALUES ('\\';DROP TABLE plans');":         "",
	} {
		writeTicketFile(t, "m.sql", file)
		code := 0
		if strings.HasPrefix(want, "- ") {
			code = 1
		}
		out, _ := checked(t, code, "m.sql", "--dialect", "mariadb", "--database", "app", "--policy", "mysql.yaml")
		want = strings.NewReplacer("public.", "app.", "org_id", "Org_ID", "kai.policy.yaml", "mysql.yaml").Replace(want)
		if got := withoutPlaces(out); got != want {
			t.Errorf("%s\ngot  %q\nwant %q", file, got, want)
		}
	}

	// MODIFY and CHANGE repeat the type of the tenant column. Each is judged alone, and
	// after the table that the files created.
	const created = "CREATE TABLE invoices (id int, org_id varchar(64));"
	writeTicketFile(t, "int.yaml", strings.Replace(strings.ReplaceAll(checkPolicy(), "public.", "app."), "tenantValueType: text", "tenantValueType: int64", 1))
	for _, c := range []struct{ before, change, policy, want string }{
		{"", "MODIFY org_id bigint", "", loses},
		{"", "MODIFY COLUMN org_id BIGINT NOT NULL", "", loses},
		{"", "MODIFY COLUMN IF EXISTS `ORG_ID` char(36)", "", loses},
		{"", "CHANGE org_id org_id int unsigned", "", loses},
		{"", "CHANGE COLUMN org_id ORG_ID json", "", loses},
		{"", "MODIFY org_id varchar(64)", "int", loses},
		{"", "ADD note text, MODIFY org_id bigint, ADD x int", "", loses},
		{"", "MODIFY org_id varchar(64) NOT NULL", "", one}, // the earlier type is in no file
		{"", "MODIFY org_id bigint NOT NULL", "int", one},
		{"", "MODIFY org_id bool", "int", one},
		{"", "MODIFY org_id char varying(64)", "", one},
		{"", "MODIFY org_id nvarchar(64)", "", one},
		{"", "MODIFY org_id", "", one},
		{created, "MODIFY org_id bigint", "", loses},
		{created, "MODIFY org_id varchar(128)", "", loses},
		{created, "CHANGE org_id org_id varchar(128) NOT NULL", "", loses},
		{created, "MODIFY org_id VARCHAR(64) NOT NULL COMMENT 'collate' FIRST", "", ""},
		{created, "CHANGE COLUMN org_id ORG_ID varchar(64) DEFAULT 'a' AFTER id", "", ""},
		{created, "MODIFY org_id varchar(64) COLLATE utf8mb4_bin", "", one},
		{created, "MODIFY org_id varchar(64) CHARACTER SET utf16", "", one},
		{created, "MODIFY org_id varchar(64) BINARY", "", one},
		{created, "MODIFY org_id nvarchar(64)", "", one},
		{created, "ENGINE=InnoDB DEFAULT CHARSET=utf16, MODIFY org_id varchar(64)", "", one},
		// A new default of the table counts for the whole statement, wherever it stands.
		{created, "MODIFY org_id varchar(64), DEFAULT CHARSET=latin1", "", one},
		{created, "MODIFY org_id varchar(64), COLLATE=utf8mb4_bin", "", one},
		{created, "MODIFY org_id varchar(64), DEFAULT COLLATE utf8mb4_bin", "", one},
		{created, "MODIFY org_id varchar(64), CHARACTER SET latin1", "", one},
		{created, "MODIFY org_id varchar(64), DEFAULT CHARACTER SET = latin1", "", one},
		{created, "MODIFY org_id varchar(64), ENGINE=InnoDB DEFAULT CHARSET=latin1", "", one},
		{created, "CHANGE org_id ORG_ID varchar(64) NOT NULL, ADD x int, CHARSET=latin1", "", one},
		{created, "DROP org_id, ADD org_id varchar(64), MODIFY org_id varchar(64) NOT NULL, CHARSET=latin1", "", one},
		{created, "RENAME TO bills, MODIFY org_id varchar(64), RENAME TO invoices, CHARSET=latin1", "", one},
		{created, "MODIFY org_id bigint, DEFAULT CHARSET=latin1", "", loses},
		{created, "MODIFY org_id varchar(64) NOT NULL, ADD note text COLLATE utf8mb4_bin, COMMENT='charset'", "", ""}, // of another column
		{created + " ALTER TABLE invoices CHARSET=latin1;", "MODIFY org_id varchar(64)", "", one},
		{created + " ALTER TABLE plans CHARSET=latin1;", "MODIFY org_id varchar(64)", "", ""}, // of another table
		// CREATE TABLE IF NOT EXISTS does nothing to a table that is there already.
		{"CREATE TABLE IF NOT EXISTS invoices (org_id varchar(64));", "MODIFY org_id varchar(64) NOT NULL", "", one},
		{"CREATE TABLE IF NOT EXISTS invoices (org_id varchar(64));", "CHANGE org_id org_id varchar(64) NOT NULL", "", one},
		{"CREATE TABLE IF NOT EXISTS invoices (org_id varchar(64));", "MODIFY org_id varchar(128)", "", one},
		{"CREATE TABLE IF NOT EXISTS invoices (org_id varchar(64));", "MODIFY org_id bigint", "", loses},
		{"CREATE TABLE IF NOT EXISTS invoices (id int);", "ADD COLUMN IF NOT EXISTS org_id varchar(64), MODIFY org_id varchar(64) NOT NULL", "", one},
		{"CREATE TABLE IF NOT EXISTS bills (org_id varchar(64)); DROP TABLE invoices; RENAME TABLE bills TO invoices;", "MODIFY org_id varchar(64) NOT NULL", "", one},
		{created + " CREATE TABLE IF NOT EXISTS invoices (org_id varchar(32));", "MODIFY org_id varchar(64) NOT NULL", "", ""},
		{"DROP TABLE IF EXISTS invoices; CREATE TABLE IF NOT EXISTS invoices (org_id varchar(64));", "MODIFY org_id varchar(64) NOT NULL", "", ""},
		{"CREATE TABLE IF NOT EXISTS invoices (org_id int);", "DROP org_id, ADD COLUMN IF NOT EXISTS org_id varchar(64), MODIFY org_id varchar(64) NOT NULL", "", ""},
		{"CREATE TABLE IF NOT EXISTS invoices (id int);", "ADD COLUMN org_id varchar(64), MODIFY org_id varchar(64) NOT NULL", "", ""},
		{created, "DROP org_id, ADD org_id bigint, MODIFY org_id bigint NOT NULL", "", ""},
		{created, "ADD COLUMN IF NOT EXISTS org_id bigint, MODIFY org_id varchar(64) NOT NULL", "", ""},
		{created, "RENAME COLUMN org_id TO o, CHANGE o org_id varchar(99), MODIFY org_id varchar(99) NOT NULL", "", ""},
		{created, "RENAME COLUMN org_id TO o, RENAME COLUMN o TO org_id, MODIFY org_id varchar(64)", "", one},
		{"CREATE TABLE bills (org_id varchar(64)); DROP TABLE invoices; RENAME TABLE bills TO invoices;", "MODIFY org_id text", "", loses},
		{"CREATE TABLE bills (org_id varchar(64)); DROP TABLE invoices; RENAME TABLE bills TO invoices;", "MODIFY org_id varchar(64) NOT NULL", "", ""},
		{"CREATE TABLE invoices (org_id varchar(64) COLLATE ascii_bin);", "MODIFY org_id varchar(64) COLLATE ascii_bin NOT NULL", "", ""},
		{"CREATE TABLE invoices (org_id INTEGER(11) SIGNED) CHARSET=utf8mb4;", "MODIFY org_id int NOT NULL, COLLATE=utf8mb4_bin, MODIFY org_id int(10)", "int", ""},
		{"CREATE TABLE invoices (org_id int);", "MODIFY org_id int unsigned", "int", loses},
		{"CREATE TABLE invoices (org_id int);", "MODIFY org_id bigint", "int", loses},
		{"CREATE TEMPORARY TABLE invoices (org_id int);", "MODIFY org_id bigint, MODIFY org_id varchar(64)", "", ""},
	} {
		writeTicketFile(t, "m.sql", c.before+"\nALTER TABLE invoices "+c.change+";")
		code, strict := 0, 0
		if c.want == loses {
			code, strict = 1, 1
		} else if c.want == one {
			strict = 2
		}
		policy := cmp.Or(c.policy, "mysql") + ".yaml"
		out, _ := checked(t, code, "m.sql", "--dialect", "mysql", "--database", "app", "--policy", policy)
		want := strings.ReplaceAll(c.want, "public.", "app.")
		if policy == "mysql.yaml" {
			want = strings.ReplaceAll(want, "org_id", "Org_ID")
		}
		if got := withoutPlaces(out); got != want || c.want == loses && !strings.Contains(out, "  at m.sql:2\n") {
			t.Errorf("%s %s\ngot  %q\nwant %q", c.before, c.change, out, want)
		}
		for _, dialect := range []string{"mysql", "mariadb"} {
			checked(t, strict, "m.sql", "--dialect", dialect, "--database", "app", "--policy", policy, "--strict")
		}
	}

	// An option of the table counts for the whole statement. So it leaves the same column in
	// front of the other actions and behind them, and the later statements read the same.
	const legacy, options = "CREATE TABLE invoices (legacy varchar(64));", "DEFAULT CHARSET=latin1; DEFAULT CHARACTER SET = latin1; COLLATE=latin1_bin; ENGINE=InnoDB CHARSET=latin1"
	for _, c := range []struct{ before, actions, options, then, lines string }{ // lines are those of the statements that are not read
		{legacy, "CHANGE legacy org_id varchar(64)", options, "MODIFY org_id varchar(64) NOT NULL", ""},
		{legacy, "ADD org_id varchar(64)", options, "MODIFY org_id varchar(64) NOT NULL", ""},
		{legacy, "ADD x int, CHANGE legacy org_id varchar(64), ADD y int", options, "CHANGE org_id ORG_ID varchar(64) NOT NULL", ""},
		{legacy, "CHANGE legacy org_id varchar(64) COLLATE ascii_bin", options, "MODIFY org_id varchar(64) COLLATE ascii_bin NOT NULL", ""},
		{legacy, "CHANGE legacy org_id varchar(64) COLLATE ascii_bin", options, "MODIFY org_id varchar(64) NOT NULL", "3"},
		{legacy, "CHANGE legacy org_id varchar(64)", options, "MODIFY org_id varchar(64) CHARACTER SET utf8mb4", "3"},
		{legacy, "CHANGE legacy org_id varchar(64)", options, "MODIFY org_id varchar(64), CHARSET=utf8mb4", "3"},
		{created, "MODIFY org_id varchar(64)", options, "MODIFY org_id varchar(64) NOT NULL", "2"},
		{created, "CHANGE org_id org_id varchar(64)", options, "MODIFY org_id varchar(64) NOT NULL", "2"},
		{created, "ADD x int", options, "MODIFY org_id varchar(64) NOT NULL", "3"}, // the old default is not the new one
		{created, "RENAME TO bills, RENAME TO invoices", options, "MODIFY org_id varchar(64) NOT NULL", "3"},
		{created, "ADD COLUMN IF NOT EXISTS org_id varchar(64)", options, "MODIFY org_id varchar(64) NOT NULL", "3"},
		// CONVERT TO is not read, and it changes a column with a character set of its own too.
		{legacy, "CHANGE legacy org_id varchar(64)", "CONVERT TO CHARACTER SET latin1", "MODIFY org_id varchar(64) NOT NULL", "2 3"},
		{legacy, "CHANGE legacy org_id varchar(64) CHARACTER SET utf8mb4", "CONVERT TO CHARACTER SET latin1", "MODIFY org_id varchar(64) CHARACTER SET utf8mb4", "2 3"},
	} {
		for _, option := range strings.Split(c.options, "; ") {
			for _, actions := range []string{c.actions + ", " + option, option + ", " + c.actions} {
				writeTicketFile(t, "m.sql", c.before+"\nALTER TABLE invoices "+actions+";\nALTER TABLE invoices "+c.then+";")
				strict := 0
				if c.lines != "" {
					strict = 2
				}
				for _, dialect := range []string{"mysql", "mariadb"} {
					_, diag := checked(t, strict, "m.sql", "--dialect", dialect, "--database", "app", "--policy", "mysql.yaml", "--strict")
					var lines []string
					for _, m := range unreadLine.FindAllStringSubmatch(diag, -1) {
						lines = append(lines, m[1])
					}
					if got := strings.Join(lines, " "); got != c.lines {
						t.Errorf("%s: %s %s; %s: not read: %q, want %q", dialect, c.before, actions, c.then, got, c.lines)
					}
				}
			}
		}
	}

	// A shared table must not have the tenant column. A new type for that column says that
	// it has one, unless a later statement drops it, so the statement is not read.
	const two = "2 statements were not read\n"
	for _, c := range []struct{ dialect, file, want string }{
		{"mysql", "ALTER TABLE plans MODIFY org_id BIGINT;", one},
		{"mysql", "ALTER TABLE plans MODIFY COLUMN org_id BIGINT NOT NULL, ADD x int;", one},
		{"mysql", "ALTER TABLE plans CHANGE org_id ORG_ID BIGINT;", one},
		{"mysql", "ALTER TABLE plans MODIFY org_id BIGINT, MODIFY org_id INT, CONVERT TO CHARACTER SET latin1;", one},
		{"mysql", "ALTER TABLE plans MODIFY org_id BIGINT; ALTER TABLE plans MODIFY org_id INT;", two},
		{"mysql", "ALTER TABLE plans MODIFY org_id BIGINT; CALL f();", two},
		{"mysql", "ALTER TABLE plans MODIFY org_id varchar(64);", one},
		{"mysql", "ALTER TABLE plans MODIFY note text, ALTER org_id SET DEFAULT 'a';", ""},
		{"mysql", "CREATE TABLE plans (code int, org_id varchar(64)); ALTER TABLE plans MODIFY org_id BIGINT;", shared},
		{"mysql", "ALTER TABLE plans MODIFY org_id BIGINT; ALTER TABLE plans DROP org_id;", ""},
		{"mysql", "ALTER TABLE plans MODIFY org_id BIGINT; DROP TABLE plans; CREATE TABLE plans (code int);", ""},
		{"mysql", "ALTER TABLE bills MODIFY org_id BIGINT; DROP TABLE plans; RENAME TABLE bills TO plans;", one},
		{"mysql", "ALTER TABLE bills MODIFY org_id BIGINT;", ""}, // in no list
		{"postgres", "ALTER TABLE plans ALTER COLUMN org_id TYPE uuid USING org_id::uuid;", one},
		{"postgres", "ALTER TABLE plans ALTER org_id SET DATA TYPE bigint; ALTER TABLE plans DROP org_id;", ""},
		{"postgres", "ALTER TABLE plans ADD org_id text; ALTER TABLE plans ALTER org_id TYPE uuid;", shared},
		{"postgres", "ALTER TABLE plans ALTER org_id SET NOT NULL;", ""},
	} {
		writeTicketFile(t, "m.sql", c.file)
		dialects, args, want := []string{c.dialect}, []string{"m.sql"}, c.want
		if c.dialect == "mysql" {
			dialects, args = []string{"mysql", "mariadb"}, []string{"m.sql", "--database", "app", "--policy", "mysql.yaml"}
			want = strings.NewReplacer("public.", "app.", "org_id", "Org_ID", "kai.policy.yaml", "mysql.yaml").Replace(want)
		}
		code, strict := 0, 2
		if c.want == shared {
			code, strict = 1, 1
		} else if c.want == "" {
			strict = 0
		}
		for _, dialect := range dialects {
			out, diag := checked(t, code, append(args, "--dialect", dialect)...)
			if got := withoutPlaces(out); got != want || c.want == one && !strings.Contains(diag, "at m.sql:1: not read: ALTER TABLE\n") {
				t.Errorf("%s: %s\ngot  %q\nwant %q\n%s", dialect, c.file, got, want, diag)
			}
			checked(t, strict, append(args, "--dialect", dialect, "--strict")...)
		}
	}

	t.Run("files in order", func(t *testing.T) {
		writeTicketFile(t, "1.sql", "CREATE TABLE support_notes (id int);\nDROP TABLE invoices;\n")
		writeTicketFile(t, "2.sql", "\nALTER TABLE support_notes ADD COLUMN org_id text;\nCREATE TABLE invoices (\n  org_id text\n);\nVACUUM;\nCALL f();")
		out, diag := checked(t, 0, "1.sql", "2.sql", "--dialect", "postgres")
		if out != until+"  at 2.sql:2\n"+one {
			t.Error(out)
		}
		contains(t, diag, "at 2.sql:7: not read: CALL\n", "kai check: 2 files, 2 tables named, 0 errors. This looks at tables only and proves nothing about a query.\n")
		out, _ = checked(t, 1, "2.sql", "1.sql", "--dialect", "postgres", "--strict") // an error comes before --strict
		contains(t, out, gone+"  at 1.sql:2\n")
		out, _ = checked(t, 1, "2.sql", "1.sql", "--dialect", "postgres", "--json")
		got := decoded(t, out)
		if findings := got["findings"].([]any); len(findings) != 3 || findings[0].(map[string]any)["rule"] != "table_gone" || got["schema"] != "kaizen.check/v1" || len(got["unread"].([]any)) != 1 {
			t.Error(out)
		}
		// The place of a new type is the statement that gives it, not the table's own.
		writeTicketFile(t, "3.sql", "\n\nALTER TABLE invoices ALTER COLUMN org_id TYPE uuid;\n")
		out, _ = checked(t, 1, "2.sql", "3.sql", "--dialect", "postgres")
		contains(t, out, loses+"  at 3.sql:3\n")
	})
	t.Run("refusals", func(t *testing.T) {
		writeTicketFile(t, "m.sql", "CREATE TABLE x (id int);")
		writeTicketFile(t, "empty.yaml", policyYAML("org_id", nil, nil))
		writeTicketFile(t, "bom.sql", "\xEF\xBB\xBFSELECT 1;")
		for want, args := range map[string][]string{
			"needs at least one SQL file":             {"--dialect", "postgres"},
			"policy_dialect_required":                 {"m.sql"},
			"--dialect must be":                       {"m.sql", "--dialect", "sqlite"},
			"--database is for MySQL":                 {"m.sql", "--dialect", "postgres", "--database", "app"},
			"m.sql:1: a table name without a d":       {"m.sql", "--dialect", "mysql", "--policy", "mysql.yaml"},
			"cannot read none.sql":                    {"none.sql", "--dialect", "postgres"},
			"none.yaml":                               {"m.sql", "--dialect", "postgres", "--policy", "none.yaml"},
			"empty.yaml:6:18: policy_allowlist_empty": {"m.sql", "--dialect", "postgres", "--policy", "empty.yaml"},
			"bom.sql: ":                               {"bom.sql", "--dialect", "postgres"},
			"--format must be text or github":         {"m.sql", "--dialect", "postgres", "--format", "json"},
			"choose --json or --format":               {"m.sql", "--dialect", "postgres", "--format", "text", "--json"},
		} {
			out, diag := checked(t, 2, args...)
			if contains(t, diag, want); out != "" {
				t.Error(out)
			}
		}
		// The saved setup names the dialect.
		a := newAPI(t)
		a.saved()
		writeTicketFile(t, policyFilename, checkPolicy())
		writeTicketFile(t, "m.sql", "CREATE TABLE support_notes (id int);")
		out, _ := checked(t, 0, "m.sql")
		contains(t, out, denied)
		a.want()
	})
}

var unreadLine = regexp.MustCompile(`at m\.sql:(\d+): not read: `)

// withoutPlaces drops the lines that say where a finding is.
func withoutPlaces(out string) string {
	lines := slices.DeleteFunc(strings.SplitAfter(out, "\n"), func(line string) bool { return strings.HasPrefix(line, "  at ") })
	return strings.Join(lines, "")
}

func TestCheckGithubEscaping(t *testing.T) {
	setup(t)
	t.Chdir(t.TempDir())
	writeTicketFile(t, policyFilename, checkPolicy())
	const evil = "x%0A::error::owned\n::error::owned ##[error]owned"
	if err := os.Mkdir("a,b:c%0A", 0700); err != nil {
		t.Fatal(err)
	}
	names := []string{"a,b:c%0A/m.sql", "::error::n.sql", "x\n::error::owned.sql", "##[error]owned.sql"}
	for i, name := range names {
		writeTicketFile(t, name, fmt.Sprintf("CREATE TABLE \"%s\" (id int);\nCREATE TABLE \"%s\".t (org_id text);\nCREATE TABLE ok%d (id int);\nDO 'x';", evil, evil, i))
	}
	for _, format := range []string{"github", "text"} {
		out, diag := checked(t, 0, append(slices.Clone(names), "--dialect", "postgres", "--format", format)...)
		for _, line := range strings.Split(strings.TrimSuffix(out+diag, "\n"), "\n") {
			line = strings.TrimSpace(line) // as the runner does
			if strings.Contains(line, "##[") || strings.HasPrefix(line, "::error") || strings.HasPrefix(line, "::") && format == "text" {
				t.Errorf("%s: a workflow command: %q", format, line)
			}
		}
		lacks(t, out, "owned")
		if format == "text" {
			contains(t, out, "+ table #1 has no org_id and is not in kai.policy.yaml -> denied by default\n", "+ table #2 has org_id")
			continue
		}
		contains(t, out, "::notice file=a%2Cb%3Ac%250A/m.sql,line=5::+ table public.ok0 has no org_id and is not in kai.policy.yaml -> denied by default\n",
			"::notice file=%3A%3Aerror%3A%3An.sql,line=5::+ table public.ok1", "::notice file=file #3,line=5::+ table public.ok2", "::notice file=file #4,line=5::+ table public.ok3",
			"::warning::4 statements were not read\n")
	}
	if got := workflowCommand(checkFinding{Level: levelError, Text: "a%b\r\nc", File: "d%e\r\n,:", Line: 7}); got != "::error file=d%25e%0D%0A%2C%3A,line=7::a%25b%0D%0Ac\n" {
		t.Error(got)
	}
}

// Each command of a project has a help text with its exit codes, and the list of
// commands names it.
func TestProjectCommandHelp(t *testing.T) {
	newAPI(t)
	root, _ := run(t, 0, "", "--help")
	for name, codes := range map[string]string{"init": "012567", "ask": "012346789", "check": "012", "pilot": "012"} {
		out, _ := runTicket(t, 0, "", name, "--help")
		contains(t, out, "Usage: kai "+name+" ", "\nExit codes:\n")
		_, list, _ := strings.Cut(out, "\nExit codes:\n")
		list, _, _ = strings.Cut(list, "\n\n")
		got := ""
		for _, line := range strings.Split(list, "\n") {
			got += strings.TrimSpace(line)[:1]
		}
		if got != codes {
			t.Errorf("kai %s --help has the exit codes %s, want %s", name, got, codes)
		}
		contains(t, root, "\n  "+name+" ")
	}
	out, _ := runTicket(t, 0, "", "preview", "--help")
	contains(t, out, "Usage: kai preview ", "Exit codes are those of kai ask.")
	contains(t, root, "\n  preview ", "\n  meanings [draft] ", "\n  meanings pull | push ", "\n  meanings suggest --table ")
	lacks(t, root, "kai verify", "suggestions", "--self-test", "--refresh-facts")
}
