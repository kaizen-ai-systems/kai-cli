//go:build unix && !solaris && !aix

// kaizen-gated-suite: postgres_integration mysql_integration
package cli

import (
	"crypto/rand"
	"database/sql"
	"maps"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/kaizen-ai-systems/kai-cli/internal/scan"
)

// liveScan runs the command on a real catalog with a real password. The API is the
// fake one: it requires the request and gives a golden answer.
func liveScan(t *testing.T, a *scanAPI, password, request, answer string, args ...string) scanValue {
	t.Helper()
	a.reply = func(*http.Request) (*http.Response, error) {
		if got := string(a.bodies[len(a.bodies)-1]); got != request {
			t.Errorf("got  %s\nwant %s", got, request)
		}
		return response(200, answer)
	}
	out, diag := runScan(t, 0, "", append([]string{"--db-env", "LOCAL_DB", "--approve-metadata", "--json"}, args...)...)
	a.sent(1)
	v := scanJSON(t, out)
	if v.Input.Kind != "database" || v.Input.Server == nil || len(v.Saved) != 2 || v.Error != nil {
		t.Errorf("%+v", v)
	}
	text, _ := runScan(t, 0, "", append([]string{"--db-env", "LOCAL_DB", "--dry-run"}, args...)...)
	a.sent(0)
	if !strings.HasPrefix(text, "Dry run: kai read the database with fixed read-only statements.") || !strings.Contains(text, " visible to this role, ") || !strings.Contains(text, *v.Input.Server) {
		t.Error(text)
	}
	suite, report := savedIDs(t, ".kai")
	if suite != report {
		t.Errorf("%s and %s", suite, report)
	}
	for _, name := range []string{"tenant-tests.json", "kai-scan.md"} {
		out += fileText(t, ".kai/"+name)
	}
	if password == "" || strings.Contains(out+diag+text, password) {
		t.Error("the password is in an output")
	}
	return v
}

func findings(v scanValue) map[string][]scan.Finding {
	found := make(map[string][]scan.Finding)
	for _, f := range v.Findings {
		found[f.ID] = append(found[f.ID], f)
	}
	return found
}

func TestLiveScanEndToEnd(t *testing.T) {
	t.Run("postgres", func(t *testing.T) {
		db, dsn := ticketPostgres(t)
		role, password := "kai_scan_"+strings.ToLower(rand.Text()), rand.Text()
		ticketExec(t, db, shopDDL+`CREATE TABLE public.hidden (id int PRIMARY KEY, org_id text);
			ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
			CREATE VIEW public.v_inv WITH (security_invoker = true) AS SELECT * FROM public.invoices;
			CREATE VIEW public.v_open AS SELECT * FROM public.invoices;
			CREATE VIEW public.v_outer_definer AS SELECT * FROM public.v_inv;
			CREATE VIEW public.v_outer_invoker WITH (security_invoker = true) AS SELECT * FROM public.v_open;
			CREATE MATERIALIZED VIEW public.mv AS SELECT * FROM public.invoices;
			CREATE VIEW public.v_hidden AS SELECT * FROM public.hidden;
			CREATE ROLE `+role+` LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '`+password+`';`)
		t.Cleanup(func() { ticketExec(t, db, `DROP OWNED BY `+role+`; DROP ROLE `+role) })
		ticketExec(t, db, `GRANT SELECT ON ALL TABLES IN SCHEMA public TO `+role+`; REVOKE SELECT ON public.hidden FROM `+role)
		limited := *dsn
		limited.User = url.UserPassword(role, password)

		a := newScanAPI(t)
		t.Setenv("LOCAL_DB", limited.String())
		v := liveScan(t, a, password, scanFixture(t, "full.postgres.request.json"), scanFixture(t, "full.postgres.response.json"))
		if v.Upload.SHA256 != shopSHA256 || v.Counts.Tables != 3 || v.Counts.ForeignKeys != 2 || v.Counts.Direct != 3 {
			t.Errorf("%+v %+v", v.Upload, v.Counts)
		}
		found := findings(v)
		if got := found["view_owner_rights"]; len(got) != 1 || strings.Join(got[0].Objects, " ") != "public.v_open public.invoices" || len(got[0].Path) != 1 || got[0].Path[0] != (scan.PathView{Relation: "public.v_outer_invoker", Kind: "view", SecurityInvoker: true}) {
			t.Errorf("owner rights: %+v", got)
		}
		if got := found["matview_stored_rows"]; len(got) != 1 || strings.Join(got[0].Objects, " ") != "public.mv public.invoices" {
			t.Errorf("stored rows: %+v", got)
		}
		if got := found["view_path_unknown"]; len(got) != 1 || got[0].Objects[0] != "public.v_hidden" || !strings.Contains(got[0].Message, "(not visible to this role)") {
			t.Errorf("unknown path: %+v", got)
		}
		for _, f := range v.Findings {
			if strings.Contains(strings.Join(f.Objects, " ")+f.Message, "public.hidden") {
				t.Errorf("a hidden table: %+v", f)
			}
		}
		if len(found["rls_not_forced"]) != 1 || len(found["rls_no_policy"]) != 1 {
			t.Errorf("row-level security: %+v", found)
		}
	})
	t.Run("mysql", func(t *testing.T) { mysqlEndToEnd(t, liveMySQLDSN(t), "mysql") })
	t.Run("mariadb", func(t *testing.T) { mysqlEndToEnd(t, liveMariaDBDSN(t), "mariadb") })
}

func liveMySQLDSN(t *testing.T) string {
	dsn := os.Getenv("KZ_MYSQL_TEST_DSN")
	if dsn == "" {
		t.Skip("KZ_MYSQL_TEST_DSN is not set")
	}
	return dsn
}

func liveMariaDBDSN(t *testing.T) string {
	dsn := os.Getenv("KZ_MARIADB_TEST_DSN")
	if dsn == "" {
		t.Skip("KZ_MARIADB_TEST_DSN is not set")
	}
	return dsn
}

// liveMySQLUser makes a database with the tables, where %s is its name, and a user
// without a privilege. cfg is the DSN of that user.
func liveMySQLUser(t *testing.T, dsn, tables string) (admin *sql.DB, name string, cfg *mysql.Config) {
	t.Helper()
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatal("cannot read the test DSN")
	}
	cfg.MultiStatements = true
	if admin, err = sql.Open("mysql", cfg.FormatDSN()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	name = "kai_scan_" + strings.ToLower(rand.Text())
	user, password := "kai_"+strings.ToLower(rand.Text())[:12], rand.Text()
	ticketExec(t, admin, "CREATE DATABASE "+name+" CHARACTER SET utf8mb4")
	t.Cleanup(func() { ticketExec(t, admin, "DROP DATABASE "+name) })
	ticketExec(t, admin, strings.ReplaceAll(tables, "%s", name)+`CREATE USER `+user+` IDENTIFIED BY '`+password+`'`)
	t.Cleanup(func() { ticketExec(t, admin, "DROP USER "+user) })
	cfg.User, cfg.Passwd, cfg.DBName, cfg.MultiStatements = user, password, name, false
	return admin, name, cfg
}

func mysqlEndToEnd(t *testing.T, dsn, dialect string) {
	tables := "CREATE TABLE `%s`.`orders` (`id` bigint NOT NULL, `account_id` bigint NOT NULL, `amount` decimal(12,2) DEFAULT NULL, `state` varchar(20) DEFAULT NULL, " +
		"`payment_code` varchar(20) DEFAULT NULL, `ordered_on` date DEFAULT NULL, `buyer_id` bigint DEFAULT NULL, PRIMARY KEY (`id`)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n" +
		"CREATE TABLE `%s`.`flags` (`id` bigint NOT NULL, `account_id` tinyint(1) DEFAULT NULL, PRIMARY KEY (`id`)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n"
	admin, name, cfg := liveMySQLUser(t, dsn, tables)
	ticketExec(t, admin, `GRANT SELECT ON `+name+`.* TO `+cfg.User)

	a := newScanAPI(t)
	t.Setenv("LOCAL_DB", cfg.FormatDSN())
	request := strings.ReplaceAll(scanFixture(t, "one_table.mysql.request.json"), "shop.", name+".")
	answer := strings.ReplaceAll(scanFixture(t, "one_table.mysql.response.json"), "shop.", name+".")
	if dialect == "mariadb" { // its corpus differs, so the answer is one without a result
		request = strings.Replace(request, `"dialect":"mysql"`, `"dialect":"mariadb"`, 1)
		answer = strings.Replace(scanFixture(t, "no_binding.names.response.json"), `"dialect":"postgres"`, `"dialect":"mariadb"`, 1)
	}
	v := liveScan(t, a, cfg.Passwd, request, answer, "--dialect", dialect)
	found := findings(v)
	if len(found) != 2 || len(found["tenant_type_unsupported"]) != 1 || found["tenant_type_unsupported"][0].Objects[0] != name+".flags" || len(found["nullable_tenant_column"]) != 1 {
		t.Errorf("%+v", v.Findings)
	}
	if v.Counts.NotSent.Tables.TenantTypeUnsupported != 1 || v.Counts.Direct != 2 {
		t.Errorf("%+v", v.Counts)
	}

	// The file of the same schema has the same findings and the same request.
	writeTicketFile(t, "same.sql", strings.ReplaceAll(tables, "%s", name))
	out, diag := runScan(t, 0, "", "--ddl", "same.sql", "--dialect", dialect, "--dry-run", "--json")
	file := scanJSON(t, out)
	if string(file.Upload.Body) != request || file.Upload.SHA256 != v.Upload.SHA256 || file.Counts != v.Counts || len(file.Findings) != len(v.Findings) || file.Tenant.Inferred != v.Tenant.Inferred {
		t.Errorf("file %s\ncatalog %+v", out, v)
	}
	for i, f := range file.Findings {
		if got := v.Findings[i]; f.ID != got.ID || f.Message != got.Message {
			t.Errorf("file %+v, catalog %+v", f, got)
		}
	}
	if !strings.Contains(diag, "MySQL and MariaDB have no row-level security") {
		t.Error(diag)
	}
}

// visibility is what a scan of LOCAL_DB says about the tables that have no path to a
// tenant column. No output has the name of something that the role cannot see.
func visibility(t *testing.T, a *scanAPI, unscoped, unknown string, keys int, args ...string) scanValue {
	t.Helper()
	args = append([]string{"--db-env", "LOCAL_DB", "--dry-run"}, args...)
	out, _ := runScan(t, 0, "", append(args, "--json")...)
	v, found := scanJSON(t, out), make(map[string]string)
	for _, f := range v.Findings {
		if found[f.ID] = f.Severity + " " + strings.Join(f.Objects, " "); f.ID == "unscoped_table" || f.ID == "fk_path_unknown" {
			continue
		}
		delete(found, f.ID)
	}
	want := make(map[string]string)
	if unscoped != "" {
		want["unscoped_table"] = "HIGH " + unscoped
	}
	if unknown != "" {
		want["fk_path_unknown"] = "INFO " + unknown
	}
	if !maps.Equal(found, want) || v.Counts.Unscoped != len(strings.Fields(unscoped)) || v.Counts.Unknown != len(strings.Fields(unknown)) || v.Counts.Unfollowed != keys {
		t.Errorf("%v: %v, want %v\n%+v", args, found, want, v.Counts)
	}
	if strings.Contains(out, `"unfollowedForeignKeys"`) != (keys > 0) {
		t.Errorf("%v: %s", args, out)
	}
	for _, format := range [][]string{nil, {"--md"}, {"--md", "--redact-names"}} {
		text, diag := runScan(t, 0, "", append(args, format...)...)
		text += diag
		flat := strings.Join(strings.Fields(text), " ") // the terminal folds lines
		if strings.Contains(flat, "1 foreign key has a table or a column that this role cannot see, so kai could not follow it.") != (keys == 1) ||
			strings.Contains(flat, " unknown") != (unknown != "") {
			t.Errorf("%v %v: %s", args, format, text)
		}
		out += text
	}
	if strings.Contains(out, "hidden_") {
		t.Errorf("%v: a hidden name in an output:\n%s", args, out)
	}
	a.sent(0)
	return v
}

// A table whose only path leads to something that the role cannot see is no finding
// of a missing path. One whose path is only left out of the selection still is.
func TestLiveScanVisibility(t *testing.T) {
	t.Run("postgres", func(t *testing.T) {
		db, dsn := ticketPostgres(t)
		role, password := "kai_scan_"+strings.ToLower(rand.Text()), rand.Text()
		ticketExec(t, db, shopDDL+`CREATE SCHEMA hidden_schema;
			CREATE TABLE hidden_schema.hidden_parent (id int PRIMARY KEY, org_id text);
			CREATE TABLE public.attachments (id int PRIMARY KEY, up int REFERENCES hidden_schema.hidden_parent);
			CREATE TABLE public.notes (id int PRIMARY KEY, up bigint REFERENCES public.invoices);
			CREATE TABLE public.regions (id int PRIMARY KEY);
			CREATE TABLE public.thumbnails (id int PRIMARY KEY, up int REFERENCES public.attachments);
			CREATE SCHEMA billing;
			CREATE TABLE billing.fees (id int PRIMARY KEY, up bigint REFERENCES public.invoices);
			CREATE ROLE `+role+` LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '`+password+`';`)
		t.Cleanup(func() { ticketExec(t, db, `DROP OWNED BY `+role+`; DROP ROLE `+role) })
		ticketExec(t, db, `GRANT SELECT ON ALL TABLES IN SCHEMA public, billing TO `+role)
		limited := *dsn
		limited.User = url.UserPassword(role, password)
		a := newScanAPI(t)
		t.Setenv("LOCAL_DB", limited.String())

		v := visibility(t, a, "public.regions", "public.attachments public.thumbnails", 1)
		if string(v.Upload.Body) != scanFixture(t, "full.postgres.request.json") || v.Upload.SHA256 != shopSHA256 {
			t.Errorf("the request is another one: %s", v.Upload.Body)
		}
		visibility(t, a, "", "public.attachments", 1, "--tables", "public.attachments,public.invoices", "--tenant-col", "org_id")
		visibility(t, a, "public.notes", "", 0, "--tables", "public.notes,public.customers", "--tenant-col", "org_id")
		visibility(t, a, "billing.fees", "", 0, "--schemas", "billing", "--tenant-col", "org_id")
		// The same key, when the role can see its parent in a schema that is not selected.
		ticketExec(t, db, `GRANT SELECT ON hidden_schema.hidden_parent TO `+role)
		visibility(t, a, "public.attachments public.regions public.thumbnails", "", 0)
	})
	for dialect, dsn := range map[string]func(*testing.T) string{"mysql": liveMySQLDSN, "mariadb": liveMariaDBDSN} {
		t.Run(dialect, func(t *testing.T) {
			admin, name, cfg := liveMySQLUser(t, dsn(t), `CREATE TABLE %s.hidden_parent (id int PRIMARY KEY, org_id int);
				CREATE TABLE %s.invoices (id int PRIMARY KEY, org_id int NOT NULL);
				CREATE TABLE %s.attachments (id int PRIMARY KEY, up int, FOREIGN KEY (up) REFERENCES %s.hidden_parent (id));
				CREATE TABLE %s.notes (id int PRIMARY KEY, up int, FOREIGN KEY (up) REFERENCES %s.invoices (id));
				CREATE TABLE %s.thumbnails (id int PRIMARY KEY, up int, FOREIGN KEY (up) REFERENCES %s.attachments (id));
				CREATE TABLE %s.drafts (id int PRIMARY KEY, hidden_up int, FOREIGN KEY (hidden_up) REFERENCES %s.invoices (id));`)
			for _, table := range []string{"invoices", "attachments", "notes", "thumbnails"} {
				ticketExec(t, admin, "GRANT SELECT ON "+name+"."+table+" TO "+cfg.User)
			}
			a := newScanAPI(t)
			t.Setenv("LOCAL_DB", cfg.FormatDSN())
			visibility(t, a, "", name+".attachments "+name+".thumbnails", 1, "--dialect", dialect, "--tenant-col", "org_id")
			visibility(t, a, name+".notes", "", 0, "--dialect", dialect, "--tenant-col", "org_id", "--tables", name+".notes")
			ticketExec(t, admin, "GRANT SELECT ON "+name+".hidden_parent TO "+cfg.User)
			// Now the parent is a table of the scan, and its name is no secret.
			out, _ := runScan(t, 0, "", "--db-env", "LOCAL_DB", "--dry-run", "--json", "--dialect", dialect, "--tenant-col", "org_id")
			if v := scanJSON(t, out); v.Counts.ViaFK != 3 || v.Counts.Unknown+v.Counts.Unfollowed+v.Counts.Unscoped != 0 {
				t.Errorf("%+v", v.Counts)
			}
			// A foreign key whose one column is hidden. MariaDB does not say that it is there.
			ticketExec(t, admin, "GRANT SELECT (id) ON "+name+".drafts TO "+cfg.User)
			keys, notes := 1, "1 foreign key has a table or a column that this role cannot see"
			if dialect == "mariadb" {
				keys, notes = 0, "MariaDB lists no foreign keys for 1 table to this role"
			}
			args := []string{"--dialect", dialect, "--tenant-col", "org_id", "--tables", name + ".drafts," + name + ".invoices"}
			visibility(t, a, "", name+".drafts", keys, args...)
			if out, _ := runScan(t, 0, "", append([]string{"--db-env", "LOCAL_DB", "--dry-run", "--md"}, args...)...); !strings.Contains(out, "- "+notes) {
				t.Errorf("no note %q:\n%s", notes, out)
			}
		})
	}
	// MariaDB has a row of its own for each kind of grant. A table without a foreign key on
	// which the role has a privilege as a whole has no path, whatever it was granted for a
	// column before.
	t.Run("mariadb, grants of two kinds", func(t *testing.T) {
		dsn := liveMariaDBDSN(t)
		for _, grant := range []string{"SELECT ON *.* TO %u", "SELECT ON %s.* TO %u", "SELECT ON %s.orders TO %u", "INSERT ON %s.* TO %u", "SELECT (id) ON %s.orders TO %u WITH GRANT OPTION"} {
			admin, name, cfg := liveMySQLUser(t, dsn, "CREATE TABLE %s.orders (id int PRIMARY KEY, total int);")
			a := newScanAPI(t)
			t.Setenv("LOCAL_DB", cfg.FormatDSN())
			args := []string{"--dialect", "mariadb", "--tenant-col", "org_id", "--tables", name + ".orders"}
			ticketExec(t, admin, "GRANT SELECT (id) ON "+name+".orders TO "+cfg.User)
			visibility(t, a, "", name+".orders", 0, args...)
			ticketExec(t, admin, "GRANT "+strings.NewReplacer("%s", name, "%u", cfg.User).Replace(grant))
			visibility(t, a, name+".orders", "", 0, args...)
		}
	})
}

// A schema with domains and with short type names gives the same scan from its file
// and from the database that it makes.
func TestLiveScanFileParity(t *testing.T) {
	const ddl = `CREATE DOMAIN public.tenant_code AS text;
CREATE TABLE public.accounts (id bigint PRIMARY KEY, org_id text NOT NULL, label public.tenant_code, opened timestamp, closed timestamp(3), starts time, ends time(0), seen timestamp with time zone);
CREATE TABLE public.ledgers (id bigint PRIMARY KEY, org_id public.tenant_code NOT NULL, amount numeric(12,2));
`
	db, dsn := ticketPostgres(t)
	ticketExec(t, db, ddl)
	a := newScanAPI(t)
	t.Setenv("LOCAL_DB", dsn.String())
	writeTicketFile(t, "same.sql", ddl)
	var scans []scanValue
	for _, source := range [][]string{{"--db-env", "LOCAL_DB"}, {"--ddl", "same.sql"}} {
		out, _ := runScan(t, 0, "", append(source, "--dry-run", "--json")...)
		v := scanJSON(t, out)
		scans = append(scans, v)
		const body = `[{"name":"id","class":"integer"},{"name":"org_id","class":"text"},{"name":"opened","class":"timestamp"},{"name":"closed","class":"timestamp"},{"name":"starts","class":"time"},{"name":"ends","class":"time"},{"name":"seen","class":"timestamp"}]`
		if got := string(v.Upload.Body); !strings.Contains(got, body) || strings.Contains(got, "ledgers") || strings.Contains(got, "label") {
			t.Errorf("%v: %s", source, got)
		}
		if found := findings(v)["tenant_type_unsupported"]; len(v.Findings) != 1 || len(found) != 1 || found[0].Objects[0] != "public.ledgers" || v.Counts.NotSent.Columns.NoClass != 1 {
			t.Errorf("%v: %+v %+v", source, v.Findings, v.Counts)
		}
	}
	if scans[0].Upload.SHA256 != scans[1].Upload.SHA256 || scans[0].Counts != scans[1].Counts {
		t.Errorf("catalog %+v\nfile %+v", scans[0], scans[1])
	}
	a.sent(0)
}
