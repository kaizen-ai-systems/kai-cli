// kaizen-gated-suite: postgres_integration mysql_integration
package introspect

import (
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
	"github.com/lib/pq"
)

// livePostgres creates a database of its own on the test server.
func livePostgres(t *testing.T) *sql.DB {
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
	name := "kai_facts_" + strings.ToLower(rand.Text())
	liveExec(t, admin, "CREATE DATABASE "+name)
	t.Cleanup(func() { admin.Exec("DROP DATABASE " + name + " WITH (FORCE)") })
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
	return db
}

func liveMySQL(t *testing.T, dsn string) (*sql.DB, string) {
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatal("cannot read the test DSN")
	}
	admin, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	name := "kai_facts_" + strings.ToLower(rand.Text())
	liveExec(t, admin, "CREATE DATABASE "+name+" CHARACTER SET utf8mb4")
	t.Cleanup(func() { admin.Exec("DROP DATABASE " + name) })
	cfg.DBName, cfg.MultiStatements = name, true
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	var version string
	if err := db.QueryRow("SELECT version()").Scan(&version); err != nil {
		t.Fatal(err)
	}
	t.Log(version)
	return db, name
}

func liveExec(t *testing.T, db *sql.DB, statement string) {
	t.Helper()
	if _, err := db.Exec(statement); err != nil {
		t.Fatalf("%v\n%.300s", err, statement)
	}
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/ddl/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// sameSchema compares what an upload carries. The order of tables and of
// foreign keys has no meaning.
func sameSchema(t *testing.T, dialect kaizen.SQLDialect, catalog, ddl []kaizen.AkumaTable) {
	t.Helper()
	for _, tables := range [][]kaizen.AkumaTable{catalog, ddl} {
		slices.SortFunc(tables, func(a, b kaizen.AkumaTable) int { return strings.Compare(a.Name, b.Name) })
		for _, table := range tables {
			slices.SortFunc(table.ForeignKeys, func(a, b kaizen.AkumaForeignKey) int {
				return strings.Compare(a.RefTable+strings.Join(a.Columns, ","), b.RefTable+strings.Join(b.Columns, ","))
			})
		}
	}
	if len(catalog) != len(ddl) {
		t.Fatalf("the catalog has %d tables and the dump %d", len(catalog), len(ddl))
	}
	for i := range catalog {
		if !reflect.DeepEqual(catalog[i], ddl[i]) {
			t.Errorf("table %d\ncatalog %+v\ndump    %+v", i, catalog[i], ddl[i])
		}
	}
	a, err := Fingerprint(dialect, catalog)
	b, err2 := Fingerprint(dialect, ddl)
	if err != nil || err2 != nil || a != b {
		t.Errorf("fingerprints %s and %s: %v %v", a, b, err, err2)
	}
}

func TestLivePostgresParity(t *testing.T) {
	db := livePostgres(t)
	liveExec(t, db, fixture(t, "postgres.sql"))
	catalog, err := Postgres(t.Context(), db, []string{"public", "billing"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"pg_dump-16", "pg_dump-17"} {
		t.Run(dir, func(t *testing.T) {
			ddl, _, err := PostgresDDL([]byte(fixture(t, dir+"/database.sql")), nil)
			if err != nil {
				t.Fatal(err)
			}
			// The documented difference: the catalog shows the base type of a domain.
			domain := func(tables []kaizen.AkumaTable) (columnType string, rest []kaizen.AkumaTable) {
				for _, table := range tables {
					if table.Name == "public.contacts" {
						columnType = table.Columns[1].Type
					} else {
						rest = append(rest, table)
					}
				}
				return columnType, rest
			}
			fromCatalog, catalogRest := domain(catalog)
			fromDDL, ddlRest := domain(ddl)
			if fromCatalog != "text" || fromDDL != "USER-DEFINED" {
				t.Errorf("domain types %q and %q", fromCatalog, fromDDL)
			}
			sameSchema(t, kaizen.DialectPostgres, catalogRest, ddlRest)

			wanted := map[string]bool{"public.users": true, "public.teams": true, "public.seats": true}
			three, err := Postgres(t.Context(), db, []string{"public"}, wanted)
			if err != nil {
				t.Fatal(err)
			}
			ddl, _, err = PostgresDDL([]byte(fixture(t, dir+"/three-tables.sql")), nil)
			if err != nil {
				t.Fatal(err)
			}
			sameSchema(t, kaizen.DialectPostgres, three, ddl)
		})
	}
}

// Every built-in type must read as information_schema names it.
func TestLivePostgresTypeNames(t *testing.T) {
	db := livePostgres(t)
	rows, err := db.Query(`SELECT pg_catalog.format_type(oid, NULL) FROM pg_catalog.pg_type
		WHERE typnamespace = 'pg_catalog'::regnamespace AND typtype IN ('b', 'r', 'm') AND typcategory <> 'A' AND typisdefined`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for ; rows.Next(); n++ {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables, _, err := PostgresDDL([]byte("CREATE TABLE public.t (c "+name+");"), nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if got := tables[0].Columns[0].Type; got != name {
			t.Errorf("%s reads as %s", name, got)
		}
	}
	if n < 60 {
		t.Errorf("only %d types", n)
	}
	// Section 6.3 of the design accepts COLLATE pg_catalog.x on this ground.
	var deterministic bool
	if err := db.QueryRow(`SELECT bool_and(collisdeterministic) FROM pg_catalog.pg_collation WHERE collnamespace = 'pg_catalog'::regnamespace`).Scan(&deterministic); err != nil || !deterministic {
		t.Errorf("a predefined collation is nondeterministic: %v", err)
	}
}

func TestLiveMySQLParity(t *testing.T) {
	dsn := os.Getenv("KZ_MYSQL_TEST_DSN")
	if dsn == "" {
		t.Skip("KZ_MYSQL_TEST_DSN is not set")
	}
	mysqlParity(t, dsn, "mysql.sql", "mysqldump-8.0", "mysqldump-8.4")
}

func TestLiveMariaDBParity(t *testing.T) {
	dsn := os.Getenv("KZ_MARIADB_TEST_DSN")
	if dsn == "" {
		t.Skip("KZ_MARIADB_TEST_DSN is not set")
	}
	mysqlParity(t, dsn, "mariadb.sql", "mariadb-dump-10.6.18", "mariadb-dump-10.6", "mariadb-dump-11.4")
}

func mysqlParity(t *testing.T, dsn, source string, dirs ...string) {
	db, name := liveMySQL(t, dsn)
	liveExec(t, db, fixture(t, source))
	catalog, err := MySQL(t.Context(), db, []string{name}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		t.Run(dir, func(t *testing.T) {
			ddl, _, err := MySQLDDL([]byte(strings.ReplaceAll(fixture(t, dir+"/database.sql"), "`appdb`", "`"+name+"`")), "", nil)
			if err != nil {
				t.Fatal(err)
			}
			sameSchema(t, kaizen.DialectMySQL, catalog, ddl)
			wanted := map[string]bool{name + ".users": true, name + ".teams": true, name + ".seats": true}
			three, err := MySQL(t.Context(), db, []string{name}, wanted)
			if err != nil {
				t.Fatal(err)
			}
			ddl, _, err = MySQLDDL([]byte(fixture(t, dir+"/three-tables.sql")), name, nil)
			if err != nil {
				t.Fatal(err)
			}
			sameSchema(t, kaizen.DialectMySQL, three, ddl)
		})
	}
}

func wantCompat(t *testing.T, err error, check, text string) {
	t.Helper()
	var refusal *CompatError
	switch {
	case check == "" && err != nil:
		t.Errorf("refused: %v", err)
	case check != "" && (!errors.As(err, &refusal) || refusal.Check != check || !strings.Contains(refusal.Message, text)):
		t.Errorf("got %v, want %s with %q", err, check, text)
	}
}

// Each case breaks one assumption of the proof and then repairs it.
func TestLivePostgresCompat(t *testing.T) {
	db := livePostgres(t)
	liveExec(t, db, `CREATE COLLATION public.fold (provider = icu, locale = 'und-u-ks-level2', deterministic = false);
		CREATE DOMAIN public.tenant AS text; CREATE EXTENSION file_fdw; CREATE SERVER files FOREIGN DATA WRAPPER file_fdw;`)
	const plain = `CREATE TABLE public.items (org_id text, body text); CREATE TABLE public.lookup (code text);`
	text := Compat{Tenant: []string{"public.items"}, Shared: []string{"public.lookup"}, Column: "org_id", ValueType: "text"}
	int64s := Compat{Tenant: text.Tenant, Shared: text.Shared, Column: "org_id", ValueType: "int64"}
	uuids := Compat{Tenant: text.Tenant, Shared: text.Shared, Column: "org_id", ValueType: "uuid"}
	for _, tc := range []struct {
		name, setup string
		compat      Compat
		check, text string
		repair      string
	}{
		{"missing", `CREATE TABLE public.lookup (code text)`, text, "C1", "public.items does not exist", `CREATE TABLE public.items (org_id text)`},
		{"view", `CREATE VIEW public.items AS SELECT 'a'::text AS org_id; CREATE TABLE public.lookup (code text)`, text, "C1", "public.items is not a table", `DROP VIEW public.items; CREATE TABLE public.items (org_id text)`},
		{"now a partition", `CREATE TABLE public.whole (org_id text) PARTITION BY LIST (org_id); CREATE TABLE public.items PARTITION OF public.whole DEFAULT; CREATE TABLE public.lookup (code text)`,
			text, "C1", "public.items is a partition", `ALTER TABLE public.whole DETACH PARTITION public.items`},
		{"no column", plain + `ALTER TABLE public.items RENAME org_id TO other`, text, "C2", "public.items has no column org_id", `ALTER TABLE public.items RENAME other TO org_id`},
		{"dropped column", plain + `ALTER TABLE public.items DROP org_id`, text, "C2", "public.items has no column org_id", `ALTER TABLE public.items ADD org_id text`},
		{"char", plain + `ALTER TABLE public.items ALTER org_id TYPE char(10)`, text, "C2", "public.items.org_id", `ALTER TABLE public.items ALTER org_id TYPE varchar(10)`},
		{"domain", plain + `ALTER TABLE public.items ALTER org_id TYPE public.tenant`, text, "C2", "public.items.org_id", `ALTER TABLE public.items ALTER org_id TYPE text`},
		{"numeric", plain + `ALTER TABLE public.items ALTER org_id TYPE numeric USING NULL`, int64s, "C2", "public.items.org_id", `ALTER TABLE public.items ALTER org_id TYPE bigint`},
		{"text for uuid", plain, uuids, "C2", "public.items.org_id", `ALTER TABLE public.items ALTER org_id TYPE uuid USING NULL`},
		{"nondeterministic", plain + `ALTER TABLE public.items ALTER org_id TYPE text COLLATE public.fold`, text, "C3", "collation of public.items.org_id", `ALTER TABLE public.items ALTER org_id TYPE text COLLATE "C"`},
		{"shared parent with a private child", plain + `CREATE TABLE public.private () INHERITS (public.lookup)`, text, "C5", "public.private", `ALTER TABLE public.private NO INHERIT public.lookup`},
		{"tenant table with another child", plain + `CREATE TABLE public.more () INHERITS (public.items)`, text, "C5", "public.more", `ALTER TABLE public.more NO INHERIT public.items`},
		{"shared parent of an uploaded tenant table", `CREATE TABLE public.lookup (code text); CREATE TABLE public.items (org_id text) INHERITS (public.lookup)`,
			text, "C5", "not an uploaded shared table", `ALTER TABLE public.items NO INHERIT public.lookup`},
		{"partitioned tenant table", `CREATE TABLE public.lookup (code text); CREATE TABLE public.items (org_id text, day date) PARTITION BY RANGE (day);
			CREATE TABLE public.items_1 PARTITION OF public.items FOR VALUES FROM ('2026-01-01') TO ('2026-02-01'); CREATE TABLE public.items_2 PARTITION OF public.items DEFAULT`,
			text, "C5", "public.items has partitions. The tenant policy that kai ticket writes lists only the uploaded tables",
			`ALTER TABLE public.items DETACH PARTITION public.items_1; ALTER TABLE public.items DETACH PARTITION public.items_2`},
		{"partitioned shared table", `CREATE TABLE public.items (org_id text); CREATE TABLE public.lookup (code text) PARTITION BY LIST (code); CREATE TABLE public.lookup_1 PARTITION OF public.lookup DEFAULT`,
			text, "C5", "public.lookup has partitions", `ALTER TABLE public.lookup DETACH PARTITION public.lookup_1`},
		// Only the leaf, two levels down, has a kind that C4 refuses.
		{"foreign leaf below a partitioned partition", `CREATE TABLE public.lookup (code text); CREATE TABLE public.items (org_id text) PARTITION BY LIST (org_id);
			CREATE TABLE public.middle PARTITION OF public.items DEFAULT PARTITION BY LIST (org_id);
			CREATE FOREIGN TABLE public.leaf PARTITION OF public.middle DEFAULT SERVER files OPTIONS (filename '/dev/null')`,
			text, "C4", "public.leaf, which is not an ordinary table", `ALTER TABLE public.items DETACH PARTITION public.middle`},
		{"foreign partition", `CREATE TABLE public.lookup (code text); CREATE TABLE public.items (org_id text) PARTITION BY LIST (org_id);
			CREATE FOREIGN TABLE public.leaf PARTITION OF public.items DEFAULT SERVER files OPTIONS (filename '/dev/null')`,
			text, "C4", "public.leaf, which is not an ordinary table", `ALTER TABLE public.items DETACH PARTITION public.leaf`},
		{"shared with the tenant column", `CREATE TABLE public.items (org_id text); CREATE TABLE public.lookup (code text, org_id text)`,
			text, "C6", "public.lookup is shared in the tenant policy and has the column org_id in this database", `ALTER TABLE public.lookup DROP COLUMN org_id`},
		{"shared with a quoted other case", `CREATE TABLE public.items (org_id text); CREATE TABLE public.lookup (code text, "ORG_ID" text)`, text, "", "", ""},
		{"partitioned without a partition", `CREATE TABLE public.lookup (code text); CREATE TABLE public.items (org_id text) PARTITION BY LIST (org_id)`, text, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			liveExec(t, db, tc.setup)
			// The names are text: a table that a cascade dropped has no name as regclass.
			defer liveExec(t, db, `DROP VIEW IF EXISTS public.v; DROP SCHEMA IF EXISTS scratch CASCADE; CREATE SCHEMA scratch;
				DO $$ DECLARE r record; BEGIN
				 FOR r IN SELECT format('public.%I', c.relname) AS name, c.relkind FROM pg_class c WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r','p','f','v') LOOP
				  IF to_regclass(r.name) IS NOT NULL THEN
				   EXECUTE CASE r.relkind WHEN 'v' THEN 'DROP VIEW ' WHEN 'f' THEN 'DROP FOREIGN TABLE ' ELSE 'DROP TABLE ' END || r.name || ' CASCADE';
				  END IF; END LOOP; END $$`)
			_, err := PostgresCompat(t.Context(), db, tc.compat)
			wantCompat(t, err, tc.check, tc.text)
			if tc.repair != "" {
				liveExec(t, db, tc.repair)
				_, err = PostgresCompat(t.Context(), db, tc.compat)
				wantCompat(t, err, "", "")
			}
		})
	}
}

func TestLivePostgresRowSecurityReport(t *testing.T) {
	db := livePostgres(t)
	liveExec(t, db, `CREATE TABLE public.a (org_id text); CREATE TABLE public.b (org_id text); CREATE TABLE public.c (code text);
		ALTER TABLE public.a ENABLE ROW LEVEL SECURITY; ALTER TABLE public.c ENABLE ROW LEVEL SECURITY`)
	compat := Compat{Tenant: []string{"public.a", "public.b"}, Shared: []string{"public.c"}, Column: "org_id", ValueType: "text"}
	if active, err := PostgresCompat(t.Context(), db, compat); err != nil || active != 0 {
		t.Errorf("a superuser bypasses row-level security: %d %v", active, err)
	}
	role := "kai_facts_" + strings.ToLower(rand.Text())
	liveExec(t, db, "CREATE ROLE "+role+" NOSUPERUSER NOBYPASSRLS")
	t.Cleanup(func() { liveExec(t, db, "RESET ROLE; DROP OWNED BY "+role+"; DROP ROLE "+role) })
	liveExec(t, db, "GRANT SELECT ON ALL TABLES IN SCHEMA public TO "+role+"; SET ROLE "+role)
	if active, err := PostgresCompat(t.Context(), db, compat); err != nil || active != 1 {
		t.Errorf("active on %d of 2 tenant tables, want 1: %v", active, err)
	}
}

func TestLiveMySQLCompat(t *testing.T) {
	dsn := os.Getenv("KZ_MYSQL_TEST_DSN")
	if dsn == "" {
		t.Skip("KZ_MYSQL_TEST_DSN is not set")
	}
	mysqlCompat(t, dsn)
}

func TestLiveMariaDBCompat(t *testing.T) {
	dsn := os.Getenv("KZ_MARIADB_TEST_DSN")
	if dsn == "" {
		t.Skip("KZ_MARIADB_TEST_DSN is not set")
	}
	mysqlCompat(t, dsn)
}

func mysqlCompat(t *testing.T, dsn string) {
	db, name := liveMySQL(t, dsn)
	// With another value than 0, items and Items are one table.
	var folds int
	if err := db.QueryRowContext(t.Context(), "SELECT @@lower_case_table_names").Scan(&folds); err != nil {
		t.Fatal(err)
	}
	compat := func(valueType string) Compat {
		return Compat{Tenant: []string{name + ".items"}, Shared: []string{name + ".lookup"}, Column: "org_id", ValueType: valueType}
	}
	for _, tc := range []struct {
		name, setup string
		compat      Compat
		check, text string
		repair      string
	}{
		{"missing", ``, compat("text"), "M1", "items does not exist", `CREATE TABLE items (org_id varchar(64))`},
		{"view", `CREATE VIEW items AS SELECT 'a' AS org_id`, compat("text"), "M1", "items is not a table", `DROP VIEW items; CREATE TABLE items (org_id varchar(64))`},
		{"no column", `CREATE TABLE items (id int)`, compat("text"), "M2", "items has no column org_id", `ALTER TABLE items ADD ORG_ID varchar(64)`},
		{"char", `CREATE TABLE items (org_id char(64))`, compat("text"), "M2", "items.org_id", `ALTER TABLE items MODIFY org_id varchar(64)`},
		{"charset", `CREATE TABLE items (org_id varchar(64) CHARACTER SET ucs2)`, compat("text"), "M2", "items.org_id", `ALTER TABLE items MODIFY org_id varchar(64) CHARACTER SET latin1`},
		{"varchar for int64", `CREATE TABLE items (org_id varchar(64))`, compat("int64"), "M2", "items.org_id", `ALTER TABLE items MODIFY org_id bigint unsigned`},
		{"folded names", `CREATE TABLE items (org_id varchar(64)); CREATE TABLE Items (org_id varchar(64))`, compat("text"), "M3", "different case", `DROP TABLE Items`},
		{"shared with the tenant column", `CREATE TABLE items (org_id varchar(64)); ALTER TABLE lookup ADD ORG_ID varchar(64)`, compat("text"), "M4",
			"lookup is shared in the tenant policy and has the column org_id in this database", `ALTER TABLE lookup DROP COLUMN ORG_ID`},
		{"accented column", `CREATE TABLE items (id int, örg_id varchar(64))`, compat("text"), "M2", "items has no column org_id", `ALTER TABLE items ADD org_id varchar(64)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.check == "M3" && folds != 0 {
				t.Skipf("the server of KZ_MYSQL_TEST_DSN or KZ_MARIADB_TEST_DSN has lower_case_table_names %d, so it cannot hold two names that differ in case", folds)
			}
			liveExec(t, db, "CREATE TABLE lookup (code int); "+tc.setup)
			// One statement for each name: with folded names, one statement for
			// both fails with error 1066 and drops nothing.
			defer liveExec(t, db, "DROP TABLE IF EXISTS items; DROP TABLE IF EXISTS Items; DROP TABLE IF EXISTS lookup; DROP VIEW IF EXISTS items")
			wantCompat(t, MySQLCompat(t.Context(), db, tc.compat), tc.check, tc.text)
			liveExec(t, db, tc.repair)
			wantCompat(t, MySQLCompat(t.Context(), db, tc.compat), "", "")
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := MySQLCompat(ctx, db, compat("text")); err == nil {
		t.Error("a read that did not happen passed")
	}
}

// A role that may not read the tenant column of a shared table must not make the
// table look migrated. PostgreSQL shows the column to every role. MySQL and
// MariaDB answer alike for a hidden column and for a missing one.
func TestLiveSharedColumnGrants(t *testing.T) {
	t.Run("postgres", func(t *testing.T) {
		db := livePostgres(t)
		role := "kai_facts_" + strings.ToLower(rand.Text())
		liveExec(t, db, `CREATE TABLE public.items (org_id text); CREATE TABLE public.lookup (code text, org_id text); CREATE ROLE `+role)
		t.Cleanup(func() { liveExec(t, db, "RESET ROLE; DROP OWNED BY "+role+"; DROP ROLE "+role) })
		liveExec(t, db, "GRANT SELECT ON public.items TO "+role+"; GRANT SELECT (code) ON public.lookup TO "+role+"; SET ROLE "+role)
		compat := Compat{Tenant: []string{"public.items"}, Shared: []string{"public.lookup"}, Column: "org_id", ValueType: "text"}
		tables, err := Postgres(t.Context(), db, []string{"public"}, nil)
		if err != nil || len(tables) != 2 || len(tables[1].Columns) != 1 {
			t.Fatalf("the reader shows the hidden column, so this case proves nothing: %+v %v", tables, err)
		}
		_, err = PostgresCompat(t.Context(), db, compat)
		wantCompat(t, err, "C6", "public.lookup is shared")
		liveExec(t, db, "RESET ROLE; ALTER TABLE public.lookup DROP COLUMN org_id; SET ROLE "+role)
		_, err = PostgresCompat(t.Context(), db, compat)
		wantCompat(t, err, "", "")
	})
	for name, variable := range map[string]string{"mysql": "KZ_MYSQL_TEST_DSN", "mariadb": "KZ_MARIADB_TEST_DSN"} {
		t.Run(name, func(t *testing.T) {
			dsn := os.Getenv(variable)
			if dsn == "" {
				t.Skip("KZ_MYSQL_TEST_DSN or KZ_MARIADB_TEST_DSN is not set")
			}
			admin, database := liveMySQL(t, dsn)
			liveExec(t, admin, "CREATE TABLE items (org_id varchar(64)); CREATE TABLE lookup (code int, org_id varchar(64))")
			as := func(grant string) *sql.DB {
				user := "kai_" + strings.ToLower(rand.Text())[:12]
				liveExec(t, admin, "CREATE USER "+user+"@'%' IDENTIFIED BY 'pw'; GRANT SELECT ON items TO "+user+"@'%'; GRANT "+grant+" ON lookup TO "+user+"@'%'")
				t.Cleanup(func() { liveExec(t, admin, "DROP USER "+user+"@'%'") })
				cfg, err := mysql.ParseDSN(dsn)
				if err != nil {
					t.Fatal(err)
				}
				cfg.User, cfg.Passwd, cfg.DBName, cfg.AllowNativePasswords = user, "pw", database, true
				db, err := sql.Open("mysql", cfg.FormatDSN())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { db.Close() })
				return db
			}
			columns, whole := as("SELECT (code)"), as("SELECT")
			compat := Compat{Tenant: []string{database + ".items"}, Shared: []string{database + ".lookup"}, Column: "org_id", ValueType: "text"}
			hidden := "kai cannot establish that " + database + ".lookup has no column org_id with this database role"
			wantCompat(t, MySQLCompat(t.Context(), columns, compat), "M5", hidden)
			wantCompat(t, MySQLCompat(t.Context(), whole, compat), "M4", "lookup is shared")
			liveExec(t, admin, "ALTER TABLE lookup DROP COLUMN org_id")
			wantCompat(t, MySQLCompat(t.Context(), columns, compat), "M5", hidden)
			wantCompat(t, MySQLCompat(t.Context(), whole, compat), "", "")
		})
	}
}

// The server reads the facts of a connected source with a query of its own. The
// test of that query has the same name, in akuma/introspect of the platform, and
// reads this file too.
func TestPostgresFactsMatchServerReader(t *testing.T) {
	db := livePostgres(t)
	data, err := os.ReadFile("testdata/postgres_facts.json")
	if err != nil {
		t.Fatal(err)
	}
	type column struct {
		Type     string                   `json:"type"`
		Nullable bool                     `json:"nullable"`
		Facts    *kaizen.AkumaColumnFacts `json:"facts"`
	}
	var fixture struct {
		Setup   []string          `json:"setup"`
		Columns map[string]column `json:"columns"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	liveExec(t, db, "CREATE SCHEMA app")
	for _, statement := range fixture.Setup {
		liveExec(t, db, strings.ReplaceAll(statement, "NS.", "app."))
	}
	plain, err := Postgres(t.Context(), db, []string{"app"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := PostgresWithFacts(t.Context(), db, []string{"app"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]column)
	for _, table := range tables {
		for i, c := range table.Columns {
			got[strings.TrimPrefix(table.Name, "app.")+"."+c.Name] = column{c.Type, c.Nullable, c.Facts}
			table.Columns[i].Facts = nil
		}
	}
	if !reflect.DeepEqual(got, fixture.Columns) {
		have, _ := json.MarshalIndent(got, "", " ")
		t.Errorf("kai reads %s", have)
	}
	if !reflect.DeepEqual(tables, plain) {
		t.Errorf("without the facts kai reads %+v, and a kai ticket run %+v", tables, plain)
	}
}

// The type names of the preflight and the type OIDs of the database check must
// admit the same PostgreSQL columns.
func TestLivePostgresTenantTypes(t *testing.T) {
	db := livePostgres(t)
	for _, row := range tenantTypeRows(t) {
		if row.Dialect != "postgres" || row.ColumnType == "USER-DEFINED" || row.ColumnType == "ARRAY" {
			continue
		}
		liveExec(t, db, "DROP TABLE IF EXISTS public.items; CREATE TABLE public.items (org_id "+row.ColumnType+")")
		_, err := PostgresCompat(t.Context(), db, Compat{Tenant: []string{"public.items"}, Column: "org_id", ValueType: row.ValueType})
		if (err == nil) != row.Supported {
			t.Errorf("%s for %s: %v, want supported %t", row.ColumnType, row.ValueType, err, row.Supported)
		}
	}
}

// recorder keeps the statements that a scan gives its driver.
type recorder struct {
	driver.Connector
	statements []string
}

type recordedConn struct {
	driver.Conn
	r *recorder
}

func (r *recorder) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := r.Connector.Connect(ctx)
	return recordedConn{conn, r}, err
}

func (c recordedConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
}

func (c recordedConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	c.r.statements = append(c.r.statements, q)
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, q, args)
}

func (c recordedConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	c.r.statements = append(c.r.statements, q)
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
}

// Six views are visible to the role, and v_hidden is not. The rule of v_inv names
// audit_log, which the view never reads.
const scanFacts = `CREATE SCHEMA app;
CREATE TABLE app.organizations (id text PRIMARY KEY);
CREATE TABLE app.invoices (id int PRIMARY KEY, org_id text NOT NULL REFERENCES app.organizations);
CREATE TABLE app.memberships (org_id text NOT NULL, user_id int);
CREATE TABLE app.audit_log (org_id text);
CREATE TABLE app.not_exported (org_id text);
CREATE TABLE app.hidden_t (id int PRIMARY KEY);
CREATE TABLE app.notes (org_id text, hidden_id int REFERENCES app.hidden_t);
ALTER TABLE app.invoices ENABLE ROW LEVEL SECURITY;
CREATE POLICY own ON app.invoices USING (org_id = current_setting('app.org', true));
ALTER TABLE app.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.memberships FORCE ROW LEVEL SECURITY;
ALTER TABLE app.not_exported ENABLE ROW LEVEL SECURITY;
CREATE VIEW app.v_inv WITH (security_invoker = true) AS SELECT * FROM app.invoices;
CREATE VIEW app.v_open AS SELECT i.id, o.id AS org_id FROM app.invoices i JOIN app.organizations o ON o.id = i.org_id;
CREATE VIEW app.v_outer_definer AS SELECT * FROM app.v_inv;
CREATE VIEW app.v_outer_invoker WITH (security_invoker = on) AS SELECT * FROM app.v_open;
CREATE MATERIALIZED VIEW app.mv AS SELECT * FROM app.invoices;
CREATE VIEW app.v_hidden AS SELECT * FROM app.organizations;
CREATE VIEW app.v_reads_hidden AS SELECT * FROM app.hidden_t;
CREATE RULE log_it AS ON INSERT TO app.v_inv DO INSTEAD INSERT INTO app.audit_log VALUES (NEW.org_id);
INSERT INTO app.organizations VALUES ('org_a'), ('org_b');
INSERT INTO app.invoices VALUES (1, 'org_a'), (2, 'org_b');
`

// liveReader has scanFacts and a role that owns nothing. The connections of both
// pools are of that role's database, and only the first one has the role.
func liveReader(t *testing.T) (*recorder, *sql.DB, *sql.DB) {
	t.Helper()
	dsn := os.Getenv("KZ_POSTGRES_TEST_DSN")
	role := "kai_scan_" + strings.ToLower(rand.Text())
	if dsn != "" {
		server, err := sql.Open("postgres", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { // after the database, which has the grants
			if _, err := server.Exec("DROP ROLE " + role); err != nil {
				t.Error(err)
			}
			server.Close()
		})
		liveExec(t, server, "CREATE ROLE "+role)
	}
	owner := livePostgres(t)
	liveExec(t, owner, scanFacts+"GRANT USAGE ON SCHEMA app TO "+role)
	var name string
	if err := owner.QueryRow("SELECT current_database()").Scan(&name); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	query := u.Query()
	query.Del("dbname")
	query.Del("database")
	u.Path, u.RawQuery = "/"+name, query.Encode()
	connector, err := pq.NewConnector(u.String())
	if err != nil {
		t.Fatal(err)
	}
	r := &recorder{Connector: connector}
	reader := sql.OpenDB(r)
	t.Cleanup(func() { reader.Close() })
	reader.SetMaxOpenConns(1)
	liveExec(t, reader, "SET ROLE "+role)
	liveExec(t, owner, "GRANT SELECT ON app.organizations, app.invoices, app.memberships, app.audit_log, app.v_inv, app.v_open, app.v_outer_definer, app.v_outer_invoker, app.mv, app.v_reads_hidden TO "+role)
	return r, reader, owner
}

func tableNames(tables []kaizen.AkumaTable) (names []string) {
	for _, table := range tables {
		names = append(names, table.Name)
	}
	return names
}

func TestLivePostgresScanFacts(t *testing.T) {
	r, reader, owner := liveReader(t)
	liveExec(t, owner, "GRANT SELECT ON app.not_exported TO "+strings.TrimPrefix(r.statements[0], "SET ROLE "))
	r.statements = nil
	exported := map[string]bool{"app.organizations": true, "app.invoices": true, "app.memberships": true}
	tables, facts, err := ScanPostgres(t.Context(), reader, Selection{Schemas: []string{"app"}, Tables: exported, Limits: scanBounds})
	if err != nil {
		t.Fatal(err)
	}
	var version string
	if err := owner.QueryRow("SHOW server_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	version, _, _ = strings.Cut(version, " ")
	if got := tableNames(tables); !slices.Equal(got, []string{"app.invoices", "app.memberships", "app.organizations"}) {
		t.Errorf("tables %v", got)
	}
	want := Facts{Server: "PostgreSQL " + version, InvokerOption: true,
		// not_exported has row-level security too, and the reader left it out.
		RowSecurity: map[string]RowSecurity{"app.invoices": {Enabled: true, Policies: 1}, "app.memberships": {Enabled: true, Forced: true}, "app.organizations": {}},
		Views: []View{{"app.mv", true, false}, {"app.v_inv", false, true}, {"app.v_open", false, false}, {"app.v_outer_definer", false, false},
			{"app.v_outer_invoker", false, true}, {"app.v_reads_hidden", false, false}},
		Reads: []ViewRead{{"app.mv", "app.invoices"}, {"app.v_inv", "app.invoices"}, {"app.v_open", "app.invoices"}, {"app.v_open", "app.organizations"},
			{"app.v_outer_definer", "app.v_inv"}, {"app.v_outer_invoker", "app.v_open"}, {"app.v_reads_hidden", ""}},
	}
	if !reflect.DeepEqual(facts, want) {
		t.Errorf("got  %+v\nwant %+v", facts, want)
	}
	// The arrays are aligned, and a name that no table has gives no row.
	rows, err := reader.Query(rlsQuery, pq.Array([]string{"app", "app"}), pq.Array([]string{"invoices", "missing"}))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		n++
	}
	if err := rows.Err(); err != nil || n != 1 {
		t.Errorf("%d rows, %v", n, err)
	}
}

// What the role cannot see is never named, and no row is read.
func TestLivePostgresScanVisibility(t *testing.T) {
	r, reader, owner := liveReader(t)
	role := strings.TrimPrefix(r.statements[0], "SET ROLE ")
	liveExec(t, owner, "GRANT SELECT ON app.notes TO "+role)
	scans := func() (n int) {
		t.Helper()
		// A session reports its counts to the others late, unless it is told to.
		for _, db := range []*sql.DB{reader, owner} {
			liveExec(t, db, "SELECT pg_stat_force_next_flush()")
			liveExec(t, db, "SELECT 1")
		}
		if err := owner.QueryRow("SELECT sum(seq_scan + COALESCE(idx_scan, 0)) FROM pg_stat_user_tables").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := scans()
	r.statements = nil
	tables, facts, err := ScanPostgres(t.Context(), reader, Selection{Schemas: []string{"app"}, Limits: scanBounds})
	if err != nil {
		t.Fatal(err)
	}
	statements := r.statements
	if after := scans(); after != before {
		t.Errorf("%d scans of the tables, then %d", before, after)
	}
	liveExec(t, reader, "SELECT FROM app.organizations") // the control: the counters count
	if after := scans(); after != before+1 {
		t.Errorf("the control counts %d after %d", after, before)
	}
	n := len(statements) - 9
	if n < 1 || !slices.Equal(statements[n:], []string{tablesQuery, scanColumnsQuery, primaryQuery, scanForeignQuery, versionQuery, rlsQuery, hiddenKeysQuery, viewsQuery, viewReadsQuery}) {
		t.Fatalf("statements %q", statements)
	}
	for _, q := range statements[:n] {
		if !strings.HasPrefix(q, "SET LOCAL ") {
			t.Errorf("statement %q", q)
		}
	}
	if got := tableNames(tables); !slices.Equal(got, []string{"app.audit_log", "app.invoices", "app.memberships", "app.notes", "app.organizations"}) {
		t.Errorf("tables %v", got)
	}
	for _, table := range tables {
		if table.Name == "app.notes" && len(table.ForeignKeys) != 0 {
			t.Errorf("a foreign key to a hidden table: %v", table.ForeignKeys)
		}
	}
	if len(facts.Views) != 6 || len(facts.Reads) != 7 || !reflect.DeepEqual(facts.Unfollowed, map[string]int{"app.notes": 1}) {
		t.Errorf("%+v", facts)
	}

	liveExec(t, owner, "REVOKE SELECT ON ALL TABLES IN SCHEMA app FROM "+role)
	if _, _, err := ScanPostgres(t.Context(), reader, Selection{Schemas: []string{"app"}, Limits: scanBounds}); err == nil || err.Error() != "no visible base tables in selected schemas" {
		t.Errorf("without a privilege on a table: %v", err)
	}
}

// A foreign key that the role cannot follow is counted for the table that has it. A
// parent that only the selection leaves out is not, and neither is a table that the
// role owns without a privilege on it, which information_schema shows as well.
func TestLivePostgresScanHiddenKeys(t *testing.T) {
	r, reader, owner := liveReader(t)
	role := strings.TrimPrefix(r.statements[0], "SET ROLE ")
	liveExec(t, owner, `CREATE SCHEMA hidden_schema;
CREATE TABLE hidden_schema.far (id int PRIMARY KEY);
CREATE TABLE app.seen (id int PRIMARY KEY, hidden_column int UNIQUE);
CREATE TABLE app.split (id int PRIMARY KEY) PARTITION BY RANGE (id);
CREATE TABLE app.hidden_part PARTITION OF app.split DEFAULT;
CREATE TABLE app.k_two (a int REFERENCES app.hidden_t, b int REFERENCES app.hidden_t, c int REFERENCES app.seen);
CREATE TABLE app.k_far (a int REFERENCES hidden_schema.far);
CREATE TABLE app.k_column (a int REFERENCES app.seen (hidden_column));
CREATE TABLE app.k_own (hidden_key int REFERENCES app.seen, b int);
CREATE TABLE app.k_seen (a int REFERENCES app.seen, b int REFERENCES app.split);
CREATE TABLE app.owned (id int PRIMARY KEY, a int REFERENCES app.seen);
CREATE TABLE app.k_owned (a int REFERENCES app.owned);
ALTER TABLE app.owned OWNER TO `+role+`;
REVOKE ALL ON app.owned FROM `+role+`;
GRANT SELECT ON app.k_owned, app.split, app.k_two, app.k_far, app.k_column, app.k_seen TO `+role+`;
GRANT SELECT (id) ON app.seen TO `+role+`;
GRANT SELECT (b) ON app.k_own TO `+role)
	for _, tc := range []struct {
		name   string
		db     *sql.DB
		tables map[string]bool
		want   map[string]int
		keys   string // the tables that keep a foreign key
		read   int    // with those to a parent that was left out
	}{
		{"all", reader, nil, map[string]int{"app.k_two": 2, "app.k_far": 1, "app.k_column": 1, "app.k_own": 1}, "app.invoices app.k_owned app.k_seen app.k_seen app.k_two app.owned", 11},
		{"without the visible parent", reader, map[string]bool{"app.k_two": true, "app.k_seen": true}, map[string]int{"app.k_two": 2}, "", 5},
		{"only followed keys", reader, map[string]bool{"app.k_seen": true, "app.seen": true}, nil, "app.k_seen", 2},
		{"a role that sees everything", owner, map[string]bool{"app.k_two": true, "app.k_far": true, "app.k_column": true, "app.k_own": true}, nil, "", 6},
	} {
		tables, facts, err := ScanPostgres(t.Context(), tc.db, Selection{Schemas: []string{"app"}, Tables: tc.tables, Limits: scanBounds})
		if err != nil {
			t.Fatal(err)
		}
		var keys []string
		for _, table := range tables {
			for range table.ForeignKeys {
				keys = append(keys, table.Name)
			}
		}
		if !reflect.DeepEqual(facts.Unfollowed, tc.want) || strings.Join(keys, " ") != tc.keys {
			t.Errorf("%s: %v, and keys of %q", tc.name, facts.Unfollowed, keys)
		}
		limits := scanBounds
		for limits.ForeignKeys = tc.read - 1; limits.ForeignKeys <= tc.read; limits.ForeignKeys++ {
			_, _, err := ScanPostgres(t.Context(), tc.db, Selection{Schemas: []string{"app"}, Tables: tc.tables, Limits: limits})
			if over := limits.ForeignKeys < tc.read; over != (err != nil) || over && !strings.Contains(err.Error(), "foreign keys. Narrow") {
				t.Errorf("%s, a limit of %d: %v", tc.name, limits.ForeignKeys, err)
			}
		}
		facts.Views, facts.Reads = nil, nil // v_reads_hidden is visible
		if tc.db == reader && strings.Contains(fmt.Sprint(tables, facts), "hidden") {
			t.Errorf("%s: %+v %+v", tc.name, tables, facts)
		}
	}
}

// For a key to a partitioned table, PostgreSQL makes another one to each partition. They
// are one key. A key that someone declared to a partition is one of its own, and the role
// cannot follow it if the partition is hidden.
func TestLivePostgresScanPartitionKeys(t *testing.T) {
	r, reader, owner := liveReader(t)
	role := strings.TrimPrefix(r.statements[0], "SET ROLE ")
	liveExec(t, owner, `CREATE SCHEMA parts;
CREATE TABLE parts.whole (id int PRIMARY KEY) PARTITION BY RANGE (id);
CREATE TABLE parts.open_leaf PARTITION OF parts.whole FOR VALUES FROM (0) TO (10);
CREATE TABLE parts.hidden_leaf PARTITION OF parts.whole FOR VALUES FROM (10) TO (20);
CREATE TABLE parts.hidden_branch PARTITION OF parts.whole FOR VALUES FROM (20) TO (30) PARTITION BY RANGE (id);
CREATE TABLE parts.hidden_twig PARTITION OF parts.hidden_branch DEFAULT;
CREATE TABLE parts.to_whole (a int REFERENCES parts.whole);
CREATE TABLE parts.to_open (a int REFERENCES parts.open_leaf);
CREATE TABLE parts.to_hidden (a int REFERENCES parts.hidden_leaf);
CREATE TABLE parts.to_branch (a int REFERENCES parts.hidden_branch);
CREATE TABLE parts.split (a int REFERENCES parts.whole, b int REFERENCES parts.hidden_leaf) PARTITION BY RANGE (a);
CREATE TABLE parts.split_leaf PARTITION OF parts.split DEFAULT;
GRANT USAGE ON SCHEMA parts TO `+role+`;
GRANT SELECT ON parts.whole, parts.open_leaf, parts.to_whole, parts.to_open, parts.to_hidden, parts.to_branch, parts.split, parts.split_leaf TO `+role)
	for _, tc := range []struct {
		tables   string
		declared int // the keys that someone declared, and that count toward the limit
		made     int // the copies of them on the same table
		kept     string
		hidden   map[string]int // for the role. The owner sees everything.
	}{
		{"to_whole", 1, 4, "", nil},
		{"whole to_whole", 1, 4, "parts.to_whole", nil},
		{"to_open", 1, 0, "", nil},
		{"to_hidden", 1, 0, "", map[string]int{"parts.to_hidden": 1}},
		{"to_branch", 1, 1, "", map[string]int{"parts.to_branch": 1}},
		{"split whole", 2, 4, "parts.split", map[string]int{"parts.split": 1}},
		{"whole to_whole to_open to_hidden to_branch split", 6, 9, "parts.split parts.to_whole", map[string]int{"parts.to_hidden": 1, "parts.to_branch": 1, "parts.split": 1}},
	} {
		wanted := make(map[string]bool)
		for _, name := range strings.Fields(tc.tables) {
			wanted["parts."+name] = true
		}
		var all int
		if err := owner.QueryRow("SELECT count(*) FROM pg_constraint WHERE contype = 'f' AND conrelid = ANY(SELECT ('parts.' || name)::regclass FROM unnest(string_to_array($1, ' ')) name)", tc.tables).Scan(&all); err != nil || all != tc.declared+tc.made {
			t.Errorf("%s: the server has %d keys, %v", tc.tables, all, err)
		}
		for _, db := range []*sql.DB{reader, owner} {
			hidden := tc.hidden
			if db == owner {
				hidden = nil
			}
			for _, limit := range []int{tc.declared - 1, tc.declared} {
				limits := scanBounds
				limits.ForeignKeys = limit
				tables, facts, err := ScanPostgres(t.Context(), db, Selection{Schemas: []string{"parts"}, Tables: wanted, Limits: limits})
				if limit < tc.declared {
					if err == nil || !strings.Contains(err.Error(), "foreign keys. Narrow") {
						t.Errorf("%s, a limit of %d: %v", tc.tables, limit, err)
					}
					continue
				}
				if err != nil || !reflect.DeepEqual(facts.Unfollowed, hidden) || foreignKeyTables(tables) != tc.kept {
					t.Errorf("%s: %v, keys of %q, %v", tc.tables, facts.Unfollowed, foreignKeyTables(tables), err)
				}
				if db == reader && strings.Contains(strings.ReplaceAll(fmt.Sprint(tables, facts), "parts.to_hidden", ""), "hidden") {
					t.Errorf("%s: %+v %+v", tc.tables, tables, facts)
				}
			}
		}
	}
}

// A file written by hand and the catalog that it makes give a scan the same columns.
// kai schema export keeps the base type of a domain, as the database has it.
func TestLivePostgresScanFileParity(t *testing.T) {
	const src = `CREATE SCHEMA app;
CREATE DOMAIN app.tenant_code AS text;
CREATE DOMAIN app.tenant_uuid AS uuid;
CREATE DOMAIN app.tenant_number AS bigint CHECK (VALUE > 0);
CREATE DOMAIN app.nested AS app.tenant_code;
CREATE DOMAIN app.codes AS text[];
CREATE DOMAIN app.moment AS timestamp;
CREATE TABLE app.by_code (id int PRIMARY KEY, org_id app.tenant_code NOT NULL, note text);
CREATE TABLE app.by_uuid (id int PRIMARY KEY, org_id app.tenant_uuid);
CREATE TABLE app.by_number (id int PRIMARY KEY, org_id app.tenant_number NOT NULL);
CREATE TABLE app.by_nested (id app.tenant_number PRIMARY KEY, org_id app.nested);
CREATE TABLE app.ordinary (org_id text NOT NULL, code app.tenant_code, moment app.moment, codes app.codes, list app.tenant_code[]);
CREATE TABLE app.times (org_id text, a timestamp, b timestamp(3), c timestamp without time zone, d timestamp(6) without time zone,
 e timestamp with time zone, f timestamp(3) with time zone, g timestamptz, h timestamptz(0), i timestamp[], j timestamp(3) NOT NULL,
 k time, l time(3), m time without time zone, n time(6) without time zone, o time with time zone, p time(3) with time zone, q timetz, r timetz(0), s time[]);
`
	db := livePostgres(t)
	liveExec(t, db, src)
	s := Selection{Schemas: []string{"app"}, Limits: scanBounds}
	catalog, _, err := ScanPostgres(t.Context(), db, s)
	if err != nil {
		t.Fatal(err)
	}
	file, _, err := ScanPostgresDDL([]byte(src), s)
	if err != nil {
		t.Fatal(err)
	}
	sameSchema(t, kaizen.DialectPostgres, catalog, file)
	upload, err := Postgres(t.Context(), db, []string{"app"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][2]string{
		"app.by_code":   {"id integer not null, org_id USER-DEFINED not null, note text", "id integer not null, org_id text not null, note text"},
		"app.by_uuid":   {"id integer not null, org_id USER-DEFINED", "id integer not null, org_id uuid"},
		"app.by_number": {"id integer not null, org_id USER-DEFINED not null", "id integer not null, org_id bigint not null"},
		"app.by_nested": {"id USER-DEFINED not null, org_id USER-DEFINED", "id bigint not null, org_id USER-DEFINED"},
		"app.ordinary": {"org_id text not null, code USER-DEFINED, moment USER-DEFINED, codes USER-DEFINED, list ARRAY",
			"org_id text not null, code text, moment timestamp without time zone, codes ARRAY, list ARRAY"},
	} {
		of := func(tables []kaizen.AkumaTable) string {
			return columnsOf(tables[slices.Index(tableNames(tables), name)])
		}
		if got := [2]string{of(catalog), of(upload)}; got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

func TestLiveMySQLScan(t *testing.T) {
	dsn := os.Getenv("KZ_MYSQL_TEST_DSN")
	if dsn == "" {
		t.Skip("KZ_MYSQL_TEST_DSN is not set")
	}
	mysqlScan(t, dsn, "MySQL ", "mysql.sql", "mysqldump-8.0")
	mysqlHiddenKeys(t, dsn, false)
}

func TestLiveMariaDBScan(t *testing.T) {
	dsn := os.Getenv("KZ_MARIADB_TEST_DSN")
	if dsn == "" {
		t.Skip("KZ_MARIADB_TEST_DSN is not set")
	}
	mysqlScan(t, dsn, "MariaDB ", "mariadb.sql", "mariadb-dump-11.4")
	mysqlHiddenKeys(t, dsn, true)
}

// The user has SELECT on the k_ and f_ tables, and on the columns of the c_ tables that
// are not hidden. Each foreign key is judged alone.
const mysqlHiddenSchema = `CREATE DATABASE far;
CREATE TABLE far.open_parent (id int PRIMARY KEY);
CREATE TABLE far.hidden_parent (id int PRIMARY KEY);
CREATE TABLE far.half (id int PRIMARY KEY, hidden_ref int UNIQUE);
CREATE TABLE hidden_t (id int PRIMARY KEY);
CREATE TABLE seen (id int PRIMARY KEY, x int, y int, UNIQUE KEY pair (x, y));
CREATE TABLE half (id int PRIMARY KEY, hidden_ref int UNIQUE);
CREATE TABLE k_hidden (a int, b int, FOREIGN KEY (a) REFERENCES hidden_t (id), FOREIGN KEY (b) REFERENCES seen (id));
CREATE TABLE k_seen (a int, FOREIGN KEY (a) REFERENCES seen (id));
CREATE TABLE k_column (a int, FOREIGN KEY (a) REFERENCES half (hidden_ref));
CREATE TABLE k_none (a int);
CREATE TABLE f_open (a int, FOREIGN KEY (a) REFERENCES far.open_parent (id));
CREATE TABLE f_hidden (a int, FOREIGN KEY (a) REFERENCES far.hidden_parent (id));
CREATE TABLE f_column (a int, FOREIGN KEY (a) REFERENCES far.half (hidden_ref));
CREATE TABLE c_all (a int, hidden_a int, FOREIGN KEY (hidden_a) REFERENCES seen (id));
CREATE TABLE c_index (a int, hidden_a int, KEY (hidden_a), FOREIGN KEY (a) REFERENCES seen (id));
CREATE TABLE c_wide (a int, hidden_a int, KEY (a, hidden_a), FOREIGN KEY (a) REFERENCES seen (id));
CREATE TABLE c_end (a int, hidden_a int, FOREIGN KEY (a, hidden_a) REFERENCES seen (x, y));
CREATE TABLE c_start (a int, hidden_a int, KEY (a), FOREIGN KEY (hidden_a, a) REFERENCES seen (x, y));
CREATE TABLE c_both (a int, hidden_a int, FOREIGN KEY (a) REFERENCES seen (id), FOREIGN KEY (hidden_a) REFERENCES seen (id));
CREATE TABLE c_none (a int, hidden_a int);
CREATE TABLE g_key (a int, b int, FOREIGN KEY (b) REFERENCES seen (id));
CREATE TABLE g_none (a int, b int);
`

func mysqlHiddenKeys(t *testing.T, dsn string, mariaDB bool) {
	db, name := liveMySQL(t, dsn)
	far := name + "_far"
	t.Cleanup(func() {
		liveExec(t, db, "DROP DATABASE "+name+"; DROP DATABASE "+far) // a parent goes after its children
	})
	liveExec(t, db, strings.NewReplacer("DATABASE far", "DATABASE "+far, " far.", " "+far+".").Replace(mysqlHiddenSchema))
	// account gives a pool of a new user, and the function that grants to it.
	account := func(t *testing.T) (*sql.DB, string, func(privilege, on string)) {
		t.Helper()
		user, password := "kai_"+strings.ToLower(rand.Text())[:12], rand.Text()
		liveExec(t, db, "CREATE USER "+user+" IDENTIFIED BY '"+password+"'")
		t.Cleanup(func() { liveExec(t, db, "DROP USER "+user) })
		cfg, err := mysql.ParseDSN(dsn)
		if err != nil {
			t.Fatal(err)
		}
		cfg.User, cfg.Passwd, cfg.DBName = user, password, ""
		reader, err := sql.Open("mysql", cfg.FormatDSN())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { reader.Close() })
		reader.SetMaxIdleConns(0) // a grant on a role is read at the start of a session
		return reader, user, func(privilege, on string) {
			t.Helper()
			liveExec(t, db, "GRANT "+privilege+" ON "+on+" TO "+user)
		}
	}
	// check reads the tables of want and keys, which has the tables that keep a key.
	check := func(t *testing.T, source *sql.DB, tables []string, unfollowed map[string]int, unlisted []string, keys string) {
		t.Helper()
		wanted, want, hidden := make(map[string]bool), Facts{}, make(map[string]bool)
		for _, table := range tables {
			wanted[name+"."+table] = true
		}
		for table, n := range unfollowed {
			if want.Unfollowed == nil {
				want.Unfollowed = make(map[string]int)
			}
			want.Unfollowed[name+"."+table] = n
		}
		for _, table := range unlisted {
			hidden[name+"."+table], want.Unlisted = true, hidden
		}
		got, facts, err := ScanMySQL(t.Context(), source, Selection{Schemas: []string{name}, Tables: wanted, Limits: scanBounds})
		if err != nil {
			t.Fatal(err)
		}
		want.Server = facts.Server
		if kept := strings.ReplaceAll(foreignKeyTables(got), name+".", ""); !reflect.DeepEqual(facts, want) || kept != keys {
			t.Errorf("%v: %+v, keys of %q\nwant %+v, keys of %q", tables, facts, kept, want, keys)
		}
		if out := fmt.Sprint(got, facts); source != db && (strings.Contains(out, "hidden_") || strings.Contains(out, far)) {
			t.Errorf("a hidden name in %+v %+v", got, facts)
		}
		// Every key of these tables counts toward the limit, also one to a parent that was
		// left out. The server says how many there are, and MariaDB lists none of unlisted.
		read := 0
		for _, table := range got {
			var n int
			if err := db.QueryRow("SELECT count(*) FROM information_schema.referential_constraints WHERE CONCAT(constraint_schema, '.', table_name) = ?", table.Name).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if !facts.Unlisted[table.Name] {
				read += n
			}
		}
		for _, limit := range []int{read - 1, read} {
			limits := scanBounds
			limits.ForeignKeys = limit
			_, _, err := ScanMySQL(t.Context(), source, Selection{Schemas: []string{name}, Tables: wanted, Limits: limits})
			if over := limit < read; read > 0 && (over != (err != nil) || over && !strings.Contains(err.Error(), "foreign keys. Narrow")) {
				t.Errorf("%v, a limit of %d: %v", tables, limit, err)
			}
		}
	}

	reader, _, grant := account(t)
	for _, table := range []string{"seen", "k_hidden", "k_seen", "k_column", "k_none", "f_open", "f_hidden", "f_column"} {
		grant("SELECT", name+"."+table)
	}
	grant("SELECT (id)", name+".half")
	grant("SELECT (id)", far+".half")
	grant("SELECT", far+".open_parent")
	t.Run("parents", func(t *testing.T) {
		check(t, reader, nil, map[string]int{"k_hidden": 1, "k_column": 1, "f_hidden": 1, "f_column": 1}, map[bool][]string{true: {"half"}}[mariaDB], "k_hidden k_seen")
		// A parent that --tables or --schemas leaves out is not hidden.
		check(t, reader, []string{"k_hidden", "k_seen", "k_column"}, map[string]int{"k_hidden": 1, "k_column": 1}, nil, "")
		check(t, reader, []string{"k_seen", "k_none", "f_open"}, nil, nil, "")
		check(t, db, []string{"k_hidden", "k_column", "f_hidden", "f_column", "c_all", "c_end"}, nil, nil, "")
	})

	columns := []string{"c_all", "c_both", "c_end", "c_index", "c_none", "c_start", "c_wide"}
	parents := append([]string{"seen"}, columns...)
	for _, table := range columns {
		grant("SELECT (a)", name+"."+table)
	}
	each := map[string]int{"c_all": 1, "c_both": 1, "c_end": 1, "c_start": 1}
	const kept = "c_both c_index c_wide"
	t.Run("columns", func(t *testing.T) {
		if mariaDB {
			check(t, reader, parents, nil, columns, "")
		} else {
			check(t, reader, parents, each, nil, kept)
		}
		check(t, reader, []string{"seen", "c_index", "c_wide"}, nil, map[bool][]string{true: {"c_index", "c_wide"}}[mariaDB], map[bool]string{false: "c_index c_wide"}[mariaDB])
	})
	t.Run("another privilege on the columns", func(t *testing.T) {
		for _, table := range columns {
			grant("INSERT (a)", name+"."+table)
		}
		if mariaDB { // it names every key now, and still no column of one
			check(t, reader, parents, map[string]int{"c_all": 1, "c_both": 2, "c_end": 1, "c_index": 1, "c_start": 1, "c_wide": 1}, nil, "")
		} else {
			check(t, reader, parents, each, nil, kept)
		}
	})
	t.Run("another privilege on the tables", func(t *testing.T) {
		for _, table := range columns {
			grant("DELETE", name+"."+table)
		}
		check(t, reader, parents, each, nil, kept)
	})
	// An underscore is a wildcard too, and the server sorts by where the first one is.
	escaped := strings.ReplaceAll(name, "_", `\_`)
	one, pattern := "`"+escaped+"`.*", "`"+escaped[:len(escaped)-3]+"%`.*"
	// With a grant on a column of g_none, kai cannot tell that the table has no key. A user
	// that has SELECT on all of it in another way sees that, and the one key of g_key.
	t.Run("grants of two kinds", func(t *testing.T) {
		for _, tc := range []struct {
			whole  bool
			grants [][2]string
		}{
			{false, nil},
			{true, [][2]string{{"SELECT", "*.*"}}},
			{true, [][2]string{{"ALL", "*.*"}}},
			{true, [][2]string{{"SELECT", name + ".*"}}},
			{true, [][2]string{{"ALL", name + ".*"}}},
			{true, [][2]string{{"SELECT", one}}},
			{true, [][2]string{{"SELECT", pattern}}},
			{true, [][2]string{{"SELECT", name + ".g_key"}, {"SELECT", name + ".g_none"}}},
			{true, [][2]string{{"ALL", name + ".g_key"}, {"ALL", name + ".g_none"}}},
			{true, [][2]string{{"EXECUTE", pattern}, {"SELECT", one}}},
			// Both servers take the grant on the one database, and not the one on the pattern.
			{false, [][2]string{{"SELECT", pattern}, {"EXECUTE", one}}},
			{false, [][2]string{{"SELECT", far + ".*"}, {"SELECT", name + ".k_none"}}},
		} {
			reader, _, grant := account(t)
			grant("SELECT (a)", name+".g_key")
			grant("SELECT (a)", name+".g_none")
			grant("SELECT", name+".seen")
			for _, g := range tc.grants {
				grant(g[0], g[1])
			}
			unfollowed, unlisted := map[string]int{"g_key": 1}, []string{"g_key", "g_none"}
			if tc.whole || mariaDB {
				unfollowed = nil
			}
			if tc.whole || !mariaDB {
				unlisted = nil
			}
			t.Log(tc.grants)
			check(t, reader, []string{"g_key", "g_none"}, unfollowed, unlisted, "")
			check(t, reader, []string{"g_key", "g_none", "seen"}, unfollowed, unlisted, map[bool]string{true: "g_key"}[tc.whole])
		}
	})
	t.Run("a role", func(t *testing.T) {
		reader, user, _ := account(t)
		role := user + "_role"
		liveExec(t, db, "CREATE ROLE "+role)
		t.Cleanup(func() { liveExec(t, db, "DROP ROLE "+role) })
		liveExec(t, db, "GRANT SELECT (a) ON "+name+".c_all TO "+role+"; GRANT SELECT ON "+name+".k_none TO "+role+"; GRANT "+role+" TO "+user+"; SET DEFAULT ROLE "+role+map[bool]string{true: " FOR ", false: " TO "}[mariaDB]+user)
		if mariaDB {
			check(t, reader, nil, nil, []string{"c_all"}, "")
		} else {
			check(t, reader, nil, map[string]int{"c_all": 1}, nil, "")
		}
	})
	if !mariaDB {
		return
	}
	// The user has SELECT on a column of both tables, and the role outer, which has the role
	// inner. Each grant is given on g_key too, where the server itself says whether the user
	// sees the key. If so, kai takes its word that g_none has none.
	t.Run("what lists the keys", func(t *testing.T) {
		lists := func(t *testing.T, want bool, grants ...string) {
			t.Helper()
			reader, user, grant := account(t)
			inner, outer := user+"_inner", user+"_outer"
			liveExec(t, db, "CREATE ROLE "+inner+"; CREATE ROLE "+outer+"; GRANT "+inner+" TO "+outer+"; GRANT "+outer+" TO "+user+"; SET DEFAULT ROLE "+outer+" FOR "+user)
			t.Cleanup(func() { liveExec(t, db, "DROP ROLE "+outer+"; DROP ROLE "+inner) })
			for _, table := range []string{"g_key", "g_none"} {
				grant("SELECT (a)", name+"."+table)
				for _, g := range grants {
					liveExec(t, db, "GRANT "+strings.NewReplacer("{one}", one, "{pattern}", pattern, "{table}", name+"."+table, "{user}", user, "{outer}", outer, "{inner}", inner).Replace(g))
				}
			}
			var keys int
			if err := reader.QueryRow("SELECT (SELECT count(*) FROM information_schema.referential_constraints WHERE constraint_schema = ? AND table_name = 'g_key') + (SELECT count(*) FROM information_schema.key_column_usage WHERE table_schema = ? AND table_name = 'g_key' AND referenced_table_name IS NOT NULL)", name, name).Scan(&keys); err != nil {
				t.Fatal(err)
			}
			if (keys > 0) != want {
				t.Errorf("%q: the server lists %d rows of the key", grants, keys)
			}
			check(t, reader, []string{"g_none"}, nil, map[bool][]string{false: {"g_none"}}[want], "")
		}
		lists(t, false)
		// What the two roles have on one name adds up, and the server takes {one} before
		// {pattern}. That holds in both directions and for both orders of the grants.
		lists(t, true, "SELECT ON {pattern} TO {outer}", "INSERT ON {one} TO {inner}")
		for _, role := range []string{"{inner} {outer}", "{outer} {inner}"} {
			one, other, _ := strings.Cut(role, " ")
			for _, grants := range [][]string{
				{"INSERT ON {one} TO " + one, "EXECUTE ON {one} TO " + other},
				{"INSERT ON {pattern} TO " + one, "EXECUTE ON {pattern} TO " + other},
				{"INSERT ON {one} TO " + one, "EXECUTE ON {pattern} TO " + other},
			} {
				lists(t, true, grants[0], grants[1])
				lists(t, true, grants[1], grants[0])
			}
			lists(t, false, "EXECUTE ON {one} TO "+one, "SELECT ON {pattern} TO "+other)
			lists(t, false, "SELECT ON {pattern} TO "+other, "EXECUTE ON {one} TO "+one)
			lists(t, false, "EXECUTE ON {one} TO "+one, "SELECT ON {pattern} TO "+other, "EXECUTE ON {pattern} TO "+one)
		}
		lists(t, true, "EXECUTE ON {one} TO {outer}", "SELECT ON {table} TO {inner}")
		lists(t, true, "EXECUTE ON {one} TO {outer}", "SELECT ON *.* TO {inner}")
		lists(t, true, "EXECUTE ON {one} TO {user}", "SELECT ON {pattern} TO {inner}")
		lists(t, true, "EXECUTE ON {one} TO {inner}", "SELECT ON {pattern} TO {user}")
		// The grant option is a privilege on the table, and on a column each one but SELECT is.
		lists(t, true, "SELECT (a) ON {table} TO {user} WITH GRANT OPTION")
		lists(t, true, "SELECT (a) ON {table} TO {inner} WITH GRANT OPTION")
		lists(t, true, "USAGE ON {one} TO {user} WITH GRANT OPTION")
		lists(t, true, "USAGE ON *.* TO {user} WITH GRANT OPTION")
		lists(t, true, "INSERT (a) ON {table} TO {inner}")
		lists(t, true, "SELECT, READ_ONLY ADMIN ON *.* TO {user}")
		lists(t, false, "EXECUTE, LOCK TABLES, EVENT, CREATE ROUTINE, ALTER ROUTINE, CREATE TEMPORARY TABLES, SHOW CREATE ROUTINE ON {one} TO {user}")
		lists(t, false, "PROCESS, RELOAD, SHOW DATABASES, CREATE USER, READ_ONLY ADMIN ON *.* TO {user} WITH MAX_QUERIES_PER_HOUR 100000")
		for _, privilege := range []string{"SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "REFERENCES", "INDEX", "ALTER", "CREATE VIEW", "SHOW VIEW", "TRIGGER", "DELETE HISTORY", "ALL PRIVILEGES"} {
			for _, on := range []string{"*.*", "{one}", "{table}"} {
				lists(t, true, privilege+" ON "+on+" TO {user}")
			}
		}
	})
}

// A catalog and a dump of it give a scan the same tables.
func mysqlScan(t *testing.T, dsn, product, source, dir string) {
	db, name := liveMySQL(t, dsn)
	liveExec(t, db, fixture(t, source)+"\nCREATE VIEW kai_scan_view AS SELECT 1 AS one;")
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DBName = name
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := &recorder{Connector: connector}
	reader := sql.OpenDB(r)
	defer reader.Close()
	catalog, facts, err := ScanMySQL(t.Context(), reader, Selection{Schemas: []string{name}, Limits: scanBounds})
	if err != nil {
		t.Fatal(err)
	}
	var version string
	if err := db.QueryRow("SELECT version()").Scan(&version); err != nil {
		t.Fatal(err)
	}
	version, _, _ = strings.Cut(version, "-")
	if !reflect.DeepEqual(facts, Facts{Server: product + version}) {
		t.Errorf("%+v", facts)
	}
	if got := strings.ToLower(strings.Join(r.statements, "\n")); len(r.statements) < 5 || strings.Contains(got, "information_schema.views") || strings.Contains(got, "kai_scan_view") {
		t.Errorf("statements %q", r.statements)
	}
	file, _, err := ScanMySQLDDL([]byte(strings.ReplaceAll(fixture(t, dir+"/database.sql"), "`appdb`", "`"+name+"`")), "", Selection{Limits: scanBounds})
	if err != nil {
		t.Fatal(err)
	}
	sameSchema(t, kaizen.DialectMySQL, catalog, file)
}
