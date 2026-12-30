// kaizen-gated-suite: postgres_integration mysql_integration
package introspect

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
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
		{"accented column", `CREATE TABLE items (id int, örg_id varchar(64))`, compat("text"), "M2", "items has no column org_id", `ALTER TABLE items ADD org_id varchar(64)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.check == "M3" && folds != 0 {
				t.Skipf("lower_case_table_names is %d, so the server cannot hold two names that differ in case", folds)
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
