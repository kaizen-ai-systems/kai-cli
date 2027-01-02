package introspect

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

var scanBounds = Limits{Tables: 5000, Columns: 100000, ForeignKeys: 50000, Views: 10000}

func scanFile(t *testing.T, src string) Facts {
	t.Helper()
	_, facts, err := ScanPostgresDDL([]byte(src), Selection{Limits: scanBounds})
	if err != nil {
		t.Fatal(err)
	}
	return facts
}

// The forms that pg_dump --schema-only of PostgreSQL 16.15 prints.
func TestScanPostgresFile(t *testing.T) {
	const tables = "CREATE TABLE app.invoices (org_id text NOT NULL);\nCREATE TABLE app.memberships (org_id text);\nCREATE TABLE app.plans (code text);\n"
	for _, tc := range []struct {
		name, src string
		invoices  RowSecurity
		members   RowSecurity
		views     []View
	}{
		{"enabled and forced", "ALTER TABLE app.invoices ENABLE ROW LEVEL SECURITY;\nALTER TABLE app.memberships ENABLE ROW LEVEL SECURITY;\nALTER TABLE ONLY app.memberships FORCE ROW LEVEL SECURITY;",
			RowSecurity{Enabled: true}, RowSecurity{Enabled: true, Forced: true}, nil},
		{"cleared later", "ALTER TABLE app.invoices ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;\nALTER TABLE app.invoices NO FORCE ROW LEVEL SECURITY;\nALTER TABLE app.memberships ENABLE ROW LEVEL SECURITY;\nALTER TABLE app.memberships DISABLE ROW LEVEL SECURITY;",
			RowSecurity{Enabled: true}, RowSecurity{}, nil},
		{"set again", "ALTER TABLE app.invoices DISABLE ROW LEVEL SECURITY;\nALTER TABLE app.invoices ENABLE ROW LEVEL SECURITY;", RowSecurity{Enabled: true}, RowSecurity{}, nil},
		{"policies", "CREATE POLICY p ON app.invoices USING ((org_id = current_setting('app.t'::text)));\nCREATE POLICY q ON app.invoices FOR SELECT TO PUBLIC USING (true);\nCREATE POLICY p ON app.memberships AS RESTRICTIVE USING (false);\nDROP POLICY p ON app.memberships;",
			RowSecurity{Policies: 2}, RowSecurity{}, nil},
		{"policies with the same name", "DROP POLICY IF EXISTS p ON app.invoices;\nCREATE POLICY p ON app.invoices USING (true);\nCREATE POLICY p ON app.memberships USING (true);\nDROP POLICY p ON app.memberships;\nCREATE POLICY \"P q\" ON app.memberships USING (true);",
			RowSecurity{Policies: 1}, RowSecurity{Policies: 1}, nil},
		{"views", "CREATE VIEW app.v_inv WITH (security_invoker='true') AS\n SELECT org_id FROM app.invoices;\nCREATE VIEW app.v_open AS\n SELECT 1;\nCREATE MATERIALIZED VIEW app.mv AS\n SELECT 1\n  WITH NO DATA;",
			RowSecurity{}, RowSecurity{}, []View{{Name: "app.mv", Materialized: true}, {Name: "app.v_inv", Invoker: true}, {Name: "app.v_open"}}},
		{"view options", "CREATE VIEW app.a (x) WITH (security_barrier=true, security_invoker=ON) AS SELECT 1;\nCREATE OR REPLACE VIEW app.b WITH (security_invoker=false) AS SELECT 1;\nCREATE VIEW app.c WITH (security_invoker) AS SELECT 1;\nCREATE VIEW app.d WITH (security_barrier='true') AS WITH security_invoker AS (SELECT 1) SELECT 1;\nCREATE VIEW app.e WITH (security_invoker='true') AS SELECT 1;\nCREATE OR REPLACE VIEW app.e AS SELECT 1;",
			RowSecurity{}, RowSecurity{}, []View{{Name: "app.a", Invoker: true}, {Name: "app.b"}, {Name: "app.c", Invoker: true}, {Name: "app.d"}, {Name: "app.e"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := scanFile(t, tables+tc.src)
			want := Facts{InvokerOption: true, Views: tc.views, RowSecurity: map[string]RowSecurity{"app.invoices": tc.invoices, "app.memberships": tc.members, "app.plans": {}}}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("got  %+v\nwant %+v", got, want)
			}
		})
	}
}

// The committed dumps are real output of pg_dump.
func TestScanPostgresDump(t *testing.T) {
	for _, dir := range []string{"pg_dump-16", "pg_dump-17"} {
		facts := scanFile(t, fixture(t, dir+"/database.sql"))
		if got := facts.RowSecurity["public.seats"]; got != (RowSecurity{Enabled: true, Forced: true, Policies: 1}) {
			t.Errorf("%s: %+v", dir, got)
		}
		if want := []View{{Name: "public.active_seats"}, {Name: "public.seat_counts", Materialized: true}}; !reflect.DeepEqual(facts.Views, want) {
			t.Errorf("%s: %+v", dir, facts.Views)
		}
	}
}

// kai ticket and kai schema export keep skipping a view or a policy that a scan
// cannot place.
func TestScanFileRefusals(t *testing.T) {
	const table = "SET search_path = app;\nCREATE TABLE app.t (org_id text);\n"
	for name, src := range map[string]string{
		"view":   table + "CREATE VIEW v AS SELECT 1;",
		"policy": table + "CREATE POLICY p ON t USING (true);",
	} {
		if _, _, err := PostgresDDL([]byte(src), nil); err != nil {
			t.Errorf("%s in an upload: %v", name, err)
		}
		_, _, err := ScanPostgresDDL([]byte(src), Selection{Limits: scanBounds})
		if err == nil || !strings.Contains(err.Error(), "schema:3: unsupported table name without a schema") {
			t.Errorf("%s in a scan: %v", name, err)
		}
	}
	for src, want := range map[string]string{
		"CREATE VIEW (x) AS SELECT 1;":                 "unsupported view name",
		"CREATE POLICY p FOR app.t;":                   "unsupported policy name",
		"DROP POLICY p;":                               "unsupported policy name",
		"INSERT INTO app.t VALUES ('kai_marker');":     "unsupported statement: INSERT (this file has table data, pass a schema-only dump)",
		"REPLACE INTO app.t VALUES ('kai_marker');":    "unsupported statement: REPLACE",
		"COPY app.t (org_id) FROM stdin;\nkai_marker;": "unsupported statement: COPY",
		"LOAD DATA INFILE 'kai_marker' INTO TABLE t;":  "unsupported statement: LOAD",
	} {
		_, _, err := ScanPostgresDDL([]byte("CREATE TABLE app.t (org_id text);\n"+src), Selection{Limits: scanBounds})
		if err == nil || !strings.Contains(err.Error(), "schema:2: "+want) || strings.Contains(err.Error(), "kai_marker") {
			t.Errorf("%s: %v", src, err)
		}
	}
	// Every remedy is one that a scan has.
	for _, remedy := range []string{remedyDump, remedyExclude, remedyForeign, remedyInherit} {
		if got := scanRemedies.Replace(remedy); got == remedy || strings.Contains(got, "JSON") || strings.Contains(got, "Mode") {
			t.Errorf("%s", got)
		}
	}
	if _, _, err := ScanPostgresDDL([]byte("VACUUM app.t;"), Selection{Limits: scanBounds}); err == nil || !strings.Contains(err.Error(), "read the database with --db-env") {
		t.Error(err)
	}
	if _, _, err := ScanMySQLDDL([]byte("DELIMITER ;;\n"), "shop", Selection{Limits: scanBounds}); err == nil || !strings.Contains(err.Error(), "client command: DELIMITER") {
		t.Error(err)
	}
	const mysqlTable = "CREATE TABLE `t` (`org_id` int);"
	if _, _, err := ScanMySQLDDL([]byte(mysqlTable), "", Selection{Limits: scanBounds}); err == nil || !strings.Contains(err.Error(), "pass --database NAME") {
		t.Error(err)
	}
	if tables, facts, err := ScanMySQLDDL([]byte(mysqlTable+"CREATE VIEW v AS SELECT 1;"), "shop", Selection{Limits: scanBounds}); err != nil || len(tables) != 1 || tables[0].Name != "shop.t" || !reflect.DeepEqual(facts, Facts{}) {
		t.Errorf("%+v %+v %v", tables, facts, err)
	}
}

func TestScanFileTypes(t *testing.T) {
	const src = "CREATE TABLE t (a serial, b bigserial, c int, d varchar(9)[], e varchar(9) NOT NULL, f decimal(9,2), g bool, h timestamptz, i \"int\", j int.int, k money2);"
	tables, _, err := ScanPostgresDDL([]byte(src), Selection{Limits: scanBounds})
	if err != nil {
		t.Fatal(err)
	}
	const want = "a integer, b bigint, c integer, d ARRAY, e character varying not null, f numeric, g boolean, h timestamp with time zone, i USER-DEFINED, j USER-DEFINED, k USER-DEFINED"
	if got := columnsOf(tables[0]); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	// TestLivePostgresScanFileParity reads the same types from a server.
	for src, want := range map[string]string{
		"timestamp": "timestamp without time zone", "timestamp(6)": "timestamp without time zone", "TIMESTAMP (3) NOT NULL": "timestamp without time zone not null",
		"timestamp without time zone": "timestamp without time zone", "timestamp(3) without time zone": "timestamp without time zone",
		"timestamp with time zone": "timestamp with time zone", "timestamp(3) with time zone": "timestamp with time zone", "timestamptz(3)": "timestamp with time zone",
		"time": "time without time zone", "time(3)": "time without time zone", "time(0) without time zone": "time without time zone",
		"time with time zone": "time with time zone", "time(3) with time zone": "time with time zone", "timetz(3)": "time with time zone",
		"timestamp[]": "ARRAY", "time(3)[]": "ARRAY", "\"timestamp\"": "USER-DEFINED", "app.\"time\"": "USER-DEFINED", "app.timestamp_s": "USER-DEFINED",
	} {
		tables, _, err := ScanPostgresDDL([]byte("CREATE TABLE t (a "+src+");"), Selection{Limits: scanBounds})
		if err != nil {
			t.Errorf("%s: %v", src, err)
		} else if got := columnsOf(tables[0]); got != "a "+want {
			t.Errorf("%s: %s, want %s", src, got, want)
		}
	}
}

// A file gives the views of the schemas that hold a scanned table, as a catalog does.
func TestScanFileViews(t *testing.T) {
	var src strings.Builder
	src.WriteString("CREATE TABLE a.t (x text);CREATE TABLE a.u (x text);CREATE TABLE b.t (x text);CREATE VIEW a.v AS SELECT 1;CREATE VIEW b.v AS SELECT 1;CREATE VIEW no_table.v AS SELECT 1;")
	for i := range 3 {
		fmt.Fprintf(&src, "CREATE MATERIALIZED VIEW c.m%d AS SELECT 1;", i)
	}
	src.WriteString("CREATE TABLE c.t (x text);")
	limits := scanBounds
	limits.Views = 2
	for _, tc := range []struct {
		name string
		s    Selection
		want string
	}{
		{"schema", Selection{Schemas: []string{"a"}}, "a.v"},
		{"schemas", Selection{Schemas: []string{"a", "b", "no_table"}}, "a.v b.v"},
		{"table", Selection{Tables: map[string]bool{"a.u": true}}, "a.v"},
		{"tables", Selection{Tables: map[string]bool{"a.t": true, "a.u": true, "b.t": true}}, "a.v b.v"},
		{"table in a schema", Selection{Schemas: []string{"a", "c"}, Tables: map[string]bool{"a.t": true}}, "a.v"},
		{"over the limit by schema", Selection{Schemas: []string{"c"}}, "schema has more than 2 views. Narrow the scan with --schemas or --tables"},
		{"over the limit by table", Selection{Tables: map[string]bool{"c.t": true}}, "schema has more than 2 views. Narrow the scan with --schemas or --tables"},
		{"over the limit in all", Selection{}, "schema has more than 2 views. Narrow the scan with --schemas or --tables"},
	} {
		tc.s.Limits = limits
		_, facts, err := ScanPostgresDDL([]byte(src.String()), tc.s)
		var got []string
		for _, view := range facts.Views {
			got = append(got, view.Name)
		}
		if err != nil {
			got = []string{err.Error()}
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	// A schema whose only table is a partition holds no scanned table.
	if facts := scanFile(t, "CREATE TABLE a.t (x int) PARTITION BY LIST (x);CREATE TABLE b.p PARTITION OF a.t DEFAULT;CREATE VIEW a.v AS SELECT 1;CREATE VIEW b.v AS SELECT 1;"); !reflect.DeepEqual(facts.Views, []View{{Name: "a.v"}}) {
		t.Errorf("%+v", facts.Views)
	}
}

func TestScanFileByteOrderMark(t *testing.T) {
	const bom, table = "\uFEFF", "CREATE TABLE app.t (org_id text);"
	_, _, postgres := ScanPostgresDDL([]byte(bom+table), Selection{Limits: scanBounds})
	_, _, mysql := ScanMySQLDDL([]byte(bom+table), "shop", Selection{Limits: scanBounds})
	for _, err := range []error{postgres, mysql} {
		if err == nil || err.Error() != "the schema file is not plain UTF-8 text: it starts with a byte order mark. Save it as UTF-8 without BOM" {
			t.Error(err)
		}
	}
	// It is an ordinary character anywhere else.
	scanFile(t, table+"\nCOMMENT ON TABLE app.t IS '"+bom+"';")
}

func TestScanFileSelection(t *testing.T) {
	const src = "CREATE TABLE a.t (x text);CREATE TABLE b.t (x text);CREATE TABLE c.t (x text STORAGE main);"
	names := func(s Selection) string {
		s.Limits = scanBounds
		tables, _, err := ScanPostgresDDL([]byte(src), s)
		if err != nil {
			return err.Error()
		}
		var out []string
		for _, table := range tables {
			out = append(out, table.Name)
		}
		return strings.Join(out, " ")
	}
	if got := names(Selection{Schemas: []string{"a", "b"}}); got != "a.t b.t" {
		t.Error(got)
	}
	if got := names(Selection{Schemas: []string{"b"}}); got != "b.t" {
		t.Error(got)
	}
	if got := names(Selection{Schemas: []string{"b"}, Tables: map[string]bool{"b.t": true}}); got != "b.t" {
		t.Error(got)
	}
	if got := names(Selection{Schemas: []string{"none"}}); got != "the schema file declares no base table in the selected schemas" {
		t.Error(got)
	}
	if got := names(Selection{}); !strings.Contains(got, "unsupported column attribute") {
		t.Error(got)
	}
}

func TestScanFileLimits(t *testing.T) {
	create := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "CREATE TABLE t%d (a text, b text);\n", i)
		}
		return b.String()
	}
	read := func(src string, limits Limits) (int, error) {
		tables, _, err := ScanPostgresDDL([]byte(src), Selection{Limits: limits})
		return len(tables), err
	}
	if n, err := read(create(5000), scanBounds); n != 5000 || err != nil {
		t.Errorf("5,000 tables: %d %v", n, err)
	}
	small := func(change func(*Limits)) Limits {
		limits := scanBounds
		change(&limits)
		return limits
	}
	keys := create(2) + "ALTER TABLE t0 ADD CONSTRAINT a FOREIGN KEY (a) REFERENCES t1 (a);ALTER TABLE t0 ADD CONSTRAINT b FOREIGN KEY (b) REFERENCES t1 (b);"
	views := create(1) + "CREATE VIEW a AS SELECT 1;CREATE VIEW b AS SELECT 1;"
	for _, tc := range []struct {
		what, src  string
		limits     Limits
		above, all Limits
	}{
		{"5,000 tables", create(5001), scanBounds, scanBounds, small(func(l *Limits) { l.Tables = 5001 })},
		{"3 columns", create(2), small(func(l *Limits) { l.Columns = 3 }), Limits{}, small(func(l *Limits) { l.Columns = 4 })},
		{"1 foreign keys", keys, small(func(l *Limits) { l.ForeignKeys = 1 }), Limits{}, small(func(l *Limits) { l.ForeignKeys = 2 })},
		{"1 views", views, small(func(l *Limits) { l.Views = 1 }), Limits{}, small(func(l *Limits) { l.Views = 2 })},
	} {
		var limit LimitError
		_, err := read(tc.src, tc.limits)
		if want := "schema has more than " + tc.what + ". Narrow the scan with --schemas or --tables"; !errors.As(err, &limit) || err.Error() != want {
			t.Errorf("%v, want %s", err, want)
		}
		if _, err := read(tc.src, tc.all); err != nil {
			t.Errorf("%s at its limit: %v", tc.what, err)
		}
	}
	// A key to a parent that the selection leaves out is one of them, for a file too.
	keys = "CREATE TABLE a.t (x text, y text);CREATE TABLE b.t (x text);ALTER TABLE a.t ADD CONSTRAINT x FOREIGN KEY (x) REFERENCES b.t (x);ALTER TABLE a.t ADD CONSTRAINT y FOREIGN KEY (y) REFERENCES b.t (x);"
	for _, s := range []Selection{{Schemas: []string{"a"}}, {Tables: map[string]bool{"a.t": true}}, {Schemas: []string{"b"}}} {
		for _, n := range []int{1, 2} {
			s.Limits = small(func(l *Limits) { l.ForeignKeys = n })
			_, _, err := ScanPostgresDDL([]byte(keys), s)
			if over := n == 1 && !slices.Contains(s.Schemas, "b"); over != (err != nil) || over && !strings.Contains(err.Error(), "more than 1 foreign keys") {
				t.Errorf("%v, a limit of %d: %v", s, n, err)
			}
		}
	}
	if got := scanLimit(100000, "columns").Error(); !strings.HasPrefix(got, "schema has more than 100,000 columns.") {
		t.Error(got)
	}
	file := "CREATE TABLE t (a text);"
	if _, err := read(file+strings.Repeat(" ", maxDDLBytes-len(file)), scanBounds); err != nil {
		t.Error("8 MiB:", err)
	}
	for name, src := range map[string]string{
		"one byte more": file + strings.Repeat(" ", maxDDLBytes-len(file)+1), "NUL": file + "\x00",
		"no end": file + "CREATE TABLE u (a text", "deep": "CREATE TABLE t " + strings.Repeat("(", 10000),
	} {
		if n, err := read(src, scanBounds); err == nil || n != 0 {
			t.Errorf("%s was read", name)
		}
	}
}

// scanCatalog answers the two-array statement as well, and records arguments.
type scanCatalog struct {
	catalog
	args map[string][]driver.Value
}

func (c *scanCatalog) Connect(context.Context) (driver.Conn, error) { return c, nil }
func (c *scanCatalog) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	c.queries = append(c.queries, q)
	for _, arg := range args {
		c.args[q] = append(c.args[q], arg.Value)
	}
	return &catalogRows{c.data[q], nil}, c.fail[q]
}

func TestScanPostgresCatalog(t *testing.T) {
	c := &scanCatalog{args: make(map[string][]driver.Value), catalog: catalog{data: map[string][][]driver.Value{
		tablesQuery:      {{"app", "invoices"}, {"app", "plans"}, {"billing", "invoices"}},
		scanColumnsQuery: {{"app", "invoices", "org_id", "text", "NO"}, {"app", "plans", "code", "text", "NO"}, {"billing", "invoices", "org_id", "text", "NO"}},
		versionQuery:     {{"160015"}},
		rlsQuery:         {{"app", "invoices", true, false, int64(2)}, {"billing", "invoices", true, true, int64(0)}},
		hiddenKeysQuery:  {{"app", "plans", int64(2)}, {"billing", "invoices", int64(1)}},
		viewsQuery:       {{"app", "mv", "m", false}, {"app", "v", "v", true}},
		viewReadsQuery: {{"app", "mv", "app", "invoices", "r", true}, {"app", "v", "hidden_schema", "hidden_table", "r", false},
			{"app", "v", "app", "mv", "m", true}},
	}}}
	db := sql.OpenDB(c)
	defer db.Close()
	tables, facts, err := ScanPostgres(t.Context(), db, Selection{Schemas: []string{"app", "billing", "empty"}, Limits: scanBounds})
	if err != nil || len(tables) != 3 {
		t.Fatal(tables, err)
	}
	want := Facts{Server: "PostgreSQL 16.15", InvokerOption: true,
		// app.plans has no row, so nothing is known about it.
		RowSecurity: map[string]RowSecurity{"app.invoices": {Enabled: true, Policies: 2}, "billing.invoices": {Enabled: true, Forced: true}},
		Views:       []View{{Name: "app.mv", Materialized: true}, {Name: "app.v", Invoker: true}},
		Reads:       []ViewRead{{"app.mv", "app.invoices"}, {"app.v", ""}, {"app.v", "app.mv"}},
		Unfollowed:  map[string]int{"app.plans": 2, "billing.invoices": 1},
	}
	if !reflect.DeepEqual(facts, want) {
		t.Errorf("got  %+v\nwant %+v", facts, want)
	}
	for _, q := range []string{rlsQuery, hiddenKeysQuery} {
		if got := c.args[q]; !reflect.DeepEqual(got, []driver.Value{`{"app","app","billing"}`, `{"invoices","plans","invoices"}`}) {
			t.Errorf("read for %v: %s", got, q)
		}
	}
	// Not the schema without a table.
	for _, q := range []string{viewsQuery, viewReadsQuery} {
		if got := c.args[q]; !reflect.DeepEqual(got, []driver.Value{`{"app","billing"}`}) {
			t.Errorf("views of %v", got)
		}
	}
	if !c.readonly || c.isolation != sql.LevelRepeatableRead || !c.committed || len(c.queries) != 9 {
		t.Errorf("%+v", c.catalog)
	}

	for version, server := range map[string]string{"140011": "PostgreSQL 14.11", "90624": "PostgreSQL 9.6.24", "150000": "PostgreSQL 15.0"} {
		c.data[versionQuery] = [][]driver.Value{{version}}
		if _, facts, err := ScanPostgres(t.Context(), db, Selection{Schemas: []string{"app"}, Limits: scanBounds}); err != nil || facts.Server != server || facts.InvokerOption != (version == "150000") {
			t.Errorf("%s: %+v %v", version, facts, err)
		}
	}
	limits := scanBounds
	limits.Views = 1
	if _, _, err := ScanPostgres(t.Context(), db, Selection{Schemas: []string{"app"}, Limits: limits}); err == nil || !strings.Contains(err.Error(), "more than 1 views") {
		t.Error(err)
	}
	for _, q := range []string{scanColumnsQuery, scanForeignQuery, versionQuery, rlsQuery, hiddenKeysQuery, viewsQuery, viewReadsQuery} {
		c.fail = map[string]error{q: errors.New("postgres://user:privatePassword@vpc.internal/db")}
		if _, facts, err := ScanPostgres(t.Context(), db, Selection{Schemas: []string{"app"}, Limits: scanBounds}); err == nil || strings.Contains(err.Error(), "privatePassword") {
			t.Errorf("%+v %v", facts, err)
		}
	}
}

// An upload still makes the four reads that it always made.
func TestUploadReadsNoScanFacts(t *testing.T) {
	c := &scanCatalog{args: make(map[string][]driver.Value), catalog: catalog{data: map[string][][]driver.Value{
		tablesQuery: {{"app", "t"}}, columnsQuery: {{"app", "t", "org_id", "text", "NO"}}}}}
	db := sql.OpenDB(c)
	defer db.Close()
	if _, err := Postgres(t.Context(), db, []string{"app"}, nil); err != nil || !reflect.DeepEqual(c.queries, []string{tablesQuery, columnsQuery, primaryQuery, foreignQuery}) {
		t.Errorf("%v %v", c.queries, err)
	}
}

func TestScanStatementParameters(t *testing.T) {
	for _, tc := range []struct{ name, query, want string }{
		{"scanColumnsQuery", scanColumnsQuery, "$1"}, {"scanForeignQuery", scanForeignQuery, "$1"}, {"rlsQuery", rlsQuery, "$1 $2"}, {"hiddenKeysQuery", hiddenKeysQuery, "$1 $2"}, {"viewsQuery", viewsQuery, "$1"}, {"viewReadsQuery", viewReadsQuery, "$1"},
	} {
		if got := strings.Join(regexp.MustCompile(`\$[0-9]+`).FindAllString(tc.query, -1), " "); got != tc.want {
			t.Errorf("%s has %s, want %s", tc.name, got, tc.want)
		}
	}
	// A scan leaves out the copies of a key that PostgreSQL makes, and no key that someone
	// declared to a partition. An upload still leaves out every key to one.
	for name, query := range map[string]string{"scanForeignQuery": scanForeignQuery, "hiddenKeysQuery": hiddenKeysQuery} {
		if !strings.Contains(query, " AND con.conparentid = 0\n") || regexp.MustCompile(`\bfc?l?\.relispartition`).MatchString(query) {
			t.Errorf("%s: %s", name, query)
		}
	}
	if !strings.Contains(foreignQuery, " AND NOT cl.relispartition AND NOT fcl.relispartition\n AND ns.nspname = ANY($1) AND fns.nspname = ANY($1)\n") || strings.Contains(foreignQuery, "conparentid") {
		t.Errorf("foreignQuery: %s", foreignQuery)
	}
	// No statement of this file is built from input.
	source, err := os.ReadFile("scan.go")
	if err != nil {
		t.Fatal(err)
	}
	if found := regexp.MustCompile(`(?i)Query(?:Row)?(?:Context)?\([^)]*(?:Sprintf|\+)|"\s*(?:SELECT|SHOW)\b`).Find(source); found != nil {
		t.Errorf("%s", found)
	}
}

func TestScanMySQLVersion(t *testing.T) {
	for version, want := range map[string]string{
		"8.0.46": "MySQL 8.0.46", "8.4.3-commercial": "MySQL 8.4.3", "11.4.14-MariaDB-log": "MariaDB 11.4.14",
		"\x1b[2Jsecret": "MySQL", "MariaDB": "MariaDB",
	} {
		c := &mysqlScanCatalog{catalog: catalog{data: map[string][][]driver.Value{
			mysqlTablesQuery:  {{"shop", "orders"}},
			mysqlColumnsQuery: {{"shop", "orders", "org_id", "int", "", "NO"}},
			mysqlVersionQuery: {{version, int64(0)}},
		}}}
		db := sql.OpenDB(c)
		tables, facts, err := ScanMySQL(t.Context(), db, Selection{Schemas: []string{"shop"}, Limits: scanBounds})
		db.Close()
		if err != nil || !reflect.DeepEqual(facts, Facts{Server: want}) || !reflect.DeepEqual(tables, []kaizen.AkumaTable{{Name: "shop.orders", Columns: []kaizen.AkumaColumn{{Name: "org_id", Type: "int"}}}}) {
			t.Errorf("%q: %+v %+v %v", version, tables, facts, err)
		}
		queries := []string{mysqlTablesQuery, mysqlColumnsQuery, mysqlIndexQuery, mysqlScanForeignQuery, mysqlVersionQuery, mysqlConstraintsQuery}
		if strings.HasPrefix(want, "MariaDB") {
			queries = append(queries, mariaDBGrantsQuery)
		}
		if !slices.Equal(c.queries, queries) {
			t.Errorf("%q", c.queries)
		}
	}
}

// mysqlScanCatalog answers the queries of a scan from data, which has the constants as its
// keys. As a server does, it gives the rows of the bound databases in any case.
type mysqlScanCatalog struct {
	catalog
	databases []string // of each query
}

func (c *mysqlScanCatalog) Connect(context.Context) (driver.Conn, error) { return c, nil }
func (c *mysqlScanCatalog) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	var databases []string
	for _, arg := range args {
		databases = append(databases, arg.Value.(string))
	}
	if len(args) > 0 {
		q = strings.Replace(q, "("+strings.TrimSuffix(strings.Repeat("?,", len(args)), ",")+")", "(%s)", 1)
	}
	c.queries, c.databases = append(c.queries, q), append(c.databases, strings.Join(databases, " "))
	rows := slices.DeleteFunc(slices.Clone(c.data[q]), func(row []driver.Value) bool {
		return len(args) > 0 && !slices.ContainsFunc(databases, func(name string) bool { return strings.EqualFold(name, row[0].(string)) })
	})
	return &catalogRows{rows, nil}, c.fail[q]
}

func foreignKeyTables(tables []kaizen.AkumaTable) string {
	var names []string
	for _, table := range tables {
		for range table.ForeignKeys {
			names = append(names, table.Name)
		}
	}
	return strings.Join(names, " ")
}

// What is hidden of one foreign key says nothing about another one of the same table.
// The rows are those that MySQL 8.0.46 gives, which mysqlHiddenKeys reads from a server.
func TestScanMySQLUnfollowedKeys(t *testing.T) {
	data := map[string][][]driver.Value{mysqlVersionQuery: {{"8.0.46", int64(0)}},
		mysqlColumnsQuery: {{"far", "open", "id", "int", "", "NO"}, {"Far", "shut", "id", "int", "", "NO"}, {"far", "half", "other", "int", "", "NO"}},
		mysqlIndexQuery:   {{"far", "open", "PRIMARY", "id"}, {"far", "half", "PRIMARY", "hidden_column"}}}
	add := func(query string, row ...driver.Value) { data[query] = append(data[query], row) }
	table := func(name string, columns ...string) {
		add(mysqlTablesQuery, "shop", name)
		for _, column := range columns {
			add(mysqlColumnsQuery, "shop", name, column, "int", "", "NO")
		}
	}
	index := func(table, name string, columns ...string) {
		for _, column := range columns {
			add(mysqlIndexQuery, "shop", table, name, column)
		}
	}
	// A key has no row for a hidden column of the child. The position says so then.
	key := func(table, name, refIndex, parent string, columns ...string) {
		add(mysqlConstraintsQuery, "shop", table, name, refIndex)
		schema, parent, _ := strings.Cut(parent, ".")
		for i, column := range columns {
			if column, refColumn, _ := strings.Cut(column, "="); !strings.HasPrefix(column, "hidden_") {
				add(mysqlScanForeignQuery, "shop", table, name, column, schema, parent, refColumn, int64(i+1))
			}
		}
	}
	table("parent", "id", "k", "x", "y")
	index("parent", "PRIMARY", "id")
	index("parent", "pair", "x", "y")
	index("parent", "single", "k")
	table("pairs", "x", "y")
	index("pairs", "PRIMARY", "x", "y")

	table("all_hidden", "other")
	key("all_hidden", "one", "PRIMARY", "shop.parent", "hidden_a=id")
	key("all_hidden", "two", "pair", "shop.parent", "hidden_a=x", "hidden_b=y")
	table("half_hidden", "x")
	key("half_hidden", "first", "pair", "shop.parent", "hidden_a=x", "x=y")
	index("half_hidden", "first", "hidden_a", "x")
	index("half_hidden", "alone", "x")
	table("end_hidden", "x")
	key("end_hidden", "last", "pair", "shop.parent", "x=x", "hidden_a=y")
	index("end_hidden", "last", "x", "hidden_a")
	table("end_hidden_primary", "x")
	key("end_hidden_primary", "last", "PRIMARY", "shop.pairs", "x=x", "hidden_a=y")
	index("end_hidden_primary", "last", "x", "hidden_a")
	// An index of the parent other than the primary key can be longer than it shows.
	table("end_unclear", "x")
	key("end_unclear", "single", "single", "shop.parent", "x=k")
	index("end_unclear", "wide", "x", "hidden_a")
	table("hidden_index", "x")
	key("hidden_index", "seen", "PRIMARY", "shop.parent", "x=id")
	index("hidden_index", "plain", "hidden_a")
	index("hidden_index", "seen", "x")
	table("wide_index", "x")
	key("wide_index", "seen", "PRIMARY", "shop.parent", "x=id")
	index("wide_index", "wide", "x", "hidden_a")
	table("mixed", "x", "y")
	key("mixed", "gone", "PRIMARY", "shop.parent", "hidden_a=id")
	key("mixed", "pair", "pair", "shop.parent", "x=x", "y=y")
	key("mixed", "seen", "PRIMARY", "shop.parent", "x=id")
	index("mixed", "gone", "hidden_a")
	index("mixed", "pair", "x", "y")
	table("to_hidden", "x")
	key("to_hidden", "one", "PRIMARY", "shop.hidden_parent", "x=id")
	key("to_hidden", "two", "hidden_index", "shop.parent", "x=hidden_column")
	table("to_far", "x")
	key("to_far", "half", "PRIMARY", "far.half", "x=hidden_column")
	key("to_far", "hidden", "PRIMARY", "hidden_far.parent", "x=id")
	key("to_far", "open", "PRIMARY", "far.open", "x=id")
	key("to_far", "shut", "PRIMARY", "far.shut", "x=id") // the catalog has Far.shut
	table("to_open", "x")
	key("to_open", "open", "PRIMARY", "far.open", "x=id")
	index("to_open", "wide", "x", "hidden_a")

	c := &mysqlScanCatalog{catalog: catalog{data: data}}
	db := sql.OpenDB(c)
	defer db.Close()
	scan := func(tables map[string]bool, limit int) ([]kaizen.AkumaTable, Facts, error) {
		limits := scanBounds
		limits.ForeignKeys = limit
		c.queries, c.databases = nil, nil
		return ScanMySQL(t.Context(), db, Selection{Schemas: []string{"shop"}, Tables: tables, Limits: limits})
	}
	only := func(names ...string) map[string]bool {
		out := make(map[string]bool)
		for _, name := range names {
			out["shop."+name] = true
		}
		return out
	}
	for _, tc := range []struct {
		tables map[string]bool
		want   map[string]int
		keys   string
	}{
		{nil, map[string]int{"shop.all_hidden": 2, "shop.half_hidden": 1, "shop.end_hidden": 1, "shop.end_hidden_primary": 1, "shop.end_unclear": 1, "shop.mixed": 1, "shop.to_hidden": 2, "shop.to_far": 3},
			"shop.hidden_index shop.wide_index shop.mixed shop.mixed"},
		// A parent that the selection leaves out is none that the role cannot see.
		{only("hidden_index", "wide_index", "to_open"), nil, ""},
		{only("mixed", "to_hidden"), map[string]int{"shop.mixed": 1, "shop.to_hidden": 2}, ""},
		{only("end_hidden_primary", "to_far"), map[string]int{"shop.end_hidden_primary": 1, "shop.to_far": 3}, ""},
	} {
		tables, facts, err := scan(tc.tables, 50000)
		if err != nil || !reflect.DeepEqual(facts, Facts{Server: "MySQL 8.0.46", Unfollowed: tc.want}) || foreignKeyTables(tables) != tc.keys {
			t.Errorf("%v: %+v, keys of %q, %v", tc.tables, facts, foreignKeyTables(tables), err)
		}
		for _, table := range tables {
			for _, fk := range table.ForeignKeys {
				if got, pair := fmt.Sprint(fk.Columns, fk.RefTable, fk.RefColumns), len(fk.Columns) == 2; got != "[x]shop.parent[id]" && (!pair || got != "[x y]shop.parent[x y]") {
					t.Errorf("%s: %s", table.Name, got)
				}
			}
		}
		for _, name := range []string{"hidden_a", "hidden_b", "hidden_parent", "hidden_far", "hidden_column"} {
			if strings.Contains(fmt.Sprint(tables, facts), name) {
				t.Errorf("%s in %+v %+v", name, tables, facts)
			}
		}
	}
	// Only the databases of the parents that the scan does not have are read again.
	if _, _, err := scan(only("parent", "to_far"), 50000); err != nil || !slices.Equal(c.databases, []string{"shop", "shop", "shop", "shop", "", "shop", "far hidden_far", "far hidden_far"}) ||
		!slices.Equal(c.queries[6:], []string{mysqlColumnsQuery, mysqlIndexQuery}) {
		t.Errorf("%v: %q", err, c.databases)
	}
	if _, _, err := scan(only("parent", "mixed"), 50000); err != nil || len(c.queries) != 6 {
		t.Errorf("%v: %d queries", err, len(c.queries))
	}
	// Each of the 18 keys of the scan is counted once: 4 that it has, 12 that the role
	// cannot follow, and the 2 to far.open, which the role can see and --schemas leaves out.
	// So is one whose parent --tables leaves out.
	for _, tc := range []struct {
		tables map[string]bool
		keys   int
	}{{nil, 18}, {only("hidden_index", "wide_index", "to_open"), 3}, {only("mixed", "to_hidden"), 5}, {only("end_hidden_primary", "to_far"), 5}} {
		if _, _, err := scan(tc.tables, tc.keys); err != nil {
			t.Errorf("%v: %v", tc.tables, err)
		}
		if _, _, err := scan(tc.tables, tc.keys-1); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("more than %d foreign keys", tc.keys-1)) {
			t.Errorf("%v: %v", tc.tables, err)
		}
	}
	for _, q := range []string{mysqlScanForeignQuery, mysqlVersionQuery, mysqlConstraintsQuery} {
		c.fail = map[string]error{q: errors.New("user:privatePassword@tcp(vpc.internal)/shop")}
		if _, _, err := scan(nil, 50000); err == nil || strings.Contains(err.Error(), "privatePassword") {
			t.Errorf("%s: %v", q, err)
		}
	}
}

// A server that folds names gives those of a parent in lower case, in another database
// too. The key is the same one then. Where Shop and shop are two names, it is another.
func TestScanMySQLFoldedNames(t *testing.T) {
	c := &mysqlScanCatalog{catalog: catalog{data: map[string][][]driver.Value{
		mysqlTablesQuery:  {{"Shop", "Customer"}, {"Shop", "OrderLine"}},
		mysqlColumnsQuery: {{"Other", "Plan", "id", "int", "", "NO"}, {"Shop", "Customer", "id", "int", "", "NO"}, {"Shop", "OrderLine", "CustomerId", "int", "", "NO"}, {"Shop", "OrderLine", "PlanId", "int", "", "NO"}},
		mysqlIndexQuery: {{"Other", "Plan", "PRIMARY", "id"}, {"Shop", "Customer", "PRIMARY", "id"},
			// kai needs the primary key of each parent, because an index goes on with a hidden column.
			{"Shop", "OrderLine", "a", "CustomerId"}, {"Shop", "OrderLine", "a", "hidden_a"}, {"Shop", "OrderLine", "b", "PlanId"}, {"Shop", "OrderLine", "b", "hidden_a"}},
		mysqlScanForeignQuery: {{"Shop", "OrderLine", "orderline_ibfk_1", "CustomerId", "shop", "customer", "id", int64(1)}, {"Shop", "OrderLine", "orderline_ibfk_2", "PlanId", "other", "plan", "id", int64(1)},
			{"Shop", "OrderLine", "orderline_ibfk_3", "PlanId", "other", "hidden_parent", "id", int64(1)}},
		mysqlConstraintsQuery: {{"Shop", "OrderLine", "orderline_ibfk_1", "PRIMARY"}, {"Shop", "OrderLine", "orderline_ibfk_2", "PRIMARY"}, {"Shop", "OrderLine", "orderline_ibfk_3", "PRIMARY"}},
	}}}
	db := sql.OpenDB(c)
	defer db.Close()
	key := []kaizen.AkumaForeignKey{{Columns: []string{"CustomerId"}, RefTable: "Shop.Customer", RefColumns: []string{"id"}}}
	for folds, want := range map[int64]struct {
		unfollowed int
		keys       []kaizen.AkumaForeignKey
	}{0: {3, nil}, 1: {1, key}, 2: {1, key}} {
		c.data[mysqlVersionQuery] = [][]driver.Value{{"8.0.46", folds}}
		tables, facts, err := ScanMySQL(t.Context(), db, Selection{Schemas: []string{"Shop"}, Limits: scanBounds})
		if err != nil || !reflect.DeepEqual(facts.Unfollowed, map[string]int{"Shop.OrderLine": want.unfollowed}) || !reflect.DeepEqual(tables[1].ForeignKeys, want.keys) {
			t.Errorf("%d: %+v %+v %v", folds, tables, facts, err)
		}
	}
}

// MariaDB has no row about the foreign keys of a table on which the role has SELECT for
// columns only. With another privilege on a column it names them, without their columns.
func TestScanMariaDBUnlistedKeys(t *testing.T) {
	data := map[string][][]driver.Value{
		mysqlVersionQuery: {{"11.4.14-MariaDB", int64(2)}},
		mysqlTablesQuery:  {{"shop", "Folded"}, {"shop", "by_role"}, {"shop", "columns"}, {"shop", "deletable"}, {"shop", "grantable"}, {"shop", "named"}, {"shop", "parent"}, {"shop", "quoted"}, {"shop", "we`ird (x) ON"}, {"shop", "whole"}, {"shop", "whole_keys"}},
		mysqlIndexQuery:   {{"shop", "parent", "PRIMARY", "id"}, {"shop", "whole_keys", "wide", "x"}, {"shop", "whole_keys", "wide", "hidden_a"}},
		// The role has DELETE on the table, so MariaDB shows a key with a hidden column too.
		// A grant on columns WITH GRANT OPTION is another privilege on the table, so it is as good.
		mysqlScanForeignQuery: {{"shop", "grantable", "seen", "x", "shop", "parent", "id", int64(1)}, {"shop", "whole_keys", "gone", "hidden_a", "shop", "parent", "id", int64(1)}, {"shop", "whole_keys", "seen", "x", "shop", "parent", "id", int64(1)}},
		mysqlConstraintsQuery: {{"shop", "grantable", "seen", "PRIMARY"}, {"shop", "named", "one", "PRIMARY"}, {"shop", "named", "two", "PRIMARY"}, {"shop", "whole_keys", "gone", "PRIMARY"}, {"shop", "whole_keys", "seen", "single"}},
		mariaDBGrantsQuery: {{"GRANT `r` TO `u`@`%`"}, {"GRANT USAGE ON *.* TO `u`@`%` IDENTIFIED BY PASSWORD '*2B602296A79E0A8784ACC5C88D92E46588CCA3C3'"},
			{"GRANT SELECT (`x`) ON `shop`.`columns` TO `u`@`%`"}, {"GRANT SELECT (`x`, `hidden_``), (b`) ON `shop`.`by_role` TO `r`"}, {"GRANT SELECT (x, hidden_a) ON shop.quoted TO PUBLIC"},
			{"GRANT SELECT (\"x\") ON \"shop\".\"folded\" TO \"u\"@\"%\""}, {"GRANT SELECT (`x`) ON `shop`.`we``ird (x) ON` TO `u`@`%`"},
			{"GRANT SELECT, UPDATE (`x`) ON `shop`.`whole` TO `u`@`%`"}, {"GRANT SELECT (`x`), REFERENCES (`x`) ON `shop`.`named` TO `u`@`%`"}, {"GRANT SELECT (`x`), DELETE ON `shop`.`whole_keys` TO `u`@`%`"},
			{"GRANT SELECT (`x`), DELETE ON `shop`.`deletable` TO `u`@`%`"}, {"GRANT SELECT (`x`) ON `shop`.`grantable` TO `u`@`%` WITH GRANT OPTION"}, {"GRANT SELECT (`x`) ON `shop`.`hidden_table` TO `u`@`%`"}, {"GRANT SELECT ON `shop`.`parent` TO `u`@`%`"}, {"SET DEFAULT ROLE `r` FOR `u`@`%`"}},
	}
	for _, row := range data[mysqlTablesQuery] {
		data[mysqlColumnsQuery] = append(data[mysqlColumnsQuery], []driver.Value{"shop", row[1], "x", "int", "", "NO"})
	}
	data[mysqlColumnsQuery] = append(data[mysqlColumnsQuery], []driver.Value{"shop", "parent", "id", "int", "", "NO"})
	c := &mysqlScanCatalog{catalog: catalog{data: data}}
	db := sql.OpenDB(c)
	defer db.Close()
	s := Selection{Schemas: []string{"shop"}, Limits: scanBounds}
	tables, facts, err := ScanMySQL(t.Context(), db, s)
	want := Facts{Server: "MariaDB 11.4.14", Unfollowed: map[string]int{"shop.named": 2, "shop.whole_keys": 1},
		Unlisted: map[string]bool{"shop.Folded": true, "shop.by_role": true, "shop.columns": true, "shop.quoted": true, "shop.we`ird (x) ON": true}}
	if err != nil || !reflect.DeepEqual(facts, want) || foreignKeyTables(tables) != "shop.grantable shop.whole_keys" {
		t.Errorf("got  %+v, keys of %q, %v\nwant %+v", facts, foreignKeyTables(tables), err, want)
	}
	// A server that runs without grants refuses the statement. Any other error is one.
	c.fail = map[string]error{mariaDBGrantsQuery: &mysql.MySQLError{Number: 1290, Message: "--skip-grant-tables"}}
	if _, facts, err := ScanMySQL(t.Context(), db, s); err != nil || facts.Unlisted != nil {
		t.Errorf("%+v %v", facts, err)
	}
	c.fail = map[string]error{mariaDBGrantsQuery: &mysql.MySQLError{Number: 1141, Message: "no grant for privateUser"}}
	if _, _, err := ScanMySQL(t.Context(), db, s); err == nil || err.Error() != "cannot query MySQL metadata. Check catalog permissions (MySQL error 1141)" {
		t.Error(err)
	}
	// MySQL lists every key, so a grant on columns says nothing there.
	c.fail, c.queries, c.data[mysqlVersionQuery] = nil, nil, [][]driver.Value{{"8.0.46", int64(0)}}
	if _, facts, err := ScanMySQL(t.Context(), db, s); err != nil || facts.Unlisted != nil || len(c.queries) != 6 {
		t.Errorf("%+v %v, %d queries", facts, err, len(c.queries))
	}
}

// SHOW GRANTS has a row for each of the grants on a table, on its database and on the
// server. With a privilege of mariaDBLists on a table the server lists its keys, so a table
// that shows none has none. The rows and the results are those of MariaDB 11.4.14.
func TestScanMariaDBMixedGrants(t *testing.T) {
	check := func(unlisted bool, folds int64, database string, grants []string) {
		t.Helper()
		var rows [][]driver.Value
		for _, grant := range grants {
			rows = append(rows, []driver.Value{grant})
		}
		db := sql.OpenDB(&mysqlScanCatalog{catalog: catalog{data: map[string][][]driver.Value{
			mysqlVersionQuery: {{"11.4.14-MariaDB", folds}}, mariaDBGrantsQuery: rows,
			mysqlTablesQuery: {{database, "orders"}}, mysqlColumnsQuery: {{database, "orders", "id", "int", "", "NO"}},
		}}})
		defer db.Close()
		_, facts, err := ScanMySQL(t.Context(), db, Selection{Schemas: []string{database}, Limits: scanBounds})
		if err != nil || facts.Unlisted[database+".orders"] != unlisted || len(facts.Unlisted) > 1 {
			t.Errorf("%s, %d, %q: %v %v", database, folds, grants, facts.Unlisted, err)
		}
	}
	const columns = "GRANT SELECT (`id`) ON `shop`.`orders` TO `u`@`%`"
	for _, tc := range []struct {
		unlisted bool
		grants   []string // next to columns
	}{
		{true, nil},
		{true, []string{columns}},
		{false, []string{"GRANT SELECT ON *.* TO `u`@`%` IDENTIFIED BY PASSWORD '*2B602296A79E0A8784ACC5C88D92E46588CCA3C3'"}},
		{false, []string{"GRANT ALL PRIVILEGES ON *.* TO `u`@`%` WITH GRANT OPTION"}},
		{false, []string{"GRANT SELECT ON `shop`.* TO `u`@`%`"}},
		{false, []string{"GRANT ALL PRIVILEGES ON `shop`.* TO `r`"}},
		{false, []string{"GRANT ALL ON `shop`.* TO PUBLIC"}},
		{false, []string{"GRANT INSERT, SELECT, CREATE VIEW ON `shop`.* TO `u`@`%`"}},
		{false, []string{"GRANT SELECT ON `shop`.`orders` TO `r`"}},
		{false, []string{"GRANT SELECT, SELECT (`id`) ON `shop`.`orders` TO `r`"}},
		{false, []string{"GRANT SELECT (`id`), INSERT (`id`, `b`), ALL PRIVILEGES ON `shop`.`orders` TO `r`"}},
		{false, []string{"GRANT SELECT ON \"shop\".* TO \"u\"@\"%\""}},
		{false, []string{"GRANT SELECT ON \"shop\".\"orders\" TO \"u\"@\"%\""}},
		{false, []string{"GRANT SELECT ON shop.* TO u@%"}},
		{false, []string{"GRANT SELECT ON shop.orders TO r"}},
		// The name of a database is a pattern.
		{false, []string{"GRANT SELECT ON `sh%`.* TO `u`@`%`"}},
		{false, []string{"GRANT SELECT ON `%`.* TO `u`@`%`"}},
		{false, []string{"GRANT SELECT ON `sho_`.* TO `u`@`%`"}},
		{true, []string{"GRANT SELECT ON `sho\\_`.* TO `u`@`%`"}},
		{true, []string{"GRANT SELECT ON `sh\\%`.* TO `u`@`%`"}},
		{true, []string{"GRANT SELECT ON `sh_`.* TO `u`@`%`"}},
		{true, []string{"GRANT SELECT ON `hop`.* TO `u`@`%`", "GRANT SELECT ON `shops`.* TO `u`@`%`", "GRANT SELECT ON `sh.p`.* TO `u`@`%`"}},
		// The first that matches is the only one of its user.
		{true, []string{"GRANT EXECUTE ON `shop`.* TO `u`@`%`", "GRANT SELECT ON `sh%`.* TO `u`@`%`"}},
		{false, []string{"GRANT SELECT ON `sho%`.* TO `u`@`%`", "GRANT EXECUTE ON `s%`.* TO `u`@`%`"}},
		{false, []string{"GRANT EXECUTE ON `shops`.* TO `u`@`%`", "GRANT SELECT ON `sh%`.* TO `u`@`%`"}},
		{false, []string{"GRANT EXECUTE ON `shop`.* TO `u`@`%`", "GRANT SELECT ON `shop`.* TO `r`"}},
		{false, []string{"GRANT EXECUTE ON `shop`.* TO `u`@`%`", "GRANT SELECT ON `shop`.* TO `u`@`localhost`"}},
		{false, []string{"GRANT EXECUTE ON `shop`.* TO `u`@`%`", "GRANT SELECT ON *.* TO `u`@`%`"}},
		// A role has the grants of the roles granted to it in one order with its own, and the
		// first that matches counts. It is the one on shop here.
		{true, []string{"GRANT `r1` TO `r2`", "GRANT EXECUTE ON `shop`.* TO `r2`", "GRANT SELECT ON `sh%`.* TO `r1`"}},
		{true, []string{"GRANT `r1` TO `r2`", "GRANT SELECT ON `sh%`.* TO `r2`", "GRANT EXECUTE ON `shop`.* TO `r1`"}},
		{true, []string{"GRANT SELECT ON `sh%`.* TO `r3`", "GRANT EXECUTE ON `shop`.* TO `r2`", "GRANT INSERT ON `s%`.* TO `r1`"}},
		{false, []string{"GRANT SELECT ON `sh%`.* TO `r2`", "GRANT INSERT ON `shop`.* TO `r1`"}},
		{false, []string{"GRANT EXECUTE ON `sh%`.* TO `r2`", "GRANT INSERT ON `shop`.* TO `r1`"}},
		{false, []string{"GRANT INSERT ON `shop`.* TO `r2`", "GRANT EXECUTE ON `sh%`.* TO `r1`"}},
		{false, []string{"GRANT EXECUTE ON `%`.* TO `r3`", "GRANT SELECT ON `sho_`.* TO `r2`", "GRANT EVENT ON `sh%`.* TO `r1`"}},
		{true, []string{"GRANT SELECT ON `%`.* TO `r3`", "GRANT EXECUTE ON `sho_`.* TO `r2`", "GRANT SELECT ON `sh%`.* TO `r1`"}},
		// What the roles have on one name adds up, also if that is a pattern.
		{false, []string{"GRANT EXECUTE ON `shop`.* TO `r2`", "GRANT INSERT ON `shop`.* TO `r1`"}},
		{false, []string{"GRANT INSERT ON `shop`.* TO `r2`", "GRANT EXECUTE ON `shop`.* TO `r1`"}},
		{false, []string{"GRANT EXECUTE ON `sh%`.* TO `r2`", "GRANT INSERT ON `sh%`.* TO `r1`", "GRANT EVENT ON `s%`.* TO `r1`"}},
		{true, []string{"GRANT EXECUTE ON `shop`.* TO `r2`", "GRANT INSERT ON `sh%`.* TO `r1`", "GRANT EXECUTE ON `sh%`.* TO `r2`"}},
		// The order of two names with the same rank is not known, so both have to list the keys.
		{true, []string{"GRANT SELECT ON `shop`.* TO `r2`", "GRANT EXECUTE ON `sho\\p`.* TO `r1`"}},
		{true, []string{"GRANT EXECUTE ON `s%o%`.* TO `r2`", "GRANT SELECT ON `s%p%`.* TO `r1`"}},
		{false, []string{"GRANT INSERT ON `s%o%`.* TO `r2`", "GRANT SELECT ON `s%p%`.* TO `r1`"}},
		{false, []string{"GRANT SELECT ON `shop`.* TO `r3`", "GRANT EXECUTE ON `s%o%`.* TO `r2`", "GRANT SELECT ON `s%p%`.* TO `r1`"}},
		{false, []string{"GRANT EXECUTE ON `other`.* TO `r2`", "GRANT SELECT ON `sh%`.* TO `r1`"}},
		{false, []string{"GRANT EXECUTE ON `shop`.* TO `r2`", "GRANT SELECT ON *.* TO `r1`"}},
		{false, []string{"GRANT EXECUTE ON `shop`.* TO `r2`", "GRANT SELECT ON `shop`.`orders` TO `r1`"}},
		// The user and PUBLIC have an order of their own. So has a user without quotes.
		{false, []string{"GRANT EXECUTE ON `shop`.* TO `r`", "GRANT SELECT ON `sh%`.* TO PUBLIC"}},
		{false, []string{"GRANT EXECUTE ON `shop`.* TO PUBLIC", "GRANT SELECT ON `sh%`.* TO `r`"}},
		{false, []string{"GRANT EXECUTE ON shop.* TO u@localhost", "GRANT SELECT ON `sh%`.* TO `r`"}},
		{false, []string{"GRANT EXECUTE ON `shop`.* TO `r@x`", "GRANT SELECT ON `sh%`.* TO `u`@`x`"}},
		{true, []string{"GRANT EXECUTE ON `shop`.* TO `r@x`", "GRANT SELECT ON `sh%`.* TO `r`"}},
		// The grant option is a privilege on the table too, also in a grant on a column.
		{false, []string{columns + " WITH GRANT OPTION"}},
		{false, []string{"GRANT USAGE ON `shop`.`orders` TO `r` WITH GRANT OPTION"}},
		{false, []string{"GRANT EXECUTE ON `shop`.* TO `u`@`%` WITH GRANT OPTION"}},
		{false, []string{"GRANT USAGE ON *.* TO `u`@`%` IDENTIFIED VIA ed25519 USING 'a''b' REQUIRE SSL WITH GRANT OPTION MAX_QUERIES_PER_HOUR 5"}},
		{true, []string{"GRANT USAGE ON *.* TO `u`@`%` REQUIRE SUBJECT '/CN=a'' WITH GRANT OPTION' WITH MAX_QUERIES_PER_HOUR 5"}},
		{true, []string{"GRANT `r` TO `u`@`%` WITH ADMIN OPTION", "GRANT PROXY ON ``@`%` TO `u`@`%` WITH GRANT OPTION", "GRANT USAGE ON `shop`.`order` TO `u`@`%` WITH GRANT OPTION"}},
		// So is every privilege of a column but SELECT.
		{false, []string{"GRANT INSERT (`id`) ON `shop`.`orders` TO `r`"}},
		{false, []string{"GRANT SELECT (`id`), UPDATE (`id`, `b`) ON `shop`.`orders` TO `r`"}},
		{false, []string{"GRANT REFERENCES (`id`) ON `shop`.`orders` TO PUBLIC"}},
		{false, []string{"GRANT SELECT, READ_ONLY ADMIN ON *.* TO `u`@`%`"}},
		// None of these is a privilege on all of the table.
		{true, []string{"GRANT USAGE ON *.* TO `u`@`%`", "GRANT SHOW DATABASES, PROCESS ON *.* TO `u`@`%`", "GRANT `SELECT` TO `u`@`%`", "GRANT PROXY ON ''@'%' TO 'u'@'%'"}},
		{true, []string{"GRANT SELECT ON `other`.* TO `u`@`%`", "GRANT SELECT ON `shop`.`order` TO `u`@`%`", "GRANT SELECT ON `other`.`orders` TO `u`@`%`"}},
		{true, []string{"GRANT SELECT ON `*`.* TO `u`@`%`", "GRANT SELECT ON `shop`.`*` TO `u`@`%`", "GRANT SELECT ON `*`.`*` TO `u`@`%`"}},
		{true, []string{"GRANT SELECT (`a, SELECT, b`, `c) ON *.* TO x`) ON `shop`.`orders` TO `r`"}},
		{true, []string{"GRANT EXECUTE ON PROCEDURE `shop`.`orders` TO `u`@`%`", "GRANT SHOW VIEW ON `shop`.`order` TO `u`@`%`"}},
		// This server tells Shop from shop.
		{true, []string{"GRANT SELECT ON `Shop`.* TO `u`@`%`", "GRANT SELECT ON `shop`.`Orders` TO `u`@`%`"}},
	} {
		// The rows come in any order, except for two on databases.
		for _, grants := range [][]string{append([]string{columns}, tc.grants...), append(slices.Clone(tc.grants), columns)} {
			check(tc.unlisted, 0, "shop", grants)
			if slices.ContainsFunc(grants, func(grant string) bool { return strings.Contains(grant, "`Shop`") }) {
				continue
			}
			for i, grant := range grants {
				grants[i] = strings.NewReplacer("`shop`", "`SHOP`", "`orders`", "`Orders`").Replace(grant)
			}
			check(tc.unlisted, 2, "shop", grants)
		}
	}
	// TABLE_ACLS of MariaDB, and the privileges that a server or a database has besides.
	for privilege, unlisted := range map[string]bool{"SELECT": false, "INSERT": false, "UPDATE": false, "DELETE": false, "CREATE": false, "DROP": false, "REFERENCES": false,
		"INDEX": false, "ALTER": false, "CREATE VIEW": false, "SHOW VIEW": false, "TRIGGER": false, "DELETE HISTORY": false, "ALL PRIVILEGES": false,
		"USAGE": true, "EXECUTE": true, "LOCK TABLES": true, "EVENT": true, "CREATE ROUTINE": true, "ALTER ROUTINE": true, "SHOW CREATE ROUTINE": true, "CREATE TEMPORARY TABLES": true,
		"PROCESS": true, "RELOAD": true, "SHOW DATABASES": true, "CREATE USER": true, "CREATE TABLESPACE": true, "READ_ONLY ADMIN": true} {
		for _, on := range []string{"*.*", "`shop`.*", "`shop`.`orders`"} {
			check(unlisted, 0, "shop", []string{columns, "GRANT " + privilege + " ON " + on + " TO `u`@`%`"})
			check(unlisted, 0, "shop", []string{columns, "GRANT EXECUTE, " + privilege + " ON " + on + " TO `r`"})
		}
	}
	// A backslash takes the meaning from a wildcard, and from another backslash.
	for _, tc := range []struct {
		database, pattern string
		unlisted          bool
	}{
		{"my_shop", `my\_shop`, false}, {"my_shop", `my_shop`, false}, {"my_shop", `my\_%`, false}, {"my_shop", `my\%shop`, true},
		{"my-shop", `my\_shop`, true}, {"my-shop", `my_shop`, false}, {"my%shop", `my\%shop`, false}, {"my+(shop", `my+(%`, false}, {`my\shop`, `my\\_hop`, false},
	} {
		check(tc.unlisted, 0, tc.database, []string{"GRANT SELECT (`id`) ON `" + tc.database + "`.`orders` TO `u`@`%`", "GRANT SELECT ON `" + tc.pattern + "`.* TO `u`@`%`"})
	}
}

// The results are those of wild_compare in mysys/mf_wcomp.c of MariaDB 11.4.14.
func TestMariaDBMatches(t *testing.T) {
	for _, tc := range []struct {
		pattern, name string
		want          bool
	}{
		// An underscore is one byte, and the last letter of this name has two.
		{"caf_", "caf\u00e9", false}, {"caf__", "caf\u00e9", true}, {"caf___", "caf\u00e9", false}, {"caf%", "caf\u00e9", true}, {"caf\u00e9", "caf\u00e9", true}, {"caf_", "cafe", true},
		// A backslash makes any byte an ordinary one, and is one itself at the end.
		{`sho\p`, "shop", true}, {`\s\h\o\p`, "shop", true}, {`sho\p`, `sho\p`, false}, {`my\_shop`, "my_shop", true}, {`my\_shop`, "myXshop", false}, {`my_shop`, "myXshop", true},
		{`my\%`, "my%", true}, {`my\%`, "myshop", false}, {`my\\`, `my\`, true}, {`my\\_`, `my\a`, true}, {`my\\_`, "my_", false}, {`my\`, `my\`, true}, {`my\`, "my", false},
		// A percent sign gives back what it took.
		{"", "", true}, {"", "a", false}, {"%", "", true}, {"%%", "shop", true}, {"_", "", false}, {"%_", "", false}, {"_%_", "a", false}, {"%_%", "a", true}, {"shop%", "shop", true},
		{"%ab", "aab", true}, {"%ab%c", "abab", false}, {"%ab_d", "abxabcd", true}, {`%\%b`, "a%a%b", true}, {"a%b%c", "axbxbc", true}, {"a%b%c", "axbxb", false}, {"Shop", "shop", false},
		{"sh\n%", "sh\nop", true}, {"sh.p", "shop", false}, {"(%", "(shop", true},
	} {
		if got := mariaDBMatches([]byte(tc.pattern), []byte(tc.name)); got != tc.want {
			t.Errorf("%q and %q: %t", tc.pattern, tc.name, got)
		}
	}
	// The time does not grow with the number of ways to read a pattern.
	if mariaDBMatches([]byte(strings.Repeat("%a", 5000)+"b"), []byte(strings.Repeat("a", 10000))) {
		t.Error("a name without b matches")
	}
}

// The results are those of get_magic_sort in sql/sql_acl_getsort.inl of MariaDB 11.4.14,
// for the name of a database alone and before it turns the bits around.
func TestMariaDBRank(t *testing.T) {
	for pattern, want := range map[string]uint64{
		"shop": 0, `sho\p`: 0, `my\_shop`: 0, `my\%`: 0, `my\`: 0, "a_bcd": 270401, `sh\__`: 270403, "abcd_": 270404, "ab__": 540802,
		"abcd%": 16361284, "abc_%": 16361348, "%abc": 16631680, "abc%": 16631683, "abc%%": 16631683, "a%b%": 16904161, "a%c%": 16904161, "%_": 17172545, "%": 17442880,
		// It counts bytes, and a length below zero wraps around. It counts up to 31 of a wildcard.
		strings.Repeat("\u6f22", 22) + "%": 1161359156434946, strings.Repeat("%_", 40): 9124895,
	} {
		if got := mariaDBRank(pattern); got != want {
			t.Errorf("%q: %d, want %d", pattern, got, want)
		}
	}
}

// The limit is one on the keys that were read, and each is counted once. A key that the
// role cannot follow is one of them, and so is one to a parent that was left out.
func TestScanForeignKeyLimit(t *testing.T) {
	const limit = 50000
	for _, tc := range []struct {
		kept, unfollowed, left int
		ok                     bool
	}{{limit, 0, 0, true}, {limit - 2, 2, 0, true}, {limit, 1, 0, false}, {0, limit, 0, true}, {0, limit + 1, 0, false}, {limit + 1, 0, 0, false},
		{limit - 2, 1, 1, true}, {limit - 1, 1, 1, false}, {0, 0, limit, true}, {0, 0, limit + 1, false}} {
		postgres := &scanCatalog{args: make(map[string][]driver.Value), catalog: catalog{data: map[string][][]driver.Value{
			tablesQuery: {{"s", "t"}}, scanColumnsQuery: {{"s", "t", "id", "integer", "NO"}}, versionQuery: {{"160015"}},
		}}}
		mysql := &mysqlScanCatalog{catalog: catalog{data: map[string][][]driver.Value{
			mysqlTablesQuery: {{"s", "t"}}, mysqlColumnsQuery: {{"s", "t", "id", "int", "", "NO"}, {"far", "open", "id", "int", "", "NO"}}, mysqlVersionQuery: {{"8.0.46", int64(0)}},
		}}}
		for i := range tc.kept + tc.unfollowed + tc.left {
			// PostgreSQL lists every key. MySQL has no column of one that is hidden.
			name, schema, parent := fmt.Sprint(i), "s", "t"
			if i >= tc.kept+tc.unfollowed {
				schema, parent = "far", "open"
			} else if i >= tc.kept {
				parent = "hidden"
			}
			postgres.data[scanForeignQuery] = append(postgres.data[scanForeignQuery], []driver.Value{"s", "t", "{id}", schema, parent, "{id}"})
			mysql.data[mysqlConstraintsQuery] = append(mysql.data[mysqlConstraintsQuery], []driver.Value{"s", "t", name, "PRIMARY"})
			if parent != "hidden" {
				mysql.data[mysqlScanForeignQuery] = append(mysql.data[mysqlScanForeignQuery], []driver.Value{"s", "t", name, "id", schema, parent, "id", int64(1)})
			}
		}
		if tc.unfollowed > 0 {
			postgres.data[hiddenKeysQuery] = [][]driver.Value{{"s", "t", int64(tc.unfollowed)}}
		}
		for name, read := range map[string]func() ([]kaizen.AkumaTable, Facts, error){
			"postgres": func() ([]kaizen.AkumaTable, Facts, error) {
				db := sql.OpenDB(postgres)
				defer db.Close()
				return ScanPostgres(t.Context(), db, Selection{Schemas: []string{"s"}, Limits: scanBounds})
			},
			"mysql": func() ([]kaizen.AkumaTable, Facts, error) {
				db := sql.OpenDB(mysql)
				defer db.Close()
				return ScanMySQL(t.Context(), db, Selection{Schemas: []string{"s"}, Limits: scanBounds})
			},
		} {
			tables, facts, err := read()
			var over LimitError
			if tc.ok && (err != nil || len(tables[0].ForeignKeys) != tc.kept || facts.Unfollowed["s.t"] != tc.unfollowed) ||
				!tc.ok && (!errors.As(err, &over) || err.Error() != "schema has more than 50,000 foreign keys. Narrow the scan with --schemas or --tables") {
				t.Errorf("%s, %d kept, %d not followed and %d left out: %v", name, tc.kept, tc.unfollowed, tc.left, err)
			}
		}
	}
}
