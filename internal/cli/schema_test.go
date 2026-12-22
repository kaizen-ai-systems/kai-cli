package cli

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/kaizen-ai-systems/kai-cli/internal/introspect"
)

const localDSN = "postgres://user:privatePassword@vpc.internal/db"
const sourceID = "aaaabbbb-1111-4222-8333-444455556666"
const exportedTables = `"dialect":"postgres","tables":[{"name":"public.invoices","columns":[{"name":"id","type":"uuid"}]}]`

type exportDB struct {
	driver.Conn
}

func (*exportDB) Driver() driver.Driver                                          { return nil }
func (d *exportDB) Connect(context.Context) (driver.Conn, error)                 { return d, nil }
func (*exportDB) Close() error                                                   { return nil }
func (d *exportDB) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) { return d, nil }
func (*exportDB) Commit() error                                                  { return nil }
func (*exportDB) Rollback() error                                                { return nil }
func (*exportDB) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(0), nil
}
func (*exportDB) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if len(args) != 1 || args[0].Value != `{"public"}` {
		return nil, errors.New("unexpected schemas")
	}
	switch {
	case strings.Contains(q, "information_schema.tables"):
		return &exportRows{data: [][]driver.Value{{"public", "invoices"}, {"public", "private"}}}, nil
	case strings.Contains(q, "information_schema.columns"):
		return &exportRows{data: [][]driver.Value{{"public", "invoices", "id", "uuid", "NO"}, {"public", "private", "secret", "text", "YES"}}}, nil
	case strings.Contains(q, "contype = 'f'"):
		return &exportRows{data: [][]driver.Value{{"public", "invoices", "{id}", "public", "private", "{secret}"}}}, nil
	default:
		return &exportRows{}, nil
	}
}

type exportRows struct{ data [][]driver.Value }

func (r *exportRows) Columns() []string {
	if len(r.data) == 0 {
		return nil
	}
	return make([]string, len(r.data[0]))
}
func (*exportRows) Close() error { return nil }
func (r *exportRows) Next(dest []driver.Value) error {
	if len(r.data) == 0 {
		return io.EOF
	}
	copy(dest, r.data[0])
	r.data = r.data[1:]
	return nil
}

func setupExport(t *testing.T) {
	setup(t)
	t.Setenv("LOCAL_DB", localDSN)
	old := openPostgres
	t.Cleanup(func() { openPostgres = old })
	openPostgres = func(name, dsn string) (*sql.DB, error) {
		if name != "postgres" || dsn != localDSN {
			t.Fatal("unexpected driver or DSN")
		}
		return sql.OpenDB(&exportDB{}), nil
	}
}

const mysqlDSN = "user:privatePassword@tcp(vpc.internal:3306)/billing"

// mysqlExportDB serves one table in each database it is asked about.
type mysqlExportDB struct{ exportDB }

func (d *mysqlExportDB) Connect(context.Context) (driver.Conn, error) { return d, nil }
func (d *mysqlExportDB) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	rows := &exportRows{}
	for _, arg := range args {
		switch {
		case strings.Contains(q, "information_schema.tables"):
			rows.data = append(rows.data, []driver.Value{arg.Value, "invoices"})
		case strings.Contains(q, "information_schema.columns"):
			rows.data = append(rows.data, []driver.Value{arg.Value, "invoices", "id", "varchar(64)", "utf8mb4", "NO"})
		}
	}
	return rows, nil
}

func TestSchemaExportMySQL(t *testing.T) {
	setup(t)
	var opened *mysql.Config
	old := openMySQL
	t.Cleanup(func() { openMySQL = old })
	openMySQL = func(cfg *mysql.Config) (*sql.DB, error) {
		opened = cfg
		return sql.OpenDB(&mysqlExportDB{}), nil
	}
	table := func(name string) string {
		return `{"name":"` + name + `","columns":[{"name":"id","type":"varchar(64)"}]}`
	}
	for _, tc := range []struct {
		dsn, want string
		args      []string
	}{
		{mysqlDSN, table("billing.invoices"), []string{"--dialect", "mysql"}},
		{mysqlDSN + "?tls=true", table("billing.invoices"), []string{"--dialect", "mariadb", "--tables", "invoices"}},
		{mysqlDSN, table("crm.invoices") + "," + table("ops.invoices"), []string{"--dialect", "mysql", "--schemas", "crm,ops"}},
		{"user:privatePassword@tcp(vpc.internal:3306)/", table("crm.invoices"), []string{"--dialect", "mysql", "--tables", "crm.invoices"}},
	} {
		want := `{"name":"billing","dialect":"mysql","tables":[` + tc.want + `]}`
		args := append([]string{"schema", "export", "--name", "billing", "--db-stdin"}, tc.args...)
		out, diag := run(t, 0, tc.dsn+"\n", append(args, "--dry-run")...)
		equalJSON(t, out, want)
		if opened.MultiStatements || opened.InterpolateParams || opened.AllowAllFiles || opened.AllowOldPasswords || strings.Contains(out+diag, "privatePassword") {
			t.Fatalf("config %+v, output %s %s", opened, out, diag)
		}
		calls := 0
		http.DefaultTransport = transport(func(r *http.Request) (*http.Response, error) {
			calls++
			var sent strings.Builder
			r.Body = io.NopCloser(io.TeeReader(r.Body, &sent))
			checkRequest(t, r, "POST", "/v1/akuma/schema", "kz_ownersecret", want)
			if strings.Contains(sent.String(), "privatePassword") || strings.Contains(sent.String(), "vpc.internal") {
				t.Fatal("DSN in upload")
			}
			return response(200, `{"status":"updated","sourceId":"`+sourceID+`","tables":1}`)
		})
		out, diag = run(t, 0, tc.dsn+"\n", args...)
		if calls != 1 || !strings.Contains(out, sourceID) || strings.Contains(out+diag, "privatePassword") {
			t.Fatalf("calls %d, output %s %s", calls, out, diag)
		}
	}

	refuse := func(code int, dsn, want string, args ...string) {
		t.Helper()
		opened = nil
		out, diag := run(t, code, dsn+"\n", append([]string{"schema", "export", "--name", "billing", "--db-stdin", "--dry-run"}, args...)...)
		if out != "" || !strings.Contains(diag, want) || opened != nil || strings.Contains(diag, "privatePassword") || strings.Contains(diag, "vpc.internal") {
			t.Fatalf("%v: %s %s", args, out, diag)
		}
	}
	refuse(2, mysqlDSN, "--dialect must be", "--dialect", "snowflake")
	refuse(2, mysqlDSN, "--dialect requires", "--dialect", "")
	refuse(2, "user:privatePassword@tcp(vpc.internal:3306)/", "name a database", "--dialect", "mysql")
	refuse(2, "user:privatePassword@tcp(vpc.internal:3306)/", "nonempty", "--dialect", "mysql", "--tables", "invoices")
	for _, name := range introspect.MySQLSystemSchemas {
		refuse(2, "user:privatePassword@tcp(vpc.internal:3306)/"+name, "non-system", "--dialect", "mysql")
		refuse(2, mysqlDSN, "non-system", "--dialect", "mysql", "--schemas", "billing,"+strings.ToUpper(name))
		refuse(2, mysqlDSN, "non-system", "--dialect", "mysql", "--tables", name+".user")
	}
	for _, args := range [][]string{{"--schemas", ""}, {"--schemas", " "}, {"--tables", ""}, {"--tables", "a,,b"}, {"--tables", "a.b.c"}} {
		refuse(2, mysqlDSN, "", append([]string{"--dialect", "mysql"}, args...)...)
	}
	// The DSN names one database. Its name is never a list, a path or trimmed.
	for _, name := range []string{"crm,ops", "crm%2Cops", "crm.ops", "%20crm", "crm%20", "%20", ","} {
		dsn := "user:privatePassword@tcp(vpc.internal:3306)/" + name
		refuse(2, dsn, "expected a nonempty, non-system", "--dialect", "mysql")
		refuse(2, dsn, "expected a nonempty, non-system", "--dialect", "mysql", "--tables", "invoices")
	}
	refuse(1, mysqlDSN+"?strict=true", "such as strict", "--dialect", "mysql")
	refuse(1, mysqlDSN+"?tls=preferred", "Use tls=true", "--dialect", "mysql")
	refuse(1, localDSN, "cannot read the MySQL DSN", "--dialect", "mysql")
	refuse(1, "mysql://user:privatePassword@vpc.internal:3306/billing", "tcp(host:3306)", "--dialect", "mysql")
	refuse(1, mysqlDSN+"?tls=privatePassword", "cannot read the MySQL DSN", "--dialect", "mysql")
	refuse(1, mysqlDSN+"?sql_mode=%27ORACLE%27", "server variables", "--dialect", "mysql")

	openMySQL = func(*mysql.Config) (*sql.DB, error) { return nil, errors.New("driver error privatePassword") }
	refuse(1, mysqlDSN, "cannot open MySQL connection", "--dialect", "mysql")
}

func TestSchemaExport(t *testing.T) {
	setupExport(t)
	for _, tc := range []struct {
		args         []string
		input        string
		update, json bool
	}{
		{[]string{"--db", localDSN}, "", false, false},
		{[]string{"--db-env", "LOCAL_DB", "--json"}, "", false, true},
		{[]string{"--db-stdin", "--json"}, localDSN + "\n", true, true},
	} {
		args := append([]string{"schema", "export", "--tables", "invoices"}, tc.args...)
		want := `{"name":"billing",` + exportedTables + `}`
		if tc.update {
			args = append(args, "--source-id", sourceID)
			want = `{"sourceId":"` + sourceID + `",` + exportedTables + `}`
		} else {
			args = append(args, "--name", "billing")
		}
		calls := 0
		body := `{"status":"updated","sourceId":"` + sourceID + `","tables":1}`
		http.DefaultTransport = transport(func(r *http.Request) (*http.Response, error) {
			calls++
			var sent strings.Builder
			r.Body = io.NopCloser(io.TeeReader(r.Body, &sent))
			checkRequest(t, r, "POST", "/v1/akuma/schema", "kz_ownersecret", want)
			if strings.Contains(sent.String(), "privatePassword") {
				t.Fatal("DSN password in upload")
			}
			return response(200, body)
		})
		out, diag := run(t, 0, tc.input, args...)
		if calls != 1 || diag != "" || strings.Contains(out+diag, "privatePassword") {
			t.Fatalf("calls %d, output %s %s", calls, out, diag)
		}
		if tc.json {
			equalJSON(t, out, body)
		} else {
			for _, part := range []string{sourceID, "billing", "tables 1", "kai tenant-policy set"} {
				if !strings.Contains(out, part) {
					t.Error(out)
				}
			}
		}
	}
}

func TestSchemaDryRun(t *testing.T) {
	setupExport(t)
	t.Setenv("KAIZEN_API_KEY", "")
	args := []string{"schema", "export", "--db", localDSN, "--dry-run", "--name", "billing", "--tables"}
	out, diag := run(t, 0, "", append(args, "public.invoices")...)
	equalJSON(t, out, `{"name":"billing",`+exportedTables+`}`)
	if diag != "" || strings.Contains(out, "privatePassword") {
		t.Fatal("unexpected dry-run output")
	}
	_, diag = run(t, 1, "", append(args, "missing,public.absent,invoices")...)
	if !strings.Contains(diag, "public.absent, public.missing") {
		t.Fatal(diag)
	}
	base := `{"name":"",` + exportedTables + `}`
	limit := (500 << 10) - len(base)
	out, _ = run(t, 0, "", append(args, "invoices", "--name", strings.Repeat("n", limit))...)
	if len(strings.TrimSuffix(out, "\n")) != 500<<10 {
		t.Fatal("unexpected dry-run size")
	}
	_, diag = run(t, 1, "", append(args, "invoices", "--name", strings.Repeat("n", limit+1))...)
	if !strings.Contains(diag, "500 KiB") || !strings.Contains(diag, "--tables") {
		t.Fatal(diag)
	}
}

func TestSchemaExportRefusals(t *testing.T) {
	setupExport(t)
	for _, args := range [][]string{
		{"--db", localDSN}, {"--name", "billing"}, {"--db", localDSN, "--source-id", "bad"},
		{"--name", "billing", "--db", localDSN, "--db-stdin"},
		{"--name", "billing", "--db", localDSN, "--db-env", "LOCAL_DB"},
		{"--name", "billing", "--db-env", "LOCAL_DB", "--db-stdin"},
		{"--name", "billing", "--db", localDSN, "--tables", "a", "--schemas", "b"},
		{"--name", "billing", "--db", localDSN, "--schemas", "public,pg_catalog"},
		{"--name", "billing", "--db", localDSN, "--tables", "information_schema.tables"},
		{"--name", "billing", "--db", localDSN, "--tables", "a,,b"},
		// An empty shell variable must never widen the export to all of public.
		{"--name", "billing", "--db", localDSN, "--tables", ""},
		{"--name", "billing", "--db", localDSN, "--tables", " "},
		{"--name", "billing", "--db", localDSN, "--schemas", ""},
		{"--name", "billing", "--db", ""},
	} {
		out, diag := run(t, 2, "", append([]string{"schema", "export"}, args...)...)
		if strings.Contains(out+diag, "privatePassword") {
			t.Fatal("password leaked")
		}
	}
	for _, tables := range []bool{true, false} {
		if _, _, err := schemaSelection("", tables, "public", postgresSystemSchemas); err == nil {
			t.Fatal("empty selection accepted")
		}
	}
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var diag strings.Builder
	if Run(context.Background(), []string{"schema", "export", "--name", "billing", "--db-stdin"}, f, io.Discard, &diag, "test") != 2 || !strings.Contains(diag.String(), "terminal") {
		t.Fatal(diag.String())
	}
	openPostgres = func(string, string) (*sql.DB, error) { return nil, errors.New("driver error privatePassword") }
	out, stderr := run(t, 1, "", "schema", "export", "--json", "--db", localDSN, "--name", "billing")
	if strings.Contains(out+stderr, "privatePassword") {
		t.Fatal("driver error leaked")
	}
}

func TestSchemaSelection(t *testing.T) {
	schemas, wanted, err := schemaSelection("invoices, billing.payments, public.plans", true, "public", postgresSystemSchemas)
	if err != nil || strings.Join(schemas, ",") != "public,billing" || len(wanted) != 3 || !wanted["public.invoices"] || !wanted["billing.payments"] || !wanted["public.plans"] {
		t.Fatalf("selection %v %v %v", schemas, wanted, err)
	}
	schemas, wanted, err = schemaSelection("billing, reporting", false, "public", postgresSystemSchemas)
	if err != nil || strings.Join(schemas, ",") != "billing,reporting" || len(wanted) != 0 {
		t.Fatalf("selection %v %v %v", schemas, wanted, err)
	}
}
