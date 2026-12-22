package introspect

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// mysqlCatalog answers the MySQL queries from catalog.data and checks their arguments.
type mysqlCatalog struct {
	catalog
	schemas []string
}

func (c *mysqlCatalog) Connect(context.Context) (driver.Conn, error) { return c, c.fail["connect"] }
func (c *mysqlCatalog) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	var got []string
	for _, arg := range args {
		got = append(got, fmt.Sprint(arg.Value))
	}
	if !reflect.DeepEqual(got, c.schemas) {
		return nil, errors.New("wrong database selection")
	}
	c.queries = append(c.queries, q)
	params := strings.TrimSuffix(strings.Repeat("?,", len(args)), ",")
	return &catalogRows{c.data[strings.Replace(q, "("+params+")", "(%s)", 1)], c.fail["next"]}, c.fail["query"]
}

func TestMySQLMetadata(t *testing.T) {
	c := &mysqlCatalog{schemas: []string{"billing", "shared"}, catalog: catalog{data: map[string][][]driver.Value{
		// The catalog's collation can return a database that differs only by case.
		mysqlTablesQuery: {{"Billing", "plans"}, {"billing", "invoices"}, {"billing", "private"}, {"shared", "plans"}},
		mysqlColumnsQuery: {
			{"Billing", "plans", "other", "int", "", "NO"},
			{"billing", "invoices", "org", "varchar(64)", "utf8mb4", "NO"}, {"billing", "invoices", "plan", "bigint unsigned", "", "YES"},
			{"billing", "invoices", "status", "enum('new','paid')", "latin1", "YES"}, {"billing", "invoices", "code", "varchar(8)", "ucs2", "YES"},
			{"billing", "private", "secret", "text", "utf8mb4", "YES"},
			{"shared", "plans", "org", "varchar(64)", "ascii", "NO"}, {"shared", "plans", "id", "bigint unsigned", "", "NO"}},
		mysqlIndexQuery: {{"billing", "invoices", "fk_plan", "org"}, {"billing", "invoices", "fk_plan", "plan"}, {"billing", "private", "PRIMARY", "secret"},
			{"shared", "plans", "PRIMARY", "org"}, {"shared", "plans", "PRIMARY", "id"}, {"shared", "plans", "by_id", "id"}},
		mysqlForeignQuery: {
			{"billing", "invoices", "fk_plan", "org", "shared", "plans", "org"}, {"billing", "invoices", "fk_plan", "plan", "shared", "plans", "id"},
			{"billing", "invoices", "fk_private", "org", "billing", "private", "secret"},
			{"billing", "invoices", "fk_self", "plan", "shared", "plans", "id"},
			{"billing", "private", "fk_plan", "secret", "shared", "plans", "org"}},
	}}}
	db := sql.OpenDB(c)
	defer db.Close()
	got, err := MySQL(context.Background(), db, []string{"billing", "shared"}, map[string]bool{"billing.invoices": true, "shared.plans": true})
	want := []kaizen.AkumaTable{
		{Name: "billing.invoices", Columns: []kaizen.AkumaColumn{{Name: "org", Type: "varchar(64)"}, {Name: "plan", Type: "bigint unsigned", Nullable: true},
			{Name: "status", Type: "enum('new','paid')", Nullable: true}, {Name: "code", Type: "varchar(8) character set ucs2", Nullable: true}},
			ForeignKeys: []kaizen.AkumaForeignKey{{Columns: []string{"org", "plan"}, RefTable: "shared.plans", RefColumns: []string{"org", "id"}},
				{Columns: []string{"plan"}, RefTable: "shared.plans", RefColumns: []string{"id"}}}},
		{Name: "shared.plans", Columns: []kaizen.AkumaColumn{{Name: "org", Type: "varchar(64)"}, {Name: "id", Type: "bigint unsigned"}}, PrimaryKey: []string{"org", "id"}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, %v", got, err)
	}
	if !c.readonly || c.isolation != sql.LevelRepeatableRead || !c.committed || c.rolledBack || len(c.queries) != 4 {
		t.Fatalf("transaction: %+v", c)
	}
	for _, query := range c.queries {
		if !strings.Contains(query, "table_schema IN (?,?)") {
			t.Errorf("unbound databases: %s", query)
		}
	}

	// Column grants hide shared.plans.org, so no key may name it.
	columns, foreign := c.data[mysqlColumnsQuery], c.data[mysqlForeignQuery]
	c.data[mysqlColumnsQuery] = append(columns[:6:6], columns[7])
	got, err = MySQL(context.Background(), db, []string{"billing", "shared"}, map[string]bool{"billing.invoices": true, "shared.plans": true})
	if err != nil || got[1].PrimaryKey != nil || len(got[0].ForeignKeys) != 1 || got[0].ForeignKeys[0].Columns[0] != "plan" {
		t.Fatalf("hidden referenced column: %+v, %v", got, err)
	}
	// Hide billing.invoices.plan. MySQL then reports fk_plan as a key on org alone.
	c.data[mysqlColumnsQuery] = append(columns[:2:2], columns[3:]...)
	c.data[mysqlForeignQuery] = foreign[:1]
	got, err = MySQL(context.Background(), db, []string{"billing", "shared"}, map[string]bool{"billing.invoices": true, "shared.plans": true})
	if err != nil || got[0].ForeignKeys != nil || len(got[1].PrimaryKey) != 2 {
		t.Fatalf("hidden key column: %+v, %v", got, err)
	}
	for _, tc := range []struct {
		wanted map[string]bool
		tables [][]driver.Value
		want   string
	}{
		{map[string]bool{"billing.absent": true, "billing.also": true}, nil, "not visible: billing.absent, billing.also"},
		{nil, [][]driver.Value{{"BILLING", "invoices"}}, "case-sensitive"},
		{nil, [][]driver.Value{{"billing", "a.b"}}, "contains a dot"},
	} {
		c.data[mysqlTablesQuery] = tc.tables
		if _, err := MySQL(context.Background(), db, []string{"billing", "shared"}, tc.wanted); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("want %q, got %v", tc.want, err)
		}
	}
}

func TestMySQLErrors(t *testing.T) {
	const secret = "Access denied for user 'user'@'vpc.internal' using privatePassword"
	for stage, message := range map[string]string{"connect": "cannot start", "begin": "cannot start", "query": "cannot query", "next": "failed reading", "commit": "cannot finish"} {
		for _, tc := range []struct {
			err          error
			want, detail string
		}{
			{&mysql.MySQLError{Number: 1045, Message: secret}, message, " (MySQL error 1045)"},
			{fmt.Errorf("wrapped: %w", &mysql.MySQLError{Number: 1142, Message: secret}), message, " (MySQL error 1142)"},
			{context.DeadlineExceeded, "MySQL introspection timed out", ""},
			{errors.New(secret), message, ""},
		} {
			c := &mysqlCatalog{schemas: []string{"billing"}, catalog: catalog{fail: map[string]error{stage: tc.err}, data: map[string][][]driver.Value{
				mysqlTablesQuery: {{"billing", "plans"}}, mysqlColumnsQuery: {{"billing", "plans", "id", "int", "", "NO"}}}}}
			db := sql.OpenDB(c)
			_, err := MySQL(context.Background(), db, []string{"billing"}, nil)
			db.Close()
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) || !strings.HasSuffix(err.Error(), tc.detail) ||
				strings.Contains(err.Error(), "vpc.internal") || strings.Contains(err.Error(), "privatePassword") {
				t.Errorf("%s with %T: %v", stage, tc.err, err)
			}
		}
	}
}

func TestMySQLLimits(t *testing.T) {
	for _, tc := range []struct {
		tables, cols int
		fail         string
	}{{100, 2000, ""}, {101, 101, "100 tables"}, {1, 2001, "2000 columns"}} {
		c := &mysqlCatalog{schemas: []string{"billing"}, catalog: catalog{data: make(map[string][][]driver.Value)}}
		for i := 0; i < tc.tables; i++ {
			c.data[mysqlTablesQuery] = append(c.data[mysqlTablesQuery], []driver.Value{"billing", fmt.Sprint(i)})
		}
		for i := 0; i < tc.cols; i++ {
			c.data[mysqlColumnsQuery] = append(c.data[mysqlColumnsQuery], []driver.Value{"billing", fmt.Sprint(i % tc.tables), fmt.Sprint(i), "int", "", "NO"})
		}
		db := sql.OpenDB(c)
		_, err := MySQL(context.Background(), db, []string{"billing"}, nil)
		db.Close()
		if tc.fail == "" {
			if err != nil || !c.committed {
				t.Fatal(err)
			}
		} else if err == nil || !strings.Contains(err.Error(), tc.fail) || !strings.Contains(err.Error(), "--tables") || !c.rolledBack {
			t.Fatalf("expected %s and rollback, got %v", tc.fail, err)
		}
	}
}

func TestMySQLConfig(t *testing.T) {
	cfg, err := MySQLConfig("user:p@ss/word@tcp(vpc.internal:3306)/billing?multiStatements=true&interpolateParams=true&allowAllFiles=true&allowOldPasswords=true&tls=true&timeout=5s")
	if err != nil || cfg.MultiStatements || cfg.InterpolateParams || cfg.AllowAllFiles || cfg.AllowOldPasswords ||
		cfg.Passwd != "p@ss/word" || cfg.DBName != "billing" || cfg.TLSConfig != "true" || cfg.AllowFallbackToPlaintext {
		t.Fatalf("config %+v, %v", cfg, err)
	}
	if _, ok := cfg.Logger.(*mysql.NopLogger); !ok {
		t.Fatal("the driver can log to stderr")
	}
	for _, dsn := range []string{"privatePassword", "user:privatePassword@vpc.internal/billing", "postgres://user:privatePassword@vpc.internal/billing",
		"user:privatePassword@tcp(vpc.internal)/billing?tls=custom", "user:privatePassword@tcp(vpc.internal)/billing?max_execution_time=0"} {
		if cfg, err := MySQLConfig(dsn); err == nil || cfg != nil || strings.Contains(err.Error(), "privatePassword") || strings.Contains(err.Error(), "vpc.internal") {
			t.Errorf("%q: %+v, %v", dsn, cfg, err)
		}
	}
	const server = "user:privatePassword@tcp(vpc.internal)/billing?"
	for params, want := range map[string]string{
		"strict=true":                             "such as strict",
		"timeout=5s&strict=false":                 "such as strict",
		"tls=preferred":                           "Use tls=true",
		"tls=Skip-Verify":                         "Use tls=true",
		"allowFallbackToPlaintext=1":              "allowFallbackToPlaintext",
		"allowCleartextPasswords=true":            "requires tls=true",
		"tls=true&allowFallbackToPlaintext=true":  "allowFallbackToPlaintext",
		"tls=false&allowCleartextPasswords=true":  "requires tls=true",
		"allowCleartextPasswords=1&tls=preferred": "Use tls=true",
	} {
		if cfg, err := MySQLConfig(server + params); err == nil || cfg != nil || !strings.Contains(err.Error(), want) ||
			strings.Contains(err.Error(), "privatePassword") || strings.Contains(err.Error(), "vpc.internal") {
			t.Errorf("%s: %+v, %v", params, cfg, err)
		}
	}
	// IAM logins send a cleartext token over verified TLS. Local servers use none.
	for _, dsn := range []string{server + "tls=true&allowCleartextPasswords=true", "root@tcp(127.0.0.1:3306)/billing", "root@tcp(localhost)/billing?tls=false",
		"root@unix(/tmp/mysql.sock)/billing"} {
		if _, err := MySQLConfig(dsn); err != nil {
			t.Errorf("%q: %v", dsn, err)
		}
	}
}
