package introspect

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/kaizen-ai-systems/sdk-go/kaizen"
	"github.com/lib/pq"
)

type catalog struct {
	driver.Conn
	queries, settings               []string
	schemas                         string
	readonly, committed, rolledBack bool
	isolation                       sql.IsolationLevel
	data                            map[string][][]driver.Value
	fail                            map[string]error
}

func (c *catalog) Driver() driver.Driver                        { return nil }
func (c *catalog) Connect(context.Context) (driver.Conn, error) { return c, nil }
func (c *catalog) Close() error                                 { return nil }
func (c *catalog) BeginTx(_ context.Context, o driver.TxOptions) (driver.Tx, error) {
	c.readonly, c.isolation = o.ReadOnly, sql.IsolationLevel(o.Isolation)
	return c, c.fail["begin"]
}
func (c *catalog) Commit() error   { c.committed = true; return c.fail["commit"] }
func (c *catalog) Rollback() error { c.rolledBack = true; return nil }
func (c *catalog) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	c.settings = append(c.settings, q)
	return driver.RowsAffected(0), c.fail["exec"]
}
func (c *catalog) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if len(args) != 1 || args[0].Value != c.schemas {
		return nil, errors.New("wrong schema selection")
	}
	c.queries = append(c.queries, q)
	return &catalogRows{c.data[q], c.fail["next"]}, c.fail["query"]
}

type catalogRows struct {
	data [][]driver.Value
	err  error
}

func (r *catalogRows) Columns() []string {
	if len(r.data) == 0 {
		return nil
	}
	return make([]string, len(r.data[0]))
}
func (*catalogRows) Close() error { return nil }
func (r *catalogRows) Next(dest []driver.Value) error {
	if r.err != nil {
		return r.err
	}
	if len(r.data) == 0 {
		return io.EOF
	}
	copy(dest, r.data[0])
	r.data = r.data[1:]
	return nil
}

func TestPostgresMetadata(t *testing.T) {
	c := &catalog{schemas: `{"public","billing"}`, data: map[string][][]driver.Value{
		tablesQuery: {{"billing", "invoices"}, {"public", "plans"}, {"public", "private"}},
		columnsQuery: {{"billing", "invoices", "plan", "text", "YES"}, {"billing", "invoices", "org", "uuid", "NO"},
			{"public", "plans", "id", "text", "NO"}, {"public", "plans", "org", "uuid", "NO"}, {"public", "private", "secret", "text", "YES"}},
		primaryQuery: {{"public", "plans", "{org,id}"}, {"public", "private", "{secret}"}},
		foreignQuery: {{"billing", "invoices", "{org,plan}", "public", "plans", "{org,id}"},
			{"billing", "invoices", "{plan}", "public", "private", "{secret}"}, {"public", "private", "{secret}", "public", "plans", "{id}"}},
	}}
	db := sql.OpenDB(c)
	defer db.Close()
	got, err := Postgres(context.Background(), db, []string{"public", "billing"}, map[string]bool{"public.plans": true, "billing.invoices": true})
	want := []kaizen.AkumaTable{
		{Name: "billing.invoices", Columns: []kaizen.AkumaColumn{{Name: "plan", Type: "text", Nullable: true}, {Name: "org", Type: "uuid"}},
			ForeignKeys: []kaizen.AkumaForeignKey{{Columns: []string{"org", "plan"}, RefTable: "public.plans", RefColumns: []string{"org", "id"}}}},
		{Name: "public.plans", Columns: []kaizen.AkumaColumn{{Name: "id", Type: "text"}, {Name: "org", Type: "uuid"}}, PrimaryKey: []string{"org", "id"}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, %v", got, err)
	}
	if !c.readonly || c.isolation != sql.LevelRepeatableRead || !c.committed || c.rolledBack || !reflect.DeepEqual(c.settings, []string{"SET LOCAL search_path = pg_catalog, pg_temp", "SET LOCAL statement_timeout = '15000ms'"}) {
		t.Fatalf("transaction: %+v", c)
	}
	checks := [][]string{
		{"information_schema.tables", "pg_catalog.pg_class", "pg_catalog.pg_namespace", "relkind IN ('r','p')"},
		{"information_schema.columns", "pg_catalog.pg_class", "relkind IN ('r','p')", "ORDER BY table_schema, table_name, ordinal_position"},
		{"pg_catalog.pg_constraint", "contype = 'p'"},
		{"pg_catalog.pg_constraint", "contype = 'f'", "AND NOT fcl.relispartition"},
	}
	if len(c.queries) != len(checks) {
		t.Fatal(c.queries)
	}
	for i, q := range c.queries {
		for _, part := range append(checks[i], "AND NOT cl.relispartition", "ANY($1)") {
			if !strings.Contains(q, part) {
				t.Errorf("expected %q in %s", part, q)
			}
		}
	}
}

// A role with column grants sees constraints that name columns it cannot read.
func TestPostgresPartialColumns(t *testing.T) {
	c := &catalog{schemas: `{"public"}`, data: map[string][][]driver.Value{
		tablesQuery: {{"public", "orders"}, {"public", "plans"}, {"public", "users"}},
		// Hidden: orders.secret_id, plans.org.
		columnsQuery: {{"public", "orders", "id", "int4", "NO"}, {"public", "orders", "user_id", "int4", "NO"}, {"public", "orders", "plan_id", "int4", "NO"},
			{"public", "plans", "id", "int4", "NO"}, {"public", "users", "id", "int4", "NO"}},
		primaryQuery: {{"public", "orders", "{id}"}, {"public", "plans", "{org,id}"}, {"public", "users", "{id}"}},
		foreignQuery: {{"public", "orders", "{user_id}", "public", "users", "{id}"},
			{"public", "orders", "{user_id,plan_id}", "public", "plans", "{org,id}"},
			{"public", "orders", "{secret_id}", "public", "users", "{id}"}},
	}}
	db := sql.OpenDB(c)
	defer db.Close()
	got, err := Postgres(context.Background(), db, []string{"public"}, nil)
	if err != nil || len(got) != 3 {
		t.Fatalf("got %#v, %v", got, err)
	}
	if !reflect.DeepEqual(got[0].PrimaryKey, []string{"id"}) || got[1].PrimaryKey != nil || !reflect.DeepEqual(got[2].PrimaryKey, []string{"id"}) {
		t.Fatalf("primary keys: %v, %v, %v", got[0].PrimaryKey, got[1].PrimaryKey, got[2].PrimaryKey)
	}
	want := []kaizen.AkumaForeignKey{{Columns: []string{"user_id"}, RefTable: "public.users", RefColumns: []string{"id"}}}
	if !reflect.DeepEqual(got[0].ForeignKeys, want) {
		t.Fatalf("foreign keys: %+v", got[0].ForeignKeys)
	}
}

func TestPostgresErrors(t *testing.T) {
	const secret = "postgres://user:privatePassword@vpc.internal/db"
	stages := map[string]string{"begin": "cannot start", "exec": "cannot configure", "query": "cannot query", "next": "failed reading", "commit": "cannot finish"}
	for stage, message := range stages {
		for _, tc := range []struct {
			err          error
			want, detail string
		}{
			{&pq.Error{Code: "42501", Message: secret, Detail: secret}, message, " (SQLSTATE 42501)"},
			{fmt.Errorf("wrapped: %w", &pq.Error{Code: "28P01", Message: secret}), message, " (SQLSTATE 28P01)"},
			{&pq.Error{Code: "57014", Message: secret}, "PostgreSQL introspection timed out", " (SQLSTATE 57014)"},
			{context.DeadlineExceeded, "PostgreSQL introspection timed out", ""},
			{&pq.Error{Code: secret}, message, ""},
			{errors.New(secret), message, ""},
		} {
			c := &catalog{schemas: `{"public"}`, fail: map[string]error{stage: tc.err}, data: map[string][][]driver.Value{
				tablesQuery: {{"public", "plans"}}, columnsQuery: {{"public", "plans", "id", "text", "NO"}}}}
			db := sql.OpenDB(c)
			_, err := Postgres(context.Background(), db, []string{"public"}, nil)
			db.Close()
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) || !strings.HasSuffix(err.Error(), tc.detail) ||
				strings.Contains(err.Error(), "privatePassword") || tc.detail == "" && strings.Contains(err.Error(), "SQLSTATE") {
				t.Errorf("%s with %T: %v", stage, tc.err, err)
			}
		}
	}
}

func TestPostgresLimits(t *testing.T) {
	for _, tc := range []struct {
		tables, cols int
		fail         string
	}{{100, 2000, ""}, {101, 101, "100 tables"}, {1, 2001, "2000 columns"}} {
		c := &catalog{schemas: `{"public"}`, data: make(map[string][][]driver.Value)}
		for i := 0; i < tc.tables; i++ {
			c.data[tablesQuery] = append(c.data[tablesQuery], []driver.Value{"public", fmt.Sprint(i)})
		}
		for i := 0; i < tc.cols; i++ {
			c.data[columnsQuery] = append(c.data[columnsQuery], []driver.Value{"public", fmt.Sprint(i % tc.tables), fmt.Sprint(i), "text", "NO"})
		}
		db := sql.OpenDB(c)
		_, err := Postgres(context.Background(), db, []string{"public"}, nil)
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
