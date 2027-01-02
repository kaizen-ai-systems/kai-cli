package introspect

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/lib/pq"
)

// Both readers look at a table in one read-only transaction.
func TestCodesTransaction(t *testing.T) {
	for name, read := range map[string]func(context.Context, *sql.DB, CodeSelection) ([]CodeColumn, error){"PostgreSQL": PostgresCodes, "MySQL": MySQLCodes} {
		c := &catalog{fail: map[string]error{"exec": errors.New("stop")}}
		db := sql.OpenDB(c)
		defer db.Close()
		if _, err := read(t.Context(), db, CodeSelection{Schemas: []string{"public"}}); err == nil || !c.readonly || c.isolation != sql.LevelRepeatableRead || !c.rolledBack || c.committed {
			t.Errorf("%s: %v %+v", name, err, c)
		}
	}
}

// codeCatalog has three code columns in the table public.t. log has every statement
// in its order. Like PostgreSQL, it refuses everything after a failed read until
// the savepoint is restored.
type codeCatalog struct {
	catalog
	log     []string
	fail    string // the column whose read fails
	err     error
	aborted bool
}

func (c *codeCatalog) Connect(context.Context) (driver.Conn, error) { return c, nil }
func (c *codeCatalog) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	c.log = append(c.log, q)
	if c.aborted = c.aborted && !strings.HasPrefix(q, "ROLLBACK TO SAVEPOINT"); c.aborted {
		return nil, &pq.Error{Code: "25P02"}
	}
	return driver.RowsAffected(0), nil
}
func (c *codeCatalog) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	rows := func(data ...[]driver.Value) (driver.Rows, error) { return &catalogRows{data: data}, nil }
	var column string
	switch {
	case c.aborted:
		return nil, &pq.Error{Code: "25P02"}
	case q == codeColumnsQuery:
		var data [][]driver.Value
		for _, name := range []string{"a_status", "b_status", "c_status"} {
			data = append(data, []driver.Value{"public", "t", name, "int4", "b", false, "{}"})
		}
		return rows(data...)
	case q == "SELECT VERSION()":
		return rows([]driver.Value{"8.0.40"})
	case strings.Contains(q, "FROM information_schema.tables"):
		return rows([]driver.Value{"public", "t"})
	case strings.Contains(q, "FROM information_schema.columns"):
		return rows([]driver.Value{"public", "t", "a_status", "int", "int"})
	case strings.Contains(q, "FROM information_schema."):
		return rows()
	case q == codeStatisticsQuery:
		column = args[2].Value.(string)
		c.log = append(c.log, "statistics of "+column)
	default:
		c.log = append(c.log, q)
		_, column, _ = strings.Cut(q, `DISTINCT "`)
		column, _, _ = strings.Cut(column, `"`)
	}
	if c.err != nil && column == c.fail {
		c.aborted = true
		return nil, c.err
	}
	if q == codeStatisticsQuery {
		return rows([]driver.Value{float64(2), "{1,2}"})
	}
	return rows([]driver.Value{"1"}, []driver.Value{"2"})
}

// Each PostgreSQL column has its own savepoint and its own 2 seconds, for the
// statistics as for the table, and a failed one does not end the others.
func TestCodeColumnLimit(t *testing.T) {
	for exact, read := range map[bool]func(string) string{
		false: func(column string) string { return "statistics of " + column },
		true: func(column string) string {
			return `SELECT DISTINCT "` + column + `" FROM "public"."t" WHERE "` + column + `" IS NOT NULL LIMIT 21`
		},
	} {
		for reason, failure := range map[string]error{"skipped: timeout": &pq.Error{Code: "57014"}, "skipped: SQLSTATE XX000": &pq.Error{Code: "XX000"}} {
			c := &codeCatalog{fail: "b_status", err: failure}
			db := sql.OpenDB(c)
			defer db.Close()
			got, err := PostgresCodes(t.Context(), db, CodeSelection{Schemas: []string{"public"}, Tenant: "org_id", Exact: exact})
			if err != nil || len(got) != 3 {
				t.Fatalf("exact %t: %v %v", exact, got, err)
			}
			for i, want := range []string{"", reason, ""} {
				if got[i].Reason != want || (want == "") != slices.Equal(got[i].Values, []string{"1", "2"}) {
					t.Errorf("exact %t: %+v, want the reason %q", exact, got[i], want)
				}
			}
			want := []string{"SET LOCAL search_path = pg_catalog, pg_temp", "SET LOCAL statement_timeout = '15000ms'", "SET LOCAL row_security = off"}
			for _, column := range []string{"a_status", "b_status", "c_status"} {
				want = append(want, "SAVEPOINT kai_codes", "SET LOCAL statement_timeout = '2000ms'", read(column), "ROLLBACK TO SAVEPOINT kai_codes")
			}
			if !slices.Equal(c.log, want) {
				t.Errorf("exact %t:\n%s", exact, strings.Join(c.log, "\n"))
			}
		}
	}
}

// A tenant column that nobody checked must be one of the schemas, or kai reads no
// value: a typing error would leave the real one open.
func TestCodesTenantColumn(t *testing.T) {
	for name, read := range map[string]func(context.Context, *sql.DB, CodeSelection) ([]CodeColumn, error){"PostgreSQL": PostgresCodes, "MySQL": MySQLCodes} {
		for _, tc := range []struct {
			tenant    string
			unchecked bool
			refused   bool
		}{{"a_statsu", true, true}, {"A_STATUS", true, false}, {"a_statsu", false, false}} {
			c := &codeCatalog{}
			db := sql.OpenDB(c)
			defer db.Close()
			got, err := read(t.Context(), db, CodeSelection{Schemas: []string{"public"}, Tables: map[string]bool{"public.t": true}, Tenant: tc.tenant, Unchecked: tc.unchecked, Exact: true})
			reads := strings.Count(strings.Join(c.log, "\n"), "DISTINCT")
			if tc.refused != (err != nil) || tc.refused && (reads != 0 || !strings.Contains(err.Error(), "no column in public has the name of the tenant column")) {
				t.Errorf("%s: %+v: %v, %d reads", name, tc, err, reads)
			}
			if !tc.refused && (got[0].Reason == reasonTenant) != (tc.tenant == "A_STATUS") {
				t.Errorf("%s: %+v: %+v", name, tc, got)
			}
		}
	}
}

func TestDeclaredCodes(t *testing.T) {
	for _, c := range []struct {
		check, kind string
		mysql       bool
		want        []string
	}{
		// What pg_get_constraintdef prints.
		{`CHECK ((status = ANY (ARRAY['a'::text, 'it''s'::text])))`, "string", false, []string{"a", "it's"}},
		{`CHECK (((status)::text = ANY ((ARRAY['a'::character varying, 'b c'::character varying])::text[])))`, "string", false, []string{"a", "b c"}},
		{`CHECK ((status = ANY (ARRAY[0, 1, '-1'::integer])))`, "integer", false, []string{"0", "1", "-1"}},
		{`CHECK ((status = ANY (ARRAY[(1)::bigint, (2)::bigint])))`, "integer", false, []string{"1", "2"}},
		// One value: also the form of a table with one row.
		{`CHECK ((status = 1))`, "integer", false, nil},
		{`CHECK ((status <> ALL (ARRAY[1, 2])))`, "integer", false, nil},
		{`CHECK ((NOT (status = ANY (ARRAY[1, 2]))))`, "integer", false, nil},
		{`CHECK (((status = ANY (ARRAY[1, 2])) OR (other = 3)))`, "integer", false, nil},
		{`CHECK ((lower(status) = ANY (ARRAY['a'::text, 'b'::text])))`, "string", false, nil},
		{`CHECK (((status || 'x'::text) = ANY (ARRAY['a'::text, 'b'::text])))`, "string", false, nil},
		{`CHECK (((status)::integer = ANY (ARRAY[1, 2])))`, "string", false, nil},
		{`CHECK (((status)::integer = ANY (ARRAY['-1'::integer, '-2'::integer])))`, "string", false, nil},
		{`CHECK ((status = ANY (ARRAY[1, (2 + 3)])))`, "integer", false, nil},
		{`CHECK ((other = ANY (ARRAY[1, 2])))`, "integer", false, nil},
		{`CHECK (("Status" = ANY (ARRAY[1, 2])))`, "integer", false, nil},
		// What SHOW CREATE TABLE prints.
		{"CHECK ((`status` in (_utf8mb4'a',_utf8mb4'b\\'c')))", "string", true, []string{"a", "b'c"}},
		{"CHECK (`STATUS` in (1,-2))", "integer", true, []string{"1", "-2"}},
		{"CHECK (`status` in ('1','2'))", "integer", true, nil},
		{"CHECK (`status` not in (1,2))", "integer", true, nil},
		{"CHECK (`status` in (1,2) or `x` = 1)", "integer", true, nil},
		{"CHECK (`status` in ('a', 'b", "string", true, nil},
	} {
		if got := checkedCodes([]string{c.check}, "status", c.kind, c.mysql); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.check, got, c.want)
		}
	}
	definition := "CREATE TABLE `t (check` (\n  `check` int DEFAULT NULL CHECK (`check` in (1,2)),\n  `status` varchar(9) DEFAULT 'check (1)' COMMENT 'CHECK (x)',\n" +
		"  CONSTRAINT `c1` CHECK ((`status` in (_utf8mb4'a',_utf8mb4'b'))),\n  CONSTRAINT `c2` CHECK ((`kind` in (3,4))) /*!80016 NOT ENFORCED */\n) ENGINE=InnoDB"
	checks := mysqlChecks(definition)
	if got := checkedCodes(checks, "status", "string", true); len(checks) != 2 || !slices.Equal(got, []string{"a", "b"}) {
		t.Error(checks, got)
	}
	if got := checkedCodes(checks, "check", "integer", true); !slices.Equal(got, []string{"1", "2"}) {
		t.Error(checks, got)
	}
	if got := enumCodes(`enum('a','b''c','d,e')`); !slices.Equal(got, []string{"a", "b'c", "d,e"}) {
		t.Error(got)
	}
	if got := enumCodes(`set('a','b')`); got != nil {
		t.Error(got)
	}
}

func TestCodeNames(t *testing.T) {
	for name, want := range map[string]bool{"status": true, "STATUS": true, "order_state": true, "_type": true, "statuses": false, "mystatus": false,
		"status_note": false, "email": false, "": false, "currency_code": true} {
		if codeName(name) != want {
			t.Error(name)
		}
	}
	s := CodeSelection{Tenant: "Company_Code"}
	for _, c := range []struct {
		column, kind string
		key          bool
		want         string
	}{{"status", "integer", false, ""}, {"status", "", false, reasonType}, {"status", "string", true, reasonKey},
		{"company_code", "string", false, reasonTenant}, {"email", "string", false, reasonName}} {
		if got := s.gate(c.column, c.kind, c.key); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}
