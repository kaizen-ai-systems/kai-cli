package scan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/kaizen-ai-systems/kai-cli/internal/introspect"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

const defaultDestination = "https://api.kaizenaisystems.com/v1/akuma/try"

type (
	table  = kaizen.AkumaTable
	column = kaizen.AkumaColumn
	key    = kaizen.AkumaForeignKey
)

// cols reads "name type, name type", where a type can have a question mark for a
// nullable column.
func cols(list string) (out []column) {
	for _, entry := range strings.Split(list, ", ") {
		name, columnType, _ := strings.Cut(entry, " ")
		plain := strings.TrimSuffix(columnType, "?")
		out = append(out, column{Name: name, Type: plain, Nullable: plain != columnType})
	}
	return out
}

func refs(columns, table, refColumns string) key {
	return key{Columns: strings.Fields(columns), RefTable: table, RefColumns: strings.Fields(refColumns)}
}

// shopTables are the three tables of the canonical request, in another order.
func shopTables() []table {
	return []table{
		{Name: "public.line_items", Columns: cols("id bigint, org_id text, invoice_id bigint, sku text, quantity integer, unit_price numeric"), PrimaryKey: []string{"id"},
			ForeignKeys: []key{refs("invoice_id", "public.invoices", "id")}},
		{Name: "public.invoices", Columns: cols("id bigint, org_id text, customer_id bigint, amount numeric, status text, currency_code character varying, issued_at date"), PrimaryKey: []string{"id"},
			ForeignKeys: []key{refs("customer_id", "public.customers", "id")}},
		{Name: "public.customers", Columns: cols("id bigint, org_id text, full_name text, email text, country text"), PrimaryKey: []string{"id"}},
	}
}

const shopDDL = `CREATE TABLE public.invoices (id bigint NOT NULL, org_id text NOT NULL, customer_id bigint NOT NULL, amount numeric(12,2), status text, currency_code character varying(3), issued_at date);
CREATE TABLE public.line_items (id bigint NOT NULL, org_id text NOT NULL, invoice_id bigint NOT NULL, sku text, quantity integer, unit_price numeric(12,2));
CREATE TABLE public.customers (id bigint NOT NULL, org_id text NOT NULL, full_name text, email text, country text);
ALTER TABLE ONLY public.customers ADD CONSTRAINT customers_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.invoices ADD CONSTRAINT invoices_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.line_items ADD CONSTRAINT line_items_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.invoices ADD CONSTRAINT a FOREIGN KEY (customer_id) REFERENCES public.customers(id);
ALTER TABLE ONLY public.line_items ADD CONSTRAINT b FOREIGN KEY (invoice_id) REFERENCES public.invoices(id);
`

func plan(t *testing.T, a *Analysis) *UploadPlan {
	t.Helper()
	p, err := NewUploadPlan(defaultDestination, a.Request())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestScanCanonicalRequest(t *testing.T) {
	fromFile, _, err := introspect.ScanPostgresDDL([]byte(shopDDL), introspect.Selection{Limits: Limits})
	if err != nil {
		t.Fatal(err)
	}
	want := testdata(t, "full.postgres.request.json")
	for name, tables := range map[string][]table{"file": fromFile, "catalog": shopTables()} {
		p := plan(t, Analyze(Schema{Dialect: "postgres", Tables: tables}, ""))
		if !bytes.Equal(p.Body, want) || p.Bytes != 1114 || p.SHA256 != "681bde1056a400ebdc920c5a218c8c3a3e07bab73d1191ba5e5dfa02bf6f4dc4" {
			t.Errorf("%s: %d bytes, %s\n%s", name, p.Bytes, p.SHA256, p.Body)
		}
	}
	a := Analyze(Schema{Dialect: "postgres", Tables: []table{
		{Name: "a_b.t", Columns: cols("org_id text")}, {Name: "a.t", Columns: cols("org_id text")}, {Name: "a.T", Columns: cols("org_id text")},
	}}, "org_id")
	if got := sentNames(a); got != "a.T a.t a_b.t" {
		t.Error(got)
	}
}

func sentNames(a *Analysis) string {
	var names []string
	for _, t := range a.request.Tables {
		names = append(names, t.Name)
	}
	return strings.Join(names, " ")
}

// A walk of the keys decides what is sent, and only what is sent.
func TestScanSendOrder(t *testing.T) {
	candidates := make(map[string]*candidate)
	for name, parents := range map[string]string{"s.a": "", "s.b": "s.m", "s.m": "s.z", "s.z": "", "s.self": "s.self", "s.c": "s.z"} {
		c := &candidate{}
		for _, parent := range strings.Fields(parents) {
			c.keys = append(c.keys, tryForeignKey{RefTable: parent})
		}
		candidates[name] = c
	}
	if got := strings.Join(sendOrder(candidates), " "); got != "s.m s.z s.b s.c s.a s.self" {
		t.Error(got)
	}
}

// Every optional member of the SDK's types is filled. None of it is sent.
func TestScanWireClosedKeys(t *testing.T) {
	var tables []table
	for _, name := range []string{"shop.orders", "shop.lines"} {
		tab := table{Name: name}
		fill(reflect.ValueOf(&tab).Elem())
		tab.Name = name
		tab.Columns = []column{tab.Columns[0], tab.Columns[0], tab.Columns[0]}
		tab.Columns[0].Name, tab.Columns[0].Type = "org_id", "varchar(64)"
		tab.Columns[1].Name, tab.Columns[1].Type = "id", "bigint"
		tab.Columns[2].Name, tab.Columns[2].Type = "state", "enum('canary_a','canary_b')"
		tab.PrimaryKey = []string{"id"}
		tab.ForeignKeys[0].Columns, tab.ForeignKeys[0].RefTable, tab.ForeignKeys[0].RefColumns = []string{"id"}, "shop.orders", []string{"id"}
		tables = append(tables, tab)
	}
	source, _ := json.Marshal(tables)
	if n := strings.Count(string(source), "canary"); n < 8 {
		t.Fatalf("only %d canaries in %s", n, source)
	}
	p := plan(t, Analyze(Schema{Dialect: "mysql", Tables: tables}, ""))
	const want = `{"schemaVersion":1,"dialect":"mysql","tenantColumn":"org_id","tenantValueType":"text","tables":[` +
		`{"name":"shop.lines","columns":[{"name":"org_id","class":"text"},{"name":"id","class":"integer"},{"name":"state","class":"text"}],"primaryKey":["id"],"foreignKeys":[{"columns":["id"],"refTable":"shop.orders","refColumns":["id"]}]},` +
		`{"name":"shop.orders","columns":[{"name":"org_id","class":"text"},{"name":"id","class":"integer"},{"name":"state","class":"text"}],"primaryKey":["id"],"foreignKeys":[{"columns":["id"],"refTable":"shop.orders","refColumns":["id"]}]}]}`
	if string(p.Body) != want {
		t.Errorf("%s", p.Body)
	}
}

// fill gives every string a canary and every list one entry.
func fill(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		v.SetString("canary")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int64:
		v.SetInt(7)
	case reflect.Float64:
		v.SetFloat(7)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem())
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0))
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		value := reflect.New(v.Type().Elem()).Elem()
		fill(value)
		k := reflect.New(v.Type().Key()).Elem()
		fill(k)
		v.SetMapIndex(k, value)
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Field(i).CanSet() {
				fill(v.Field(i))
			}
		}
	case reflect.Interface:
		if v.Type().NumMethod() == 0 {
			v.Set(reflect.ValueOf("canary"))
		}
	}
}

// adds checks that what was sent and what was not are what was read.
func adds(t *testing.T, a *Analysis) {
	t.Helper()
	sent := make(map[string]tryTable)
	var columns, primary, foreign int
	if a.request != nil {
		for _, table := range a.request.Tables {
			sent[table.Name] = table
			columns += len(table.Columns)
			foreign += len(table.ForeignKeys)
			if len(table.PrimaryKey) > 0 {
				primary++
			}
		}
	}
	n := a.NotSent
	if got := len(sent) + n.Tables.NoTenantColumn + n.Tables.NameNotValid + n.Tables.TenantTypeUnsupported + n.Tables.TenantTypeOther + n.Tables.OverLimit; got != len(a.Tables) {
		t.Errorf("%d of %d tables: %+v", got, len(a.Tables), n)
	}
	readColumns, readPrimary := 0, 0
	for _, table := range a.Tables {
		if _, ok := sent[table.Name]; ok {
			readColumns += len(table.Columns)
			if len(table.PrimaryKey) > 0 {
				readPrimary++
			}
		}
	}
	if got := columns + n.Columns.NoClass + n.Columns.NameNotValid + n.Columns.Over64; got != readColumns {
		t.Errorf("%d of %d columns: %+v", got, readColumns, n)
	}
	if got := primary + n.PrimaryKeys.Over16Columns + n.PrimaryKeys.ColumnNotSent; got != readPrimary {
		t.Errorf("%d of %d primary keys: %+v", got, readPrimary, n)
	}
	if got := foreign + n.ForeignKeys.Over16Columns + n.ForeignKeys.Over32PerTable + n.ForeignKeys.EndNotSent; got != a.ForeignKeys || n.ForeignKeys.EndNotSent < 0 {
		t.Errorf("%d of %d foreign keys: %+v", got, a.ForeignKeys, n)
	}
}

func TestScanProjection(t *testing.T) {
	t.Run("many tables", func(t *testing.T) {
		for _, n := range []int{100, 101, 150, 312, 5000} {
			var ddl strings.Builder
			for i := range n {
				fmt.Fprintf(&ddl, "CREATE TABLE public.t%04d (org_id text, id bigint NOT NULL);\n", i)
			}
			// The last table has a parent and a child, so it is sent first.
			fmt.Fprintf(&ddl, "ALTER TABLE public.t%04d ADD CONSTRAINT a FOREIGN KEY (id) REFERENCES public.t%04d (id);\n", n-1, n-2)
			fmt.Fprintf(&ddl, "ALTER TABLE public.t%04d ADD CONSTRAINT a FOREIGN KEY (id) REFERENCES public.t%04d (id);\n", n-3, n-1)
			tables, facts, err := introspect.ScanPostgresDDL([]byte(ddl.String()), introspect.Selection{Limits: Limits})
			if err != nil {
				t.Fatal(err)
			}
			a := Analyze(Schema{Dialect: "postgres", File: true, Tables: tables, Facts: facts}, "")
			adds(t, a)
			p := plan(t, a)
			names := strings.Fields(sentNames(a))
			if p.Tables() != 100 || a.NotSent.Tables.OverLimit != n-100 || !slices.IsSorted(names) ||
				names[99] != fmt.Sprintf("public.t%04d", n-1) || names[98] != fmt.Sprintf("public.t%04d", n-2) || names[0] != "public.t0000" {
				t.Errorf("%d tables: %d sent, %d over the limit, %v", n, p.Tables(), a.NotSent.Tables.OverLimit, names[95:])
			}
			if len(a.Findings) != n || a.Findings[n-1].ID != "nullable_tenant_column" {
				t.Errorf("%d findings for %d tables", len(a.Findings), n)
			}
		}
	})

	t.Run("the limits of one table", func(t *testing.T) {
		wide := func(name string, n int) table {
			out := table{Name: name, Columns: cols("org_id text")}
			for i := range n - 1 {
				out.Columns = append(out.Columns, column{Name: fmt.Sprintf("c%02d", i), Type: "bigint"})
			}
			return out
		}
		names := func(t table, n int) (out []string) {
			for _, c := range t.Columns[1 : n+1] {
				out = append(out, c.Name)
			}
			return out
		}
		for _, n := range []int{16, 17} {
			left, right := wide("s.left", 30), wide("s.right", 30)
			left.PrimaryKey = names(left, n)
			left.ForeignKeys = []key{{Columns: names(left, n), RefTable: "s.right", RefColumns: names(right, n)}}
			a := Analyze(Schema{Dialect: "postgres", Tables: []table{left, right}}, "")
			adds(t, a)
			plan(t, a)
			sent := a.request.Tables[0]
			if n == 16 && (len(sent.PrimaryKey) != 16 || len(sent.ForeignKeys) != 1) ||
				n == 17 && (len(sent.PrimaryKey) != 0 || len(sent.ForeignKeys) != 0 || a.NotSent.PrimaryKeys.Over16Columns != 1 || a.NotSent.ForeignKeys.Over16Columns != 1) {
				t.Errorf("%d columns: %+v %+v", n, sent, a.NotSent)
			}
		}
		for _, n := range []int{32, 33} {
			left, right := wide("s.left", 40), wide("s.right", 40)
			for i := range n {
				left.ForeignKeys = append(left.ForeignKeys, refs(left.Columns[i+1].Name, "s.right", right.Columns[i+1].Name))
			}
			// The same definition twice is one key.
			left.ForeignKeys = append(left.ForeignKeys, left.ForeignKeys[0])
			a := Analyze(Schema{Dialect: "postgres", Tables: []table{left, right}}, "")
			adds(t, a)
			plan(t, a)
			if len(a.request.Tables[0].ForeignKeys) != 32 || a.NotSent.ForeignKeys.Over32PerTable != n-32 || a.ForeignKeys != n {
				t.Errorf("%d keys: %d sent, %+v", n, len(a.request.Tables[0].ForeignKeys), a.NotSent)
			}
		}
		for _, n := range []int{64, 65, 90} {
			left, right := wide("s.left", n), wide("s.right", 2)
			// The tenant column, the key and the foreign keys are the last columns.
			slices.Reverse(left.Columns)
			left.PrimaryKey = []string{left.Columns[n-2].Name}
			left.ForeignKeys = []key{refs(left.Columns[n-3].Name, "s.right", "c00")}
			right.ForeignKeys = []key{refs("c00", "s.left", left.Columns[n-4].Name)}
			a := Analyze(Schema{Dialect: "postgres", Tables: []table{left, right}}, "")
			adds(t, a)
			plan(t, a)
			sent := a.request.Tables[0]
			if len(sent.Columns) != 64 || a.NotSent.Columns.Over64 != n-64 || len(sent.PrimaryKey) != 1 || len(sent.ForeignKeys) != 1 || len(a.request.Tables[1].ForeignKeys) != 1 {
				t.Errorf("%d columns: %+v %+v", n, sent, a.NotSent)
			}
			for i, c := range sent.Columns[:60] {
				if c.Name != left.Columns[i].Name {
					t.Fatalf("column %d is %s", i, c.Name)
				}
			}
		}
	})

	t.Run("key order", func(t *testing.T) {
		left := table{Name: "s.left", Columns: cols("org_id text, a bigint, b bigint, c bigint"), ForeignKeys: []key{
			refs("a b", "s.p", "x y"), refs("org_id", "s.p", "org_id"), refs("org_id b", "s.p", "org_id y"), refs("c", "s.q", "x"), refs("c", "s.p", "x"), refs("a", "s.p", "y"), refs("a", "s.p", "x"),
		}}
		parent := func(name string) table { return table{Name: name, Columns: cols("org_id text, x bigint, y bigint")} }
		a := Analyze(Schema{Dialect: "postgres", Tables: []table{left, parent("s.q"), parent("s.p")}}, "")
		var got []string
		for _, k := range a.request.Tables[0].ForeignKeys {
			got = append(got, strings.Join(k.Columns, ",")+">"+k.RefTable[2:]+"."+strings.Join(k.RefColumns, ","))
		}
		if want := "a>p.x a>p.y c>p.x c>q.x org_id,b>p.org_id,y org_id>p.org_id a,b>p.x,y"; strings.Join(got, " ") != want {
			t.Errorf("got  %s\nwant %s", strings.Join(got, " "), want)
		}
	})

	t.Run("names and classes", func(t *testing.T) {
		tables := []table{
			{Name: "s.good", Columns: cols("org_id text, tags ARRAY, kind USER-DEFINED, bad-name text, id bigint"), PrimaryKey: []string{"id", "tags"}, ForeignKeys: []key{refs("id", "s.bad-table", "id"), refs("kind", "s.good", "kind")}},
			{Name: "s.bad-table", Columns: cols("org_id text, id bigint")},
			{Name: "pg_temp.t", Columns: cols("org_id text")},
			{Name: "s.none", Columns: cols("id bigint")},
		}
		a := Analyze(Schema{Dialect: "postgres", Tables: tables}, "")
		adds(t, a)
		want := NotSent{}
		want.Tables.NameNotValid, want.Tables.NoTenantColumn = 2, 1
		want.Columns.NoClass, want.Columns.NameNotValid = 2, 1
		want.PrimaryKeys.ColumnNotSent, want.ForeignKeys.EndNotSent = 1, 2
		if sentNames(a) != "s.good" || a.NotSent != want || len(a.request.Tables[0].Columns) != 2 {
			t.Errorf("%+v %+v", a.request, a.NotSent)
		}
		if a := Analyze(Schema{Dialect: "postgres", Tables: tables[1:3]}, ""); a.Request() != nil || !strings.HasPrefix(a.NothingToSend(), "No tenant table has a plain schema and table name") {
			t.Errorf("%+v %s", a.request, a.NothingToSend())
		}
	})

	// Key metadata and not the number of columns takes a request over the limit.
	t.Run("bytes", func(t *testing.T) {
		pad := func(name string) string { return name + strings.Repeat("x", 63-len(name)) }
		for _, tc := range []struct{ keys, tables, columns, foreign, bytes int }{
			{0, 40, 2000, 0, 187780}, {6, 40, 2000, 240, 260220}, {7, 38, 1900, 253, 254764}, {10, 35, 1750, 310, 257905},
		} {
			tableName := func(i int) string { return pad("schema_") + "." + pad(fmt.Sprintf("table_%02d_", i)) }
			var tables []table
			for i := range 40 {
				columnName := func(c int) string { return pad(fmt.Sprintf("column_%02d_", c)) }
				tab := table{Name: tableName(i), Columns: cols("org_id text"), PrimaryKey: []string{columnName(1)}}
				for c := 1; c < 50; c++ {
					tab.Columns = append(tab.Columns, column{Name: columnName(c), Type: "text"})
				}
				for k := range tc.keys {
					tab.ForeignKeys = append(tab.ForeignKeys, refs(columnName(2+k), tableName((i+k+1)%40), columnName(1)))
				}
				tables = append(tables, tab)
			}
			a := Analyze(Schema{Dialect: "postgres", Tables: tables}, "")
			adds(t, a)
			p := plan(t, a)
			foreign := 0
			for _, table := range a.request.Tables {
				foreign += len(table.ForeignKeys)
			}
			if p.Tables() != tc.tables || p.Columns() != tc.columns || foreign != tc.foreign || p.Bytes != tc.bytes || len(p.Body) != tc.bytes {
				t.Errorf("%d keys: %d tables, %d columns, %d foreign keys, %d bytes, want %+v", tc.keys, p.Tables(), p.Columns(), foreign, p.Bytes, tc)
			}
		}
	})
}

func TestScanProjectionAlwaysValid(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	dialects := []string{"postgres", "mysql", "mariadb"}
	types := map[string][]string{
		"postgres": {"text", "uuid", "bigint", "smallint", "character varying", "character", "numeric", "USER-DEFINED", "ARRAY", "jsonb", "boolean", "real", "money"},
		"mysql":    {"varchar(64)", "char(36)", "bigint", "tinyint(1)", "tinyint(1) unsigned", "int unsigned", "enum('a','b')", "text", "point", "varchar(9) character set gbk", "json", "blob"},
	}
	schemas := []string{"app", "app", "app", "a_b", "pg_x", "mysql", "my-app", "Sys"}
	name := func(prefix string, i int) string {
		switch r.IntN(25) {
		case 0:
			return prefix + "-" + fmt.Sprint(i)
		case 1:
			return prefix + fmt.Sprint(i) + strings.Repeat("x", 64-len(prefix)-len(fmt.Sprint(i)))
		case 2:
			return prefix + fmt.Sprint(i) + strings.Repeat("x", 63-len(prefix)-len(fmt.Sprint(i)))
		}
		return prefix + fmt.Sprint(i)
	}
	sent, cut := 0, 0
	for n := range 10_000 {
		dialect := dialects[n%3]
		kinds := types["mysql"]
		if dialect == "postgres" {
			kinds = types["postgres"]
		}
		tenant := kinds[r.IntN(3)]
		var tables []table
		for i := range 1 + r.IntN(6) {
			width := 1 + r.IntN(12)
			if r.IntN(20) == 0 {
				width = 60 + r.IntN(30)
			}
			tab := table{Name: schemas[r.IntN(len(schemas))] + "." + name("t", i)}
			for c := range width {
				tab.Columns = append(tab.Columns, column{Name: name("c", c), Type: kinds[r.IntN(len(kinds))]})
			}
			if r.IntN(8) != 0 {
				if r.IntN(12) == 0 {
					tenant = kinds[r.IntN(len(kinds))]
				}
				tab.Columns[r.IntN(width)] = column{Name: "org_id", Type: tenant}
			}
			tables = append(tables, tab)
		}
		pick := func(t table, n int) (out []string) {
			for range n {
				out = append(out, t.Columns[r.IntN(len(t.Columns))].Name)
			}
			return out
		}
		for i := range tables {
			if r.IntN(3) != 0 {
				size := 1 + r.IntN(2)
				if r.IntN(10) == 0 {
					size = 15 + r.IntN(4)
				}
				tables[i].PrimaryKey = pick(tables[i], size)
			}
			keys := r.IntN(4)
			if r.IntN(20) == 0 {
				keys = 30 + r.IntN(12)
			}
			for range keys {
				size := 1 + r.IntN(2)
				if r.IntN(10) == 0 {
					size = 15 + r.IntN(4)
				}
				ref := tables[r.IntN(len(tables))]
				tables[i].ForeignKeys = append(tables[i].ForeignKeys, key{Columns: pick(tables[i], size), RefTable: ref.Name, RefColumns: pick(ref, size)})
			}
		}
		a := Analyze(Schema{Dialect: dialect, Tables: tables}, "org_id")
		adds(t, a)
		if a.Request() == nil {
			if a.NothingToSend() == "" {
				t.Fatal("no reason")
			}
			continue
		}
		sent++
		if a.NotSent.Columns.Over64+a.NotSent.PrimaryKeys.Over16Columns+a.NotSent.ForeignKeys.Over32PerTable > 0 {
			cut++
		}
		p, err := NewUploadPlan(defaultDestination, a.Request())
		if err != nil {
			t.Fatalf("case %d: %v\n%+v", n, err, tables)
		}
		shuffled := slices.Clone(tables)
		r.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		if again := plan(t, Analyze(Schema{Dialect: dialect, Tables: shuffled}, "org_id")); again.SHA256 != p.SHA256 {
			t.Fatalf("case %d: the order of the tables changes the request", n)
		}
		if t.Failed() {
			t.Fatalf("case %d", n)
		}
	}
	if sent < 5000 || cut < 500 {
		t.Errorf("%d of 10,000 schemas were sent and %d were cut", sent, cut)
	}
}
