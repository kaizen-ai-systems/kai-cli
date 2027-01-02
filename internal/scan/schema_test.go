package scan

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/kaizen-ai-systems/kai-cli/internal/introspect"
)

func TestScanTenantColumn(t *testing.T) {
	with := func(lists ...string) (out []table) {
		for i, list := range lists {
			out = append(out, table{Name: fmt.Sprintf("s.t%d", i), Columns: cols(list)})
		}
		return out
	}
	for name, tc := range map[string]struct {
		tables   []table
		explicit string
		want     string
		inferred bool
	}{
		"most tables win":         {with("org_id text, tenant_id text", "org_id text, tenant_id text", "org_id text"), "", "org_id", true},
		"a tie takes the order":   {with("team_id text, account_id text", "account_id text, team_id text"), "", "account_id", true},
		"one table is not enough": {with("org_id text", "id bigint"), "", "", false},
		"customer_id is not one":  {with("customer_id text, user_id text", "customer_id text, user_id text"), "", "", false},
		"the last name":           {with("company_id text", "company_id text"), "", "company_id", true},
		"exact spelling":          {with("Org_id text", "Org_id text"), "", "", false},
		"an explicit name":        {with("org_id text, shop text", "org_id text"), "shop", "shop", false},
	} {
		if a := Analyze(Schema{Dialect: "postgres", Tables: tc.tables}, tc.explicit); a.Column != tc.want || a.Inferred != tc.inferred {
			t.Errorf("%s: %q %t", name, a.Column, a.Inferred)
		}
	}

	none := Analyze(Schema{Dialect: "postgres", Tables: with("id bigint", "id bigint")}, "")
	if len(none.Findings) != 0 || none.Request() != nil || none.NothingToSend() != "No tenant column found. Run again with --tenant-col NAME. Nothing was sent." || !strings.Contains(none.Terminal(), "\ntenant key: none found\n") {
		t.Errorf("%+v\n%s", none.Findings, none.Terminal())
	}
	absent := Analyze(Schema{Dialect: "postgres", Tables: with("id bigint", "id bigint")}, "shop_id")
	if absent.Request() != nil || absent.NothingToSend() != "No table has a column named shop_id. Pass --tenant-col with the name of your tenant column. Nothing was sent." || len(absent.Findings) != 1 {
		t.Errorf("%+v %s", absent.Findings, absent.NothingToSend())
	}
}

func TestScanClassification(t *testing.T) {
	tab := func(name string, direct bool, keys ...key) table {
		list := "id bigint, a bigint, b bigint"
		if direct {
			list += ", org_id text"
		}
		return table{Name: name, Columns: cols(list), ForeignKeys: keys}
	}
	a := Analyze(Schema{Dialect: "postgres", Tables: []table{
		tab("s.direct", true, refs("org_id", "s.root1", "id"), refs("a", "s.other", "id")),
		tab("s.direct2", true, refs("org_id", "s.root2", "id"), refs("org_id a", "s.pair", "id a")),
		tab("s.root1", false), tab("s.root2", false), tab("s.other", false), tab("s.pair", false),
		tab("s.child1", false, refs("a", "s.direct", "id")),
		tab("s.child2", false, refs("a", "s.child1", "id")), tab("s.child3", false, refs("a", "s.child2", "id")), tab("s.child4", false, refs("a", "s.child3", "id")),
		tab("s.of_root", false, refs("a", "s.root2", "id")),
		tab("s.self", false, refs("a", "s.self", "id")),
		tab("s.cycle1", false, refs("a", "s.cycle2", "id")), tab("s.cycle2", false, refs("a", "s.cycle1", "id")),
		tab("s.ring1", false, refs("a", "s.ring2", "id")), tab("s.ring2", false, refs("a", "s.ring1", "id"), refs("b", "s.direct", "id")),
		tab("s.outside", false, refs("a", "x.not_scanned", "id")),
	}}, "org_id")
	for list, want := range map[string][]string{
		"direct": {"s.direct", "s.direct2"}, "roots": {"s.root1", "s.root2"},
		"via fk":   {"s.child1", "s.child2", "s.child3", "s.child4", "s.of_root", "s.ring1", "s.ring2"},
		"unscoped": {"s.cycle1", "s.cycle2", "s.other", "s.outside", "s.pair", "s.self"},
	} {
		if got := map[string][]string{"direct": a.Direct, "roots": a.Roots, "via fk": a.ViaFK, "unscoped": a.Unscoped}[list]; !slices.Equal(got, want) {
			t.Errorf("%s: %v", list, got)
		}
	}
	if out := a.Terminal(); !strings.Contains(out, "(2 direct, 7 via FK, 2 roots, 6 unscoped)") || !strings.Contains(out, "\n  roots: s.root1, s.root2\n") {
		t.Error(out)
	}
	// A key that the role cannot follow is not in the tables. Only a count says that
	// it is there, and a path that kai did find is still a path.
	a = Analyze(Schema{Dialect: "postgres", Tables: []table{
		tab("s.direct", true, refs("org_id", "s.root", "id")), tab("s.root", false),
		tab("s.hidden", false), tab("s.hidden_and_seen", false, refs("a", "s.seen", "id")), tab("s.seen", false),
		tab("s.below", false, refs("a", "s.hidden", "id")), tab("s.below2", false, refs("a", "s.below", "id")),
		tab("s.found", false, refs("a", "s.direct", "id")), tab("s.found_below", false, refs("a", "s.hidden", "id"), refs("b", "s.found", "id")),
		tab("s.filtered", false, refs("a", "x.not_scanned", "id")), tab("s.lone", false),
	}, Facts: introspect.Facts{Unfollowed: map[string]int{"s.direct": 1, "s.root": 1, "s.hidden": 2, "s.hidden_and_seen": 1, "s.found": 1}}}, "org_id")
	if !slices.Equal(a.Unknown, []string{"s.below", "s.below2", "s.hidden", "s.hidden_and_seen"}) || !slices.Equal(a.Unscoped, []string{"s.filtered", "s.lone", "s.seen"}) ||
		!slices.Equal(a.ViaFK, []string{"s.found", "s.found_below"}) || !slices.Equal(a.Direct, []string{"s.direct"}) || !slices.Equal(a.Roots, []string{"s.root"}) || a.Unfollowed() != 6 {
		t.Errorf("unknown %v, unscoped %v, via fk %v, %d keys", a.Unknown, a.Unscoped, a.ViaFK, a.Unfollowed())
	}
	if got := findings(a, "unscoped_table"); len(got) != 1 || !slices.Equal(got[0].Objects, a.Unscoped) {
		t.Errorf("%+v", got)
	}
	if out := a.Terminal(); !strings.Contains(out, "(1 direct, 2 via FK, 1 root, 3 unscoped, 4 unknown)") {
		t.Error(out)
	}
	a = Analyze(Schema{Dialect: "postgres", Tables: []table{tab("s.direct", true)}}, "org_id")
	if out := a.Terminal(); !strings.Contains(out, "(1 direct, 0 via FK, no root, 0 unscoped)") || !strings.Contains(out, "none of the kinds that kai looks for") {
		t.Error(out)
	}
}

func TestScanClasses(t *testing.T) {
	for dialect, list := range map[string]string{
		"postgres": `smallint=integer integer=integer bigint=integer numeric=decimal decimal=decimal real=float double precision=float text=text character varying=text character=text
			uuid=uuid boolean=boolean date=date timestamp without time zone=timestamp timestamp with time zone=timestamp time without time zone=time time with time zone=time
			json=json jsonb=json bytea=binary ARRAY= USER-DEFINED= money= inet= xml= interval= tsvector= point=`,
		"mysql": `tinyint=integer tinyint(4)=integer tinyint(1)=boolean tinyint(1) unsigned=boolean tinyint(1) unsigned zerofill=boolean TINYINT(1)=boolean smallint=integer mediumint(8)=integer int=integer
			int(10) unsigned=integer integer=integer bigint(20) unsigned zerofill=integer decimal(10,2)=decimal numeric(4)=decimal float=float double=float double(8,2)=float real=float
			char(36)=text varchar(64)=text tinytext=text text=text mediumtext=text longtext=text enum('a','b')=text set('x','y')=text uuid=uuid boolean=boolean date=date datetime(6)=timestamp
			timestamp=timestamp time(3)=time json=json binary(16)=binary varbinary(16)=binary tinyblob=binary blob=binary mediumblob=binary longblob=binary geometry= point= bit(1)= year(4)= inet6=`,
	} {
		// A type can have spaces, so an entry ends with the class.
		rest := strings.Join(strings.Fields(list), " ")
		n := 0
		for rest != "" {
			name, after, _ := strings.Cut(rest, "=")
			class, next, _ := strings.Cut(after, " ")
			rest = next
			n++
			if got := classOf(dialect, name); got != class {
				t.Errorf("%s %s: %q, want %q", dialect, name, got, class)
			}
		}
		if n < 28 {
			t.Errorf("%s: only %d types", dialect, n)
		}
	}
	a := Analyze(Schema{Dialect: "mysql", Tables: []table{{Name: "s.t", Columns: cols("org_id bigint, place point, kind enum('a'), flags bit(8)")}}}, "org_id")
	if a.NotSent.Columns.NoClass != 2 || !strings.Contains(string(plan(t, a).Body), `{"name":"kind","class":"text"}`) {
		t.Errorf("%+v %s", a.NotSent, plan(t, a).Body)
	}
}

func TestScanTenantType(t *testing.T) {
	for dialect, rows := range map[string]map[string]string{
		"postgres": {"smallint": "int64", "integer": "int64", "bigint": "int64", "text": "text", "character varying": "text", "uuid": "uuid", "character": "", "numeric": "", "USER-DEFINED": "", "boolean": ""},
		"mysql": {"int": "int64", "bigint(20) unsigned": "int64", "tinyint(4)": "int64", "smallint(5) unsigned": "int64", "tinyint(1)": "", "tinyint(1) unsigned": "", "tinyint(1) unsigned zerofill": "",
			"varchar(64)": "text uuid", "char(36)": "uuid", "text": "", "enum('a','b')": "", "decimal(10,0)": "", "binary(16)": ""},
		"mariadb": {"bigint(20)": "int64", "tinyint(1)": "", "varchar(36)": "text uuid", "char(36)": "uuid", "uuid": ""},
	} {
		for columnType, want := range rows {
			set := supportedTypes(dialect, columnType)
			if got := strings.Join(set, " "); got != want {
				t.Errorf("%s %s: %q, want %q", dialect, columnType, got, want)
			}
			for _, valueType := range set {
				request := &tryRequest{SchemaVersion: 1, Dialect: dialect, TenantColumn: "org_id", TenantValueType: valueType, Tables: []tryTable{
					{Name: "s.t", Columns: []tryColumn{{"org_id", classOf(dialect, columnType)}}, PrimaryKey: []string{}, ForeignKeys: []tryForeignKey{}}}}
				if _, err := NewUploadPlan(defaultDestination, request); err != nil {
					t.Errorf("%s %s as %s: %v", dialect, columnType, valueType, err)
				}
			}
		}
	}

	r := rand.New(rand.NewPCG(5, 6))
	for _, tc := range []struct {
		dialect            string
		types              map[string]int
		want               string
		other, unsupported int
		message            string
	}{
		{"postgres", map[string]int{"uuid": 5, "text": 3}, "uuid", 3, 0, "org_id is not of one tenant value type: uuid on 5 tables, text on 3 tables. The scan used uuid, and 3 tables were not sent: "},
		{"postgres", map[string]int{"uuid": 3, "text": 3}, "uuid", 3, 0, "org_id is not of one tenant value type: uuid on 3 tables, text on 3 tables. The scan used uuid, and 3 tables were not sent: "},
		{"postgres", map[string]int{"text": 2, "bigint": 2}, "text", 2, 0, "org_id is not of one tenant value type: text on 2 tables, int64 on 2 tables. The scan used text, and 2 tables were not sent: "},
		{"mysql", map[string]int{"varchar(64)": 6}, "text", 0, 0, ""},
		{"mysql", map[string]int{"char(36)": 4, "varchar(36)": 2}, "uuid", 0, 0, ""},
		{"mysql", map[string]int{"varchar(64)": 4, "bigint": 3, "tinyint(1)": 1}, "text", 3, 1, "org_id is not of one tenant value type: uuid on 4 tables, text on 4 tables, int64 on 3 tables. The scan used text, and 3 tables were not sent: "},
		{"postgres", map[string]int{"numeric": 3}, "", 0, 3, ""},
	} {
		for range 20 {
			var tables []table
			for columnType, n := range tc.types {
				for range n {
					tables = append(tables, table{Name: fmt.Sprintf("s.t%d_%d", r.IntN(1_000_000), len(tables)), Columns: cols("org_id " + columnType)})
				}
			}
			r.Shuffle(len(tables), func(i, j int) { tables[i], tables[j] = tables[j], tables[i] })
			a := Analyze(Schema{Dialect: tc.dialect, Tables: tables}, "")
			adds(t, a)
			if a.ValueType != tc.want || a.NotSent.Tables.TenantTypeOther != tc.other || a.NotSent.Tables.TenantTypeUnsupported != tc.unsupported {
				t.Fatalf("%+v: %q %+v", tc, a.ValueType, a.NotSent)
			}
			mixed, unsupported := findings(a, "tenant_type_mixed"), findings(a, "tenant_type_unsupported")
			if len(unsupported) != tc.unsupported || len(mixed) != min(1, tc.other) || tc.other > 0 && (!strings.HasPrefix(mixed[0].Message, tc.message) || len(mixed[0].Objects) != tc.other) {
				t.Fatalf("%+v: %+v %+v", tc, mixed, unsupported)
			}
			if (a.Request() == nil) != (tc.want == "") || tc.want == "" && a.NothingToSend() != "No column org_id has a type that Kai compares exactly. Nothing was sent." {
				t.Fatalf("%+v: %s", tc, a.NothingToSend())
			}
		}
	}
	a := Analyze(Schema{Dialect: "mysql", Tables: []table{{Name: "s.a", Columns: cols("org_id bigint")}, {Name: "s.b", Columns: cols("org_id bigint")}, {Name: "s.c", Columns: cols("org_id tinyint(1)")}, {Name: "s.d", Columns: cols("org_id char(36)")}}}, "")
	if got := findings(a, "tenant_type_mixed")[0].Message; got != "org_id is not of one tenant value type: uuid on 1 table, int64 on 2 tables. The scan used int64, and 1 table was not sent: s.d" {
		t.Error(got)
	}
	if got := findings(a, "tenant_type_unsupported")[0].Message; got != "s.c.org_id: this column type is not one of the tenant types Kai compares exactly, so the table was not sent" {
		t.Error(got)
	}
}

func findings(a *Analysis, id string) (out []Finding) {
	for _, f := range a.Findings {
		if f.ID == id {
			out = append(out, f)
		}
	}
	return out
}

func TestScanFindings(t *testing.T) {
	type rls = introspect.RowSecurity
	tenant := func(names ...string) (out []table) {
		for _, name := range names {
			out = append(out, table{Name: name, Columns: cols("org_id text")})
		}
		return out
	}
	views := func(list string) (out []introspect.View) {
		for _, entry := range strings.Fields(list) {
			name, kind, _ := strings.Cut(entry, ":")
			out = append(out, introspect.View{Name: "public." + name, Materialized: kind == "m", Invoker: kind == "i"})
		}
		return out
	}
	reads := func(list string) (out []introspect.ViewRead) {
		for _, entry := range strings.Fields(list) {
			view, relation, _ := strings.Cut(entry, ">")
			if relation != "" && !strings.Contains(relation, ".") {
				relation = "public." + relation
			}
			out = append(out, introspect.ViewRead{View: "public." + view, Relation: relation})
		}
		return out
	}
	const (
		owner  = " directly, and security_invoker is off. PostgreSQL applies the permissions and the row-level security policies of the view's owner to that read, not those of the role that queries the view. kai did not read who the owner is or what the owner may read."
		old    = " directly, and this server version has no security_invoker option. PostgreSQL applies the permissions and the row-level security policies of the view's owner to that read, not those of the role that queries the view. kai did not read who the owner is or what the owner may read."
		stored = ". Its rows were stored when it was last refreshed, and the table's row-level security policies are not applied when the materialized view is read. kai did not read who may select from it."
		follow = ": reads a relation that kai could not follow ("
		ends   = "). Nothing is concluded about this view"
	)
	onT := map[string]rls{"public.t": {Enabled: true, Forced: true, Policies: 1}}
	eight := "v1 v2 v3 v4 v5 v6 v7 v8:i"
	eightReads := "v1>v2 v2>v3 v3>v4 v4>v5 v5>v6 v6>v7 v7>v8 v8>t"
	for name, tc := range map[string]struct {
		schema Schema
		want   []string // id, severity and message
	}{
		"nothing": {Schema{Tables: tenant("public.t")}, nil},
		"unscoped": {Schema{Tables: append(tenant("public.t"), table{Name: "public.a", Columns: cols("id text")}, table{Name: "app.b", Columns: cols("id text")})},
			[]string{"unscoped_table HIGH app.b, a: no org_id, and no foreign-key path to a table that has it among the 3 tables scanned"}},
		"unscoped, seven": {Schema{Tables: func() []table {
			out := tenant("public.t")
			for i := range 7 {
				out = append(out, table{Name: fmt.Sprintf("public.x%d", i), Columns: cols("id text")})
			}
			return out
		}()}, []string{"unscoped_table HIGH x0, x1, x2, x3, x4 and 2 more: no org_id, and no foreign-key path to a table that has it among the 8 tables scanned"}},
		"a key that the role cannot follow": {Schema{Tables: append(tenant("public.t"), table{Name: "public.a", Columns: cols("id text")}), Facts: introspect.Facts{Unfollowed: map[string]int{"public.a": 1}}},
			[]string{"fk_path_unknown INFO a: no org_id, and a foreign-key path that kai could not follow (not visible to this role). Nothing is concluded about this table"}},
		"keys that the role cannot follow": {Schema{Tables: append(tenant("public.t"), table{Name: "public.a", Columns: cols("id text")}, table{Name: "public.b", Columns: cols("id text")}, table{Name: "public.c", Columns: cols("id text")}),
			Facts: introspect.Facts{Unfollowed: map[string]int{"public.a": 1, "public.b": 2}}},
			[]string{"unscoped_table HIGH c: no org_id, and no foreign-key path to a table that has it among the 4 tables scanned",
				"fk_path_unknown INFO a, b: no org_id, and a foreign-key path that kai could not follow (not visible to this role). Nothing is concluded about these tables"}},
		"a table whose keys the server does not list": {Schema{Tables: append(tenant("public.t"), table{Name: "public.a", Columns: cols("id text")}, table{Name: "public.b", Columns: cols("id text"), ForeignKeys: []key{refs("id", "public.a", "id")}}, table{Name: "public.c", Columns: cols("id text")}),
			Facts: introspect.Facts{Unlisted: map[string]bool{"public.a": true, "public.t": true}}},
			[]string{"unscoped_table HIGH c: no org_id, and no foreign-key path to a table that has it among the 4 tables scanned",
				"fk_path_unknown INFO a, b: no org_id, and a foreign-key path that kai could not follow (not visible to this role). Nothing is concluded about these tables"}},
		"nullable": {Schema{Tables: []table{{Name: "public.t", Columns: cols("org_id text?, note text?")}, {Name: "public.u", Columns: cols("org_id text, note text?")}}},
			[]string{"nullable_tenant_column MED t.org_id is nullable (a row with NULL matches no tenant filter)"}},
		"row security": {Schema{Tables: tenant("public.a", "public.b", "public.c", "public.d"), Facts: introspect.Facts{RowSecurity: map[string]rls{
			"public.a": {Enabled: true, Policies: 2}, "public.b": {Enabled: true, Forced: true}, "public.c": {Forced: true}, "public.d": {Policies: 1}}}},
			[]string{"rls_not_forced HIGH a: row-level security is enabled without FORCE. The table's owner is not subject to its policies, and neither is a role with BYPASSRLS",
				"rls_no_policy INFO b: row-level security is enabled with no policy, so roles that are subject to it read no rows (default deny)"}},
		"via a key": {Schema{Tables: append(tenant("public.t"), table{Name: "public.c", Columns: cols("t text"), ForeignKeys: []key{refs("t", "public.t", "org_id")}}, table{Name: "public.d", Columns: cols("t text"), ForeignKeys: []key{refs("t", "public.c", "t")}})},
			[]string{"via_fk INFO 2 tables reach org_id only through a foreign key. That is a structural relationship. It does not show how the application authorizes access to them"}},
		"invoker view":               {Schema{Tables: tenant("public.t"), Facts: introspect.Facts{InvokerOption: true, RowSecurity: onT, Views: views("v:i"), Reads: reads("v>t")}}, nil},
		"owner view over an invoker": {Schema{Tables: tenant("public.t"), Facts: introspect.Facts{InvokerOption: true, RowSecurity: onT, Views: views("o v:i"), Reads: reads("o>v v>t")}}, nil},
		"owner view": {Schema{Tables: tenant("public.t"), Facts: introspect.Facts{InvokerOption: true, RowSecurity: onT, Views: views("v x:i y"), Reads: reads("v>t x>v y>x")}},
			[]string{"view_owner_rights MED v: reads t" + owner + " Also reached through: x (security_invoker on), y (security_invoker off)"}},
		"old server":  {Schema{Tables: tenant("public.t"), Facts: introspect.Facts{RowSecurity: onT, Views: views("v"), Reads: reads("v>t")}}, []string{"view_owner_rights MED v: reads t" + old}},
		"no security": {Schema{Tables: tenant("public.t"), Facts: introspect.Facts{InvokerOption: true, RowSecurity: map[string]rls{"public.t": {}}, Views: views("v m:m w"), Reads: reads("v>t m>t w>")}}, nil},
		"stored rows": {Schema{Tables: tenant("public.t"), Facts: introspect.Facts{InvokerOption: true, RowSecurity: onT, Views: views("m:m v:i w"), Reads: reads("m>v v>t w>m")}},
			[]string{"matview_stored_rows MED m: a materialized view over t" + stored + " Also reached through: w (security_invoker off)"}},
		"below stored rows": {Schema{Tables: tenant("public.t"), Facts: introspect.Facts{InvokerOption: true, RowSecurity: onT, Views: views("m:m v w"), Reads: reads("m>v v>t w>m")}},
			[]string{"matview_stored_rows MED m: a materialized view over t" + stored + " Also reached through: w (security_invoker off)", "view_owner_rights MED v: reads t" + owner + " Also reached through: m (materialized view)"}},
		"unfinished paths": {Schema{Tables: tenant("public.t"), Facts: introspect.Facts{InvokerOption: true, RowSecurity: onT, Views: views("v:i w:i"), Reads: reads("v> w>other.t w>")}},
			[]string{"view_path_unknown INFO v" + follow + "not visible to this role" + ends, "view_path_unknown INFO w" + follow + "outside the scanned tables" + ends, "view_path_unknown INFO w" + follow + "not visible to this role" + ends}},
		"eight views deep": {Schema{Tables: tenant("public.t"), Facts: introspect.Facts{InvokerOption: true, RowSecurity: onT, Views: views(eight), Reads: reads(eightReads)}}, nil},
		"nine views deep": {Schema{Tables: tenant("public.t"), Facts: introspect.Facts{InvokerOption: true, RowSecurity: onT, Views: views("v0 " + eight), Reads: reads("v0>v1 " + eightReads)}},
			[]string{"view_path_unknown INFO v0" + follow + "more than eight views deep" + ends}},
		"file": {Schema{File: true, Tables: tenant("public.t"), Facts: introspect.Facts{RowSecurity: onT, Views: views("m:m v w:i")}},
			[]string{"view_unknown_tables INFO v: no security_invoker. kai did not read which tables it selects from. Run with --db-env to check"}},
		"file without security": {Schema{File: true, Tables: tenant("public.t"), Facts: introspect.Facts{RowSecurity: map[string]rls{"public.t": {}}, Views: views("v")}}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			tc.schema.Dialect = "postgres"
			a := Analyze(tc.schema, "org_id")
			var got []string
			for _, f := range a.Findings {
				got = append(got, f.ID+" "+f.Severity+" "+f.Message)
				for _, claim := range []string{"is isolated", "is safe", "no gap"} {
					if strings.Contains(f.Message, claim) {
						t.Errorf("a verdict: %s", f.Message)
					}
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}

	a := Analyze(Schema{Dialect: "postgres", Tables: tenant("public.t"), Facts: introspect.Facts{InvokerOption: true, RowSecurity: onT, Views: views("v x:i"), Reads: reads("v>t x>v")}}, "org_id")
	if f := a.Findings[0]; !slices.Equal(f.Objects, []string{"public.v", "public.t"}) || !reflect.DeepEqual(f.Path, []PathView{{"public.x", "view", true}}) {
		t.Errorf("%+v", f)
	}
	const scope = "Views in schemas that hold no scanned table were not read, even if they select from these tables."
	if notes := a.Notes(); !slices.Equal(notes, []string{scope}) {
		t.Error(notes)
	}
	// A file is narrowed by the same rule.
	a.File = true
	if notes := a.Notes(); !slices.Equal(notes, []string{scope}) {
		t.Error(notes)
	}
	// No note says which key it is.
	for n, want := range map[int]string{1: "1 foreign key has a table or a column that this role cannot see, so kai could not follow it.",
		3: "3 foreign keys have a table or a column that this role cannot see, so kai could not follow them."} {
		for _, dialect := range []string{"postgres", "mysql"} {
			notes := Analyze(Schema{Dialect: dialect, Tables: tenant("s.t"), Facts: introspect.Facts{Unfollowed: map[string]int{"s.t": n}}}, "org_id").Notes()
			if notes[0] != want {
				t.Error(notes)
			}
		}
	}
	// A table whose keys are not listed is not a key that kai counted.
	for want, unlisted := range map[string]map[string]bool{
		"MariaDB lists no foreign keys for 1 table to this role, because its grants there are on columns and not on the table. kai cannot tell if there are any.":  {"s.t": true},
		"MariaDB lists no foreign keys for 2 tables to this role, because its grants there are on columns and not on the table. kai cannot tell if there are any.": {"s.t": true, "s.u": true},
	} {
		a := Analyze(Schema{Dialect: "mariadb", Tables: tenant("s.t", "s.u"), Facts: introspect.Facts{Unlisted: unlisted}}, "org_id")
		if notes := a.Notes(); a.Unfollowed() != 0 || len(notes) != 2 || notes[0] != want {
			t.Errorf("%d keys, %v", a.Unfollowed(), notes)
		}
	}
	for dialect, want := range map[string]string{"mysql": "MySQL and MariaDB have no row-level security, so there is no finding about it.", "mariadb": "MySQL and MariaDB have no row-level security, so there is no finding about it."} {
		if notes := Analyze(Schema{Dialect: dialect, Tables: tenant("s.t")}, "org_id").Notes(); !slices.Equal(notes, []string{want}) {
			t.Error(notes)
		}
	}
}
