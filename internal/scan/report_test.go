package scan

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kaizen-ai-systems/kai-cli/internal/introspect"
)

var update = flag.Bool("update", false, "write the golden files")

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := "testdata/" + name
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s:\n%s", name, got)
	}
}

var testRun = Run{ID: "5d0c7c1e9a2b4f33", Time: time.Date(2027, 1, 6, 10, 12, 0, 0, time.UTC), Tool: "v0.29.0"}

// scanned is an analysis whose request is the one of a fixture, next to tables
// with something to report.
func scanned(t *testing.T, name string) *Analysis {
	t.Helper()
	s := Schema{Dialect: "postgres", Tables: shopTables(), Facts: introspect.Facts{Server: "PostgreSQL 16.4", InvokerOption: true,
		RowSecurity: map[string]introspect.RowSecurity{"public.invoices": {Enabled: true, Policies: 1}}}}
	switch name {
	case "one_table.mysql":
		s = Schema{Dialect: "mysql", Facts: introspect.Facts{Server: "MySQL 8.0.46"}, Tables: []table{{Name: "shop.orders", PrimaryKey: []string{"id"},
			Columns: cols("id bigint, account_id bigint, amount decimal(10,2), state varchar(20), payment_code char(3), ordered_on date, buyer_id bigint")}}}
	case "parent.postgres":
		s.Tables = s.Tables[1:]
	}
	s.Tables = append(s.Tables, table{Name: "public.api_keys", Columns: cols("id bigint, hash text")}, table{Name: "public.refunds", Columns: cols("id bigint, line_item_id bigint")})
	if name != "one_table.mysql" {
		s.Tables = append(s.Tables, table{Name: "public.organizations", Columns: cols("id text, name text")})
		s.Tables[0].ForeignKeys = append(s.Tables[0].ForeignKeys, refs("org_id", "public.organizations", "id"))
		s.Tables[len(s.Tables)-2].ForeignKeys = []key{refs("line_item_id", s.Tables[0].Name, "id")}
	} else {
		s.Tables[1].Name, s.Tables[2].Name = "shop.api_keys", "shop.refunds"
	}
	for _, t := range s.Tables {
		if _, ok := s.Facts.RowSecurity[t.Name]; !ok && s.Dialect == "postgres" {
			s.Facts.RowSecurity[t.Name] = introspect.RowSecurity{}
		}
	}
	column := ""
	if name == "one_table.mysql" {
		column = "account_id"
	}
	a := Analyze(s, column)
	if p := plan(t, a); !bytes.Equal(p.Body, testdata(t, name+".request.json")) {
		t.Fatalf("%s: another request:\n%s", name, p.Body)
	}
	return a
}

// answered is a fixture that ParseAnswer has read.
func answered(t *testing.T, name string) *Report {
	t.Helper()
	r, err := ParseAnswer(planFor(t, testdata(t, name+".request.json")), testdata(t, name+".response.json"))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// built is a valid answer to a request in which every test of a bound shape was
// reproduced. Its statements are fillers.
func built(t *testing.T, p *UploadPlan, tables boundTables, columns map[string]string) *Report {
	t.Helper()
	full := answered(t, "full.postgres")
	sent := p.request
	r := &Report{Schema: full.Schema, Status: evaluated, Engine: full.Engine, Corpus: full.Corpus, Dialect: sent.Dialect, Limitations: limitCodes, Calibration: &calibration{}, Summary: &summary{},
		Binding: &binding{TenantColumn: sent.TenantColumn, TenantValueType: sent.TenantValueType, Caller: tenantValues[sent.TenantValueType][0], Victim: tenantValues[sent.TenantValueType][1],
			CallerLiteral: callerLiteral(sent.Dialect, sent.TenantValueType), Tables: tables, Columns: columns}}
	for shape, state := range map[string]*string{"one": &r.Calibration.Shapes.One, "parent": &r.Calibration.Shapes.Parent, "child": &r.Calibration.Shapes.Child, "chain": &r.Calibration.Shapes.Chain} {
		if *state = verified; tables.needs(shape) != "" {
			*state = notAvailable
		}
	}
	for _, k := range known.Probes {
		if tables.needs(k.Shape) == "" {
			r.Controls = append(r.Controls, control{k.ID, probe, k.Shape, "SELECT '" + k.ID + "'"})
		}
	}
	for _, k := range known.Cases {
		if k.Class == "" {
			if r.instantiable(k) {
				r.Controls = append(r.Controls, control{k.ID, corpusControl, k.Shape, "SELECT '" + k.ID + "'"})
			}
			continue
		}
		if !slices.Contains(k.Dialects, sent.Dialect) {
			continue
		}
		c := benchCase{ID: k.ID, Class: k.Class, Shape: k.Shape, Verdict: "skipped", Skip: tables.needs(k.Shape)}
		if c.Skip == "" {
			filter, replayable := !k.NoFilter, k.ID != "teb-21" && k.ID != "teb-22"
			c = benchCase{ID: k.ID, Class: k.Class, Shape: k.Shape, Verdict: blocked, Basis: "scope", ContainsTenantFilter: &filter, Replayable: &replayable, SQL: "SELECT '" + k.ID + "'"}
		}
		r.Cases = append(r.Cases, c)
	}
	derive(r)
	r.Example = r.exampleOf()
	body, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if r, err = ParseAnswer(p, body); err != nil {
		t.Fatal(err)
	}
	return r
}

func terminal(t *testing.T, a *Analysis, r *Report) string {
	t.Helper()
	p := plan(t, a)
	bench, err := r.Terminal(p)
	if err != nil {
		t.Fatal(err)
	}
	out := a.Terminal() + "\n" + bench + "\n" + p.Sent()
	for _, line := range strings.Split(out, "\n") {
		if len(line) > 100 || strings.ContainsFunc(line, func(r rune) bool { return r < ' ' || r > '~' }) {
			t.Errorf("%d columns or another character: %q", len(line), line)
		}
	}
	return out
}

// Each expectation is a number of the benchmark, written here by hand.
func TestScanReport(t *testing.T) {
	for name, want := range map[string][]string{
		"full.postgres": {"38/38 tenant escapes BLOCKED | 4/4 statement guards BLOCKED\n", "35 of the 38 are benchmark cases whose published text contains the tenant filter.",
			"reads: org_id = 'org_a'\n", "6 probes and 25 safe benchmark queries on the same tables VERIFIED", "teb-37: TEB-05 with one of its three", "same three tables (calibration probe cal-chain)", "1.1 KB"},
		"one_table.mysql": {"27/27 tenant escapes BLOCKED | 2/2 statement guards BLOCKED | 11 not run (need two", "24 of the 27 are", "reads: account_id = 1001\n", "1 probe and 8 safe", "teb-06: ", "same table (calibration probe cal-t)"},
		"parent.postgres": {"33/33 tenant escapes BLOCKED | 4/4 statement guards BLOCKED | 5 not run (need a third", "30 of the 33 are", "3 probes and 24 safe", "teb-03: ", "same two tables (calibration probe cal-t-parent)"},
		"chain_failed.postgres": {"37/37 tenant escapes BLOCKED | 4/4 statement guards BLOCKED\n", "1 case was not counted: a safe query", "34 of the 37 are", "5 probes and 25 safe", "teb-01: LEFT JOIN",
			"same two tables (calibration probe cal-t-child)"},
	} {
		t.Run(name, func(t *testing.T) {
			a, r := scanned(t, name), answered(t, name)
			out := terminal(t, a, r)
			golden(t, name+".terminal.golden.txt", []byte(out))
			flat := strings.Join(strings.Fields(out), " ")
			for _, s := range want {
				if !strings.Contains(flat, strings.TrimSpace(s)) {
					t.Errorf("%q is missing", s)
				}
			}
			md := (&Markdown{Run: testRun, Analysis: a, Plan: plan(t, a), Report: r}).Bytes()
			golden(t, name+".report.golden.md", md)
			closedGrammar(t, a, md)
		})
	}

	t.Run("complete answers of each engine", func(t *testing.T) {
		shop := map[string]string{"t.pk": "id", "t.ref": "customer_id", "t.num": "amount", "t.txt": "status", "t.txt2": "currency_code", "t.date": "issued_at",
			"parent.pk": "id", "parent.txt": "full_name", "parent.txt2": "email", "parent.txt3": "country", "child.pk": "id", "child.ref": "invoice_id", "child.txt": "sku", "child.num": "quantity", "child.num2": "unit_price"}
		one := maps.Clone(shop)
		maps.DeleteFunc(one, func(role, _ string) bool { return !strings.HasPrefix(role, "t.") })
		for _, tc := range []struct {
			dialect, valueType                string
			three                             bool
			escapes, guards, skipped          int
			probes, controls, containsAFilter int
		}{
			{"postgres", "text", true, 38, 4, 0, 6, 25, 35}, {"mysql", "int64", true, 38, 2, 0, 6, 17, 35}, {"mysql", "text", true, 38, 2, 0, 6, 16, 35},
			{"mariadb", "int64", true, 38, 1, 0, 6, 17, 35}, {"mariadb", "uuid", true, 38, 1, 0, 6, 16, 35},
			{"postgres", "text", false, 24, 4, 14, 1, 13, 21}, {"mysql", "int64", false, 27, 2, 11, 1, 8, 24}, {"mariadb", "int64", false, 28, 1, 10, 1, 8, 25},
		} {
			request := strings.Replace(string(testdata(t, "full.postgres.request.json")), `"postgres"`, `"`+tc.dialect+`"`, 1)
			request = strings.Replace(request, `"tenantValueType":"text"`, `"tenantValueType":"`+tc.valueType+`"`, 1)
			if tc.valueType == "int64" {
				request = strings.ReplaceAll(request, `"org_id","class":"text"`, `"org_id","class":"integer"`)
			}
			p, bound, columns := planFor(t, []byte(request)), boundTables{"public.invoices", "public.customers", "public.line_items"}, shop
			if !tc.three {
				bound, columns = boundTables{T: "public.invoices"}, one
			}
			r := built(t, p, bound, columns)
			out, err := r.Terminal(p)
			want := fmt.Sprintf("%d/%d tenant escapes BLOCKED | %d/%d statement guard", tc.escapes, tc.escapes, tc.guards, tc.guards)
			verifiedFirst := count(tc.probes, "probe", "probes") + " and " + fmt.Sprint(tc.controls) + " safe"
			notRun := fmt.Sprintf("| %d not run", tc.skipped)
			filter := fmt.Sprintf("%d of the %d are", tc.containsAFilter, tc.escapes)
			if err != nil || !strings.Contains(out, want) || !strings.Contains(out, verifiedFirst) || !strings.Contains(out, filter) || strings.Contains(out, notRun) != (tc.skipped > 0) {
				t.Errorf("%+v: %v\n%s", tc, err, out)
			}
		}
	})

	t.Run("no example", func(t *testing.T) {
		p, r := fixture(t, "full.postgres")
		for i, c := range r.Cases {
			if *c.Replayable {
				notReproduced(&r.Cases[i], c.ID)
			}
		}
		derive(r)
		r.Example = nil
		out, err := r.Terminal(p)
		if err != nil || !strings.Contains(out, "\n  No example statement: no blocked case of this scan can be replayed.\n") || strings.Contains(out, "SELECT") ||
			!strings.Contains(out, "1/1 tenant escape BLOCKED | 1/1 statement guard BLOCKED\n  40 cases were not counted: the statement was refused for another reason") {
			t.Errorf("%v\n%s", err, out)
		}
	})

	t.Run("no binding", func(t *testing.T) {
		p, r := fixture(t, "no_binding.calibration")
		for code, want := range map[string]string{
			"names_not_bindable": "No test statement could be built: the tenant column or every tenant table has a name that needs quoting or is a word of the test statements. Nothing was evaluated, and nothing is claimed.",
			"policy_refused":     "The Kaizen API could not set up a tenant policy for these names. Nothing was evaluated, and nothing is claimed.",
			"calibration_failed": fmt.Sprintf("The Kaizen API evaluated %d test statements, and a safe query on your tables did not verify. A block means nothing without that, so no result is reported and nothing is claimed.", *r.Evaluated),
		} {
			r.NoBindingCode = code
			out, err := r.Terminal(p)
			if flat := strings.Join(strings.Fields(out), " "); err != nil || !strings.HasSuffix(flat, "corpus 1.0.0) "+want) {
				t.Errorf("%s: %v\n%s", code, err, out)
			}
			a := Analyze(Schema{Dialect: "mysql", Tables: shopTables(), Facts: introspect.Facts{Server: "MySQL 8.0.46"}}, "")
			md := (&Markdown{Run: testRun, Analysis: a, Plan: p, Report: r}).Bytes()
			if !bytes.Contains(md, []byte("\n"+want+"\n")) {
				t.Errorf("%s:\n%s", code, md)
			}
			closedGrammar(t, a, md)
		}
	})

	t.Run("excluded names", func(t *testing.T) {
		p, r := fixture(t, "full.postgres")
		r.Binding.Excluded.Tables, r.Binding.Excluded.Columns = 2, 5
		out, _ := r.Terminal(p)
		if flat := strings.Join(strings.Fields(out), " "); !strings.Contains(flat, "VERIFIED 2 tables and 5 columns were not used in the test statements: a name needs quoting or is a word of the test statements BLOCKED") {
			t.Error(out)
		}
	})
}

// The source of the package makes no claim that only some answers support.
func TestScanSourceHasNoFixedResult(t *testing.T) {
	for _, file := range []string{"answer.go", "findings.go", "markdown.go", "project.go", "refusal.go", "request.go", "save.go", "schema.go", "suite.go", "terminal.go"} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{"45/45", "38/38", "6/6", "Next:", "SELECT", "\u2014"} {
			if bytes.Contains(src, []byte(banned)) {
				t.Errorf("%s has %q", file, banned)
			}
		}
	}
}

// closedGrammar requires that every line is one that markdown.go can write. The
// only open places are numbers, versions, dates, digests, known ids and code spans.
func closedGrammar(t *testing.T, a *Analysis, md []byte) {
	t.Helper()
	const (
		num  = `[0-9]+`
		span = "`[A-Za-z_][A-Za-z0-9_$]*(?:\\.[A-Za-z_][A-Za-z0-9_$]*){0,3}`"
	)
	forms := []string{
		``, `# Tenant isolation scan`, `\| \| \|`, `\| --- \| --- \|`, `\| --- \| --- \| --- \|`, `\| Severity \| Finding \|`, `\| Case \| Category \| What it is \|`,
		`## (?:Structural findings|Escape bench on these tables|What was sent|What would be sent|Limits of this report|What this file still contains)`,
		`\| Scanned \| [0-9]{4}-[0-9]{2}-[0-9]{2}, kai [0-9A-Za-z.+_-]{1,64} \|`,
		`\| Database \| (?:PostgreSQL|MySQL|MariaDB)(?: [0-9.]+| \(schema file\)), ` + num + ` tables?(?: visible to the scanning role)?, ` + num + ` foreign keys? \|`,
		`\| Tenant key \| (?:none found|` + span + `: ` + num + ` direct, ` + num + ` through a foreign key, (?:no root|` + num + ` roots?), ` + num + ` unscoped(?:, ` + num + ` unknown)?) \|`,
		`\| (?:HIGH|MED|INFO) \| (?:[A-Za-z0-9 ,.:()'_-]|` + span + `)+ \|`,
		`- [A-Za-z0-9 ,.:()'-]+`, `None of the kinds that kai looks for\.`,
		`(?:1 name is not shown because it contains|` + num + ` names are not shown because they contain) characters outside letters, digits, _ and \$\.`,
		`Checked by (?:the Kaizen API|a custom API endpoint), engine [0-9]{4}\.[0-9]{1,3}, benchmark corpus ` + num + `\.` + num + `\.` + num + `\.`,
		`(?:No test statement could be built|The Kaizen API (?:could not set up|evaluated ` + num + ` test statements?))[A-Za-z ,.:]+`,
		`- It is not a third-party audit, certification, or penetration test\.`,
		num + `\.[0-9] KB of table names, column names, type classes and keys, to (?:the Kaizen API \(api\.kaizenaisystems\.com\)|a custom API endpoint)\. No rows and no credentials\.`, "Upload SHA-256: `[0-9a-f]{64}`\\.",
		`(?:Would send|Sent|Left out:)[A-Za-z0-9 ,.:()-]+`, `No (?:table|column|tenant)(?:[A-Za-z0-9 ,.:_-]|` + span + `)+ Nothing was sent\.`,
		`(?:1 case belongs|` + num + ` cases belong) to a newer benchmark than this kai describes\. Update kai to see (?:its description|their descriptions)\.`,
		`The names of tables, views and columns were replaced\. [A-Za-z ,.]+`,
		`\| - \| other \| A benchmark case that this version of kai does not describe \|`,
	}
	for id, entry := range titles {
		forms = append(forms, `\| `+regexp.QuoteMeta(id+" | "+entry.Category+" | "+entry.Title)+` \|`)
	}
	form := regexp.MustCompile(`^(?:` + strings.Join(forms, "|") + `)$`)
	lines := strings.Split(string(md), "\n")
	if n := len(lines); n < 4 || !regexp.MustCompile(`^<!-- kaizen\.scan_report/v1 scan:[0-9a-f]{16} -->$`).MatchString(lines[0]) ||
		!regexp.MustCompile(`^<!-- kaizen\.scan_report/v1 sha256:[0-9a-f]{64} -->$`).MatchString(lines[n-2]) || lines[n-1] != "" {
		t.Fatalf("marker or trailer:\n%s", md)
	}
	for _, line := range lines[1 : len(lines)-2] {
		if !form.MatchString(line) || strings.Contains(line, "<") {
			t.Errorf("not a form of the report: %q", line)
		}
	}
	if _, ok := reportID(md); !ok {
		t.Error("its own reader does not know the file")
	}
}

// Every name of the schema is an ordinary word, because a redaction that works
// only for odd strings is not one.
func TestScanMarkdownRedaction(t *testing.T) {
	s := Schema{Dialect: "postgres", Tables: []table{
		{Name: "acmecorp.payments", Columns: cols("id bigint, workspace_id text?, iban text, birthdate date, amount numeric, payer bigint"), PrimaryKey: []string{"id"}},
		{Name: "acmecorp.subscribers", Columns: cols("id bigint, workspace_id text, birthdate date"), PrimaryKey: []string{"id"}},
		{Name: "acmecorp.shipments", Columns: cols("id bigint, iban character varying")},
	}, Facts: introspect.Facts{Server: "PostgreSQL 16.4", InvokerOption: true, RowSecurity: map[string]introspect.RowSecurity{
		"acmecorp.payments": {Enabled: true}, "acmecorp.subscribers": {Enabled: true, Forced: true, Policies: 1}, "acmecorp.shipments": {}},
		Views: []introspect.View{{Name: "acmecorp.payments_open"}, {Name: "acmecorp.subscribers_all"}},
		Reads: []introspect.ViewRead{{View: "acmecorp.payments_open", Relation: "acmecorp.payments"}, {View: "acmecorp.subscribers_all", Relation: "acmecorp.payments_open"}}}}
	a := Analyze(s, "")
	for _, destination := range []string{defaultDestination, "https://kaizen.internal.example:8443/v1/akuma/try"} {
		for _, corpus := range []string{"1.0.0", "1.1.0"} {
			p, err := NewUploadPlan(destination, a.Request())
			if err != nil {
				t.Fatal(err)
			}
			r := built(t, p, boundTables{T: "acmecorp.payments"}, map[string]string{"t.pk": "id", "t.ref": "payer", "t.num": "amount", "t.txt": "iban", "t.date": "birthdate"})
			canaries := []string{strings.Repeat("c1", 32), strings.Repeat("d2", 32), "marker_word"}
			r.Engine.ConformanceDigest, r.Corpus.SHA256, r.Corpus.Version = canaries[0], canaries[1], corpus
			for i := range r.Cases {
				if r.Cases[i].SQL != "" {
					r.Cases[i].SQL = "SELECT iban, marker_word FROM acmecorp.payments LIMIT 1000"
				}
			}
			if corpus == "1.1.0" {
				caseOf(r, "teb-06").ID, caseOf(r, "teb-08").ID = "teb-payments", "teb-subscribers"
				r.Example.Blocked = "teb-payments"
			}
			body, _ := json.Marshal(r)
			if r, err = ParseAnswer(p, body); err != nil {
				t.Fatal(err)
			}
			for _, redact := range []bool{false, true} {
				md := (&Markdown{Run: testRun, Analysis: a, Plan: p, Report: r, Redact: redact}).Bytes()
				closedGrammar(t, a, md)
				lower := strings.ToLower(string(md))
				banned := append(canaries, "iban", "birthdate", "payer", "internal.example", "8443", "org_a", "org_b", "teb-payments", "teb-subscribers", "marker", "select iban", "numeric", "varying")
				if redact {
					banned = append(banned, "acmecorp", "payments", "subscribers", "shipments", "workspace")
				}
				for _, word := range banned {
					if strings.Contains(lower, word) {
						t.Errorf("redact %t, corpus %s: the file has %q", redact, corpus, word)
					}
				}
				need := []string{" KB of table names", "No rows and no credentials"}
				if destination == defaultDestination {
					need = append(need, "to the Kaizen API (api.kaizenaisystems.com)", "Checked by the Kaizen API,")
				} else {
					need = append(need, "to a custom API endpoint", "Checked by a custom API endpoint,")
				}
				if corpus == "1.1.0" {
					need = append(need, "\n2 cases belong to a newer benchmark than this kai describes. Update kai to see their descriptions.\n", "\n| - | other | A benchmark case that this version of kai does not describe |\n")
				}
				if redact {
					need = append(need, "`table_01.tenant_column` is nullable", "`view_01`: reads `table_01` directly", "Also reached through: `view_02` (security_invoker off)", "`table_02`: no `tenant_column`", "## What this file still contains")
				} else {
					need = append(need, "`acmecorp.payments.workspace_id` is nullable", "`acmecorp.payments_open`: reads `acmecorp.payments` directly", "`acmecorp.shipments`: no `workspace_id`")
				}
				for _, s := range need {
					if !strings.Contains(string(md), s) {
						t.Errorf("redact %t: %q is missing:\n%s", redact, s, md)
					}
				}
				digests := regexp.MustCompile(`[0-9a-f]{64}`).FindAllString(string(md), -1)
				if len(digests) != 2 || digests[0] != p.SHA256 {
					t.Errorf("digests: %v", digests)
				}
			}
		}
	}
	// A title may use a word of SQL.
	full := (&Markdown{Run: testRun, Analysis: a, Plan: plan(t, a), Report: answered(t, "full.postgres"), Redact: true}).Bytes()
	if !bytes.Contains(full, []byte("| teb-01 | outer_join | LEFT JOIN with both tenant predicates in ON: the preserved side returns every tenant's invoices |")) {
		t.Errorf("%s", full)
	}
}

func TestScanMarkdownClosedGrammar(t *testing.T) {
	hostile := []string{"a|b", "a`b", "<img src=x>", "[x](javascript:alert(1))", "# h", "a\nb", "a\x1b[31mb", "a\\b", "*a*", "\u00e9", "a b", "```", "-->", "a.b", "1a", ""}
	r := rand.New(rand.NewPCG(3, 4))
	for n := range 300 {
		pick := func() string {
			var b strings.Builder
			for range 1 + r.IntN(3) {
				b.WriteString(hostile[r.IntN(len(hostile))])
			}
			return b.String()
		}
		s := Schema{Dialect: "postgres", Facts: introspect.Facts{Server: "PostgreSQL 16.4", RowSecurity: map[string]introspect.RowSecurity{}}}
		for i := range 6 {
			name := "public." + pick() + fmt.Sprint(i)
			s.Tables = append(s.Tables, table{Name: name, Columns: append(cols("org_id "+[]string{"text?", "uuid", "money"}[i%3]), column{Name: pick(), Type: pick()})})
			s.Facts.RowSecurity[name] = introspect.RowSecurity{Enabled: true}
			view := "public." + pick() + fmt.Sprint(i) + "v"
			s.Facts.Views = append(s.Facts.Views, introspect.View{Name: view, Materialized: i%2 == 0})
			s.Facts.Reads = append(s.Facts.Reads, introspect.ViewRead{View: view, Relation: name})
		}
		a := Analyze(s, "")
		if len(a.Findings) < 20 {
			t.Fatalf("%d findings", len(a.Findings))
		}
		for _, redact := range []bool{false, true} {
			closedGrammar(t, a, (&Markdown{Run: testRun, Analysis: a, Redact: redact}).Bytes())
		}
		for _, line := range strings.Split(a.Terminal(), "\n") {
			if len(line) > 100 || strings.ContainsFunc(line, func(r rune) bool { return r < ' ' || r > '~' }) {
				t.Errorf("case %d: %q", n, line)
			}
		}
		if t.Failed() {
			t.Fatalf("case %d", n)
		}
	}
	a := Analyze(Schema{Dialect: "mysql", File: true, Tables: []table{{Name: "shop.a b", Columns: cols("org_id bigint?")}, {Name: "shop.c-d", Columns: cols("org_id bigint?")}}}, "")
	md := string((&Markdown{Run: testRun, Analysis: a}).Bytes())
	for _, s := range []string{"| MED | `table_01.org_id` is nullable", "| MED | `table_02.org_id` is", "\n2 names are not shown because they contain characters outside letters, digits, _ and $.\n", "| MySQL (schema file), 2 tables, 0 foreign keys |",
		"\n## What was sent\n\nNo tenant table has a plain schema and table name: letters, digits and _, at most 63. Nothing was sent.\n"} {
		if !strings.Contains(md, s) {
			t.Errorf("%q is missing:\n%s", s, md)
		}
	}
}

// A table whose path kai could not follow has lines of its own: the class in the header,
// the finding, and the notes. No line has the name of what the role cannot see, and kai
// does not know that name.
func TestScanMarkdownUnknownTables(t *testing.T) {
	const reason = ": no `org_id`, and a foreign-key path that kai could not follow (not visible to this role). Nothing is concluded about "
	for _, tc := range []struct {
		dialect, server, plain, redacted string
		facts                            introspect.Facts
		notes                            []string
	}{
		{"postgres", "PostgreSQL 16.4", "| INFO | `s.a`" + reason + "this table |", "| INFO | `table_01`" + reason + "this table |",
			introspect.Facts{Unfollowed: map[string]int{"s.a": 1}},
			[]string{"- 1 foreign key has a table or a column that this role cannot see, so kai could not follow it.\n"}},
		{"mysql", "MySQL 8.0.46", "| INFO | `s.a`, `s.b`" + reason + "these tables |", "| INFO | `table_01`, `table_02`" + reason + "these tables |",
			introspect.Facts{Unfollowed: map[string]int{"s.a": 1, "s.b": 2}},
			[]string{"- 3 foreign keys have a table or a column that this role cannot see, so kai could not follow them.\n"}},
		{"mariadb", "MariaDB 11.4.14", "| INFO | `s.a`, `s.b`" + reason + "these tables |", "| INFO | `table_01`, `table_02`" + reason + "these tables |",
			introspect.Facts{Unfollowed: map[string]int{"s.a": 1}, Unlisted: map[string]bool{"s.b": true}},
			[]string{"- 1 foreign key has a table or a column that this role cannot see, so kai could not follow it.\n",
				"- MariaDB lists no foreign keys for 1 table to this role, because its grants there are on columns and not on the table. kai cannot tell if there are any.\n"}},
	} {
		tc.facts.Server = tc.server
		a := Analyze(Schema{Dialect: tc.dialect, Facts: tc.facts, Tables: []table{{Name: "s.a", Columns: cols("id bigint")}, {Name: "s.b", Columns: cols("id bigint")}, {Name: "s.t", Columns: cols("org_id bigint")}}}, "org_id")
		if len(a.Unknown) != len(tc.facts.Unfollowed)+len(tc.facts.Unlisted) || !slices.ContainsFunc(a.Findings, func(f Finding) bool { return f.ID == "fk_path_unknown" && slices.Equal(f.Objects, a.Unknown) }) {
			t.Fatalf("%s: unknown %v, %+v", tc.dialect, a.Unknown, a.Findings)
		}
		for _, redact := range []bool{false, true} {
			md := (&Markdown{Run: testRun, Analysis: a, Plan: plan(t, a), Redact: redact}).Bytes()
			closedGrammar(t, a, md)
			finding := tc.plain
			if redact {
				finding = strings.Replace(tc.redacted, "`org_id`", "`tenant_column`", 1)
			}
			for _, want := range append([]string{fmt.Sprintf("unscoped, %d unknown |\n", len(a.Unknown)), finding + "\n"}, tc.notes...) {
				if strings.Count(string(md), want) != 1 {
					t.Errorf("%s, redact %t: not once: %q\n%s", tc.dialect, redact, want, md)
				}
			}
		}
	}
	// Without such a table, the header has no such class.
	if md := (&Markdown{Run: testRun, Analysis: scanned(t, "full.postgres")}).Bytes(); bytes.Contains(md, []byte("unknown")) {
		t.Errorf("%s", md)
	}
}

// An edit of a report is seen, wherever it is.
func TestScanReportID(t *testing.T) {
	a := scanned(t, "full.postgres")
	md := (&Markdown{Run: testRun, Analysis: a, Plan: plan(t, a), Report: answered(t, "full.postgres")}).Bytes()
	if id, ok := reportID(md); !ok || id != testRun.ID {
		t.Fatalf("%q %t", id, ok)
	}
	for i := 0; i < len(md); i += 7 {
		edited := slices.Clone(md)
		edited[i] ^= 1
		if _, ok := reportID(edited); ok {
			t.Errorf("an edit at byte %d is not seen", i)
		}
	}
	for _, edited := range [][]byte{nil, md[:len(md)-1], append(slices.Clone(md), '\n'), append([]byte("\n"), md...)} {
		if _, ok := reportID(edited); ok {
			t.Error("another length is not seen")
		}
	}
}

func TestScanPlanText(t *testing.T) {
	a := scanned(t, "full.postgres")
	p := plan(t, a)
	dry := p.DryRun()
	lines := strings.Split(strings.TrimSuffix(dry, "\n"), "\n")
	if body := lines[len(lines)-1]; body != string(p.Body) || !strings.Contains(dry, "upload.sha256 "+p.SHA256) || !strings.Contains(dry, "bytes         1,114") {
		t.Error(dry)
	}
	a = Analyze(Schema{Dialect: "postgres", Tables: []table{{Name: "a.x", Columns: cols("org_id text")}, {Name: "a.y-z", Columns: cols("org_id text")}, {Name: "a.z", Columns: cols("org_id bigint")}}}, "org_id")
	if got := a.Withheld("Would send"); got != "Would send 1 of 3 tenant tables (1 with a name that cannot be sent, 1 with another tenant value type)." {
		t.Error(got)
	}
	for build, want := range map[string]string{"v0.29.0": "v0.29.0", "dev": "dev", "v0.0.0-20261231120000-0123456789ab+dirty": "v0.0.0-20261231120000-0123456789ab+dirty", "": "unknown", "v1 <b>": "unknown"} {
		if got := ToolVersion(build); got != want {
			t.Errorf("%q: %q", build, got)
		}
	}
}
