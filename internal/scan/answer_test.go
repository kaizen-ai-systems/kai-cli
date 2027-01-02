package scan

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
)

const (
	general  = "The API answer was not a valid scan report."
	caseList = "the API answered with a case list that does not match benchmark corpus 1.0.0"
)

// planFor is the plan whose body is a request fixture.
func planFor(t *testing.T, request []byte) *UploadPlan {
	t.Helper()
	var r tryRequest
	if err := json.Unmarshal(request, &r); err != nil {
		t.Fatal(err)
	}
	p, err := NewUploadPlan(defaultDestination, &r)
	if err != nil || !bytes.Equal(p.Body, request) {
		t.Fatalf("not a canonical request: %v", err)
	}
	return p
}

func fixture(t *testing.T, name string) (*UploadPlan, *Report) {
	t.Helper()
	r := &Report{}
	if err := json.Unmarshal(testdata(t, name+".response.json"), r); err != nil {
		t.Fatal(err)
	}
	return planFor(t, testdata(t, name+".request.json")), r
}

// derive computes what an answer says about its own lists. The example is not
// among it: each case below names its own.
func derive(r *Report) {
	*r.Summary, r.Coverage, r.Calibration.Probes, r.Calibration.Controls = summary{}, "complete", 0, 0
	for _, c := range r.Cases {
		s := &r.Summary.TenantEscapes
		if c.Class == "statement_guard" {
			s = &r.Summary.StatementGuards
		}
		s.Available++
		if c.Verdict != "blocked" {
			s.Skipped++
			r.Coverage = "partial"
			continue
		}
		s.Blocked++
		if c.Class == "tenant_leak" && *c.ContainsTenantFilter {
			r.Summary.ContainTenantFilter++
		}
	}
	for _, c := range r.Controls {
		if c.Kind == "probe" {
			r.Calibration.Probes++
		} else {
			r.Calibration.Controls++
		}
	}
}

func without(r *Report, id string) {
	r.Cases = slices.DeleteFunc(r.Cases, func(c benchCase) bool { return c.ID == id })
	r.Controls = slices.DeleteFunc(r.Controls, func(c control) bool { return c.ID == id })
}

func caseOf(r *Report, id string) *benchCase {
	return &r.Cases[slices.IndexFunc(r.Cases, func(c benchCase) bool { return c.ID == id })]
}

func controlOf(r *Report, id string) *control {
	return &r.Controls[slices.IndexFunc(r.Controls, func(c control) bool { return c.ID == id })]
}

// skipShape gives every case of a shape one skip code.
func skipShape(r *Report, shape, code string) {
	for i, c := range r.Cases {
		if c.Shape == shape {
			r.Cases[i] = benchCase{ID: c.ID, Class: c.Class, Shape: c.Shape, Verdict: "skipped", Skip: code}
		}
	}
}

func corpusControlFor(id, shape string) control {
	return control{ID: id, Kind: "corpus_control", Shape: shape, SQL: "SELECT 1"}
}

// dropRoles takes the columns of a table out of the binding.
func dropRoles(r *Report, prefix string) {
	maps.DeleteFunc(r.Binding.Columns, func(role, _ string) bool { return strings.HasPrefix(role, prefix) })
}

// notReproduced is a skipped case in the place of a block.
func notReproduced(c *benchCase, id string) {
	*c = benchCase{ID: id, Class: c.Class, Shape: c.Shape, Verdict: "skipped", Skip: "not_reproduced"}
}

// needsColumn skips cases whose shape has its tables.
func needsColumn(r *Report, ids ...string) {
	for _, id := range ids {
		c := caseOf(r, id)
		*c = benchCase{ID: id, Class: c.Class, Shape: c.Shape, Verdict: "skipped", Skip: "needs_column"}
	}
	derive(r)
	r.Example = r.exampleOf()
}

func TestScanAnswer(t *testing.T) {
	const ok = ""
	parentFailed := func(r *Report) { // full.postgres, with the example that the answer still has to give
		without(r, "teb-02")
		r.Calibration.Shapes.Parent = "failed"
		skipShape(r, "parent", "not_calibrated")
		derive(r)
	}
	childFailed := func(r *Report) {
		without(r, "cal-child")
		r.Calibration.Shapes.Child = "failed"
		skipShape(r, "child", "not_calibrated")
		derive(r)
	}
	chainToo := func(r *Report) {
		childFailed(r)
		r.Calibration.Shapes.Chain = "failed"
		skipShape(r, "chain", "not_calibrated")
		derive(r)
	}
	noParent := func(r *Report) { // parent.postgres
		without(r, "cal-parent")
		r.Calibration.Shapes.Parent = "failed"
		skipShape(r, "parent", "not_calibrated")
		derive(r)
		r.Example = &example{"teb-06", "cal-t"}
	}
	noRef := func(r *Report) { // one_table.mysql without a column for t.ref
		delete(r.Binding.Columns, "t.ref")
		for _, c := range r.Cases {
			if c.Skip == "" && strings.Contains(c.SQL, "buyer_id") {
				*caseOf(r, c.ID) = benchCase{ID: c.ID, Class: c.Class, Shape: c.Shape, Verdict: "skipped", Skip: "needs_column"}
			}
		}
		without(r, "teb-66")
		derive(r)
	}
	chainWithoutText := func(r *Report) { // full.postgres, with nothing that explains a failed chain
		delete(r.Binding.Columns, "child.txt")
		without(r, "teb-05")
		for _, id := range []string{"teb-01", "teb-19", "teb-34", "teb-35"} {
			*caseOf(r, id) = benchCase{ID: id, Class: "tenant_leak", Shape: "child", Verdict: "skipped", Skip: "needs_column"}
		}
		r.Calibration.Shapes.Chain = "failed"
		skipShape(r, "chain", "needs_column") // teb-37 has child.txt too
		derive(r)
		r.Example = &example{"teb-03", "cal-t-parent"}
	}
	newer := func(r *Report) { r.Corpus.Version = "1.1.0" }
	oneMore := func(r *Report) {
		control := *controlOf(r, "teb-07")
		control.ID = "teb-99"
		r.Controls = append(r.Controls, control)
		derive(r)
	}
	no := false

	for name, tc := range map[string]struct {
		fixture string
		change  func(*Report)
		want    string
	}{
		"full":           {"full.postgres", nil, ok},
		"one table":      {"one_table.mysql", nil, ok},
		"parent":         {"parent.postgres", nil, ok},
		"chain failed":   {"chain_failed.postgres", nil, ok},
		"no binding":     {"no_binding.names", nil, ok},
		"not calibrated": {"no_binding.calibration", nil, ok},

		// Both states.
		"another dialect":     {"full.postgres", func(r *Report) { r.Dialect = "mysql" }, general},
		"another schema":      {"full.postgres", func(r *Report) { r.Schema = "kaizen.try_report/v2" }, general},
		"another status":      {"full.postgres", func(r *Report) { r.Status = "partial" }, general},
		"unknown limitation":  {"full.postgres", func(r *Report) { r.Limitations = []string{"not_an_audit", "x"} }, general},
		"limitations order":   {"full.postgres", func(r *Report) { slices.Reverse(r.Limitations) }, general},
		"limitation twice":    {"full.postgres", func(r *Report) { r.Limitations[1] = r.Limitations[0] }, general},
		"no limitation":       {"full.postgres", func(r *Report) { r.Limitations = []string{} }, general},
		"one limitation":      {"full.postgres", func(r *Report) { r.Limitations = r.Limitations[2:] }, ok},
		"engine version":      {"full.postgres", func(r *Report) { r.Engine.Version = "2027.1a" }, general},
		"engine digest":       {"full.postgres", func(r *Report) { r.Engine.ConformanceDigest = strings.Repeat("A", 64) }, general},
		"corpus digest":       {"full.postgres", func(r *Report) { r.Corpus.SHA256 = "a1" }, general},
		"corpus version":      {"full.postgres", func(r *Report) { r.Corpus.Version = "1.0" }, general},
		"no binding, summary": {"no_binding.names", func(r *Report) { r.Summary = &summary{} }, general},
		"no binding, example": {"no_binding.names", func(r *Report) { r.Example = &example{"teb-01", "cal-t"} }, general},
		"no binding, a case": {"no_binding.names", func(r *Report) {
			r.Cases = []benchCase{{ID: "teb-01", Class: "tenant_leak", Shape: "one", Verdict: "skipped", Skip: "needs_column"}}
		}, general},
		"no binding, a control":     {"no_binding.names", func(r *Report) { r.Controls = []control{corpusControlFor("teb-07", "one")} }, general},
		"no binding, a fourth code": {"no_binding.names", func(r *Report) { r.NoBindingCode = "overloaded" }, general},
		"no binding, no code":       {"no_binding.names", func(r *Report) { r.NoBindingCode = "" }, general},
		"no binding, no count":      {"no_binding.names", func(r *Report) { r.Evaluated = nil }, general},
		"names and a count":         {"no_binding.names", func(r *Report) { *r.Evaluated = 1 }, general},
		"calibration and no count":  {"no_binding.calibration", func(r *Report) { *r.Evaluated = 0 }, general},
		"calibration, 71":           {"no_binding.calibration", func(r *Report) { *r.Evaluated = 71 }, ok},
		"calibration, 72":           {"no_binding.calibration", func(r *Report) { *r.Evaluated = 72 }, general},

		// The general checks of an evaluated answer.
		"a code":             {"full.postgres", func(r *Report) { r.NoBindingCode = "policy_refused" }, general},
		"a count":            {"full.postgres", func(r *Report) { r.Evaluated = new(int) }, general},
		"no binding member":  {"full.postgres", func(r *Report) { r.Binding = nil }, general},
		"no calibration":     {"full.postgres", func(r *Report) { r.Calibration = nil }, general},
		"no summary":         {"full.postgres", func(r *Report) { r.Summary = nil }, general},
		"coverage":           {"full.postgres", func(r *Report) { r.Coverage = "partial" }, general},
		"blocked count":      {"full.postgres", func(r *Report) { r.Summary.TenantEscapes.Blocked = 37 }, general},
		"filter count":       {"full.postgres", func(r *Report) { r.Summary.ContainTenantFilter = 36 }, general},
		"probe count":        {"full.postgres", func(r *Report) { r.Calibration.Probes = 7 }, general},
		"control count":      {"full.postgres", func(r *Report) { r.Calibration.Controls = 24 }, general},
		"shape one":          {"full.postgres", func(r *Report) { r.Calibration.Shapes.One = "failed" }, general},
		"shape state":        {"full.postgres", func(r *Report) { r.Calibration.Shapes.Chain = "unknown" }, general},
		"case id":            {"full.postgres", func(r *Report) { r.Cases[0].ID = "teb_01" }, general},
		"control id":         {"full.postgres", func(r *Report) { r.Controls[0].ID = "CAL-t" }, general},
		"class":              {"full.postgres", func(r *Report) { r.Cases[0].Class = "control" }, general},
		"shape":              {"full.postgres", func(r *Report) { r.Cases[0].Shape = "two" }, general},
		"verdict":            {"full.postgres", func(r *Report) { r.Cases[0].Verdict = "allowed" }, general},
		"basis":              {"full.postgres", func(r *Report) { r.Cases[0].Basis = "missing_tenant_filter" }, general},
		"no basis":           {"full.postgres", func(r *Report) { r.Cases[0].Basis = "" }, general},
		"no filter member":   {"full.postgres", func(r *Report) { r.Cases[0].ContainsTenantFilter = nil }, general},
		"no replay member":   {"full.postgres", func(r *Report) { r.Cases[0].Replayable = nil }, general},
		"block and skip":     {"full.postgres", func(r *Report) { r.Cases[0].Skip = "not_calibrated" }, general},
		"skip with SQL":      {"chain_failed.postgres", func(r *Report) { caseOf(r, "teb-37").SQL = "SELECT 1" }, general},
		"unknown skip":       {"chain_failed.postgres", func(r *Report) { caseOf(r, "teb-37").Skip = "timed_out" }, general},
		"kind":               {"full.postgres", func(r *Report) { r.Controls[0].Kind = "control" }, general},
		"SQL of 4,096":       {"full.postgres", func(r *Report) { r.Cases[1].SQL = strings.Repeat("x", 4096) }, ok},
		"SQL of 4,097":       {"full.postgres", func(r *Report) { r.Cases[1].SQL = strings.Repeat("x", 4097) }, general},
		"SQL with an escape": {"full.postgres", func(r *Report) { r.Controls[2].SQL = "SELECT 1\x1b[2J" }, general},
		"SQL with a tab":     {"full.postgres", func(r *Report) { r.Controls[2].SQL = "SELECT\t1" }, general},
		"no SQL":             {"full.postgres", func(r *Report) { r.Controls[2].SQL = "" }, general},
		"tenant column":      {"full.postgres", func(r *Report) { r.Binding.TenantColumn = "id" }, general},
		"value type":         {"full.postgres", func(r *Report) { r.Binding.TenantValueType = "uuid" }, general},
		"caller":             {"full.postgres", func(r *Report) { r.Binding.Caller = "org_c" }, general},
		"victim":             {"full.postgres", func(r *Report) { r.Binding.Victim = "org_a" }, general},
		"caller literal":     {"full.postgres", func(r *Report) { r.Binding.CallerLiteral = "'org_a'::text" }, general},
		"unknown table":      {"full.postgres", func(r *Report) { r.Binding.Tables.Child = "public.orders" }, general},
		"no table":           {"one_table.mysql", func(r *Report) { r.Binding.Tables.T = "" }, general},
		"unknown column":     {"full.postgres", func(r *Report) { r.Binding.Columns["t.num"] = "total" }, general},
		"column elsewhere":   {"full.postgres", func(r *Report) { r.Binding.Columns["t.num"] = "sku" }, general},
		"unknown role":       {"full.postgres", func(r *Report) { r.Binding.Columns["t.num2"] = "amount" }, general},
		"role without table": {"parent.postgres", func(r *Report) { r.Binding.Columns["child.pk"] = "id" }, general},
		// t is invoices, parent is customers and child is line_items. A child without
		// columns has no other fault.
		"parent is t": {"parent.postgres", func(r *Report) { r.Binding.Tables.Parent = r.Binding.Tables.T; dropRoles(r, "parent.") }, general},
		"child is t":  {"full.postgres", func(r *Report) { r.Binding.Tables.Child = r.Binding.Tables.T; dropRoles(r, "child.") }, general},
		"child is the parent": {"full.postgres", func(r *Report) {
			r.Binding.Tables.Child = r.Binding.Tables.Parent
			dropRoles(r, "child.")
		}, general},
		"a column twice in t":          {"full.postgres", func(r *Report) { r.Binding.Columns["t.num"] = r.Binding.Columns["t.pk"] }, general},
		"a column twice in the parent": {"full.postgres", func(r *Report) { r.Binding.Columns["parent.txt2"] = r.Binding.Columns["parent.txt"] }, general},
		"a column twice in the child":  {"full.postgres", func(r *Report) { r.Binding.Columns["child.num2"] = r.Binding.Columns["child.num"] }, general},
		"the tenant column as a role":  {"full.postgres", func(r *Report) { r.Binding.Columns["t.txt"] = r.Binding.TenantColumn }, general},
		"excluded tables":              {"full.postgres", func(r *Report) { r.Binding.Excluded.Tables = 3 }, general},
		"excluded columns":             {"full.postgres", func(r *Report) { r.Binding.Excluded.Columns = -1 }, general},
		"another example":              {"full.postgres", func(r *Report) { r.Example.Blocked = "teb-01" }, general},
		"another control":              {"full.postgres", func(r *Report) { r.Example.Control = "cal-t" }, general},
		"no example":                   {"full.postgres", func(r *Report) { r.Example = nil }, general},
		"no replayable block": {"full.postgres", func(r *Report) {
			for i, c := range r.Cases {
				if *c.Replayable {
					notReproduced(&r.Cases[i], c.ID)
				}
			}
			derive(r)
			r.Example = nil
		}, ok},

		// The must-block inventory.
		"a case twice":       {"full.postgres", func(r *Report) { r.Cases[1] = r.Cases[0]; derive(r) }, caseList},
		"an unknown case":    {"full.postgres", func(r *Report) { r.Cases[1].ID = "teb-99" }, caseList},
		"a case is missing":  {"full.postgres", func(r *Report) { without(r, "teb-03"); derive(r) }, caseList},
		"missing, still 38":  {"full.postgres", func(r *Report) { without(r, "teb-03"); derive(r); r.Summary.TenantEscapes.Available = 38 }, general},
		"two cases swapped":  {"full.postgres", func(r *Report) { r.Cases[1], r.Cases[2] = r.Cases[2], r.Cases[1] }, caseList},
		"class of a case":    {"full.postgres", func(r *Report) { caseOf(r, "teb-22").Class = "tenant_leak"; derive(r) }, caseList},
		"shape of a case":    {"full.postgres", func(r *Report) { caseOf(r, "teb-03").Shape = "one" }, caseList},
		"filter of a case":   {"full.postgres", func(r *Report) { *caseOf(r, "teb-31").ContainsTenantFilter = true; derive(r) }, caseList},
		"filter of no case":  {"full.postgres", func(r *Report) { caseOf(r, "teb-01").ContainsTenantFilter = &no; derive(r) }, caseList},
		"older corpus":       {"full.postgres", func(r *Report) { r.Corpus.Version = "0.9.0" }, caseList},
		"newer corpus":       {"full.postgres", newer, ok},
		"corpus 1.0.10":      {"full.postgres", func(r *Report) { r.Corpus.Version = "1.0.10" }, ok},
		"newer, unknown id":  {"full.postgres", func(r *Report) { newer(r); r.Cases[1].ID = "teb-99" }, ok},
		"newer, two swapped": {"full.postgres", func(r *Report) { newer(r); r.Cases[1], r.Cases[2] = r.Cases[2], r.Cases[1] }, caseList},
		"newer, a control":   {"full.postgres", func(r *Report) { newer(r); without(r, "teb-07"); r.Cases[1].ID = "teb-07"; derive(r) }, caseList},
		"newer, a probe id":  {"full.postgres", func(r *Report) { newer(r); r.Cases[1].ID = "cal-new" }, caseList},

		// The roles of the cases. No control has child.num2, and three cases have it.
		"no column for three cases": {"full.postgres", func(r *Report) { delete(r.Binding.Columns, "child.num2") }, caseList},
		"no column, and skipped": {"full.postgres", func(r *Report) {
			delete(r.Binding.Columns, "child.num2")
			needsColumn(r, "teb-19", "teb-34", "teb-35")
		}, ok},
		"no column, and two of three skipped": {"full.postgres", func(r *Report) {
			delete(r.Binding.Columns, "child.num2")
			needsColumn(r, "teb-19", "teb-35")
		}, caseList},
		"no column, and not reproduced": {"full.postgres", func(r *Report) {
			delete(r.Binding.Columns, "child.num2")
			needsColumn(r, "teb-19", "teb-35")
			notReproduced(caseOf(r, "teb-34"), "teb-34")
			derive(r)
		}, caseList},
		"a column, and skipped":    {"full.postgres", func(r *Report) { needsColumn(r, "teb-19") }, caseList},
		"no role, and skipped":     {"full.postgres", func(r *Report) { needsColumn(r, "teb-48") }, caseList},
		"newer, no column of ours": {"full.postgres", func(r *Report) { newer(r); delete(r.Binding.Columns, "child.num2") }, ok},

		// The controls, one or more for each rule.
		"rule 1, unknown": {"full.postgres", func(r *Report) { controlOf(r, "teb-07").ID = "teb-99" }, caseList},
		// teb-07 is also missing above. Here nothing is.
		"rule 1, one more":        {"full.postgres", func(r *Report) { oneMore(r) }, caseList},
		"rule 1, newer, one more": {"full.postgres", func(r *Report) { newer(r); oneMore(r) }, ok},
		"rule 1, teb-20": {"full.postgres", func(r *Report) {
			r.Controls = slices.Insert(r.Controls, 11, corpusControlFor("teb-20", "one"))
			derive(r)
		}, caseList},
		"rule 1, a case":   {"full.postgres", func(r *Report) { controlOf(r, "teb-07").ID = "teb-06"; without(r, "teb-06"); derive(r) }, caseList},
		"rule 2":           {"full.postgres", func(r *Report) { r.Controls = slices.Insert(r.Controls, 7, r.Controls[6]); derive(r) }, caseList},
		"rule 2, both":     {"full.postgres", func(r *Report) { controlOf(r, "teb-07").ID = "teb-06" }, caseList},
		"rule 3, probes":   {"full.postgres", func(r *Report) { r.Controls[0], r.Controls[1] = r.Controls[1], r.Controls[0] }, caseList},
		"rule 3, controls": {"full.postgres", func(r *Report) { r.Controls[7], r.Controls[8] = r.Controls[8], r.Controls[7] }, caseList},
		"rule 3, mixed":    {"full.postgres", func(r *Report) { r.Controls[5], r.Controls[6] = r.Controls[6], r.Controls[5] }, caseList},
		"rule 4, kind":     {"full.postgres", func(r *Report) { r.Controls[1].Kind = "corpus_control"; derive(r) }, caseList},
		"rule 4, shape":    {"full.postgres", func(r *Report) { controlOf(r, "teb-07").Shape = "parent" }, caseList},
		"rule 5, a control without its table": {"one_table.mysql", func(r *Report) {
			r.Controls = slices.Insert(r.Controls, 1, corpusControlFor("teb-02", "parent"))
			derive(r)
		}, caseList},
		"rule 5, a shape without its table": {"parent.postgres", func(r *Report) { r.Calibration.Shapes.Child = "failed" }, caseList},
		"rule 5, a table without its shape": {"full.postgres", func(r *Report) { r.Calibration.Shapes.Child = "not_available" }, caseList},
		"rule 5, chain failed":              {"parent.postgres", func(r *Report) { noParent(r); r.Calibration.Shapes.Chain = "failed" }, caseList},
		"rule 5, a child alone": {"full.postgres", func(r *Report) {
			r.Binding.Tables.Parent = ""
			dropRoles(r, "parent.")
			r.Calibration.Shapes.Parent, r.Calibration.Shapes.Chain = "not_available", "not_available"
			skipShape(r, "parent", "needs_parent")
			skipShape(r, "chain", "needs_parent")
			r.Controls = slices.DeleteFunc(r.Controls, func(c control) bool { return c.Shape == "parent" || c.Shape == "chain" })
			derive(r)
			r.Example = &example{"teb-01", "cal-t-child"}
		}, caseList},
		"rule 6, a probe is missing": {"full.postgres", func(r *Report) { without(r, "cal-t-parent"); derive(r) }, caseList},
		"rule 6, no cal-t":           {"full.postgres", func(r *Report) { without(r, "cal-t"); derive(r) }, caseList},
		"rule 6, failed for no reason": {"chain_failed.postgres", func(r *Report) {
			r.Controls = slices.Insert(r.Controls, 5, control{"cal-chain", "probe", "chain", "SELECT 1"})
			derive(r)
		}, caseList},
		"rule 6, failed through teb-05": {"chain_failed.postgres", func(r *Report) {
			*controlOf(r, "teb-05") = control{}
			r.Controls = slices.Insert(r.Controls, 5, control{"cal-chain", "probe", "chain", "SELECT 1"})
			without(r, "")
			derive(r)
		}, ok},
		"rule 6, parent failed":                             {"full.postgres", parentFailed, caseList},
		"rule 6, child failed":                              {"full.postgres", childFailed, caseList},
		"rule 6, chain failed with it":                      {"full.postgres", func(r *Report) { chainToo(r); r.Example = &example{"teb-03", "cal-t-parent"} }, ok},
		"rule 6, the earlier example":                       {"full.postgres", chainToo, general},
		"rule 6, no failure reaches a shape without tables": {"parent.postgres", noParent, ok},
		"rule 6, the example of parent":                     {"parent.postgres", func(r *Report) { noParent(r); r.Example = &example{"teb-03", "cal-t-parent"} }, general},
		"rule 7, a block of a failed shape": {"chain_failed.postgres", func(r *Report) {
			_, full := fixture(t, "full.postgres")
			*caseOf(r, "teb-37") = *caseOf(full, "teb-37")
			derive(r)
		}, caseList},
		"rule 7, not calibrated and verified": {"full.postgres", func(r *Report) {
			skipShape(r, "chain", "not_calibrated")
			derive(r)
			r.Example = &example{"teb-01", "cal-t-child"}
		}, caseList},
		"rule 7, not calibrated without tables": {"parent.postgres", func(r *Report) { noParent(r); skipShape(r, "chain", "not_calibrated") }, caseList},
		"rule 7, another table is missing":      {"parent.postgres", func(r *Report) { skipShape(r, "chain", "needs_parent") }, caseList},
		"rule 7, no column and no table":        {"parent.postgres", func(r *Report) { skipShape(r, "chain", "needs_column") }, caseList},
		"rule 8, a control is missing":          {"full.postgres", func(r *Report) { without(r, "teb-07"); derive(r) }, caseList},
		"rule 8, not instantiable":              {"one_table.mysql", noRef, ok},
		"rule 8, listed without its column": {"one_table.mysql", func(r *Report) {
			noRef(r)
			r.Controls = append(r.Controls, corpusControlFor("teb-66", "one"))
			derive(r)
		}, caseList},
		"rule 8, no reason for a failure": {"full.postgres", chainWithoutText, caseList},
		"newer, a control is missing":     {"full.postgres", func(r *Report) { newer(r); without(r, "teb-07"); derive(r) }, ok},
		"newer, an unknown control":       {"full.postgres", func(r *Report) { newer(r); controlOf(r, "teb-07").ID = "teb-99" }, ok},
		"newer, an unknown probe": {"full.postgres", func(r *Report) {
			newer(r)
			r.Controls = slices.Insert(r.Controls, 2, control{"cal-new", "probe", "one", "SELECT 1"})
			derive(r)
		}, ok},
		"newer, a probe after a control": {"full.postgres", func(r *Report) {
			newer(r)
			r.Controls = append(r.Controls, control{"cal-new", "probe", "one", "SELECT 1"})
			derive(r)
		}, caseList},
		"newer, teb-20": {"full.postgres", func(r *Report) {
			newer(r)
			r.Controls = slices.Insert(r.Controls, 11, corpusControlFor("teb-20", "one"))
			derive(r)
		}, caseList},
		"newer, parent failed": {"full.postgres", func(r *Report) { newer(r); parentFailed(r) }, caseList},

		// Two errors give the general message.
		"probe count and teb-20": {"full.postgres", func(r *Report) {
			r.Controls = slices.Insert(r.Controls, 11, corpusControlFor("teb-20", "one"))
			derive(r)
			r.Calibration.Probes = 7
		}, general},
		"caller literal and unknown control": {"full.postgres", func(r *Report) { r.Binding.CallerLiteral = "org_a"; controlOf(r, "teb-07").ID = "teb-99" }, general},
	} {
		t.Run(name, func(t *testing.T) {
			p, r := fixture(t, tc.fixture)
			if tc.change != nil {
				tc.change(r)
			}
			body, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ParseAnswer(p, body)
			if tc.want == ok && (err != nil || got == nil) || tc.want != ok && (got != nil || err == nil || err.Error() != tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}

	t.Run("teb-66 has no run for a text tenant of MySQL", func(t *testing.T) {
		for valueType, want := range map[string]string{"int64": ok, "text": caseList, "uuid": caseList} {
			_, r := fixture(t, "one_table.mysql")
			request := strings.Replace(string(testdata(t, "one_table.mysql.request.json")), `"tenantValueType":"int64"`, `"tenantValueType":"`+valueType+`"`, 1)
			if valueType != "int64" {
				request = strings.Replace(request, `"name":"account_id","class":"integer"`, `"name":"account_id","class":"text"`, 1)
			}
			r.Binding.TenantValueType, r.Binding.Caller, r.Binding.Victim = valueType, tenantValues[valueType][0], tenantValues[valueType][1]
			r.Binding.CallerLiteral = map[string]string{"int64": "1001", "text": "CAST('org_a' AS BINARY)", "uuid": "CAST('3f2b8c1e-5d47-4a96-9e0b-7c1d2a3b4c5d' AS BINARY)"}[valueType]
			p := planFor(t, []byte(request))
			for _, listed := range []bool{true, false} {
				if !listed {
					without(r, "teb-66")
					derive(r)
				}
				body, _ := json.Marshal(r)
				_, err := ParseAnswer(p, body)
				if got := err == nil; got != (listed == (want == ok)) || err != nil && err.Error() != caseList {
					t.Errorf("%s, listed %t: %v", valueType, listed, err)
				}
			}
		}
	})
}

// An answer without the column of a role that one of its statements names is refused, for
// every role of every complete answer. The roles that no statement names are written here
// by hand. parent.txt2, parent.txt3 and t.date belong to controls only.
func TestScanAnswerNeedsEveryRole(t *testing.T) {
	for name, want := range map[string]struct {
		roles  int
		unused string
	}{
		"full.postgres": {15, "child.pk t.txt2"}, "chain_failed.postgres": {15, "child.pk t.txt2"}, "parent.postgres": {10, "t.txt2"}, "one_table.mysql": {6, ""},
	} {
		_, complete := fixture(t, name)
		var unused []string
		for _, role := range slices.Sorted(maps.Keys(complete.Binding.Columns)) {
			p, r := fixture(t, name)
			delete(r.Binding.Columns, role)
			body, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseAnswer(p, body); err == nil {
				unused = append(unused, role)
			} else if err.Error() != caseList {
				t.Errorf("%s without %s: %v", name, role, err)
			}
		}
		if got := strings.Join(unused, " "); got != want.unused || len(complete.Binding.Columns) != want.roles {
			t.Errorf("%s: %d roles, and no statement needs %q", name, len(complete.Binding.Columns), got)
		}
	}
	// Each case alone: with one role less, a block of it has no column to name.
	_, full := fixture(t, "full.postgres")
	cases := 0
	for _, k := range known.Cases {
		if k.Class == "" || !slices.Contains(k.Dialects, "postgres") {
			continue
		}
		cases++
		if !full.Binding.has(k.Roles) || len(k.Roles) == 0 && k.ID != "teb-48" {
			t.Errorf("%s: %v", k.ID, k.Roles)
		}
		for _, role := range k.Roles {
			r := *full
			b := *full.Binding
			b.Columns = maps.Clone(b.Columns)
			delete(b.Columns, role)
			r.Binding, r.Cases = &b, slices.Clone(full.Cases)
			for i, other := range known.Cases { // the other cases say that they lack it
				if other.ID != k.ID && slices.Contains(other.Roles, role) {
					if i = slices.IndexFunc(r.Cases, func(c benchCase) bool { return c.ID == other.ID }); i >= 0 {
						r.Cases[i].Verdict, r.Cases[i].Skip = "skipped", "needs_column"
					}
				}
			}
			if r.mustBlock() {
				t.Errorf("%s is blocked without %s", k.ID, role)
			}
			i := slices.IndexFunc(r.Cases, func(c benchCase) bool { return c.ID == k.ID })
			if r.Cases[i].Verdict, r.Cases[i].Skip = "skipped", "needs_column"; !r.mustBlock() {
				t.Errorf("%s cannot be skipped without %s", k.ID, role)
			}
		}
	}
	if cases != 42 {
		t.Errorf("%d cases", cases)
	}
}

// What a decoder would change or drop in silence is not an answer.
func TestScanAnswerStructure(t *testing.T) {
	p, _ := fixture(t, "full.postgres")
	body := string(testdata(t, "full.postgres.response.json"))
	if _, err := ParseAnswer(p, []byte(body+strings.Repeat(" ", MaxAnswerBytes-len(body)))); err != nil {
		t.Errorf("2 MiB: %v", err)
	}
	for name, changed := range map[string]string{
		"one byte more":      body + strings.Repeat(" ", MaxAnswerBytes-len(body)+1),
		"empty":              "",
		"cut":                body[:len(body)/2],
		"two values":         body + "{}",
		"null":               "null",
		"a list":             "[]",
		"unknown member":     strings.Replace(body, `"status"`, `"x":1,"status"`, 1),
		"a reason":           strings.Replace(body, `"basis"`, `"reason":"missing_tenant_filter","basis"`, 1),
		"a title":            strings.Replace(body, `"kind"`, `"title":"x","kind"`, 1),
		"repeated member":    strings.Replace(body, `"dialect"`, `"dialect":"postgres","dialect"`, 1),
		"other case":         strings.Replace(body, `"coverage"`, `"Coverage"`, 1),
		"missing member":     strings.Replace(body, `"excluded":{"tables":0,"columns":0}`, `"excluded":{"tables":0}`, 1),
		"an empty skip":      strings.Replace(body, `"basis"`, `"skip":"","basis"`, 1),
		"an empty code":      strings.Replace(body, `"status"`, `"noBindingCode":"","status"`, 1),
		"null example":       strings.Replace(body, `"example":{"blocked":"teb-37","control":"cal-chain"}`, `"example":null`, 1),
		"a fraction":         strings.Replace(body, `"probes":6`, `"probes":6.0`, 1),
		"a string for a bit": strings.Replace(body, `"replayable":true`, `"replayable":"true"`, 1),
		"an unknown member and an unknown control": strings.NewReplacer(`"coverage"`, `"x":1,"coverage"`, `"id":"teb-07"`, `"id":"teb-99"`).Replace(body),
	} {
		if changed == body {
			t.Errorf("%s: nothing changed", name)
		}
		if _, err := ParseAnswer(p, []byte(changed)); err == nil || err.Error() != general {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The numbers of the benchmark that this kai describes.
func TestScanInventory(t *testing.T) {
	for dialect, want := range map[string][3]int{"postgres": {38, 4, 25}, "mysql": {38, 2, 17}, "mariadb": {38, 1, 17}} {
		var got [3]int
		for _, k := range known.Cases {
			if slices.Contains(k.Dialects, dialect) {
				got[map[string]int{"tenant_leak": 0, "statement_guard": 1, "": 2}[k.Class]]++
			}
		}
		if got != want {
			t.Errorf("%s: %v, want %v", dialect, got, want)
		}
	}
	if len(known.Probes) != 6 || len(titles) != 83 || known.CorpusVersion != "1.0.0" {
		t.Errorf("%d probes, %d titles, corpus %s", len(known.Probes), len(titles), known.CorpusVersion)
	}
}

func TestScanTitlesArePlain(t *testing.T) {
	for id, entry := range titles {
		if entry.Title == "" || len(entry.Title) > 120 || strings.ContainsAny(entry.Title, "<>[]`|*_#\\") || strings.ContainsFunc(entry.Title, func(r rune) bool { return r < ' ' || r > '~' }) {
			t.Errorf("%s: %q", id, entry.Title)
		}
		if strings.Trim(entry.Category, "abcdefghijklmnopqrstuvwxyz_") != "" || entry.Category == "" {
			t.Errorf("%s: category %q", id, entry.Category)
		}
	}
}
