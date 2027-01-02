package scan

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// suiteOf is the suite of a fixture, after its own reader has taken it.
func suiteOf(t *testing.T, name string) *Suite {
	t.Helper()
	s, err := ReadSuite(NewSuite(testRun, planFor(t, testdata(t, name+".request.json")), answered(t, name)).Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func replaySchema(t *testing.T) []kaizen.AkumaTable {
	t.Helper()
	var schema struct{ Tables []kaizen.AkumaTable }
	if err := json.Unmarshal(testdata(t, "replay-schema.postgres.json"), &schema); err != nil {
		t.Fatal(err)
	}
	return schema.Tables
}

func TestScanSuiteGolden(t *testing.T) {
	for name, want := range map[string]struct {
		cases, controls, probes int
		nonReplayable, notRun   string
	}{
		"full.postgres":         {40, 31, 6, "teb-21 teb-22", ""},
		"one_table.mysql":       {21, 9, 1, "teb-21 teb-26 teb-28 teb-29 teb-30 teb-52 teb-53 teb-55", "teb-01:needs_child teb-03:needs_parent teb-10:needs_parent teb-14:needs_parent teb-15:needs_parent teb-19:needs_child teb-34:needs_child teb-35:needs_child teb-37:needs_parent_and_child teb-42:needs_parent teb-46:needs_parent"},
		"parent.postgres":       {35, 27, 3, "teb-21 teb-22", "teb-01:needs_child teb-19:needs_child teb-34:needs_child teb-35:needs_child teb-37:needs_child"},
		"chain_failed.postgres": {39, 30, 5, "teb-21 teb-22", "teb-37:not_calibrated"},
	} {
		s := suiteOf(t, name)
		file := name + ".tenant-tests.golden.json"
		if name == "full.postgres" {
			file = "tenant-tests.golden.json"
		}
		golden(t, file, s.Bytes())
		var nonReplayable, notRun []string
		for _, c := range s.NonReplayable {
			nonReplayable = append(nonReplayable, c.ID)
		}
		for _, c := range s.NotRun {
			notRun = append(notRun, c.ID+":"+c.Skip)
		}
		probes := 0
		for _, c := range s.Controls {
			if strings.HasPrefix(c.ID, "cal-") {
				probes++
			}
			if c.Title != "" || c.Expect.Outcome != "verified" {
				t.Errorf("%s: control %+v", name, c)
			}
		}
		for _, c := range s.Cases {
			if c.Title != titles[c.ID].Title || c.Expect.Outcome != "not_verified" || c.Tenant.TenantValue != s.Tenants.Caller || s.Observations[c.ID].Verdict != "blocked" {
				t.Errorf("%s: case %+v", name, c)
			}
		}
		if len(s.Cases) != want.cases || len(s.Controls) != want.controls || probes != want.probes || strings.Join(nonReplayable, " ") != want.nonReplayable || strings.Join(notRun, " ") != want.notRun ||
			!s.Runnable || len(s.Observations) != len(s.Cases)+len(s.NonReplayable) {
			t.Errorf("%s: %d cases, %d controls, %d probes, %v, %v, runnable %t", name, len(s.Cases), len(s.Controls), probes, nonReplayable, notRun, s.Runnable)
		}
	}
	full := suiteOf(t, "full.postgres")
	if full.Upload != (SuiteUpload{"681bde1056a400ebdc920c5a218c8c3a3e07bab73d1191ba5e5dfa02bf6f4dc4", 1114}) {
		t.Errorf("%+v", full.Upload)
	}

	data := full.Bytes()
	for i := 0; i < len(data); i += 11 {
		edited := slices.Clone(data)
		edited[i] ^= 1
		if _, err := ReadSuite(edited); err == nil {
			t.Errorf("an edit at byte %d is not seen", i)
		}
	}
}

// edited is a suite by hand, with a checksum that is right.
func edited(s *Suite, change func(*Suite)) Suite {
	out := *s
	change(&out)
	out.ContentSHA256 = out.digest()
	return out
}

func TestScanSuiteRunnable(t *testing.T) {
	_, r := fixture(t, "full.postgres")
	for i, c := range r.Cases {
		if *c.Replayable {
			notReproduced(&r.Cases[i], c.ID)
		}
	}
	derive(r)
	r.Example = nil
	p := planFor(t, testdata(t, "full.postgres.request.json"))
	body, _ := json.Marshal(r)
	r, err := ParseAnswer(p, body)
	if err != nil {
		t.Fatal(err)
	}
	onlyControls, full := NewSuite(testRun, p, r), suiteOf(t, "full.postgres")
	noBinding := suiteOf(t, "no_binding.names")
	tables, source := replaySchema(t), StoredSourceConfig{Dialect: "postgres", Policy: full.Policy, Tables: namesOf(replaySchema(t))}
	if _, err := ProjectReplay(*full, tables); err != nil {
		t.Error(err)
	}
	if onlyControls.Runnable || len(onlyControls.Cases) != 0 || len(onlyControls.Controls) != 31 || len(onlyControls.NonReplayable) != 2 {
		t.Errorf("%+v", onlyControls)
	}
	if noBinding.Runnable || noBinding.Status != "no_binding" || noBinding.NoBindingCode != "names_not_bindable" || len(noBinding.Tables)+len(noBinding.Binding) != 0 {
		t.Errorf("%+v", noBinding)
	}
	for name, tc := range map[string]struct {
		suite    Suite
		readable bool
	}{
		"controls alone":        {*onlyControls, true},
		"no binding":            {*noBinding, true},
		"controls, runnable":    {edited(onlyControls, func(s *Suite) { s.Runnable = true }), false},
		"cases alone":           {edited(full, func(s *Suite) { s.Controls = []SuiteCase{} }), false},
		"nothing":               {edited(full, func(s *Suite) { s.Cases, s.Controls = []SuiteCase{}, []SuiteCase{} }), false},
		"full, not runnable":    {edited(full, func(s *Suite) { s.Runnable = false }), false},
		"no binding and a case": {edited(noBinding, func(s *Suite) { s.NotRun = []SuiteSkip{{"teb-01", "needs_child"}} }), false},
	} {
		if _, err := ReadSuite(tc.suite.Bytes()); (err == nil) != tc.readable {
			t.Errorf("%s: read %v", name, err)
		}
		if name == "no binding and a case" {
			continue
		}
		if _, err := ProjectReplay(tc.suite, tables); err == nil || err.Error() != "suite_not_runnable" {
			t.Errorf("%s: replay %v", name, err)
		}
		if _, err := ProjectVerify(tc.suite, source); err == nil || err.Error() != "suite_not_runnable" {
			t.Errorf("%s: verify %v", name, err)
		}
	}
}

func namesOf(tables []kaizen.AkumaTable) map[string][]string {
	out := make(map[string][]string)
	for _, t := range tables {
		for _, c := range t.Columns {
			out[t.Name] = append(out[t.Name], c.Name)
		}
	}
	return out
}

func TestSuiteAgainstSource(t *testing.T) {
	full := suiteOf(t, "full.postgres")
	source := func() StoredSourceConfig {
		return StoredSourceConfig{Dialect: "postgres", Policy: TenantPolicy{"column_scope", "org_id", "text"}, Tables: namesOf(replaySchema(t))}
	}
	for want, change := range map[string]func(*StoredSourceConfig){
		"":                                    func(*StoredSourceConfig) {},
		"suite_dialect_mismatch":              func(s *StoredSourceConfig) { s.Dialect = "mysql" },
		"suite_policy_mode_mismatch":          func(s *StoredSourceConfig) { s.Policy.Mode = "schema_per_tenant" },
		"suite_tenant_column_mismatch":        func(s *StoredSourceConfig) { s.Policy.TenantColumn = "account_id" },
		"suite_tenant_type_mismatch":          func(s *StoredSourceConfig) { s.Policy.TenantValueType = "uuid" },
		"suite_table_missing public.invoices": func(s *StoredSourceConfig) { delete(s.Tables, "public.invoices") },
		"suite_column_missing public.line_items.sku": func(s *StoredSourceConfig) {
			s.Tables["public.line_items"] = []string{"id", "org_id", "invoice_id", "quantity", "unit_price"}
		},
	} {
		stored := source()
		change(&stored)
		got := CheckSuiteAgainstSource(*full, stored)
		requests, err := ProjectVerify(*full, stored)
		if want == "" {
			if len(got) != 0 || err != nil || len(requests) != 71 || requests[0] != (VerifyRequest{full.Cases[0].SQL, "postgres"}) || requests[70].SQL != full.Controls[30].SQL {
				t.Errorf("a source that fits: %v, %v", got, err)
			}
		} else if len(got) != 1 || got[0].Error() != want || err != got[0] {
			t.Errorf("%s: %v, %v", want, got, err)
		}
	}
	both := source()
	delete(both.Tables, "public.invoices")
	delete(both.Tables, "public.line_items")
	if got := CheckSuiteAgainstSource(*full, both); len(got) != 1 {
		t.Errorf("one mismatch of each kind: %v", got)
	}

	// A MariaDB database is a source whose dialect reads mysql.
	one := suiteOf(t, "one_table.mysql")
	shop := []kaizen.AkumaTable{{Name: "shop.orders", Columns: cols("id bigint, account_id bigint, amount decimal(10,2), state varchar(20), payment_code char(3), ordered_on date, buyer_id bigint")}}
	stored := StoredSourceConfig{Dialect: "mysql", Policy: TenantPolicy{"column_scope", "account_id", "int64"}, Tables: namesOf(shop)}
	for _, dialect := range []string{"mysql", "mariadb"} {
		suite := edited(one, func(s *Suite) { s.Dialect = dialect })
		requests, err := ProjectVerify(suite, stored)
		if err != nil || len(requests) != 30 {
			t.Fatalf("%s: %d requests, %v", dialect, len(requests), err)
		}
		for _, r := range requests {
			if r.Dialect != "mysql" {
				t.Errorf("%s: %+v", dialect, r)
			}
		}
		postgres := stored
		postgres.Dialect = "postgres"
		if got := CheckSuiteAgainstSource(suite, postgres); len(got) != 1 || got[0].Code != "suite_dialect_mismatch" {
			t.Errorf("%s: %v", dialect, got)
		}
		body, err := ProjectReplay(suite, shop)
		if err != nil || !strings.HasPrefix(string(body), `{"dialect":"`+dialect+`",`) {
			t.Errorf("%s: %v %.80s", dialect, err, body)
		}
		for want, tables := range map[string][]kaizen.AkumaTable{"suite_table_missing shop.orders": nil, "suite_column_missing shop.orders.id": {{Name: "shop.orders", Columns: shop[0].Columns[1:]}}} {
			if got := CheckSuiteAgainstSchema(suite, tables); len(got) != 1 || got[0].Error() != want {
				t.Errorf("%s: %v", dialect, got)
			}
		}
	}
}

func TestScanProjectReplayGolden(t *testing.T) {
	suite, err := ReadSuite(testdata(t, "tenant-tests.golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := ProjectReplay(*suite, replaySchema(t))
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "tenant-tests.replay.golden.json", body)
}
