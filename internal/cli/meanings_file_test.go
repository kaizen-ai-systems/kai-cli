package cli

import (
	"encoding/json"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
)

// Every contract that the SDKs test becomes a file and comes back with the same
// bytes, integers included.
func TestMeaningsRoundTrip(t *testing.T) {
	data, err := os.ReadFile("testdata/reporting_contract.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Contracts []struct{ Contract json.RawMessage }
	}
	if err := json.Unmarshal(data, &fixture); err != nil || len(fixture.Contracts) < 4 {
		t.Fatal(len(fixture.Contracts), err)
	}
	contracts := []json.RawMessage{
		json.RawMessage(`{"version":1,"tables":{}}`),
		json.RawMessage(`{"version":1,"tables":{"$tenant":{"t":{}},"public":{}}}`),
		json.RawMessage(`{"version":1,"tables":{"public":{"t":{"columns":{"a":{"unit":{"unit":"minor","scale":0,"currency":"USD"}},"b":{"enum":{"type":"integer","values":{` +
			`"9007199254740992":"a","9007199254740993":"b","999999999999999998":"c","999999999999999999":"d","-9007199254740992":"e","-9007199254740993":"f","-999999999999999998":"no","-999999999999999999":"1.0"}}},` +
			`"c":{"enum":{"type":"string","values":{"1":"low","no":"yes","0x1F":"~","a:b":"a, b"}}}}}}}}`),
	}
	for _, c := range fixture.Contracts {
		contracts = append(contracts, c.Contract)
	}
	for _, raw := range contracts {
		// The canonical form of a document sorts the members of its maps.
		canonical := func(raw []byte) string {
			var v any
			dec := json.NewDecoder(strings.NewReader(string(raw)))
			dec.UseNumber()
			if err := dec.Decode(&v); err != nil {
				t.Fatal(err)
			}
			out, _ := json.Marshal(v)
			return string(out)
		}
		contract, err := decodeContract(raw)
		if err != nil {
			t.Fatal(err)
		}
		file, err := writeMeanings(contract, nil)
		if err != nil {
			t.Fatal(err)
		}
		f, err := compileMeanings(file)
		if err != nil {
			t.Fatalf("%v\n%s", err, file)
		}
		again, err := json.Marshal(f.contract)
		if err != nil || canonical(again) != canonical(raw) {
			t.Errorf("%v\n%s\n%s\n%s", err, raw, file, again)
		}
		if want := strings.Contains(string(raw), "9007199254740993"); f.inexact != want {
			t.Errorf("a key that a double cannot hold: %t, want %t", f.inexact, want)
		}
	}
}

// The example of the format, as a person writes it.
func TestMeaningsExample(t *testing.T) {
	data, err := os.ReadFile("../kyaml/testdata/golden/meanings.yaml")
	if err != nil {
		t.Fatal(err)
	}
	f, err := compileMeanings(data)
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Contracts []struct{ Contract any }
	}
	want, _ := os.ReadFile("testdata/reporting_contract.json")
	if err := json.Unmarshal(want, &fixture); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(f.contract)
	var got any
	json.Unmarshal(raw, &got)
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(fixture.Contracts[0].Contract)
	if string(a) != string(b) || f.inexact {
		t.Errorf("%s\nwant %s", a, b)
	}
}

func TestMeaningsRefusals(t *testing.T) {
	const marker = "q7canary"
	enum := func(kind, values string) string {
		return "version: 1\ntables:\n  s:\n    t:\n      columns:\n        c:\n          enum:\n            type: " + kind + "\n            values: " + values + "\n"
	}
	column := func(text string) string {
		return "version: 1\ntables:\n  s:\n    t:\n      columns:\n        c:\n          " + text + "\n"
	}
	table := func(text string) string { return "version: 1\ntables:\n  s:\n    t:\n      " + text + "\n" }
	many := make([]string, 65)
	for i := range many {
		many[i] = "k" + strings.Repeat("x", i%60) + string(rune('a'+i%26)) + ": l"
	}
	for name, tc := range map[string]struct{ file, want string }{
		"no version":              {"tables: {}\n", "1:1: missing_member"},
		"no tables":               {"version: 1\n", "1:1: missing_member"},
		"version 2":               {"version: 2\ntables: {}\n", "1:10: unsupported_version"},
		"quoted version":          {"version: \"1\"\ntables: {}\n", "1:10: scalar_not_integer"},
		"unknown at the top":      {"version: 1\ntables: {}\nq7canary: 1\n", "3:1: unknown_member"},
		"tables a list":           {"version: 1\ntables: []\n", "2:9: invalid_type"},
		"schema a scalar":         {"version: 1\ntables: {s: q7canary}\n", "2:13: invalid_type"},
		"table name":              {"version: 1\ntables:\n  s:\n    q7canary-x: {}\n", "4:5: invalid_name"},
		"unquoted name":           {"version: 1\ntables:\n  no:\n    t: {}\n", "3:3: scalar_ambiguous"},
		"unknown of a table":      {table("q7canary: 1"), "5:7: unknown_member"},
		"filters a scalar":        {table("requiredFilters: q7canary"), "5:24: invalid_type"},
		"filter a mapping":        {table("requiredFilters: [{a: q7canary}]"), "5:25: invalid_type"},
		"column name":             {table("columns: {q7canary-x: {timestamp: utc}}"), "5:17: invalid_name"},
		"empty column":            {table("columns: {c: {}}"), "5:20: missing_member"},
		"unknown of a column":     {column("q7canary: 1"), "7:11: unknown_member"},
		"unknown of an enum":      {column("enum: {type: string, values: {a: b}, q7canary: c}"), "7:48: unknown_member"},
		"enum without a type":     {column("enum: {values: {a: q7canary}}"), "7:17: missing_member"},
		"enum type":               {enum("q7canary", "{a: b}"), "8:19: invalid_value"},
		"enum without values":     {enum("string", "{}"), "9:21: missing_member"},
		"enum values a list":      {enum("string", "[q7canary]"), "9:21: invalid_type"},
		"65 values":               {enum("string", "{"+strings.Join(many, ", ")+"}"), "9:21: too_many_entries"},
		"quoted integer key":      {enum("integer", `{"1": q7canary}`), "9:22: scalar_not_integer"},
		"leading zero":            {enum("integer", `{01: q7canary}`), "9:22: scalar_not_integer"},
		"plus sign":               {enum("integer", `{+1: q7canary}`), "9:22: scalar_not_integer"},
		"separator":               {enum("integer", `{1_0: q7canary}`), "9:22: scalar_not_integer"},
		"hexadecimal":             {enum("integer", `{0x1: q7canary}`), "9:22: scalar_not_integer"},
		"19 digits":               {enum("integer", `{1000000000000000000: q7canary}`), "9:22: scalar_not_integer"},
		"bare 1 as a string":      {enum("string", `{1: q7canary, no: none}`), "9:22: scalar_ambiguous"},
		"bare no as a string":     {enum("string", `{"1": q7canary, no: none}`), "9:37: scalar_ambiguous"},
		"key twice":               {enum("string", `{"q7canary": a, q7canary: b}`), "9:37: duplicate_key"},
		"string key with a slash": {enum("string", `{q7canary/x: a}`), "9:22: invalid_name"},
		"empty label":             {enum("string", `{q7canary: ""}`), "9:32: invalid_value"},
		"blank label":             {enum("string", `{q7canary: " "}`), "9:32: invalid_value"},
		"label not written":       {enum("integer", `{1: }`), "9:25: invalid_value"},
		"label no":                {enum("string", `{q7canary: no}`), "9:32: scalar_ambiguous"},
		"label 1.0":               {enum("string", `{q7canary: 1.0}`), "9:32: scalar_ambiguous"},
		"unit without a scale":    {column("unit: {unit: q7canary}"), "7:17: missing_member"},
		"scale 7":                 {column("unit: {unit: minor, scale: 7}"), "7:38: invalid_value"},
		"scale below 0":           {column("unit: {unit: minor, scale: -1}"), "7:38: invalid_value"},
		"quoted scale":            {column("unit: {unit: minor, scale: '2'}"), "7:38: scalar_not_integer"},
		"empty currency":          {column("unit: {unit: minor, scale: 2, currency: ''}"), "7:51: invalid_value"},
		"measure without a table": {"version: 1\ntables: {}\nmeasures: {m: {expression: q7canary}}\n", "3:15: missing_member"},
		// The mark of a member that can be absent is no part of its name.
		"marked measures":       {"version: 1\ntables: {}\n\"measures?\": {}\n", "3:1: unknown_member"},
		"marked filters":        {table(`"requiredFilters?": [q7canary]`), "5:7: unknown_member"},
		"marked columns":        {table(`"columns?": {c: {timestamp: utc}}`), "5:7: unknown_member"},
		"marked enum":           {column(`"enum?": {type: string, values: {a: b}}`), "7:11: unknown_member"},
		"marked unit":           {column(`"unit?": {unit: minor, scale: 2}`), "7:11: unknown_member"},
		"marked timestamp":      {column(`"timestamp?": utc`), "7:11: unknown_member"},
		"marked currency":       {column(`unit: {unit: minor, scale: 2, "currency?": USD}`), "7:41: unknown_member"},
		"marked currencyColumn": {column(`unit: {unit: minor, scale: 2, "currencyColumn?": q7canary}`), "7:41: unknown_member"},
		"marked measure's unit": {"version: 1\ntables: {}\nmeasures: {m: {table: s.t, expression: a, \"unit?\": b}}\n", "3:43: unknown_member"},
		"marked description":    {"version: 1\ntables: {}\nmeasures: {m: {table: s.t, expression: a, 'description?': b}}\n", "3:43: unknown_member"},
		"unknown of a measure":  {"version: 1\ntables: {}\nmeasures: {m: {table: s.t, expression: a, q7canary: b}}\n", "3:43: unknown_member"},
	} {
		_, err := compileMeanings([]byte(tc.file))
		if err == nil || !strings.HasPrefix(err.Error(), tc.want+": ") {
			t.Errorf("%s: %v, want %s", name, err, tc.want)
		} else if strings.Contains(err.Error(), marker) {
			t.Errorf("%s: the diagnostic repeats the file: %v", name, err)
		}
	}
	f, err := compileMeanings([]byte(enum("integer", "{9007199254740991: a, -9007199254740991: b}")))
	if err != nil || f.inexact {
		t.Errorf("the largest exact integers: %v %v", f, err)
	}
	if _, err := compileMeanings([]byte(enum("string", "{"+strings.Join(many[:64], ", ")+"}"))); err != nil {
		t.Errorf("64 values: %v", err)
	}
	if keys := slices.SortedFunc(maps.Keys(map[string]string{"10": "", "9": "", "-1": "", "999999999999999999": "", "999999999999999998": ""}), enumOrder("integer")); !slices.Equal(keys, []string{"-1", "9", "10", "999999999999999998", "999999999999999999"}) {
		t.Errorf("order %v", keys)
	}
}
