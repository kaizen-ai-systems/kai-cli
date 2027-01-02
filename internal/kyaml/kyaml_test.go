package kyaml

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// value is what the compiler of a file makes of a tree: an integer where the
// scalar can be one, else a string.
func value(t *testing.T, n *Node) any {
	t.Helper()
	switch n.Kind {
	case Mapping:
		out := make(map[string]any)
		for _, m := range n.Members {
			if _, err := m.Key.AsInteger(); err != nil {
				if _, err := m.Key.AsString(); err != nil {
					t.Fatal(err)
				}
			}
			out[m.Key.Text] = value(t, m.Value)
		}
		return out
	case Sequence:
		out := []any{}
		for _, item := range n.Items {
			out = append(out, value(t, item))
		}
		return out
	}
	if digits, err := n.AsInteger(); err == nil {
		return json.Number(digits)
	}
	text, err := n.AsString()
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func decode(t *testing.T, data []byte) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber() // the digits, never a float
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// The JSON files are the answers of Psych, a YAML 1.1 parser that keeps integers
// exact.
func TestGoldenFiles(t *testing.T) {
	files, err := filepath.Glob("testdata/golden/*.yaml")
	if err != nil || len(files) < 7 {
		t.Fatalf("%d files: %v", len(files), err)
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			root, err := Parse(data)
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(strings.TrimSuffix(file, ".yaml") + ".json")
			if err != nil {
				t.Fatal(err)
			}
			if got := value(t, root); !reflect.DeepEqual(got, decode(t, want)) {
				t.Errorf("got %v\nwant %s", got, want)
			}
			// The checked-in answer is the one that Psych gives.
			ruby, err := exec.LookPath("ruby")
			if err != nil {
				t.Log("ruby is not installed, so the answer was not made again")
				return
			}
			again, err := exec.CommandContext(t.Context(), ruby, "testdata/golden/psych.rb", file).Output()
			if err != nil || !reflect.DeepEqual(decode(t, again), decode(t, want)) {
				t.Errorf("Psych gives another answer now: %v\n%s", err, again)
			}
		})
	}
}

// Every case has the marker in it, and no diagnostic repeats it.
func TestParseRefusals(t *testing.T) {
	const marker = "q7canary"
	deep := ""
	for i := range 9 {
		deep += strings.Repeat("  ", i) + marker + ":\n"
	}
	for name, tc := range map[string]struct{ file, want string }{
		"empty":                   {"", "1:1: document_empty"},
		"comments only":           {"# q7canary\n\n", "1:1: document_empty"},
		"too large":               {"a: " + strings.Repeat("q7canary", MaxBytes/8), "1:1: file_too_large"},
		"bom":                     {"\ufeffa: q7canary\n", "1:1: bom_unsupported"},
		"encoding":                {"a: q7canary\xff\n", "1:12: encoding_invalid"},
		"lone CR":                 {"a: q7canary\rb: 1\n", "1:12: line_break_unsupported"},
		"CR at the end":           {"a: q7canary\r", "1:12: line_break_unsupported"},
		"NEL":                     {"a: q7canary\u0085b: 1\n", "1:12: line_break_unsupported"},
		"line separator":          {"a: q7canary\u2028b: 1\n", "1:12: line_break_unsupported"},
		"NUL":                     {"a: \"q7canary\x00\"\n", "1:13: character_unsupported"},
		"tab indentation":         {"a:\n\tq7canary: 1\n", "2:1: tab_unsupported"},
		"tab after spaces":        {"a:\n  \tq7canary: 1\n", "2:3: tab_unsupported"},
		"tab in a scalar":         {"a: q7canary\tb\n", "1:12: tab_unsupported"},
		"tab before a comment":    {"a: 'q7canary'\t# c\n", "1:14: syntax_invalid"},
		"root indented":           {"  q7canary: 1\n", "1:3: indentation_invalid"},
		"root list":               {"- q7canary\n", "1:1: indentation_invalid"},
		"root scalar":             {"q7canary\n", "1:1: syntax_invalid"},
		"root flow":               {"{q7canary: 1}\n", "1:1: scalar_ambiguous"},
		"marker":                  {"---\nq7canary: 1\n", "1:1: document_marker_unsupported"},
		"marker with text":        {"a: 1\n--- q7canary\n", "2:1: document_marker_unsupported"},
		"end marker":              {"q7canary: 1\n...\n", "2:1: document_marker_unsupported"},
		"directive":               {"%q7canary 1.1\n", "1:1: scalar_ambiguous"},
		"three spaces":            {"a:\n   q7canary: 1\n", "2:4: indentation_invalid"},
		"four spaces":             {"a:\n    q7canary: 1\n", "2:5: indentation_invalid"},
		"half a step back":        {"a:\n  b:\n    c: 1\n   q7canary: 1\n", "4:4: indentation_invalid"},
		"continued scalar":        {"a: b\n  q7canary\n", "2:3: indentation_invalid"},
		"list at the margin":      {"a:\n- q7canary\n", "2:1: indentation_invalid"},
		"mapping in a list":       {"a:\n  - q7canary: 1\n", "2:5: scalar_ambiguous"},
		"list in a list":          {"a:\n  - [q7canary]\n", "2:5: sequence_item_unsupported"},
		"member after an item":    {"a:\n  - b\n  q7canary: 1\n", "3:3: sequence_item_unsupported"},
		"no space after a dash":   {"a:\n  - b\n  -q7canary\n", "3:3: sequence_item_unsupported"},
		"duplicate key":           {"q7canary: 1\nb: 2\nq7canary: 3\n", "3:1: duplicate_key"},
		"plain and quoted":        {"q7canary: 1\n\"q7canary\": 2\n", "2:1: duplicate_key"},
		"duplicate in a flow":     {"a: {q7canary: 1, 'q7canary': 2}\n", "1:18: duplicate_key"},
		"complex key":             {"? q7canary\n: 1\n", "1:1: complex_key_unsupported"},
		"complex key in a flow":   {"a: {? q7canary : 1}\n", "1:5: complex_key_unsupported"},
		"merge key":               {"a: 1\n<<: {q7canary: 1}\n", "2:1: merge_key_unsupported"},
		"quoted merge key":        {"a: 1\n\"<<\": {q7canary: 1}\n", "2:1: merge_key_unsupported"},
		"long key":                {strings.Repeat("q7canary", 129) + ": 1\n", "1:1: key_too_long"},
		"no space after a colon":  {"q7canary:1\n", "1:1: syntax_invalid"},
		"flow over two lines":     {"a: [q7canary,\n  b]\n", "1:4: flow_multiline_unsupported"},
		"flow cut by a comment":   {"a: {b: q7canary # }\n", "1:4: flow_multiline_unsupported"},
		"open flow":               {"a: {\n", "1:4: flow_multiline_unsupported"},
		"flow three deep":         {"a: [[[q7canary]]]\n", "1:6: flow_depth_limit"},
		"text after a flow":       {"a: [b] q7canary\n", "1:8: syntax_invalid"},
		"flow as a key":           {"[q7canary]: 1\n", "1:1: scalar_ambiguous"},
		"quoted item without ,":   {"a: ['b' q7canary]\n", "1:9: syntax_invalid"},
		"pair in a list":          {"a: [q7canary: 1]\n", "1:13: syntax_invalid"},
		"tight pair":              {"a: {\"q7canary\":1}\n", "1:5: syntax_invalid"},
		"flow key without value":  {"a: {q7canary}\n", "1:5: syntax_invalid"},
		"empty item":              {"a: [q7canary,,b]\n", "1:14: scalar_ambiguous"},
		"anchor":                  {"a: &q7canary b\n", "1:4: anchor_unsupported"},
		"alias":                   {"a: *q7canary\n", "1:4: alias_unsupported"},
		"tag":                     {"a: !!str q7canary\n", "1:4: tag_unsupported"},
		"literal":                 {"a: |\n  q7canary\n", "1:4: block_scalar_unsupported"},
		"folded":                  {"a: >-\n  q7canary\n", "1:4: block_scalar_unsupported"},
		"escape":                  {"a: \"q7canary\\n\"\n", "1:13: escape_unsupported"},
		"escape at the end":       {"a: \"q7canary\\", "1:13: escape_unsupported"},
		"open double quote":       {"a: \"q7canary\n", "1:4: quote_unclosed"},
		"open single quote":       {"a: 'q7canary''\n", "1:4: quote_unclosed"},
		"text after a quote":      {"a: 'b'q7canary\n", "1:7: syntax_invalid"},
		"colon in a scalar":       {"a: q7canary: b\n", "1:4: scalar_ambiguous"},
		"colon at the end":        {"a: q7canary:\n", "1:4: scalar_ambiguous"},
		"hash that can be text":   {"a: q7canary #5 b\n", "1:4: scalar_ambiguous"},
		"colon in a flow":         {"a: [q7canary:b]\n", "1:5: scalar_ambiguous"},
		"question mark in a flow": {"a: [q7canary?]\n", "1:5: scalar_ambiguous"},
		"bracket in a flow":       {"a: [q7canary[0]]\n", "1:5: scalar_ambiguous"},
		"nine deep":               {deep + strings.Repeat("  ", 9) + "x: 1\n", "9:17: depth_limit"},
		"nine deep by a flow":     {deep[:strings.LastIndex(strings.TrimSuffix(deep, "\n"), "\n")+1-len(marker)-2] + marker + ": {x: 1}\n", "8:25: depth_limit"},
	} {
		_, err := Parse([]byte(tc.file))
		var refusal *Error
		if !errors.As(err, &refusal) || !strings.HasPrefix(err.Error(), tc.want+": ") {
			t.Errorf("%s: %v, want %s", name, err, tc.want)
		} else if strings.Contains(err.Error(), marker) {
			t.Errorf("%s: the diagnostic repeats the file: %v", name, err)
		}
	}
}

// The scalars that a YAML 1.1 or 1.2 reader resolves, and some neighbors.
func TestScalars(t *testing.T) {
	refused := strings.Fields(`~ null Null NULL nULL true True FALSE yes Yes NO no on Off y N = <<
		0 1 -1 +1 01 0777 08 1_000 1,000 0b101 -0x1F 0o17 0x_1 190:20:30 0:30 1:30.5
		1.0 1. .5 . 1e3 1E+3 6.02e23 1.2.3 -.5 +.inf -.Inf .INF .nan .NaN
		2001-12-14 2001-1-1 2001-12-14t21:59:43.10-05:00 2001-12-14T21:59:43Z
		- -a ?a :a @a %a #a`)
	refused = append(refused, "", "2001-12-14 21:59:43 +1", "`a")
	for _, text := range refused {
		if !Ambiguous(text) {
			t.Errorf("%q is accepted without quotes", text)
		}
		for _, n := range []*Node{{Text: text, Style: SingleQuoted}, {Text: text, Style: DoubleQuoted}} {
			if got, err := n.AsString(); err != nil || got != text {
				t.Errorf("%q with quotes: %q %v", text, got, err)
			}
		}
	}
	for _, text := range strings.Fields("yess nope none nil NaN inf 1a 1.2.3-rc1 0xg 1-2 12:60:99 v1 _1 2001-12 open") {
		if Ambiguous(text) {
			t.Errorf("%q needs quotes", text)
		}
	}
	for text, want := range map[string]bool{
		"0": true, "1": true, "-1": true, "999999999999999999": true, "-999999999999999999": true,
		"1000000000000000000": false, "-0": false, "01": false, "+1": false, "1_0": false, "0x1": false, "1.0": false, "": false, "a": false,
	} {
		if _, err := (&Node{Text: text}).AsInteger(); (err == nil) != want {
			t.Errorf("integer %q: %v", text, err)
		}
		if _, err := (&Node{Text: text, Style: DoubleQuoted}).AsInteger(); err == nil {
			t.Errorf("a quoted %q is an integer", text)
		}
	}
	for _, kind := range []Kind{Mapping, Sequence} {
		n := &Node{Kind: kind}
		_, err := n.AsString()
		_, err2 := n.AsInteger()
		if err == nil || err2 == nil {
			t.Errorf("a collection is a scalar: %v %v", err, err2)
		}
	}
}

func TestQuote(t *testing.T) {
	for text, want := range map[string]string{
		"deleted_at IS NULL": "deleted_at IS NULL", "SUM(CASE WHEN status = 2 THEN 1 END)": "SUM(CASE WHEN status = 2 THEN 1 END)",
		"no": `"no"`, "1": `"1"`, "": `""`, " a": `" a"`, "a ": `"a "`, "a, b": `"a, b"`, "a: b": `"a: b"`, "a #b": `"a #b"`, "it's": "it's",
		`a "b" \c`: `a "b" \c`, `"b" \c`: `"\"b\" \\c"`, "'a'": `"'a'"`, "x <> 'a b'": "x <> 'a b'", "$tenant": "$tenant", "café": "café", "a\tb": "\"a\tb\"",
	} {
		got, err := Quote(text)
		if err != nil || got != want {
			t.Errorf("%q: %s %v, want %s", text, got, err, want)
		}
	}
	for _, text := range []string{"a\nb", "a\rb", "a\x00", "a\u2028b", "\xff"} {
		if got, err := Quote(text); err == nil {
			t.Errorf("%q is written as %q", text, got)
		}
	}
}

func TestAt(t *testing.T) {
	root, err := Parse([]byte("a:\n  b/c:\n    - x\n    - {k: v}\n"))
	if err != nil {
		t.Fatal(err)
	}
	for pointer, want := range map[string][2]int{
		"": {1, 1}, "/a": {1, 1}, "/a/b~1c": {2, 3}, "/a/b~1c/1": {4, 7}, "/a/b~1c/1/k": {4, 8}, "/a/b~1c/7": {2, 3}, "/a/none/x": {1, 1},
	} {
		if n := root.At(pointer); n.Line != want[0] || n.Col != want[1] {
			t.Errorf("%q: %d:%d, want %v", pointer, n.Line, n.Col, want)
		}
	}
}
