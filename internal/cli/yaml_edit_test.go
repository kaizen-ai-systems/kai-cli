package cli

import (
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/kaizen-ai-systems/kai-cli/internal/kyaml"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// codes is an enum with empty labels.
func codesOf(kind string, codes ...string) *kaizen.AkumaColumnEnum {
	enum := &kaizen.AkumaColumnEnum{Type: kind, Values: map[string]string{}}
	for _, code := range codes {
		enum.Values[code] = ""
	}
	return enum
}

const editedFile = `# ours
version: 1
tables:
  public:
    invoices:
      requiredFilters:
        - deleted_at IS NULL # soft deletes
      columns:
        status:
          enum:
            type: integer
            values: {0: draft, 1: 'it''s, {open}'} # codes
        kind:
          enum:
            type: string
            values:
              a: first
              "no": second
        total:
          unit: {unit: minor, scale: 2}
        # last column
    empty: {} # nothing yet
measures: {}
`

const columnsFile = "version: 1\ntables:\n  public:\n    t:\n      columns:\n"

// keepsValues holds that every value of a file is in the edited one at its path. Only
// an empty one can have been filled in.
func keepsValues(t *testing.T, name, before, after string) {
	t.Helper()
	a, err := kyaml.Parse([]byte(before))
	if err != nil {
		t.Fatal(name, err)
	}
	b, err := kyaml.Parse([]byte(after))
	if err != nil {
		t.Errorf("%s: %v in %s", name, err, after)
		return
	}
	var compare func(path string, a, b *kyaml.Node)
	compare = func(path string, a, b *kyaml.Node) {
		empty := a.Kind == kyaml.Scalar && a.Text == ""
		if b == nil || !empty && (a.Kind != b.Kind || a.Text != b.Text || a.Style != b.Style) || len(a.Items) != 0 && len(a.Items) != len(b.Items) {
			t.Errorf("%s: %s was %+v and is %+v", name, path, a, b)
			return
		}
		for i := range a.Items {
			compare(path+"/"+strconv.Itoa(i), a.Items[i], b.Items[i])
		}
		for _, m := range a.Members {
			compare(path+"/"+m.Key.Text, m.Value, b.Get(m.Key.Text))
		}
	}
	compare("", a, b)
}

// Each edit gives a file that parses, adds lines at the right place, and leaves
// every other line as it was. git applies its diff to the same bytes.
func TestAddCodes(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, file, table, column string
		enum                      *kaizen.AkumaColumnEnum
		notes                     []string
		added                     string // the + lines of the diff
		removed                   string
	}{
		{"into braces", editedFile, "public.invoices", "status", codesOf("integer", "0", "10", "2"), nil,
			"            values: {0: draft, 1: 'it''s, {open}', 2: \"\", 10: \"\"} # codes\n", "            values: {0: draft, 1: 'it''s, {open}'} # codes\n"},
		{"into a block", editedFile, "public.invoices", "kind", codesOf("string", "a", "b", "yes"), []string{"from planner statistics, may be incomplete"},
			"              # from planner statistics, may be incomplete\n              b: \"\"\n              \"yes\": \"\"\n", ""},
		{"a column with a unit", editedFile, "public.invoices", "total", codesOf("integer", "1"), nil,
			"          enum:\n            type: integer\n            values:\n              1: \"\"\n", ""},
		{"a new column", editedFile, "public.invoices", "phase", codesOf("string", "x"), []string{"a note"},
			"        # a note\n        phase:\n          enum:\n            type: string\n            values:\n              x: \"\"\n", ""},
		{"an empty table", editedFile, "public.empty", "type", codesOf("integer", "1"), nil,
			"    empty: # nothing yet\n      columns:\n        type:\n          enum:\n            type: integer\n            values:\n              1: \"\"\n", "    empty: {} # nothing yet\n"},
		{"another schema", editedFile, "crm.leads", "stage", codesOf("", ""), nil,
			"  crm:\n    leads:\n      columns:\n        stage:\n          enum:\n            type: \"\"\n            values: {}\n", ""},
		{"no tables", "version: 1", "public.t", "status", codesOf("integer", "1"), nil,
			"version: 1\ntables:\n  public:\n    t:\n      columns:\n        status:\n          enum:\n            type: integer\n            values:\n              1: \"\"\n", "version: 1\n"},
		{"empty tables", "version: 1\ntables: {}\n", "public.t", "status", codesOf("integer", "1"), nil,
			"tables:\n  public:\n    t:\n      columns:\n        status:\n          enum:\n            type: integer\n            values:\n              1: \"\"\n", "tables: {}\n"},
		{"an open type", "version: 1\ntables:\n  public:\n    t:\n      columns:\n        status:\n          enum:\n            type: \"\"\n            values: {}\n", "public.t", "status", codesOf("integer", "1", "-1"), nil,
			"            type: integer\n            values:\n              -1: \"\"\n              1: \"\"\n", "            type: \"\"\n            values: {}\n"},
		// Without quotes, the empty type is where its comment starts.
		{"an open type with a comment", columnsFile + "        status:\n          enum:\n            type: # infer\n            values: {1: a}\n", "public.t", "status", codesOf("integer", "1"), nil,
			"            type: integer # infer\n", "            type: # infer\n"},
		{"an open type with a comment further on", columnsFile + "        status:\n          enum:\n            type:    # infer\n            values: {}\n", "public.t", "status", codesOf("string", "a"), []string{"a note"},
			"            type: string # infer\n            values:\n              # a note\n              a: \"\"\n", "            type:    # infer\n            values: {}\n"},
		{"an open type in quotes, with a comment", columnsFile + "        status:\n          enum:\n            type: '' # infer\n            values: {1: a}\n", "public.t", "status", codesOf("integer", "1", "2"), nil,
			"            type: integer # infer\n            values: {1: a, 2: \"\"}\n", "            type: '' # infer\n            values: {1: a}\n"},
		{"an open type without a space", columnsFile + "        status:\n          enum:\n            type:\n            values: {1: a}\n", "public.t", "status", codesOf("integer", "1"), nil,
			"            type: integer\n", "            type:\n"},
		{"a comment and no known type", columnsFile + "        status:\n          enum:\n            type: # infer\n            values: {1: a}\n", "public.t", "status", codesOf("", "1", "2"), nil,
			"            values: {1: a, \"2\": \"\"}\n", "            values: {1: a}\n"},
		{"nothing missing", editedFile, "public.invoices", "status", codesOf("integer", "1"), nil, "", ""},
		// A note needs a line of its own, so braces that get one become a block.
		{"into braces, with notes", editedFile, "public.invoices", "status", codesOf("integer", "0", "10", "2"), []string{"from planner statistics, may be incomplete", "1 more value not listed"},
			"            values: # codes\n              0: draft\n              1: 'it''s, {open}'\n              # from planner statistics, may be incomplete\n              # 1 more value not listed\n              2: \"\"\n              10: \"\"\n",
			"            values: {0: draft, 1: 'it''s, {open}'} # codes\n"},
		{"nothing missing, with notes", editedFile, "public.invoices", "status", codesOf("integer", "1"), []string{"a note"}, "", ""},
		{"an enum in braces", columnsFile + "        status:\n          enum: {type: integer, values: {}}\n", "public.t", "status", codesOf("integer", "1"), []string{"a note"},
			"          enum:\n            type: integer\n            values:\n              # a note\n              1: \"\"\n", "          enum: {type: integer, values: {}}\n"},
		{"an enum in braces, with codes", columnsFile + "        status:\n          enum: { type: string, values: {\"a, b\": 'it''s {1}', é: \"\\\"}\" }, } # ours\n", "public.t", "status", codesOf("string", "z"), nil,
			"          enum: # ours\n            type: string\n            values: {\"a, b\": 'it''s {1}', é: \"\\\"}\", z: \"\"}\n", "          enum: { type: string, values: {\"a, b\": 'it''s {1}', é: \"\\\"}\" }, } # ours\n"},
		{"an enum in braces, nothing missing", columnsFile + "        status:\n          enum: {type: integer, values: {1: a}}\n", "public.t", "status", codesOf("integer", "1"), []string{"a note"}, "", ""},
		{"an open type in braces", columnsFile + "        status:\n          enum: {type: , values: {1: a}}\n", "public.t", "status", codesOf("integer", "1"), nil,
			"          enum:\n            type: integer\n            values: {1: a}\n", "          enum: {type: , values: {1: a}}\n"},
		{"a column in braces", columnsFile + "        total: {unit: {unit: minor, scale: 2}}\n        z: {timestamp: utc}\n", "public.t", "total", codesOf("integer", "1"), []string{"a note"},
			"        total:\n          unit: {unit: minor, scale: 2}\n          # a note\n          enum:\n            type: integer\n            values:\n              1: \"\"\n", "        total: {unit: {unit: minor, scale: 2}}\n"},
		{"columns in braces", "version: 1\ntables:\n  public:\n    t:\n      columns: {a: {timestamp: utc}, b: {timestamp: utc,}}", "public.t", "b", codesOf("integer", "1"), nil,
			"      columns:\n        a: {timestamp: utc}\n        b:\n          timestamp: utc\n          enum:\n            type: integer\n            values:\n              1: \"\"\n", "      columns: {a: {timestamp: utc}, b: {timestamp: utc,}}\n"},
		{"a table in braces", "version: 1\ntables:\n  public:\n    t: {requiredFilters: [\"kind = 'a, b'\", deleted_at IS NULL], columns: {}}\n", "public.t", "status", codesOf("integer", "1"), nil,
			"    t:\n      requiredFilters: [\"kind = 'a, b'\", deleted_at IS NULL]\n      columns:\n        status:\n          enum:\n            type: integer\n            values:\n              1: \"\"\n", "    t: {requiredFilters: [\"kind = 'a, b'\", deleted_at IS NULL], columns: {}}\n"},
		{"a schema in braces", "version: 1\ntables:\n  public: {t: {}}\n", "public.u", "status", codesOf("integer", "1"), nil,
			"  public:\n    t: {}\n    u:\n      columns:\n        status:\n          enum:\n            type: integer\n            values:\n              1: \"\"\n", "  public: {t: {}}\n"},
		{"all tables in braces", "version: 1\ntables: {public: {t: }} # none yet\n", "public.t", "status", codesOf("integer", "1"), nil,
			"tables: # none yet\n  public:\n    t:\n      columns:\n        status:\n          enum:\n            type: integer\n            values:\n              1: \"\"\n", "tables: {public: {t: }} # none yet\n"},
	} {
		if c.column == "stage" {
			c.enum.Values = nil
		}
		schema, table, _ := strings.Cut(c.table, ".")
		for _, eol := range []string{"\n", "\r\n"} {
			before := strings.ReplaceAll(c.file, "\n", eol)
			after, err := addCodes([]byte(before), schema, table, c.column, c.enum, c.notes)
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
				continue
			}
			keepsValues(t, c.name, before, string(after))
			diff := unifiedDiff("kai.meanings.yaml", before, string(after), false)
			var added, removed string
			for _, line := range strings.SplitAfter(strings.ReplaceAll(diff, "\r\n", "\n"), "\n") {
				if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++ ") {
					added += line[1:]
				} else if strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "--- ") {
					removed += line[1:]
				}
			}
			if eol == "\n" && (added != c.added || removed != c.removed) {
				t.Errorf("%s:\n%s", c.name, diff)
			}
			if (diff == "") != (c.added == "") {
				t.Errorf("%s: diff %q", c.name, diff)
			}
			if diff == "" {
				continue
			}
			t.Chdir(t.TempDir())
			writeTicketFile(t, "kai.meanings.yaml", before)
			writeTicketFile(t, "diff", diff)
			if out, err := exec.Command(git, "apply", "--whitespace=nowarn", "diff").CombinedOutput(); err != nil {
				t.Errorf("%s: git apply: %v %s\n%s", c.name, err, out, diff)
			} else if got, _ := os.ReadFile("kai.meanings.yaml"); string(got) != string(after) {
				t.Errorf("%s: git made %q, kai %q", c.name, got, after)
			}
		}
	}
	for _, c := range []struct{ file, table, column, want string }{
		{editedFile, "public.invoices", "kind", "15:19: invalid_value"}, // a string, and the database has integers
		// The place is the one in the file of the user, also where kai would expand it.
		{columnsFile + "        status:\n          enum: {type: string, values: {a: b}}\n", "public.t", "status", "7:24: invalid_value"},
		{columnsFile + "        status:\n          enum: {values: {1: b}}\n", "public.t", "status", "7:17: missing_member"},
		{"version: 1\ntables:\n  public:\n    t:\n      columns:\n        status:\n          enum:\n            values: {}\n", "public.t", "status", "8:13: missing_member"},
		{"version: 1\ntables: none\n", "public.t", "status", "2:9: invalid_type"},
		{"version: 1\ntables:\n\tpublic: {}\n", "public.t", "status", "3:1: tab_unsupported"},
	} {
		schema, table, _ := strings.Cut(c.table, ".")
		if _, err := addCodes([]byte(c.file), schema, table, c.column, codesOf("integer", "1"), nil); err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("%s: %v, want %s", c.file, err, c.want)
		}
	}
}

// The check after an edit looks at the type too, not only at the codes.
func TestWritten(t *testing.T) {
	path := []string{"tables", "public", "t", "columns", "status", "enum"}
	for line, want := range map[string]bool{"type: integer # infer": true, "type:  integer# infer": false, "type: string": false, "type: # infer": false, "type: {}": false, "kind: integer": false} {
		text := []byte(columnsFile + "        status:\n          enum:\n            " + line + "\n            values: {1: a}\n")
		if got := written(text, path, codesOf("integer", "1")); got != want {
			t.Errorf("%s: %t", line, got)
		}
		if got := written(text, path, codesOf("integer", "1", "2")); got {
			t.Errorf("%s: a code is missing", line)
		}
	}
	open := []byte(columnsFile + "        status:\n          enum:\n            type: \"\"\n            values: {1: a}\n")
	if !written(open, path, codesOf("", "1")) { // no database, so nobody knows the type
		t.Error("an open type")
	}
}

func TestReplaceFile(t *testing.T) {
	t.Chdir(t.TempDir())
	writeTicketFile(t, "file", "old")
	if err := os.Chmod("file", 0o640); err != nil {
		t.Fatal(err)
	}
	err := os.Symlink("file", "link")
	if err != nil && runtime.GOOS == "windows" && os.Getenv("CI") == "" {
		t.Skip("Windows did not let the test make a symbolic link:", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := replaceFile("link", []byte("new")); err != nil {
		t.Fatal(err)
	}
	link, _ := os.Lstat("link")
	info, err := os.Stat("file")
	if data, _ := os.ReadFile("file"); err != nil || string(data) != "new" || runtime.GOOS != "windows" && info.Mode().Perm() != 0o640 || link.Mode()&os.ModeSymlink == 0 {
		t.Fatal(string(data), info.Mode(), link.Mode(), err)
	}
	if err := replaceFile(".", nil); err == nil {
		t.Error("a directory was replaced")
	}
	left, _ := os.ReadDir(".")
	if len(left) != 2 {
		t.Error(left)
	}
}
