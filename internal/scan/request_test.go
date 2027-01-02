package scan

import (
	"cmp"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
)

//go:embed testdata
var fixtures embed.FS

func testdata(t *testing.T, name string) []byte {
	t.Helper()
	data, err := fixtures.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

type vector struct {
	Name       string
	Body       string
	BodyBase64 string
	Problems   []Problem
}

func vectors(t *testing.T) (out []vector) {
	t.Helper()
	if err := json.Unmarshal(testdata(t, "request_vectors.json"), &out); err != nil || len(out) != 109 {
		t.Fatalf("%d vectors: %v", len(out), err)
	}
	return out
}

func TestScanValidatorVectors(t *testing.T) {
	for _, v := range vectors(t) {
		body := []byte(v.Body)
		if v.BodyBase64 != "" {
			var err error
			if body, err = base64.StdEncoding.DecodeString(v.BodyBase64); err != nil {
				t.Fatal(err)
			}
		}
		if got := validateTryRequest(body); len(got)+len(v.Problems) > 0 && !reflect.DeepEqual(got, v.Problems) {
			t.Errorf("%s: got %v, want %v", v.Name, got, v.Problems)
		}
	}
	// The server answers 413 before it reads a request, so no vector has this one.
	full := testdata(t, "full.postgres.request.json")
	fits := append(full, strings.Repeat(" ", maxRequestBytes-len(full))...)
	if got := validateTryRequest(fits); got != nil {
		t.Errorf("256 KiB: %v", got)
	}
	if got := validateTryRequest(append(fits, ' ')); len(got) != 1 || got[0].Code != "too_large" {
		t.Errorf("one byte more: %v", got)
	}
}

// Every problem that the server reports is one that kai can print, and no other text.
func TestRefusedHasEveryProblem(t *testing.T) {
	refused := func(problems ...Problem) (string, string) {
		t.Helper()
		body, err := json.Marshal(map[string]any{"error": "canary prose", "code": "try_request_invalid", "problems": problems})
		if err != nil {
			t.Fatal(err)
		}
		return Refused(400, "", body)
	}
	lists := [][]Problem{{{"/tables", "too_many_columns"}}, {{"/tables", "too_many_foreign_keys"}}} // of TestScanValidatorTotals
	for _, v := range vectors(t) {
		if len(v.Problems) > 0 {
			lists = append(lists, v.Problems)
		}
	}
	if len(lists) != 2+89 {
		t.Fatalf("%d vectors have a problem", len(lists)-2)
	}
	for _, path := range []string{"", "/tables/99", "/tables/10/columns/63/class", "/tables/0/primaryKey/15", "/tables/0/foreignKeys/31/refColumns/15", "/tables/0/foreignKeys/9/columns/9"} {
		lists = append(lists, []Problem{{path, "value"}})
	}
	for _, problems := range lists {
		want := "The Kaizen API refused the scan request.\n"
		for _, p := range problems {
			want += "  " + cmp.Or(p.Path, "the request") + ": " + p.Code + "\n"
		}
		if code, sentence := refused(problems...); code != "try_request_invalid" || sentence != want+"Nothing is claimed about these tables." {
			t.Errorf("%v: %s %s", problems, code, sentence)
		}
	}
	for _, p := range []Problem{
		{"/schema", "value"}, {"/schemaversion", "value"}, {"/schemaVersions", "value"}, {"schemaVersion", "value"}, {"/", "value"}, {"/schemaVersion/", "value"}, {"/schemaVersion\n", "value"},
		{"/tables/canary", "value"}, {"/tables/100000", "value"}, {"/tables/0/name canary", "value"}, {"canary prose", "value"},
		// Names of the request in places where it has none.
		{"/schemaVersion/name", "value"}, {"/tables/name", "value"}, {"/0", "value"}, {"/name", "value"}, {"/columns", "value"}, {"/dialect/0", "value"}, {"/tables/tables", "value"}, {"/tables/0/0", "value"},
		{"/tables/0/class", "value"}, {"/tables/0/refTable", "value"}, {"/tables/0/name/0", "value"}, {"/tables/0/columns/name", "value"}, {"/tables/0/columns/0/refTable", "value"}, {"/tables/0/columns/0/name/0", "value"},
		{"/tables/0/primaryKey/0/name", "value"}, {"/tables/0/foreignKeys/refTable", "value"}, {"/tables/0/foreignKeys/0/name", "value"}, {"/tables/0/foreignKeys/0/refTable/0", "value"}, {"/tables/0/foreignKeys/0/columns/0/name", "value"},
		{"/tables/0/tables/0", "value"}, {"/tables/", "value"}, {"/tables/0/", "value"}, {"//tables", "value"},
		// Indexes that no request of kai has, and that no JSON pointer spells so.
		{"/tables/100", "value"}, {"/tables/0/columns/64", "value"}, {"/tables/0/primaryKey/16", "value"}, {"/tables/0/foreignKeys/32", "value"}, {"/tables/0/foreignKeys/0/columns/16", "value"}, {"/tables/00", "value"}, {"/tables/01/name", "value"}, {"/tables/-1", "value"},
		// kai has this code for its own request. The API answers 413 then.
		{"", "too_large"}, {"/tables", "too_large"}, {"/tables", "try_request_invalid"},
		{"/schemaVersion", ""}, {"/schemaVersion", "canary"}, {"/schemaVersion", "Value"}, {"/schemaVersion", "value canary"}, {"/schemaVersion", "value\n"},
	} {
		// Also next to a problem that is known.
		for _, problems := range [][]Problem{{p}, {{"/schemaVersion", "value"}, p}} {
			if code, sentence := refused(problems...); code != "not_a_scan_service" || sentence != "This API did not answer as a scan service (HTTP 400)." {
				t.Errorf("%q: %s %s", problems, code, sentence)
			}
		}
	}
}

// A refusal has the members that the API documents for its status, and a code of it.
func TestRefusedStructure(t *testing.T) {
	const invalid = `{"error":"x","code":"try_request_invalid","problems":[{"path":"/tables","code":"value"}]}`
	codes := map[string]int{"try_request_invalid": 400, "try_method_not_allowed": 405, "try_body_timeout": 408, "try_body_too_large": 413, "try_content_type": 415,
		"try_rate_limited": 429, "try_already_running": 429, "try_overloaded": 503, "try_unavailable": 503}
	accepted := 0
	for code, status := range codes {
		for _, at := range []int{400, 401, 404, 405, 408, 409, 413, 415, 422, 429, 500, 502, 503, 504} {
			for body, whole := range map[string]bool{
				`{"error":"x","code":"` + code + `"}`:                                          at != 400,
				`{"error":"x","code":"` + code + `","problems":[{"path":"","code":"syntax"}]}`: at == 400,
			} {
				got, sentence := Refused(at, "", []byte(body))
				if want := at == status && whole; (got == code) != want || !want && (got != "not_a_scan_service" || !strings.HasPrefix(sentence, "This API did not answer as a scan service (HTTP ")) {
					t.Errorf("%d %s: %s %s", at, body, got, sentence)
				} else if want {
					accepted++
				}
			}
		}
	}
	if code, _ := Refused(400, "", []byte(invalid)); code != "try_request_invalid" || accepted != len(codes) {
		t.Errorf("%s, and %d of %d codes accepted", code, accepted, len(codes))
	}
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"no path":                {400, strings.Replace(invalid, `"path":"/tables",`, ``, 1)},
		"no path of the second":  {400, strings.Replace(invalid, `}]`, `},{"code":"value"}]`, 1)},
		"null path":              {400, strings.Replace(invalid, `"/tables"`, `null`, 1)},
		"path of another type":   {400, strings.Replace(invalid, `"/tables"`, `["/tables"]`, 1)},
		"path in another case":   {400, strings.Replace(invalid, `"path"`, `"Path"`, 1)},
		"no code of a problem":   {400, strings.Replace(invalid, `,"code":"value"`, ``, 1)},
		"no error":               {400, strings.Replace(invalid, `"error":"x",`, ``, 1)},
		"null error":             {400, strings.Replace(invalid, `"x"`, `null`, 1)},
		"empty error":            {400, strings.Replace(invalid, `"x"`, `""`, 1)},
		"error in another case":  {400, strings.Replace(invalid, `"error"`, `"Error"`, 1)},
		"error of another type":  {400, strings.Replace(invalid, `"x"`, `{"message":"x"}`, 1)},
		"no code":                {400, strings.Replace(invalid, `"code":"try_request_invalid",`, ``, 1)},
		"no problems":            {400, `{"error":"x","code":"try_request_invalid"}`},
		"an empty list":          {400, `{"error":"x","code":"try_request_invalid","problems":[]}`},
		"null problems":          {400, `{"error":"x","code":"try_request_invalid","problems":null}`},
		"eleven problems":        {400, strings.Replace(invalid, `]`, strings.Repeat(`,{"path":"","code":"value"}`, 10)+`]`, 1)},
		"another member":         {400, strings.Replace(invalid, `"error"`, `"detail":"x","error"`, 1)},
		"another problem member": {400, strings.Replace(invalid, `"path"`, `"detail":"x","path"`, 1)},
		"repeated member":        {400, strings.Replace(invalid, `"error"`, `"error":"y","error"`, 1)},
		"no error, 413":          {413, `{"code":"try_body_too_large"}`},
		"empty error, 429":       {429, `{"error":"","code":"try_rate_limited"}`},
		"empty list, 429":        {429, `{"error":"x","code":"try_rate_limited","problems":[]}`},
		"null problems, 503":     {503, `{"error":"x","code":"try_overloaded","problems":null}`},
		"a code in another case": {503, `{"error":"x","code":"TRY_OVERLOADED"}`},
		"the code of a problem":  {400, strings.Replace(invalid, `try_request_invalid`, `value`, 1)},
		"two values":             {503, `{"error":"x","code":"try_overloaded"}{}`},
		"a list":                 {503, `[{"error":"x","code":"try_overloaded"}]`},
	} {
		if tc.body == invalid {
			t.Errorf("%s: nothing changed", name)
		}
		if code, sentence := Refused(tc.status, "5", []byte(tc.body)); code != "not_a_scan_service" || sentence != fmt.Sprintf("This API did not answer as a scan service (HTTP %d).", tc.status) {
			t.Errorf("%s: %s %s", name, code, sentence)
		}
	}
}

// What follows the part that kai reads can be anything, so an answer that is cut there is
// no refusal, even when its beginning is a whole one.
func TestRefusedLength(t *testing.T) {
	for status, body := range map[int]string{
		400: `{"error":"x","code":"try_request_invalid","problems":[{"path":"/tables","code":"value"}]}`,
		503: `{"error":"x","code":"try_overloaded"}`,
	} {
		padded := body + strings.Repeat(" ", MaxAnswerBytes-len(body))
		if code, _ := Refused(status, "", []byte(padded)); !strings.HasPrefix(code, "try_") {
			t.Errorf("2 MiB, %d: %s", status, code)
		}
		answer := padded + ` {"error":"y","code":"canary"}`
		for name, read := range map[string]string{"one byte more": answer[:MaxAnswerBytes+1], "all of it": answer} {
			if code, sentence := Refused(status, "5", []byte(read)); code != "not_a_scan_service" || sentence != fmt.Sprintf("This API did not answer as a scan service (HTTP %d).", status) {
				t.Errorf("%s, %d: %s %s", name, status, code, sentence)
			}
		}
	}
}

// The totals over all tables have no vector.
func TestScanValidatorTotals(t *testing.T) {
	build := func(tables, columns, keys int) []byte {
		r := tryRequest{SchemaVersion: 1, Dialect: "postgres", TenantColumn: "c0", TenantValueType: "text"}
		for i := range tables {
			table := tryTable{Name: "s.t" + strings.Repeat("x", i), PrimaryKey: []string{}, ForeignKeys: []tryForeignKey{}}
			for c := range columns {
				table.Columns = append(table.Columns, tryColumn{"c" + string(rune('0'+c/10)) + string(rune('0'+c%10)), "text"})
			}
			table.Columns[0].Name = "c0"
			for range keys {
				table.ForeignKeys = append(table.ForeignKeys, tryForeignKey{[]string{"c0"}, "s.t", []string{"c0"}})
			}
			r.Tables = append(r.Tables, table)
		}
		body, _ := json.Marshal(r)
		return body
	}
	for _, tc := range []struct {
		tables, columns, keys int
		code                  string
	}{{40, 50, 25, ""}, {41, 49, 0, "too_many_columns"}, {40, 1, 26, "too_many_foreign_keys"}} {
		got := validateTryRequest(build(tc.tables, tc.columns, tc.keys))
		if tc.code == "" && got != nil || tc.code != "" && !reflect.DeepEqual(got, []Problem{{"/tables", tc.code}}) {
			t.Errorf("%+v: %v", tc, got)
		}
	}
}

// What the flag --tenant-col accepts, a request accepts, and nothing more.
func TestScanIdentifierGrammars(t *testing.T) {
	names := []string{"", "a", "A", "_", "__", "a1", "_1", "1a", "1", "org_id", "OrgId", "ORG_ID", "org-id", "org id", " org_id", "org_id ", "org.id",
		"public.org_id", `"OrgId"`, "org_id\n", "\norg_id", "org\tid", "örg_id", "org_ıd", "oｒg_id", "org_id\x00", "org$id", "$org", "org'id", "org`id", "org;id",
		"org--id", "org/*id", "org\\id", "org%id", "a*", "(a)", strings.Repeat("a", 62), strings.Repeat("a", 63), strings.Repeat("a", 64)}
	if len(names) != 40 {
		t.Fatal(len(names))
	}
	accepted := 0
	for _, name := range names {
		body, _ := json.Marshal(tryRequest{SchemaVersion: 1, Dialect: "postgres", TenantColumn: name, TenantValueType: "text",
			Tables: []tryTable{{Name: "s.t", Columns: []tryColumn{{name, "text"}}, PrimaryKey: []string{}, ForeignKeys: []tryForeignKey{}}}})
		ok := validateTryRequest(body) == nil
		if ok != config.ValidTicketIdentifier(name) {
			t.Errorf("%q: request %t", name, ok)
		}
		if ok {
			accepted++
		}
	}
	if accepted != 11 {
		t.Errorf("%d names accepted", accepted)
	}
}
