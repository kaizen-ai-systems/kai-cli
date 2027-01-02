// Package scan holds the logic of kai scan: what a schema shows on its own,
// which part of it is sent, and what an answer of the API may say. It opens no
// connection and makes no request.
//
// Invariants:
//
//  1. A request has names, classes and keys, and nothing else. It is built field
//     by field into tryRequest, never from a type of the SDK, and only of tables
//     that have the tenant column.
//  2. What the projection builds passes validateTryRequest, which has the rules
//     of the server. NewUploadPlan is the only way to a body.
//  3. An answer is used only after ParseAnswer has checked all of it. Every
//     sentence about it is a constant of this package.
//  4. The package has no template, no SQL parser and no text of a benchmark
//     statement. A statement of an answer is shown as text or stored as a JSON
//     string, and is never read, changed or run.
package scan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/kai-cli/internal/introspect"
	"github.com/kaizen-ai-systems/kai-cli/internal/strictjson"
)

// Limits are what a scan reads. They are larger than what it sends.
var Limits = introspect.Limits{Tables: 5_000, Columns: 100_000, ForeignKeys: 50_000, Views: 10_000}

// The bounds of a request. request_vectors.json pins them to the server's.
const (
	maxDepth        = 6
	maxTables       = 100
	maxColumns      = 2_000
	maxTableColumns = 64
	maxKeyColumns   = 16
	maxTableKeys    = 32
	maxForeignKeys  = 1_000
	maxRequestBytes = 256 << 10
	maxProblems     = 10
)

type tryRequest struct {
	SchemaVersion   int        `json:"schemaVersion"`
	Dialect         string     `json:"dialect"`
	TenantColumn    string     `json:"tenantColumn"`
	TenantValueType string     `json:"tenantValueType"`
	Tables          []tryTable `json:"tables"`
}

type tryTable struct {
	Name        string          `json:"name"`
	Columns     []tryColumn     `json:"columns"`
	PrimaryKey  []string        `json:"primaryKey"`
	ForeignKeys []tryForeignKey `json:"foreignKeys"`
}

type tryColumn struct {
	Name  string `json:"name"`
	Class string `json:"class"`
}

type tryForeignKey struct {
	Columns    []string `json:"columns"`
	RefTable   string   `json:"refTable"`
	RefColumns []string `json:"refColumns"`
}

func (t *tryTable) has(column string) bool {
	return slices.ContainsFunc(t.Columns, func(c tryColumn) bool { return c.Name == column })
}

// table is the table of a name, or nil.
func (r *tryRequest) table(name string) *tryTable {
	for i := range r.Tables {
		if r.Tables[i].Name == name {
			return &r.Tables[i]
		}
	}
	return nil
}

// UploadPlan is the one value that the preview, the prompt, a dry run, the
// outputs and the request read. Nothing changes it after NewUploadPlan.
type UploadPlan struct {
	Destination string
	Body        []byte
	Bytes       int
	SHA256      string // of the destination, a line feed and the body

	request *tryRequest
}

// NewUploadPlan marshals the request once. An error means that kai built a
// request that the server would refuse.
func NewUploadPlan(destination string, request *tryRequest) (*UploadPlan, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	if problems := validateTryRequest(body); len(problems) > 0 {
		return nil, fmt.Errorf("kai built a scan request that its own check refuses (%s: %s). Nothing was sent", problems[0].Path, problems[0].Code)
	}
	sum := sha256.Sum256(append([]byte(destination+"\n"), body...))
	return &UploadPlan{Destination: destination, Body: body, Bytes: len(body), SHA256: hex.EncodeToString(sum[:]), request: request}, nil
}

// Columns is the number of columns in the plan.
func (p *UploadPlan) Columns() int { return p.request.columns() }

// Tables is the number of tables in the plan.
func (p *UploadPlan) Tables() int { return len(p.request.Tables) }

// Names are the names that the plan carries, one on each line.
func (p *UploadPlan) Names() string {
	var b strings.Builder
	fmt.Fprintln(&b, p.request.TenantColumn)
	for _, t := range p.request.Tables {
		fmt.Fprintln(&b, t.Name)
		for _, c := range t.Columns {
			fmt.Fprintln(&b, c.Name)
		}
	}
	return b.String()
}

func (r *tryRequest) columns() (n int) {
	for _, t := range r.Tables {
		n += len(t.Columns)
	}
	return n
}

// Problem is where a request breaks a rule. The path has indexes, never a name
// of the schema.
type Problem struct {
	Path string `json:"path"`
	Code string `json:"code"`
}

var classes = strings.Fields("integer decimal float text uuid boolean date timestamp time json binary")

// tenantClass is the class that a tenant column of the value type must have.
func tenantClass(dialect, valueType string) string {
	switch {
	case valueType == "int64":
		return "integer"
	case valueType == "uuid" && dialect == "postgres":
		return "uuid"
	}
	return "text"
}

func validDialect(v string) bool   { return v == "postgres" || v == "mysql" || v == "mariadb" }
func validValueType(v string) bool { return v == "uuid" || v == "text" || v == "int64" }

// systemSchema reports a schema whose tables the server does not take.
func systemSchema(dialect, schema string) bool {
	folded := strings.ToLower(schema)
	return strings.HasPrefix(folded, "pg_") || folded == "information_schema" ||
		dialect != "postgres" && slices.Contains(introspect.MySQLSystemSchemas, folded)
}

// validateTryRequest applies the rules of the server in the server's order.
func validateTryRequest(body []byte) []Problem {
	v := &validator{}
	switch {
	case len(body) > maxRequestBytes:
		v.add("", "too_large")
	case !strictjson.Valid(body):
		v.add("", "syntax")
	case depth(body) > maxDepth:
		v.add("", "too_deep")
	default:
		v.dec = json.NewDecoder(bytes.NewReader(body))
		v.dec.UseNumber()
		var r tryRequest
		v.request(&r)
		if len(v.found) == 0 {
			v.compare(&r)
		}
	}
	return v.found
}

func depth(body []byte) (deepest int) {
	open, quoted := 0, false
	for i := 0; i < len(body); i++ {
		switch c := body[i]; {
		case quoted && c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '{' || c == '[':
			open++
			deepest = max(deepest, open)
		case c == '}' || c == ']':
			open--
		}
	}
	return deepest
}

// validator reads the one shape of a request from valid JSON, so no token can
// fail.
type validator struct {
	dec   *json.Decoder
	found []Problem
}

func (v *validator) add(path, code string) {
	if len(v.found) < maxProblems {
		v.found = append(v.found, Problem{path, code})
	}
}

func (v *validator) token() json.Token {
	t, _ := v.dec.Token()
	return t
}

// skip reads what is left of the value that begins with t.
func (v *validator) skip(t json.Token) {
	for open := 0; ; t = v.token() {
		switch t {
		case json.Delim('{'), json.Delim('['):
			open++
		case json.Delim('}'), json.Delim(']'):
			open--
		}
		if open <= 0 {
			return
		}
	}
}

func (v *validator) begins(path string, want json.Delim) bool {
	t := v.token()
	if t != want {
		v.add(path, "wrong_type")
		v.skip(t)
	}
	return t == want
}

type member struct {
	name string
	read func(path string)
}

func (v *validator) object(path string, members ...member) {
	if !v.begins(path, '{') {
		return
	}
	seen := make(map[int]bool)
	for v.dec.More() {
		name := v.token()
		i := slices.IndexFunc(members, func(m member) bool { return m.name == name })
		if i >= 0 && !seen[i] {
			seen[i] = true
			members[i].read(path + "/" + members[i].name)
			continue
		}
		if i < 0 {
			v.add(path, "unknown_member")
		} else {
			v.add(path+"/"+members[i].name, "duplicate_member")
		}
		v.skip(v.token())
	}
	v.token()
	for i, m := range members {
		if !seen[i] {
			v.add(path+"/"+m.name, "missing_member")
		}
	}
}

func (v *validator) list(path string, least, most int, read func(path string)) {
	if !v.begins(path, '[') {
		return
	}
	n := 0
	for ; v.dec.More(); n++ {
		if n < most {
			read(fmt.Sprintf("%s/%d", path, n))
		} else {
			v.skip(v.token())
		}
	}
	v.token()
	if n < least {
		v.add(path, "too_few")
	} else if n > most {
		v.add(path, "too_many")
	}
}

func (v *validator) text(out *string, valid func(string) bool) func(string) {
	return func(path string) {
		t := v.token()
		value, ok := t.(string)
		if !ok {
			v.add(path, "wrong_type")
			v.skip(t)
		} else if !valid(value) {
			v.add(path, "value")
		}
		*out = value
	}
}

func (v *validator) names(out *[]string, least int) func(string) {
	return func(path string) {
		v.list(path, least, maxKeyColumns, func(path string) {
			var name string
			v.text(&name, config.ValidTicketIdentifier)(path)
			*out = append(*out, name)
		})
	}
}

func (v *validator) request(r *tryRequest) {
	v.object("",
		member{"schemaVersion", func(path string) {
			t := v.token()
			if _, ok := t.(json.Number); !ok {
				v.add(path, "wrong_type")
				v.skip(t)
			} else if t != json.Number("1") {
				v.add(path, "value")
			}
		}},
		member{"dialect", v.text(&r.Dialect, validDialect)},
		member{"tenantColumn", v.text(&r.TenantColumn, config.ValidTicketIdentifier)},
		member{"tenantValueType", v.text(&r.TenantValueType, validValueType)},
		member{"tables", func(path string) {
			v.list(path, 1, maxTables, func(path string) {
				var t tryTable
				v.table(path, &t)
				r.Tables = append(r.Tables, t)
			})
		}},
	)
}

func (v *validator) table(path string, t *tryTable) {
	v.object(path,
		member{"name", v.text(&t.Name, config.ValidTicketTable)},
		member{"columns", func(path string) {
			v.list(path, 1, maxTableColumns, func(path string) {
				var c tryColumn
				v.object(path, member{"name", v.text(&c.Name, config.ValidTicketIdentifier)},
					member{"class", v.text(&c.Class, func(class string) bool { return slices.Contains(classes, class) })})
				t.Columns = append(t.Columns, c)
			})
		}},
		member{"primaryKey", v.names(&t.PrimaryKey, 0)},
		member{"foreignKeys", func(path string) {
			v.list(path, 0, maxTableKeys, func(path string) {
				var key tryForeignKey
				v.object(path, member{"columns", v.names(&key.Columns, 1)},
					member{"refTable", v.text(&key.RefTable, config.ValidTicketTable)},
					member{"refColumns", v.names(&key.RefColumns, 1)})
				t.ForeignKeys = append(t.ForeignKeys, key)
			})
		}},
	)
}

// compare applies the rules about more than one member.
func (v *validator) compare(r *tryRequest) {
	tables := make(map[string]*tryTable)
	keys := 0
	for i := range r.Tables {
		t, at := &r.Tables[i], fmt.Sprintf("/tables/%d", i)
		keys += len(t.ForeignKeys)
		if schema, _, _ := strings.Cut(t.Name, "."); systemSchema(r.Dialect, schema) {
			v.add(at+"/name", "value")
		} else if tables[t.Name] != nil {
			v.add(at+"/name", "duplicate")
		}
		tables[t.Name] = t
		seen := make(map[string]bool)
		for c, column := range t.Columns {
			if seen[column.Name] {
				v.add(fmt.Sprintf("%s/columns/%d/name", at, c), "duplicate")
			} else if column.Name == r.TenantColumn && column.Class != tenantClass(r.Dialect, r.TenantValueType) {
				v.add(fmt.Sprintf("%s/columns/%d/class", at, c), "tenant_class")
			}
			seen[column.Name] = true
		}
		if !seen[r.TenantColumn] {
			v.add(at+"/columns", "missing_tenant_column")
		}
		v.known(t, t.PrimaryKey, at+"/primaryKey")
	}
	if r.columns() > maxColumns {
		v.add("/tables", "too_many_columns")
	}
	if keys > maxForeignKeys {
		v.add("/tables", "too_many_foreign_keys")
	}
	for i := range r.Tables {
		for k, key := range r.Tables[i].ForeignKeys {
			at := fmt.Sprintf("/tables/%d/foreignKeys/%d", i, k)
			if len(key.Columns) != len(key.RefColumns) {
				v.add(at+"/refColumns", "wrong_length")
			}
			v.known(&r.Tables[i], key.Columns, at+"/columns")
			if ref := tables[key.RefTable]; ref != nil {
				v.known(ref, key.RefColumns, at+"/refColumns")
			} else {
				v.add(at+"/refTable", "unknown_table")
			}
		}
	}
}

func (v *validator) known(t *tryTable, columns []string, at string) {
	for i, name := range columns {
		if !t.has(name) {
			v.add(fmt.Sprintf("%s/%d", at, i), "unknown_column")
		}
	}
}
