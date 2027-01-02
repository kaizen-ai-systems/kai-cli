package scan

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/kaizen-ai-systems/kai-cli/internal/introspect"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// Schema is what a scan read from a catalog or from a file.
type Schema struct {
	Dialect string // postgres, mysql or mariadb
	File    bool
	Tables  []kaizen.AkumaTable
	Facts   introspect.Facts
}

// Analysis is all that this machine finds in a schema. Table names are sorted in
// every list.
type Analysis struct {
	Schema
	Column      string // the tenant column, empty when none was found
	Inferred    bool
	ValueType   string // of the request, empty when nothing can be sent
	ForeignKeys int    // distinct ones
	Findings    []Finding
	NotSent     NotSent

	// Unknown tables have no path that kai found, and a foreign key on the way that
	// the scanning role cannot follow.
	Direct, ViaFK, Roots, Unscoped, Unknown []string

	request *tryRequest // nil when no table can be sent
}

// Analyze needs no network. column is the one of --tenant-col, or empty.
func Analyze(s Schema, column string) *Analysis {
	s.Tables = slices.Clone(s.Tables)
	slices.SortFunc(s.Tables, func(a, b kaizen.AkumaTable) int { return strings.Compare(a.Name, b.Name) })
	a := &Analysis{Schema: s, Column: column}
	if column == "" {
		a.Column = InferColumn(s.Tables)
		a.Inferred = a.Column != ""
	}
	keys := make([][]tryForeignKey, len(s.Tables))
	for i, t := range s.Tables {
		keys[i] = distinctKeys(t.ForeignKeys)
		a.ForeignKeys += len(keys[i])
	}
	types := tenantTypes{}
	if a.Column != "" {
		a.classify(keys)
		types = a.chooseType()
		a.ValueType = types.chosen
	}
	a.project(keys, types)
	a.find(types)
	return a
}

// Request hands the projection to NewUploadPlan. It is nil when no table can be
// sent, and then NothingToSend says why.
func (a *Analysis) Request() *tryRequest { return a.request }

// NothingToSend is the reason for a scan without a request, or empty.
func (a *Analysis) NothingToSend() string { return a.sentence(a.nothingToSend()) }

func (a *Analysis) nothingToSend() []word {
	column := named(columnName, a.Column)
	switch {
	case a.request != nil:
		return nil
	case a.Column == "":
		return text("No tenant column found. Run again with --tenant-col NAME. Nothing was sent.")
	case len(a.Direct) == 0:
		return slices.Concat(text("No table has a column named "), column, text(". Pass --tenant-col with the name of your tenant column. Nothing was sent."))
	case a.ValueType == "":
		return slices.Concat(text("No column "), column, text(" has a type that Kai compares exactly. Nothing was sent."))
	}
	return text("No tenant table has a plain schema and table name: letters, digits and _, at most 63. Nothing was sent.")
}

// tenantColumns are the names that a scan infers. customer_id and user_id are
// not among them: a schema with one tenant has them on most tables.
var tenantColumns = []string{"tenant_id", "org_id", "organization_id", "account_id", "workspace_id", "team_id", "company_id"}

// InferColumn takes the name that most tables have, and at least two.
func InferColumn(tables []kaizen.AkumaTable) string {
	best, most := "", 1
	for _, name := range tenantColumns {
		n := 0
		for _, t := range tables {
			if columnOf(t, name) != nil {
				n++
			}
		}
		if n > most {
			best, most = name, n
		}
	}
	return best
}

func columnOf(t kaizen.AkumaTable, name string) *kaizen.AkumaColumn {
	for i := range t.Columns {
		if t.Columns[i].Name == name {
			return &t.Columns[i]
		}
	}
	return nil
}

// distinctKeys copies what a request can carry of each key. Two constraints with
// one definition are one key.
func distinctKeys(keys []kaizen.AkumaForeignKey) (out []tryForeignKey) {
	seen := make(map[string]bool)
	for _, k := range keys {
		id := strings.Join(k.Columns, "\x00") + "\x01" + k.RefTable + "\x01" + strings.Join(k.RefColumns, "\x00")
		if !seen[id] {
			seen[id] = true
			out = append(out, tryForeignKey{k.Columns, k.RefTable, k.RefColumns})
		}
	}
	return out
}

// classify puts each table in one class. Paths follow declared keys from child to
// parent, among the scanned tables only.
func (a *Analysis) classify(keys [][]tryForeignKey) {
	direct, roots := make(map[string]bool), make(map[string]bool)
	children := make(map[string][]string)
	for i, t := range a.Tables {
		direct[t.Name] = columnOf(t, a.Column) != nil
		for _, k := range keys[i] {
			children[k.RefTable] = append(children[k.RefTable], t.Name)
		}
	}
	for i, t := range a.Tables {
		for _, k := range keys[i] {
			if direct[t.Name] && !direct[k.RefTable] && len(k.Columns) == 1 && k.Columns[0] == a.Column {
				roots[k.RefTable] = true
			}
		}
	}
	// from are the tables that start holds for, and those with a path to one of them.
	from := func(start func(table string) bool) map[string]bool {
		reached := make(map[string]bool)
		var next []string
		for _, t := range a.Tables {
			if start(t.Name) {
				reached[t.Name] = true
				next = append(next, t.Name)
			}
		}
		for len(next) > 0 {
			table := next[0]
			next = next[1:]
			for _, child := range children[table] {
				if !reached[child] {
					reached[child] = true
					next = append(next, child)
				}
			}
		}
		return reached
	}
	reached := from(func(table string) bool { return direct[table] || roots[table] })
	unfollowed := from(func(table string) bool { return a.Facts.Unfollowed[table] > 0 || a.Facts.Unlisted[table] })
	for _, t := range a.Tables {
		list := &a.Unscoped
		switch {
		case direct[t.Name]:
			list = &a.Direct
		case roots[t.Name]:
			list = &a.Roots
		case reached[t.Name]:
			list = &a.ViaFK
		case unfollowed[t.Name]:
			list = &a.Unknown
		}
		*list = append(*list, t.Name)
	}
}

// postgresClasses has the names of information_schema.columns.data_type.
var postgresClasses = map[string]string{
	"smallint": "integer", "integer": "integer", "bigint": "integer",
	"numeric": "decimal", "decimal": "decimal", "real": "float", "double precision": "float",
	"text": "text", "character varying": "text", "character": "text", "uuid": "uuid", "boolean": "boolean", "date": "date",
	"timestamp without time zone": "timestamp", "timestamp with time zone": "timestamp",
	"time without time zone": "time", "time with time zone": "time",
	"json": "json", "jsonb": "json", "bytea": "binary",
}

// mysqlClasses has the first word of a column type.
var mysqlClasses = map[string]string{
	"tinyint": "integer", "smallint": "integer", "mediumint": "integer", "int": "integer", "integer": "integer", "bigint": "integer",
	"decimal": "decimal", "numeric": "decimal", "float": "float", "double": "float", "real": "float",
	"char": "text", "varchar": "text", "tinytext": "text", "text": "text", "mediumtext": "text", "longtext": "text",
	"enum": "text", "set": "text", "uuid": "uuid", "bool": "boolean", "boolean": "boolean",
	"date": "date", "datetime": "timestamp", "timestamp": "timestamp", "time": "time", "json": "json",
	"binary": "binary", "varbinary": "binary", "tinyblob": "binary", "blob": "binary", "mediumblob": "binary", "longblob": "binary",
}

var (
	mysqlBoolean  = regexp.MustCompile(`^tinyint\(1\)(?: unsigned)?(?: zerofill)?$`)
	mysqlTypeWord = regexp.MustCompile(`^[a-z]+`)
)

// classOf is the class of a raw type, or empty. The raw type stays here.
func classOf(dialect, columnType string) string {
	if dialect == "postgres" {
		return postgresClasses[columnType]
	}
	columnType = strings.ToLower(columnType)
	if mysqlBoolean.MatchString(columnType) {
		return "boolean"
	}
	return mysqlClasses[mysqlTypeWord.FindString(columnType)]
}

// supportedTypes are the tenant value types of a tenant column. The prover has to
// compare the raw type exactly, and the class has to fit the server's rule.
func supportedTypes(dialect, columnType string) []string {
	reader := "mysql"
	if dialect == "postgres" {
		reader = "postgres"
	}
	return slices.DeleteFunc(introspect.TenantTypes(reader, columnType), func(valueType string) bool {
		return classOf(dialect, columnType) != tenantClass(dialect, valueType)
	})
}

// tenantTypes is the choice of the one value type of a request.
type tenantTypes struct {
	chosen      string
	cover       map[string]int // tables whose column supports the value type
	unsupported []string       // tables whose column supports none
	other       []string       // tables whose column supports another one
}

// chooseType takes the value type that most tenant tables support. No name and
// no order of tables decides.
func (a *Analysis) chooseType() tenantTypes {
	c := tenantTypes{cover: make(map[string]int)}
	sets := make(map[string][]string)
	for _, t := range a.Tables {
		if column := columnOf(t, a.Column); column != nil {
			sets[t.Name] = supportedTypes(a.Dialect, column.Type)
			for _, valueType := range sets[t.Name] {
				c.cover[valueType]++
			}
		}
	}
	most := 0
	for _, n := range c.cover {
		most = max(most, n)
	}
	// A varchar column of MySQL supports text and uuid, and text is its plain reading.
	order := []string{"uuid", "text", "int64"}
	if a.Dialect != "postgres" {
		order = []string{"text", "uuid", "int64"}
	}
	for _, valueType := range order {
		if most > 0 && c.cover[valueType] == most {
			c.chosen = valueType
			break
		}
	}
	for _, name := range slices.Sorted(maps.Keys(sets)) {
		if len(sets[name]) == 0 {
			c.unsupported = append(c.unsupported, name)
		} else if !slices.Contains(sets[name], c.chosen) {
			c.other = append(c.other, name)
		}
	}
	return c
}
