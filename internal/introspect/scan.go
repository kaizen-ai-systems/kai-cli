package introspect

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/kaizen-ai-systems/sdk-go/kaizen"
	"github.com/lib/pq"
)

// The readers of kai scan. They return the tables of an export within larger
// bounds, and facts that no upload carries: row-level security, policies and
// views. A file gives the same facts as a catalog, except for what its views
// read.

// Limits are the local bounds of a scan.
type Limits struct{ Tables, Columns, ForeignKeys, Views int }

// Selection is what a scan reads. Schemas are those of a catalog. For a file an
// empty list keeps every schema. Tables narrows both when it is nonempty.
type Selection struct {
	Schemas []string
	Tables  map[string]bool
	Limits  Limits
}

// Facts are what a scan knows besides the tables.
type Facts struct {
	Server        string // product and version, empty for a file
	InvokerOption bool   // the server has security_invoker, or the source is a file
	RowSecurity   map[string]RowSecurity
	Views         []View // by name
	Reads         []ViewRead
	// Unfollowed counts by table the foreign keys that lead to something the role
	// cannot see. A parent that the selection leaves out is not such a case.
	Unfollowed map[string]int
	// Unlisted are the tables whose foreign keys the server keeps from the role, so
	// that no count is possible. Only MariaDB does that.
	Unlisted map[string]bool
}

// RowSecurity is that of one table. A table without an entry was not read.
type RowSecurity struct {
	Enabled, Forced bool
	Policies        int
}

type View struct {
	Name                  string
	Materialized, Invoker bool
}

// ViewRead is a relation that a view reads directly. Relation is empty when the
// role cannot see it, so that no output can name it.
type ViewRead struct{ View, Relation string }

func scanLimit(limit int, what string) error {
	n := fmt.Sprint(limit)
	for i := len(n) - 3; i > 0; i -= 3 {
		n = n[:i] + "," + n[i:]
	}
	return LimitError("schema has more than " + n + " " + what + ". Narrow the scan with --schemas or --tables")
}

// ScanPostgres reads the catalog in the one snapshot of Postgres.
func ScanPostgres(ctx context.Context, db *sql.DB, s Selection) ([]kaizen.AkumaTable, Facts, error) {
	return readPostgres(ctx, db, s.Schemas, s.Tables, &s.Limits, scanColumnsQuery)
}

var serverVersion = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}`)

// ScanMySQL reads the catalog of MySQL or MariaDB. These engines have no
// row-level security, so it reads no view.
func ScanMySQL(ctx context.Context, db *sql.DB, s Selection) ([]kaizen.AkumaTable, Facts, error) {
	tables, facts, err := readMySQL(ctx, db, s.Schemas, s.Tables, &s.Limits)
	if err != nil {
		return nil, Facts{}, err
	}
	product := "MySQL"
	if strings.Contains(facts.Server, "MariaDB") {
		product = "MariaDB"
	}
	facts.Server = strings.TrimSpace(product + " " + serverVersion.FindString(facts.Server))
	return tables, facts, nil
}

// ScanPostgresDDL reads a dump as PostgresDDL does.
func ScanPostgresDDL(src []byte, s Selection) ([]kaizen.AkumaTable, Facts, error) {
	d, err := newDDL(src, s.Tables, false)
	if err != nil {
		return nil, Facts{}, err
	}
	d.scan, d.schemas = &s.Limits, s.Schemas
	d.policies, d.views = make(map[string]map[string]bool), make(map[string]View)
	d.read(d.postgresStatement)
	tables, notes, err := d.finish()
	if err != nil {
		return nil, Facts{}, err
	}
	facts := Facts{InvokerOption: true, RowSecurity: make(map[string]RowSecurity)}
	for _, t := range tables {
		facts.RowSecurity[t.Name] = RowSecurity{Enabled: notes.RLSEnabled[t.Name], Forced: notes.RLSForced[t.Name], Policies: len(notes.Policies[t.Name])}
	}
	for _, view := range notes.Views {
		facts.Views = append(facts.Views, view)
	}
	slices.SortFunc(facts.Views, func(a, b View) int { return strings.Compare(a.Name, b.Name) })
	return tables, facts, nil
}

// ScanMySQLDDL reads a dump as MySQLDDL does.
func ScanMySQLDDL(src []byte, database string, s Selection) ([]kaizen.AkumaTable, Facts, error) {
	d, err := newDDL(src, s.Tables, true)
	if err != nil {
		return nil, Facts{}, err
	}
	d.scan, d.schemas, d.database = &s.Limits, s.Schemas, database
	d.read(d.mysqlStatement)
	tables, _, err := d.finish()
	return tables, Facts{}, err
}

// schemasOf are the schemas that hold a returned table. A scan takes the views of
// these schemas only, from a catalog and from a file.
func schemasOf(tables []kaizen.AkumaTable) (schemas []string) {
	for _, t := range tables {
		if schema, _, _ := strings.Cut(t.Name, "."); !slices.Contains(schemas, schema) {
			schemas = append(schemas, schema)
		}
	}
	return schemas
}

// postgresFacts runs the statements for a scan.
func postgresFacts(read func(string, func(*sql.Rows) error, ...any) error, out *export) (Facts, error) {
	facts := Facts{RowSecurity: make(map[string]RowSecurity)}
	var version int
	err := read(versionQuery, func(r *sql.Rows) error {
		if r.Scan(&version) != nil {
			return errors.New("cannot decode the server version")
		}
		return nil
	})
	if err != nil {
		return facts, err
	}
	facts.InvokerOption = version >= 150000
	if version >= 100000 {
		facts.Server = fmt.Sprintf("PostgreSQL %d.%d", version/10000, version%10000)
	} else {
		facts.Server = fmt.Sprintf("PostgreSQL %d.%d.%d", version/10000, version/100%100, version%100)
	}

	selected := schemasOf(out.tables)
	var schemas, names []string
	for _, t := range out.tables {
		schema, name, _ := strings.Cut(t.Name, ".")
		schemas, names = append(schemas, schema), append(names, name)
	}
	if len(schemas) != len(names) {
		return facts, errors.New("cannot name the tables for the row-level security read")
	}
	err = read(rlsQuery, func(r *sql.Rows) error {
		var schema, table string
		var rls RowSecurity
		if r.Scan(&schema, &table, &rls.Enabled, &rls.Forced, &rls.Policies) != nil {
			return errors.New("cannot decode row-level security")
		}
		facts.RowSecurity[schema+"."+table] = rls
		return nil
	}, pq.Array(schemas), pq.Array(names))
	if err != nil {
		return facts, err
	}
	err = read(hiddenKeysQuery, func(r *sql.Rows) error {
		var schema, table string
		var keys int
		if r.Scan(&schema, &table, &keys) != nil {
			return errors.New("cannot decode foreign keys")
		}
		if facts.Unfollowed == nil {
			facts.Unfollowed = make(map[string]int)
		}
		facts.Unfollowed[schema+"."+table] = keys // scanForeignQuery read these too, so they are counted
		return nil
	}, pq.Array(schemas), pq.Array(names))
	if err != nil {
		return facts, err
	}
	err = read(viewsQuery, func(r *sql.Rows) error {
		var schema, name, kind string
		var invoker bool
		if r.Scan(&schema, &name, &kind, &invoker) != nil {
			return errors.New("cannot decode views")
		}
		if len(facts.Views) >= out.scan.Views {
			return scanLimit(out.scan.Views, "views")
		}
		facts.Views = append(facts.Views, View{Name: schema + "." + name, Materialized: kind == "m", Invoker: invoker})
		return nil
	}, pq.Array(selected))
	if err != nil {
		return facts, err
	}
	err = read(viewReadsQuery, func(r *sql.Rows) error {
		var schema, view, refSchema, relation, kind string
		var visible bool
		if r.Scan(&schema, &view, &refSchema, &relation, &kind, &visible) != nil {
			return errors.New("cannot decode what the views read")
		}
		edge := ViewRead{View: schema + "." + view}
		if visible {
			edge.Relation = refSchema + "." + relation
		}
		facts.Reads = append(facts.Reads, edge)
		return nil
	}, pq.Array(selected))
	return facts, err
}
