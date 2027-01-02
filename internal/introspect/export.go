package introspect

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// export collects schema.table entries in catalog order, within the limits of
// one upload or of one scan. Only addTable admits a table. Everything else about
// a table that was not admitted is dropped.
type export struct {
	wanted      map[string]bool
	tables      []kaizen.AkumaTable
	index       map[string]int
	columns     int
	foreignKeys int               // that were read, kept or not
	unfollowed  map[string]int    // Facts.Unfollowed
	folded      map[string]string // unwanted tables by lower-case name

	maxTables, maxColumns int
	scan                  *Limits // nil for an upload
}

// newExport has the limits of one upload, or those of a scan.
func newExport(wanted map[string]bool, scan *Limits) *export {
	e := &export{wanted: wanted, maxTables: 100, maxColumns: 2000, scan: scan}
	if scan != nil {
		e.maxTables, e.maxColumns = scan.Tables, scan.Columns
	}
	return e
}

// LimitError says that a schema is too large for one upload, or for one scan.
type LimitError string

func (e LimitError) Error() string { return string(e) }

func (e *export) over(limit int, what string) error {
	if e.scan != nil {
		return scanLimit(limit, what)
	}
	return LimitError(fmt.Sprintf("schema exceeds %d %s. Narrow the export with --tables", limit, what))
}

// left reports a table that wanted leaves out, and remembers its spelling.
func (e *export) left(name string) bool {
	if len(e.wanted) == 0 || e.wanted[name] {
		return false
	}
	if e.folded == nil {
		e.folded = make(map[string]string)
	}
	e.folded[strings.ToLower(name)] = name
	return true
}

func (e *export) addTable(schema, table string) error {
	name := schema + "." + table
	if e.left(name) {
		return nil
	}
	if len(e.tables) >= e.maxTables {
		return e.over(e.maxTables, "tables")
	}
	if e.index == nil {
		e.index = make(map[string]int)
	}
	e.index[name] = len(e.tables)
	e.tables = append(e.tables, kaizen.AkumaTable{Name: name})
	return nil
}

// MissingTablesError names wanted tables that were not found. Spelling has the
// catalog's name of each one that differs only in case.
type MissingTablesError struct {
	Names    []string
	Spelling map[string]string
}

func (e *MissingTablesError) Error() string {
	return "requested tables not found or not visible: " + strings.Join(e.Names, ", ")
}

// missing reports wanted tables that addTable never saw.
func (e *export) missing() error {
	missing := &MissingTablesError{Spelling: make(map[string]string)}
	for name := range e.wanted {
		if _, ok := e.index[name]; !ok {
			missing.Names = append(missing.Names, name)
			if catalog := e.folded[strings.ToLower(name)]; catalog != "" {
				missing.Spelling[name] = catalog
			}
		}
	}
	if len(missing.Names) == 0 {
		return nil
	}
	slices.Sort(missing.Names)
	return missing
}

func (e *export) addColumn(schema, table string, col kaizen.AkumaColumn) error {
	i, ok := e.index[schema+"."+table]
	if !ok {
		return nil
	}
	if e.columns++; e.columns > e.maxColumns {
		return e.over(e.maxColumns, "columns")
	}
	e.tables[i].Columns = append(e.tables[i].Columns, col)
	return nil
}

func (e *export) setPrimaryKey(table string, cols []string) {
	if i, ok := e.index[table]; ok && e.exported(i, cols) {
		e.tables[i].PrimaryKey = cols
	}
}

// addForeignKey counts every key of an admitted table, and keeps it when both of its
// ends are exported. A parent that the selection leaves out does not make a key free.
func (e *export) addForeignKey(table string, fk kaizen.AkumaForeignKey) error {
	i, selected := e.index[table]
	if !selected {
		return nil
	}
	if ref, ok := e.index[fk.RefTable]; ok && e.exported(i, fk.Columns) && e.exported(ref, fk.RefColumns) {
		e.tables[i].ForeignKeys = append(e.tables[i].ForeignKeys, fk)
	}
	return e.countKey()
}

// unfollow counts a key that the role cannot follow, and that addForeignKey did not get.
func (e *export) unfollow(table string) error {
	if e.unfollowed == nil {
		e.unfollowed = make(map[string]int)
	}
	e.unfollowed[table]++
	return e.countKey()
}

// countKey holds the keys that a scan read to its limit.
func (e *export) countKey() error {
	if e.foreignKeys++; e.scan != nil && e.foreignKeys > e.scan.ForeignKeys {
		return e.over(e.scan.ForeignKeys, "foreign keys")
	}
	return nil
}

// Select applies the limits and the rules of an export to tables that were
// read from a file.
func Select(src []kaizen.AkumaTable, wanted map[string]bool) ([]kaizen.AkumaTable, error) {
	out := newExport(wanted, nil)
	seen := make(map[string]bool)
	for _, t := range src {
		schema, table, ok := strings.Cut(t.Name, ".")
		if !ok || seen[t.Name] || len(t.Columns) == 0 {
			return nil, errors.New("every table needs a schema-qualified name of its own and at least one column")
		}
		seen[t.Name] = true
		if err := out.addTable(schema, table); err != nil {
			return nil, err
		}
		for i, col := range t.Columns {
			if col.Name == "" || slices.ContainsFunc(t.Columns[:i], func(c kaizen.AkumaColumn) bool { return c.Name == col.Name }) {
				return nil, errors.New("every column needs a name of its own")
			}
			if err := out.addColumn(schema, table, col); err != nil {
				return nil, err
			}
		}
	}
	if err := out.missing(); err != nil {
		return nil, err
	}
	if len(out.tables) == 0 {
		return nil, errors.New("the file has no tables")
	}
	for _, t := range src {
		if len(t.PrimaryKey) > 0 {
			out.setPrimaryKey(t.Name, t.PrimaryKey)
		}
		for _, fk := range t.ForeignKeys {
			if err := out.addForeignKey(t.Name, fk); err != nil {
				return nil, err
			}
		}
	}
	return out.tables, nil
}

// exported reports whether every name is an exported column. Column grants can
// hide part of a key from information_schema.columns.
func (e *export) exported(table int, names []string) bool {
	return !slices.ContainsFunc(names, func(name string) bool {
		return !slices.ContainsFunc(e.tables[table].Columns, func(col kaizen.AkumaColumn) bool { return col.Name == name })
	})
}

// Fingerprint identifies a schema for a saved kai ticket setup. It depends on
// the dialect and the tables only, never on a source ID, a name or an order
// that the server does not keep.
func Fingerprint(dialect kaizen.SQLDialect, tables []kaizen.AkumaTable) (string, error) {
	encode := func(value any) ([]byte, error) {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		err := enc.Encode(value)
		return b.Bytes(), err
	}
	type column struct {
		Name     string `json:"name"`
		Type     string `json:"type"`
		Nullable bool   `json:"nullable"`
	}
	type table struct {
		Name        string            `json:"name"`
		Columns     []column          `json:"columns"`
		PrimaryKey  []string          `json:"primaryKey"`
		ForeignKeys []json.RawMessage `json:"foreignKeys"`
	}
	schema := struct {
		Format  string  `json:"format"`
		Dialect string  `json:"dialect"`
		Tables  []table `json:"tables"`
	}{Format: "kai-ticket-schema-v1", Dialect: string(dialect), Tables: []table{}}
	for _, t := range tables {
		entry := table{Name: t.Name, Columns: []column{}, PrimaryKey: append([]string{}, t.PrimaryKey...), ForeignKeys: []json.RawMessage{}}
		for _, c := range t.Columns {
			entry.Columns = append(entry.Columns, column{c.Name, c.Type, c.Nullable})
		}
		slices.SortFunc(entry.Columns, func(a, b column) int { return strings.Compare(a.Name, b.Name) })
		for _, fk := range t.ForeignKeys {
			data, err := encode(struct {
				Columns    []string `json:"columns"`
				RefTable   string   `json:"refTable"`
				RefColumns []string `json:"refColumns"`
			}{fk.Columns, fk.RefTable, fk.RefColumns})
			if err != nil {
				return "", err
			}
			entry.ForeignKeys = append(entry.ForeignKeys, data)
		}
		slices.SortFunc(entry.ForeignKeys, func(a, b json.RawMessage) int { return bytes.Compare(a, b) })
		schema.Tables = append(schema.Tables, entry)
	}
	slices.SortFunc(schema.Tables, func(a, b table) int { return strings.Compare(a.Name, b.Name) })
	data, err := encode(schema)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}
