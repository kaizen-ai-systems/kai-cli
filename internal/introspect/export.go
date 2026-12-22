package introspect

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// export collects schema.table entries in catalog order, within the limits of
// one upload. Only addTable admits a table. Everything else about a table that
// was not admitted is dropped.
type export struct {
	wanted  map[string]bool
	tables  []kaizen.AkumaTable
	index   map[string]int
	columns int
}

func (e *export) addTable(schema, table string) error {
	name := schema + "." + table
	if len(e.wanted) > 0 && !e.wanted[name] {
		return nil
	}
	if len(e.tables) >= 100 {
		return errors.New("schema exceeds 100 tables. Narrow the export with --tables")
	}
	if e.index == nil {
		e.index = make(map[string]int)
	}
	e.index[name] = len(e.tables)
	e.tables = append(e.tables, kaizen.AkumaTable{Name: name})
	return nil
}

// missing reports wanted tables that addTable never saw.
func (e *export) missing() error {
	var missing []string
	for name := range e.wanted {
		if _, ok := e.index[name]; !ok {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	slices.Sort(missing)
	return fmt.Errorf("requested tables not found or not visible: %s", strings.Join(missing, ", "))
}

func (e *export) addColumn(schema, table string, col kaizen.AkumaColumn) error {
	i, ok := e.index[schema+"."+table]
	if !ok {
		return nil
	}
	if e.columns++; e.columns > 2000 {
		return errors.New("schema exceeds 2000 columns. Narrow the export with --tables")
	}
	e.tables[i].Columns = append(e.tables[i].Columns, col)
	return nil
}

func (e *export) setPrimaryKey(table string, cols []string) {
	if i, ok := e.index[table]; ok && e.exported(i, cols) {
		e.tables[i].PrimaryKey = cols
	}
}

func (e *export) addForeignKey(table string, fk kaizen.AkumaForeignKey) {
	i, selected := e.index[table]
	ref, ok := e.index[fk.RefTable]
	if selected && ok && e.exported(i, fk.Columns) && e.exported(ref, fk.RefColumns) {
		e.tables[i].ForeignKeys = append(e.tables[i].ForeignKeys, fk)
	}
}

// exported reports whether every name is an exported column. Column grants can
// hide part of a key from information_schema.columns.
func (e *export) exported(table int, names []string) bool {
	return !slices.ContainsFunc(names, func(name string) bool {
		return !slices.ContainsFunc(e.tables[table].Columns, func(col kaizen.AkumaColumn) bool { return col.Name == name })
	})
}
