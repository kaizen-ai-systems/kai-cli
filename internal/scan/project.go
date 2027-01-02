package scan

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// NotSent counts what stayed on this machine, by the decision that kept it.
// Tables and foreign keys count all that was read. Columns and primary keys count
// those of the tables that were sent.
type NotSent struct {
	Tables struct {
		NoTenantColumn        int `json:"noTenantColumn"`
		NameNotValid          int `json:"nameNotValid"`
		TenantTypeUnsupported int `json:"tenantTypeUnsupported"`
		TenantTypeOther       int `json:"tenantTypeOther"`
		OverLimit             int `json:"overLimit"`
	} `json:"tables"`
	Columns struct {
		NoClass      int `json:"noClass"`
		NameNotValid int `json:"nameNotValid"`
		Over64       int `json:"over64"`
	} `json:"columns"`
	PrimaryKeys struct {
		Over16Columns int `json:"over16Columns"`
		ColumnNotSent int `json:"columnNotSent"`
	} `json:"primaryKeys"`
	ForeignKeys struct {
		Over16Columns  int `json:"over16Columns"`
		Over32PerTable int `json:"over32PerTable"`
		EndNotSent     int `json:"endNotSent"`
	} `json:"foreignKeys"`
}

// candidate is a table that a request can carry.
type candidate struct {
	source   *kaizen.AkumaTable
	position map[string]int    // of each column in the source
	class    map[string]string // of each column that can be sent
	primary  []string
	keys     []tryForeignKey // kept ones, in the order of sortKeys
	sent     map[string]bool // columns that are sent

	over16, over32 int // foreign keys cut by a limit of the wire
}

func (c *candidate) usable(columns []string) bool {
	return !slices.ContainsFunc(columns, func(name string) bool { return c.class[name] == "" })
}

func (c *candidate) sends(columns []string) bool {
	return !slices.ContainsFunc(columns, func(name string) bool { return !c.sent[name] })
}

// project chooses what is sent. Every limit of the wire is applied here, so that
// the request is complete and valid before anyone is asked about it.
func (a *Analysis) project(keys [][]tryForeignKey, types tenantTypes) {
	candidates := make(map[string]*candidate)
	all := make(map[string][]tryForeignKey)
	for i := range a.Tables {
		t := &a.Tables[i]
		all[t.Name] = keys[i]
		schema, _, _ := strings.Cut(t.Name, ".")
		switch {
		case a.Column == "" || columnOf(*t, a.Column) == nil:
			a.NotSent.Tables.NoTenantColumn++
		case slices.Contains(types.unsupported, t.Name):
			a.NotSent.Tables.TenantTypeUnsupported++
		case slices.Contains(types.other, t.Name):
			a.NotSent.Tables.TenantTypeOther++
		case !config.ValidTicketTable(t.Name) || systemSchema(a.Dialect, schema):
			a.NotSent.Tables.NameNotValid++
		default:
			c := &candidate{source: t, position: make(map[string]int), class: make(map[string]string), sent: make(map[string]bool)}
			for n, column := range t.Columns {
				c.position[column.Name] = n
				if config.ValidTicketIdentifier(column.Name) {
					c.class[column.Name] = classOf(a.Dialect, column.Type)
				}
			}
			candidates[t.Name] = c
		}
	}
	a.keepKeys(candidates, all)
	a.keepColumns(candidates)
	for _, c := range candidates {
		c.keys = slices.DeleteFunc(c.keys, func(k tryForeignKey) bool {
			return !c.sends(k.Columns) || !candidates[k.RefTable].sends(k.RefColumns)
		})
	}

	sent := a.fill(candidates, sendOrder(candidates))
	a.NotSent.Tables.OverLimit = len(candidates) - len(sent)
	for _, distinct := range all {
		a.NotSent.ForeignKeys.EndNotSent += len(distinct)
	}
	if len(sent) == 0 {
		return
	}
	for _, t := range a.request.Tables {
		c := candidates[t.Name]
		for _, column := range c.source.Columns {
			switch {
			case c.sent[column.Name]:
			case !config.ValidTicketIdentifier(column.Name):
				a.NotSent.Columns.NameNotValid++
			case c.class[column.Name] == "":
				a.NotSent.Columns.NoClass++
			default:
				a.NotSent.Columns.Over64++
			}
		}
		if n := len(c.source.PrimaryKey); n > maxKeyColumns {
			a.NotSent.PrimaryKeys.Over16Columns++
		} else if n > 0 && len(c.primary) == 0 {
			a.NotSent.PrimaryKeys.ColumnNotSent++
		}
		a.NotSent.ForeignKeys.Over16Columns += c.over16
		a.NotSent.ForeignKeys.Over32PerTable += c.over32
		a.NotSent.ForeignKeys.EndNotSent -= c.over16 + c.over32 + len(t.ForeignKeys)
	}
}

// keepKeys cuts keys to the limits of the wire before any column is chosen.
func (a *Analysis) keepKeys(candidates map[string]*candidate, all map[string][]tryForeignKey) {
	for name, c := range candidates {
		if key := c.source.PrimaryKey; len(key) <= maxKeyColumns && c.usable(key) {
			c.primary = key
		}
		for _, k := range all[name] {
			if len(k.Columns) > maxKeyColumns {
				c.over16++
			} else if ref := candidates[k.RefTable]; ref != nil && c.usable(k.Columns) && ref.usable(k.RefColumns) {
				c.keys = append(c.keys, k)
			}
		}
		a.sortKeys(c.keys)
		if n := len(c.keys); n > maxTableKeys {
			c.keys, c.over32 = c.keys[:maxTableKeys], n-maxTableKeys
		}
	}
}

// sortKeys puts first the keys that can join two tables in a test statement: one
// column pair is left when an aligned pair of tenant columns is taken out.
func (a *Analysis) sortKeys(keys []tryForeignKey) {
	joins := func(k tryForeignKey) int {
		pairs := len(k.Columns)
		for i := range k.Columns {
			if k.Columns[i] == a.Column && k.RefColumns[i] == a.Column {
				pairs--
				break
			}
		}
		if pairs == 1 {
			return 0
		}
		return 1
	}
	slices.SortFunc(keys, func(x, y tryForeignKey) int {
		if d := joins(x) - joins(y); d != 0 {
			return d
		}
		if d := len(x.Columns) - len(y.Columns); d != 0 {
			return d
		}
		if d := strings.Compare(x.RefTable, y.RefTable); d != 0 {
			return d
		}
		if d := strings.Compare(strings.Join(x.Columns, ","), strings.Join(y.Columns, ",")); d != 0 {
			return d
		}
		return strings.Compare(strings.Join(x.RefColumns, ","), strings.Join(y.RefColumns, ","))
	})
}

// keepColumns chooses at most 64 columns of each table: the tenant column, the
// primary key, what other tables reference, the table's own keys, and the rest in
// the order of the table.
func (a *Analysis) keepColumns(candidates map[string]*candidate) {
	referenced := make(map[string]map[string]bool)
	for _, c := range candidates {
		for _, k := range c.keys {
			if referenced[k.RefTable] == nil {
				referenced[k.RefTable] = make(map[string]bool)
			}
			for _, name := range k.RefColumns {
				referenced[k.RefTable][name] = true
			}
		}
	}
	for table, c := range candidates {
		c.sent[a.Column] = true
		for _, name := range c.primary {
			c.sent[name] = true
		}
		for _, column := range c.source.Columns {
			if referenced[table][column.Name] && len(c.sent) < maxTableColumns {
				c.sent[column.Name] = true
			}
		}
		for _, k := range c.keys {
			more := 0
			for _, name := range k.Columns {
				if !c.sent[name] {
					more++
				}
			}
			if len(c.sent)+more <= maxTableColumns {
				for _, name := range k.Columns {
					c.sent[name] = true
				}
			}
		}
		for _, column := range c.source.Columns {
			if c.class[column.Name] != "" && len(c.sent) < maxTableColumns {
				c.sent[column.Name] = true
			}
		}
	}
}

// sendOrder decides which tables are sent when not all fit: those with a parent
// and a child first, each followed by its parents and its children.
func sendOrder(candidates map[string]*candidate) []string {
	parents, children := make(map[string][]string), make(map[string][]string)
	for name, c := range candidates {
		for _, k := range c.keys {
			if k.RefTable != name {
				parents[name] = append(parents[name], k.RefTable)
				children[k.RefTable] = append(children[k.RefTable], name)
			}
		}
	}
	rank := func(name string) (r int) {
		if len(parents[name]) > 0 {
			r += 2
		}
		if len(children[name]) > 0 {
			r++
		}
		return r
	}
	names := make([]string, 0, len(candidates))
	for name := range candidates {
		names = append(names, name)
		slices.Sort(parents[name])
		slices.Sort(children[name])
	}
	slices.SortFunc(names, func(x, y string) int {
		if d := rank(y) - rank(x); d != 0 {
			return d
		}
		return strings.Compare(x, y)
	})
	var order []string
	placed := make(map[string]bool)
	for _, name := range names {
		for _, table := range slices.Concat([]string{name}, parents[name], children[name]) {
			if !placed[table] {
				placed[table] = true
				order = append(order, table)
			}
		}
	}
	return order
}

// fill adds tables in the send order and stops before the first one that does not
// fit. It measures the bytes that would be sent.
func (a *Analysis) fill(candidates map[string]*candidate, order []string) []string {
	for n := 1; n <= min(len(order), maxTables); n++ {
		request := a.encode(candidates, order[:n])
		keys := 0
		for _, t := range request.Tables {
			keys += len(t.ForeignKeys)
		}
		body, err := json.Marshal(request)
		if err != nil || request.columns() > maxColumns || keys > maxForeignKeys || len(body) > maxRequestBytes {
			return order[:n-1]
		}
		a.request = request
	}
	return order[:min(len(order), maxTables)]
}

// encode gives a set of tables its one wire form: tables by name, columns in the
// order of the table, and keys in the order of sortKeys.
func (a *Analysis) encode(candidates map[string]*candidate, names []string) *tryRequest {
	names = slices.Sorted(slices.Values(names))
	r := &tryRequest{SchemaVersion: 1, Dialect: a.Dialect, TenantColumn: a.Column, TenantValueType: a.ValueType}
	for _, name := range names {
		c := candidates[name]
		t := tryTable{Name: name, PrimaryKey: append([]string{}, c.primary...), ForeignKeys: []tryForeignKey{}}
		for _, column := range c.source.Columns {
			if c.sent[column.Name] {
				t.Columns = append(t.Columns, tryColumn{column.Name, c.class[column.Name]})
			}
		}
		for _, k := range c.keys {
			if _, ok := slices.BinarySearch(names, k.RefTable); ok {
				t.ForeignKeys = append(t.ForeignKeys, k)
			}
		}
		r.Tables = append(r.Tables, t)
	}
	return r
}
