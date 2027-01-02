package cli

import (
	"bytes"
	"cmp"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/kai-cli/internal/kyaml"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// kai.meanings.yaml is the reporting contract of a source, member for member.
// The compiler judges its form, its names and the keys of its enums. The server
// judges expressions and labels, and what the schema has.

// The key rules are the server's. testdata/meanings_keys.json holds both to one
// list: TestMeaningsKeyRulesPinned here, and a test of the same name in akuma.
var meaningsStringKey = regexp.MustCompile(`^[A-Za-z0-9_.:+-]([A-Za-z0-9_.:+ -]{0,62}[A-Za-z0-9_.:+-])?$`)
var meaningsIntegerKey = regexp.MustCompile(`^(0|-?[1-9][0-9]{0,17})$`)

const maxMeaningsKeys = 64

func validMeaningsKey(kind, key string) bool {
	if kind == "integer" {
		return meaningsIntegerKey.MatchString(key)
	}
	return meaningsStringKey.MatchString(key) && !strings.Contains(key, "--")
}

type meaningsFile struct {
	contract kaizen.AkumaReportingContract
	root     *kyaml.Node
	// inexact: a key is beyond 9007199254740991, which a YAML reader that holds
	// integers as doubles changes.
	inexact bool
}

func compileMeanings(data []byte) (*meaningsFile, error) {
	root, err := kyaml.Parse(data)
	if err != nil {
		return nil, err
	}
	f := &meaningsFile{root: root, contract: kaizen.AkumaReportingContract{Version: 1}}
	if err := object(root, "unknown_member", "version", "tables", "measures?"); err != nil {
		return nil, err
	}
	if err := fileVersion(root); err != nil {
		return nil, err
	}
	f.contract.Tables, err = named(root.Get("tables"), nil, func(schema *kyaml.Node) (map[string]kaizen.AkumaReportingContractTable, error) {
		return named(schema, config.ValidTicketIdentifier, f.table)
	})
	if err != nil {
		return nil, err
	}
	if measures := root.Get("measures"); measures != nil {
		if f.contract.Measures, err = named(measures, nil, meaningsMeasure); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// named reads a mapping whose keys are names. Without valid, the server judges
// them: the name of a schema can be $tenant, or a MySQL database of any name.
func named[T any](n *kyaml.Node, valid func(string) bool, read func(*kyaml.Node) (T, error)) (map[string]T, error) {
	if n.Kind != kyaml.Mapping {
		return nil, n.Refuse("invalid_type", "a mapping belongs here")
	}
	out := make(map[string]T, len(n.Members))
	for _, m := range n.Members {
		name, err := m.Key.AsString()
		if err != nil {
			return nil, err
		}
		if valid != nil && !valid(name) {
			return nil, m.Key.Refuse("invalid_name", "this is not a name that a reporting contract can hold")
		}
		if out[name], err = read(m.Value); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (f *meaningsFile) table(n *kyaml.Node) (t kaizen.AkumaReportingContractTable, err error) {
	if err := object(n, "unknown_member", "requiredFilters?", "columns?"); err != nil {
		return t, err
	}
	if filters := n.Get("requiredFilters"); filters != nil {
		if filters.Kind != kyaml.Sequence {
			return t, filters.Refuse("invalid_type", "a list belongs here")
		}
		for _, item := range filters.Items {
			text, err := item.AsString()
			if err != nil {
				return t, err
			}
			t.RequiredFilters = append(t.RequiredFilters, text)
		}
	}
	if columns := n.Get("columns"); columns != nil {
		t.Columns, err = named(columns, config.ValidTicketIdentifier, f.column)
	}
	return t, err
}

func (f *meaningsFile) column(n *kyaml.Node) (c kaizen.AkumaReportingContractColumn, err error) {
	if err := object(n, "unknown_member", "enum?", "unit?", "timestamp?"); err != nil {
		return c, err
	}
	if len(n.Members) == 0 {
		return c, n.Refuse("missing_member", "a column has an enum, a unit or a timestamp")
	}
	if enum := n.Get("enum"); enum != nil {
		if c.Enum, err = f.enum(enum); err != nil {
			return c, err
		}
	}
	if unit := n.Get("unit"); unit != nil {
		if err := object(unit, "unknown_member", "unit", "scale", "currencyColumn?", "currency?"); err != nil {
			return c, err
		}
		c.Unit = new(kaizen.AkumaReportingContractUnit)
		if err := cmp.Or(textMember(unit, "unit", &c.Unit.Unit), textMember(unit, "currencyColumn", &c.Unit.CurrencyColumn), textMember(unit, "currency", &c.Unit.Currency)); err != nil {
			return c, err
		}
		scale := unit.Get("scale")
		text, err := scale.AsInteger()
		if err != nil {
			return c, err
		}
		if c.Unit.Scale, err = strconv.Atoi(text); err != nil || c.Unit.Scale < 0 || c.Unit.Scale > 6 {
			return c, scale.Refuse("invalid_value", "a scale is from 0 to 6")
		}
	}
	err = textMember(n, "timestamp", &c.Timestamp) // before c is copied
	return c, err
}

func (f *meaningsFile) enum(n *kyaml.Node) (*kaizen.AkumaColumnEnum, error) {
	if err := object(n, "unknown_member", "type", "values"); err != nil {
		return nil, err
	}
	enum := &kaizen.AkumaColumnEnum{Values: make(map[string]string)}
	if err := textMember(n, "type", &enum.Type); err != nil {
		return nil, err
	}
	if enum.Type != "integer" && enum.Type != "string" {
		return nil, n.Get("type").Refuse("invalid_value", "the type of an enum is integer or string")
	}
	values := n.Get("values")
	if values.Kind != kyaml.Mapping {
		return nil, values.Refuse("invalid_type", "a mapping belongs here")
	}
	if len(values.Members) == 0 {
		return nil, values.Refuse("missing_member", "an enum has at least one value")
	}
	if len(values.Members) > maxMeaningsKeys {
		return nil, values.Refuse("too_many_entries", "an enum has at most 64 values")
	}
	for _, m := range values.Members {
		read := m.Key.AsString
		if enum.Type == "integer" {
			read = m.Key.AsInteger // the text of the file, never a number
		}
		key, err := read()
		if err != nil {
			return nil, err
		}
		if !validMeaningsKey(enum.Type, key) {
			return nil, m.Key.Refuse("invalid_name", "a key has 1 to 64 letters, digits, spaces and _ . : + -, without a space at an end and without two dashes in a row")
		}
		if digits := strings.TrimPrefix(key, "-"); enum.Type == "integer" && (len(digits) > 16 || len(digits) == 16 && digits > "9007199254740991") {
			f.inexact = true
		}
		label, err := m.Value.AsString()
		if err != nil {
			if m.Value.Kind == kyaml.Scalar && m.Value.Text == "" {
				err = m.Value.Refuse("invalid_value", "the label is empty. Say what the value means")
			}
			return nil, err
		}
		if strings.TrimSpace(label) == "" {
			return nil, m.Value.Refuse("invalid_value", "the label is empty. Say what the value means")
		}
		enum.Values[key] = label
	}
	return enum, nil
}

func meaningsMeasure(n *kyaml.Node) (m kaizen.AkumaReportingContractMeasure, err error) {
	if err := object(n, "unknown_member", "table", "expression", "unit?", "description?"); err != nil {
		return m, err
	}
	err = cmp.Or(textMember(n, "table", &m.Table), textMember(n, "expression", &m.Expression), textMember(n, "unit", &m.Unit), textMember(n, "description", &m.Description))
	return m, err
}

// yamlWriter writes blocks that kyaml reads.
type yamlWriter struct {
	strings.Builder
	err error
}

func (w *yamlWriter) line(depth int, text string) {
	w.WriteString(strings.Repeat("  ", depth) + text + "\n")
}

func (w *yamlWriter) quote(text string) string {
	quoted, err := kyaml.Quote(text)
	if err != nil && w.err == nil {
		w.err = err
	}
	return quoted
}

func (w *yamlWriter) member(depth int, name, value string) {
	if value != "" {
		w.line(depth, w.quote(name)+": "+w.quote(value))
	}
}

// writeMeanings writes a contract as a file. notes are comments for the block of
// a column, by schema.table.column.
func writeMeanings(c kaizen.AkumaReportingContract, notes map[string][]string) ([]byte, error) {
	w := new(yamlWriter)
	w.line(0, "version: 1")
	if len(c.Tables) == 0 {
		w.line(0, "tables: {}")
	} else {
		w.line(0, "tables:")
	}
	for _, schema := range slices.Sorted(maps.Keys(c.Tables)) {
		if len(c.Tables[schema]) == 0 {
			w.line(1, w.quote(schema)+": {}")
			continue
		}
		w.line(1, w.quote(schema)+":")
		for _, name := range slices.Sorted(maps.Keys(c.Tables[schema])) {
			table := c.Tables[schema][name]
			if len(table.RequiredFilters) == 0 && len(table.Columns) == 0 {
				w.line(2, w.quote(name)+": {}")
				continue
			}
			w.line(2, w.quote(name)+":")
			if len(table.RequiredFilters) != 0 {
				w.line(3, "requiredFilters:")
				for _, filter := range table.RequiredFilters {
					w.line(4, "- "+w.quote(filter))
				}
			}
			if len(table.Columns) != 0 {
				w.line(3, "columns:")
			}
			for _, column := range slices.Sorted(maps.Keys(table.Columns)) {
				w.notes(4, notes[schema+"."+name+"."+column])
				w.column(column, table.Columns[column])
			}
		}
	}
	if len(c.Measures) != 0 {
		w.line(0, "measures:")
	}
	for _, name := range slices.Sorted(maps.Keys(c.Measures)) {
		m := c.Measures[name]
		w.line(1, w.quote(name)+":")
		w.member(2, "table", m.Table)
		w.member(2, "expression", m.Expression)
		w.member(2, "unit", m.Unit)
		w.member(2, "description", m.Description)
	}
	return []byte(w.String()), w.err
}

func (w *yamlWriter) column(name string, c kaizen.AkumaReportingContractColumn) {
	w.line(4, w.quote(name)+":")
	if c.Enum != nil {
		w.enum(c.Enum, nil)
	}
	if c.Unit != nil {
		unit := "unit: {unit: " + w.quote(c.Unit.Unit) + ", scale: " + strconv.Itoa(c.Unit.Scale)
		if c.Unit.CurrencyColumn != "" {
			unit += ", currencyColumn: " + w.quote(c.Unit.CurrencyColumn)
		}
		if c.Unit.Currency != "" {
			unit += ", currency: " + w.quote(c.Unit.Currency)
		}
		w.line(5, unit+"}")
	}
	w.member(5, "timestamp", c.Timestamp)
}

func (w *yamlWriter) notes(depth int, notes []string) {
	for _, note := range notes {
		w.line(depth, "# "+note)
	}
}

func (w *yamlWriter) enum(e *kaizen.AkumaColumnEnum, notes []string) {
	w.notes(5, notes)
	w.line(5, "enum:")
	w.enumType(e.Type)
	w.values(e, nil)
}

// enumType writes an open type as "", as label does.
func (w *yamlWriter) enumType(kind string) { w.line(6, "type: "+w.label(kind)) }

func (w *yamlWriter) values(e *kaizen.AkumaColumnEnum, notes []string) {
	if len(e.Values) == 0 {
		w.line(6, "values: {}")
		return
	}
	w.line(6, "values:")
	w.notes(7, notes)
	for _, key := range w.codes(e) {
		w.line(7, w.enumKey(e.Type, key)+": "+w.label(e.Values[key]))
	}
}

func (w *yamlWriter) codes(e *kaizen.AkumaColumnEnum) []string {
	return slices.SortedFunc(maps.Keys(e.Values), enumOrder(e.Type))
}

// enumKey writes the key of an integer enum as the digits that it is.
func (w *yamlWriter) enumKey(kind, key string) string {
	if kind == "integer" && meaningsIntegerKey.MatchString(key) {
		return key
	}
	return w.quote(key)
}

// label writes the empty label of a draft as "", for the owner to fill in.
func (w *yamlWriter) label(text string) string {
	if text == "" {
		return `""`
	}
	return w.quote(text)
}

// enumOrder is the order of numbers for integers, and of bytes for strings.
func enumOrder(kind string) func(a, b string) int {
	return func(a, b string) int {
		if kind == "integer" {
			x, _ := strconv.ParseInt(a, 10, 64) // 18 digits fit
			y, _ := strconv.ParseInt(b, 10, 64)
			return cmp.Compare(x, y)
		}
		return strings.Compare(a, b)
	}
}

// decodeContract reads a contract from JSON, member for member.
func decodeContract(data []byte) (c kaizen.AkumaReportingContract, err error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	err = dec.Decode(&c)
	return c, err
}
