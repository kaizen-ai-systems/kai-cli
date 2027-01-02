package introspect

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

func wordSet(list string) map[string]bool {
	set := make(map[string]bool)
	for _, word := range strings.Fields(list) {
		set[word] = true
	}
	return set
}

var (
	mysqlTypes = wordSet(`tinyint smallint mediumint int integer bigint decimal numeric float double real bit bool boolean
		date datetime timestamp time year char varchar binary varbinary tinyblob blob mediumblob longblob
		tinytext text mediumtext longtext enum set json uuid inet4 inet6
		geometry point linestring polygon multipoint multilinestring multipolygon geometrycollection geomcollection`)
	mysqlStringTypes = wordSet("char varchar tinytext text mediumtext longtext enum set")

	// Options that take one value and say nothing about columns.
	mysqlTableOptions = wordSet(`engine auto_increment comment row_format key_block_size stats_persistent stats_auto_recalc
		stats_sample_pages checksum page_checksum delay_key_write max_rows min_rows avg_row_length pack_keys compression
		encryption tablespace transactional insert_method secondary_engine`)

	// These modes change what a quote or a backslash means in the file.
	mysqlQuotingModes = wordSet("ansi_quotes ansi no_backslash_escapes mssql db2 oracle postgresql maxdb")
)

// MySQLDDL reads the output of mysqldump --no-data and mariadb-dump --no-data.
// database is that of names without one, until a USE statement.
func MySQLDDL(src []byte, database string, wanted map[string]bool) ([]kaizen.AkumaTable, DDLNotes, error) {
	d, err := newDDL(src, wanted, true)
	if err != nil {
		return nil, DDLNotes{}, err
	}
	d.database = database
	d.read(d.mysqlStatement)
	return d.finish()
}

func (d *ddl) mysqlStatement(c *cursor) {
	line := c.line()
	switch {
	case c.at("set statement"): // MariaDB: SET STATEMENT x = 1 FOR another statement
		d.refuse(ddlProblem{line: line, class: "statement", keywords: "SET STATEMENT", remedy: remedyDump})
	case c.take("set"):
		for _, assignment := range commas(c.rest()) {
			d.mysqlAssignment(line, assignment)
		}
	case c.take("use"):
		name, ok := c.takeName()
		if !ok || !c.done() {
			d.stop(ddlProblem{line: line, class: "statement", keywords: "USE", remedy: remedyDump})
			return
		}
		d.database = name
	case c.at("create table"):
		d.mysqlTable(c)
	case c.at("analyze"):
		if !mysqlHistogram(c) {
			d.refuse(ddlProblem{line: line, class: "statement", keywords: "ANALYZE TABLE", remedy: remedyStats})
		}
	case mysqlView(c), d.skippable(c):
	default:
		d.refuse(ddlProblem{line: line, class: "statement", keywords: keywords(c.tokens), remedy: remedyDump})
	}
}

// mysqlAssignment judges one assignment of a SET statement. Only sql_mode
// changes how the file must be read.
func (d *ddl) mysqlAssignment(line int, tokens []token) {
	end := slices.IndexFunc(tokens, func(t token) bool { return t.symbol("=") })
	if end < 0 {
		end = len(tokens)
	}
	target := slices.DeleteFunc(slices.Clone(tokens[:end]), func(t token) bool { return t.kind == symbolToken && t.text != "@" })
	if len(target) == 0 || lowerASCII(target[len(target)-1].text) != "sql_mode" {
		return
	}
	value := tokens[min(end+1, len(tokens)):]
	switch {
	case len(value) == 1 && value[0].kind == textToken:
		for _, mode := range strings.Split(lowerASCII(value[0].text), ",") {
			if mysqlQuotingModes[strings.TrimSpace(mode)] {
				d.stop(ddlProblem{line: line, class: "SQL mode", remedy: remedyMode})
			}
		}
	case len(value) == 2 && value[0].symbol("@") && (value[1].is("old_sql_mode") || value[1].is("saved_sql_mode")):
	default:
		d.stop(ddlProblem{line: line, class: "SQL mode", remedy: remedyMode})
	}
}

// mysqlHistogram accepts the statement that mysqldump writes for a histogram,
// ANALYZE TABLE t UPDATE HISTOGRAM ON a, b WITH n BUCKETS, and no other form.
// USING DATA holds column values.
func mysqlHistogram(c *cursor) bool {
	if !c.take("analyze table") || !c.skipName() || !c.take("update histogram on") || !c.skipName() {
		return false
	}
	for c.takeSymbol(",") {
		if !c.skipName() {
			return false
		}
	}
	return c.take("with") && c.next().kind == numToken && c.take("buckets") && c.done()
}

// mysqlView accepts CREATE [OR REPLACE] [ALGORITHM = x] [DEFINER = user]
// [SQL SECURITY x] VIEW.
func mysqlView(c *cursor) bool {
	v := *c
	if !v.take("create") {
		return false
	}
	v.take("or replace")
	if v.take("algorithm") && (!v.takeSymbol("=") || !v.next().name()) {
		return false
	}
	if !mysqlDefiner(&v) {
		return false
	}
	if v.take("sql security") {
		v.next()
	}
	return v.take("view")
}

// mysqlDefiner consumes DEFINER = user, if it is there.
func mysqlDefiner(v *cursor) bool {
	if !v.take("definer") {
		return true
	}
	if !v.takeSymbol("=") {
		return false
	}
	if user := v.next(); !user.name() && user.kind != textToken {
		return false
	}
	if v.takeSymbol("@") {
		v.next()
	} else {
		v.group() // CURRENT_USER()
	}
	return true
}

func (d *ddl) mysqlTable(c *cursor) {
	line := c.line()
	c.take("create table")
	c.take("if not exists")
	unsupported := func(class string) {
		d.refuse(ddlProblem{line: c.line(), class: class, keywords: keywords(c.rest()), remedy: remedyDump})
	}
	schema, name, ok := d.qualified(c)
	if !ok {
		unsupported("table name")
		return
	}
	if slices.ContainsFunc(MySQLSystemSchemas, func(s string) bool { return strings.EqualFold(s, schema) }) {
		d.refuse(ddlProblem{line: line, class: "system database", remedy: remedyDump})
		return
	}
	if schema == "" {
		d.stop(ddlProblem{line: line, class: "table name without a database", remedy: "pass --database NAME"})
		return
	}
	t := &ddlTable{schema: schema, name: name}
	if strings.Contains(schema+name, ".") {
		d.refuseTable(t.full(), ddlProblem{line: line, class: "table or database name with a dot", remedy: remedyExclude})
	}
	elements, ok := c.group()
	if !ok {
		unsupported("CREATE TABLE form")
		return
	}
	for _, element := range commas(elements) {
		if !d.mysqlElement(t, &cursor{tokens: element, within: line}) {
			return
		}
	}
	charset, partitioned, ok := mysqlOptions(c)
	if !ok {
		unsupported("table option")
		return
	}
	for i := range t.columns {
		col := &t.columns[i]
		base, _, _ := strings.Cut(col.Type, "(")
		if !mysqlStringTypes[base] {
			continue
		}
		own := col.charset
		if own == "" {
			own = charset
		}
		// Without a charset the server's default decides. A collation can
		// also name another charset than the table's.
		if own == "" || col.collation != nil && !mysqlCollationOf(col.collation.Name, own) {
			d.refuseTable(t.full(), ddlProblem{line: col.line, class: "string column without a character set", remedy: remedyExclude})
			continue
		}
		col.Type = mysqlColumnType(col.Type, own)
	}
	if declared := d.declare(schema, name, line); declared != nil {
		declared.columns = t.columns
		if partitioned {
			d.split[t.full()] = true
		}
	}
}

func mysqlCollationOf(collation, charset string) bool {
	collation, charset = lowerASCII(collation), lowerASCII(charset)
	return collation == charset || strings.HasPrefix(strings.Replace(collation, "utf8mb3", "utf8", 1), strings.Replace(charset, "utf8mb3", "utf8", 1)+"_")
}

// mysqlOptions reads what follows the closing bracket. A SELECT there would
// add columns, so options are a closed list as well.
func mysqlOptions(c *cursor) (charset string, partitioned, ok bool) {
	for !c.done() {
		if c.take("partition by") {
			for !c.done() {
				t := c.next()
				if t.is("select") || t.is("table") || t.is("as") || t.is("with") {
					return "", true, false
				}
			}
			return charset, true, true
		}
		before := *c
		c.takeSymbol(",")
		c.take("default")
		switch option := c.peek(0); {
		case c.take("character set"), c.take("charset"):
			c.takeSymbol("=")
			if t := c.next(); t.name() || t.kind == textToken {
				charset = lowerASCII(t.text)
				continue
			}
		case c.take("collate"):
			c.takeSymbol("=")
			if t := c.next(); t.name() || t.kind == textToken {
				continue
			}
		case option.kind == wordToken && mysqlTableOptions[lowerASCII(option.text)]:
			c.next()
			c.takeSymbol("=")
			if t := c.next(); t.kind != endToken && t.kind != symbolToken {
				continue
			}
		}
		*c = before
		return "", false, false
	}
	return charset, false, true
}

// mysqlElement reads one column or key. It reports false when the table
// cannot be read at all.
func (d *ddl) mysqlElement(t *ddlTable, c *cursor) bool {
	refuse := func(class string) bool {
		d.refuse(ddlProblem{line: c.line(), class: class, keywords: keywords(c.rest()), remedy: remedyDump})
		return false
	}
	switch {
	case c.done(), c.at("like"), c.at("period for"):
		return refuse("table element")
	case c.at("key"), c.at("index"), c.at("unique"), c.at("fulltext"), c.at("spatial"):
		return true
	case c.at("constraint"), c.at("primary"), c.at("foreign"), c.at("check"):
		start := *c
		if c.take("constraint") && !c.at("primary key") && !c.at("foreign key") && !c.at("unique") && !c.at("check") && !c.skipName() || !d.mysqlConstraint(t.full(), c) {
			*c = start
			return refuse("table constraint")
		}
		return true
	}
	return d.mysqlColumn(t, c)
}

func (d *ddl) mysqlConstraint(table string, c *cursor) bool {
	switch {
	case c.take("primary key"):
		if c.take("using") {
			c.next()
		}
		cols, ok := c.columns(func(p *cursor) {
			p.group() // a prefix length
			if !p.take("asc") {
				p.take("desc")
			}
		})
		if ok {
			d.keys = append(d.keys, ddlKey{table: table, AkumaForeignKey: kaizen.AkumaForeignKey{Columns: cols}})
		}
		return ok
	case c.take("foreign key"):
		if !c.peek(0).symbol("(") && !c.skipName() {
			return false
		}
		cols, ok := c.columns(nil)
		return ok && d.references(c, table, cols)
	}
	return c.at("unique") || c.take("check") && mysqlCheck(c) && c.done()
}

// mysqlCheck reads what follows CHECK.
func mysqlCheck(c *cursor) bool {
	if _, ok := c.group(); !ok {
		return false
	}
	if !c.take("not enforced") {
		c.take("enforced")
	}
	return true
}

func (d *ddl) mysqlColumn(t *ddlTable, c *cursor) bool {
	refuse := func(class string) bool {
		d.refuseTable(t.full(), ddlProblem{line: c.line(), class: class, keywords: keywords(c.rest()), remedy: remedyExclude})
		return true // the next column can be read
	}
	line := c.line()
	name, ok := c.takeName()
	if !ok {
		return refuse("column name")
	}
	col := ddlColumn{AkumaColumn: kaizen.AkumaColumn{Name: name, Nullable: true}, line: line}
	if col.Type, ok = mysqlType(c); !ok {
		return refuse("column type")
	}
	for !c.done() {
		before := *c
		switch {
		case c.take("not null"):
			col.Nullable = false
			continue
		case c.take("null"), c.take("auto_increment"), c.take("invisible"), c.take("visible"):
			continue
		case c.take("character set"), c.take("charset"):
			if col.charset, ok = c.takeName(); ok {
				col.charset = lowerASCII(col.charset)
				continue
			}
		case c.take("collate"):
			if collation, ok := c.takeName(); ok {
				col.collation = &Collation{Name: collation}
				continue
			}
		case c.take("default"), c.take("on update"):
			if mysqlValue(c) {
				continue
			}
		case c.take("comment"):
			if c.next().kind == textToken {
				continue
			}
		case c.take("generated always as"):
			if _, ok := c.group(); ok {
				if !c.take("virtual") && !c.take("stored") {
					c.take("persistent")
				}
				continue
			}
		case c.take("column_format"), c.take("storage"):
			if c.next().kind == wordToken {
				continue
			}
		case c.take("srid"):
			if c.next().kind == numToken {
				continue
			}
		case c.take("constraint"):
			if (c.at("check") || c.skipName()) && c.at("check") {
				continue
			}
		case c.take("check"):
			if mysqlCheck(c) {
				continue
			}
		}
		*c = before
		return refuse("column attribute")
	}
	t.columns = append(t.columns, col)
	return true
}

// mysqlValue reads a default: a literal, a call or an expression in brackets.
// Anything longer would hide an attribute that the reader does not know.
func mysqlValue(c *cursor) bool {
	if _, ok := c.group(); ok {
		return true
	}
	if !c.takeSymbol("-") {
		c.takeSymbol("+")
	}
	switch t := c.next(); t.kind {
	case numToken, textToken:
		return true
	case wordToken:
		if c.peek(0).kind == textToken { // b'101' or _utf8mb4'x'
			c.next()
			return true
		}
		c.group()
		return true
	}
	return false
}

// mysqlDefinition is what kai check compares of a column: the type, which is empty when
// kai cannot read it, and the character set and the collation that the column names.
type mysqlDefinition struct{ columnType, characters string }

// underNewDefault is the definition that a column has when its table gets another default
// character set or collation. The column keeps its own, and a later definition without
// one takes the new default, so the two are not known to be the same.
func (d mysqlDefinition) underNewDefault() mysqlDefinition {
	if strings.Contains(d.columnType, "char") {
		d.characters = "unknown"
	}
	return d
}

var mysqlInteger = regexp.MustCompile(`^(tinyint|smallint|mediumint|integer|int|bigint|boolean|bool)\b(?:\(\d+\))?(?: signed)?`)

// defined reads the definition after the name of a column. Two spellings of one integer
// type are one type: the width is only for display.
func defined(c *cursor) mysqlDefinition {
	var d mysqlDefinition
	columnType, ok := mysqlType(c)
	if !ok || c.at("varying") || c.at("byte") { // CHAR VARYING is a varchar, and CHAR BYTE a binary
		return d
	}
	d.columnType = mysqlInteger.ReplaceAllStringFunc(columnType, func(s string) string {
		name := mysqlInteger.FindStringSubmatch(s)[1]
		return cmp.Or(map[string]string{"integer": "int", "bool": "tinyint", "boolean": "tinyint"}[name], name)
	})
	for rest := (&cursor{tokens: outside(c.rest())}); !rest.done(); {
		switch {
		case rest.take("character set"), rest.take("charset"):
			d.characters += " charset " + lowerASCII(rest.next().text)
		case rest.take("collate"):
			d.characters += " collate " + lowerASCII(rest.next().text)
		case rest.at("ascii"), rest.at("unicode"), rest.at("binary"):
			d.characters += " " + lowerASCII(rest.next().text)
		default:
			rest.next()
		}
	}
	return d
}

// mysqlType returns the text of information_schema.columns.column_type.
func mysqlType(c *cursor) (string, bool) {
	base := c.next()
	name := lowerASCII(base.text)
	if base.kind != wordToken || !mysqlTypes[name] {
		return "", false
	}
	var b strings.Builder
	b.WriteString(name)
	if args, ok := c.group(); ok {
		b.WriteByte('(')
		for i, arg := range commas(args) {
			if i > 0 {
				b.WriteByte(',')
			}
			if len(arg) != 1 {
				return "", false
			}
			member := name == "enum" || name == "set"
			switch {
			case member && arg[0].kind == textToken && !strings.ContainsFunc(arg[0].text, func(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf) }):
				b.WriteString(arg[0].raw)
			case !member && arg[0].kind == numToken:
				b.WriteString(arg[0].text)
			default:
				return "", false
			}
		}
		b.WriteByte(')')
	}
	for _, word := range []string{"unsigned", "signed", "zerofill"} {
		if c.take(word) {
			b.WriteString(" " + word)
		}
	}
	return b.String(), true
}
