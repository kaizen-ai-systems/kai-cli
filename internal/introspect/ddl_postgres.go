package introspect

import (
	"strings"

	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// postgresTypes are the names that pg_dump prints for built-in types, without
// modifiers. information_schema.columns.data_type uses the same names.
var postgresTypes = func() map[string]bool {
	set := make(map[string]bool)
	for _, name := range strings.Split("bit varying,character varying,double precision,time without time zone,"+
		"time with time zone,timestamp without time zone,timestamp with time zone", ",") {
		set[name] = true
	}
	for _, name := range strings.Fields(`aclitem bigint bit boolean box bytea character cid cidr circle date datemultirange
		daterange gtsvector inet int2vector int4multirange int4range int8multirange int8range integer interval json jsonb
		jsonpath line lseg macaddr macaddr8 money name numeric nummultirange numrange oid oidvector path pg_brin_bloom_summary
		pg_brin_minmax_multi_summary pg_dependencies pg_lsn pg_mcv_list pg_ndistinct pg_node_tree pg_snapshot point
		polygon real refcursor regclass regcollation regconfig regdictionary regnamespace regoper regoperator regproc
		regprocedure regrole regtype smallint text tid tsmultirange tsquery tsrange tstzmultirange tstzrange tsvector
		txid_snapshot uuid xid xid8 xml`) {
		set[name] = true
	}
	return set
}()

// postgresAliases are other spellings of built-in types. pg_dump prints none of
// them, so only a scan, which also reads files written by hand, looks here.
var postgresAliases = map[string]string{
	"int": "integer", "int4": "integer", "serial": "integer", "serial4": "integer",
	"int2": "smallint", "smallserial": "smallint", "serial2": "smallint",
	"int8": "bigint", "bigserial": "bigint", "serial8": "bigint",
	"decimal": "numeric", "dec": "numeric", "float": "double precision", "float8": "double precision", "float4": "real",
	"varchar": "character varying", "char": "character", "bool": "boolean",
	"timestamp": "timestamp without time zone", "timestamptz": "timestamp with time zone",
	"time": "time without time zone", "timetz": "time with time zone",
}

// PostgresDDL reads the output of pg_dump --schema-only. Tables come back in
// the order of the file, restricted to wanted when nonempty.
func PostgresDDL(src []byte, wanted map[string]bool) ([]kaizen.AkumaTable, DDLNotes, error) {
	d, err := newDDL(src, wanted, false)
	if err != nil {
		return nil, DDLNotes{}, err
	}
	d.read(d.postgresStatement)
	return d.finish()
}

func (d *ddl) postgresStatement(c *cursor) {
	line := c.line()
	unsupported := func(class string) {
		d.refuse(ddlProblem{line: line, class: class, keywords: keywords(c.tokens), remedy: remedyDump})
	}
	switch {
	case c.take("set"):
		if !c.take("session") {
			c.take("local")
		}
		name := c.next()
		if name.kind == wordToken && (c.takeSymbol("=") || c.take("to")) {
			d.postgresSetting(line, name.text, c.rest())
		} else if name.is("schema") {
			d.searchPath = true // SET SCHEMA 'x' sets the search_path
		} else if name.is("standard_conforming_strings") || name.is("search_path") || name.kind != wordToken {
			unsupported("statement")
		}
	case c.take("select"):
		// SELECT pg_catalog.set_config('name', 'value', false) is a SET.
		if !c.take("pg_catalog") || !c.takeSymbol(".") || !c.take("set_config") {
			unsupported("statement")
			return
		}
		inside, _ := c.group()
		args := commas(inside)
		if !c.done() || len(args) != 3 || len(args[0]) != 1 || args[0][0].kind != textToken {
			unsupported("statement")
			return
		}
		d.postgresSetting(line, lowerASCII(args[0][0].text), args[1])
	case c.at("create table"), c.at("create unlogged table"):
		d.postgresTable(c)
	case c.at("create foreign table"):
		d.postgresForeign(c)
	case c.at("alter table"):
		d.postgresAlter(c)
	case d.scan != nil && (c.at("create view") || c.at("create or replace view") || c.at("create materialized view")):
		d.postgresView(c)
	case d.scan != nil && (c.at("create policy") || c.at("drop policy")):
		d.postgresPolicy(c)
	case !d.skippable(c):
		c.i = 0
		unsupported("statement")
	}
}

// postgresSetting judges the two settings that change how a file must be read.
func (d *ddl) postgresSetting(line int, name string, value []token) {
	single := len(value) == 1 && (value[0].kind == wordToken || value[0].kind == textToken)
	switch name {
	case "standard_conforming_strings":
		if !single || value[0].text != "on" {
			d.stop(ddlProblem{line: line, class: "value of standard_conforming_strings", remedy: remedyDump})
		}
	case "search_path":
		if !single || value[0].kind != textToken || value[0].text != "" {
			d.searchPath = true
		}
	}
}

func (d *ddl) postgresTable(c *cursor) {
	line := c.line()
	c.take("create")
	c.take("unlogged")
	c.take("table")
	c.take("if not exists")
	unsupported := func(class string) {
		d.refuse(ddlProblem{line: c.line(), class: class, keywords: keywords(c.rest()), remedy: remedyDump})
	}
	schema, name, ok := d.qualified(c)
	if !ok {
		unsupported("table name")
		return
	}
	if c.take("partition of") {
		parent, ok := d.relation(c)
		if !ok {
			unsupported("table name")
			return
		}
		if t := d.declare(schema, name, line); t != nil {
			d.partitions[t.full()] = parent
		}
		return
	}
	elements, ok := c.group()
	if !ok {
		unsupported("CREATE TABLE form")
		return
	}
	t := &ddlTable{schema: schema, name: name}
	for _, element := range commas(elements) {
		if !d.postgresElement(t, &cursor{tokens: element, within: line}) {
			return
		}
	}
	for !c.done() {
		switch {
		case c.take("partition by"):
			if !c.next().name() {
				unsupported("table option")
				return
			}
			if _, ok := c.group(); !ok {
				unsupported("table option")
				return
			}
			d.split[t.full()] = true
			continue
		case c.take("using"), c.take("tablespace"):
			if c.skipName() {
				continue
			}
		case c.at("with"):
			if c.next(); c.peek(0).symbol("(") {
				c.group()
				continue
			}
			c.i--
		}
		unsupported("table option")
		return
	}
	if declared := d.declare(schema, name, line); declared != nil {
		declared.columns = t.columns
	}
}

// postgresForeign keeps the name of a foreign table and nothing else. On its own
// such a table changes nothing in an upload.
func (d *ddl) postgresForeign(c *cursor) {
	line := c.line()
	refuse := func(class, remedy string) {
		d.refuse(ddlProblem{line: c.line(), class: class, keywords: keywords(c.rest()), remedy: remedy})
	}
	c.take("create foreign table")
	c.take("if not exists")
	name, ok := d.relation(c)
	if !ok {
		refuse("table name", remedyDump)
		return
	}
	if c.take("partition of") {
		parent, ok := d.relation(c)
		if !ok {
			refuse("table name", remedyDump)
			return
		}
		d.partitions[name] = parent
	} else if _, ok := c.group(); !ok {
		refuse("CREATE FOREIGN TABLE form", remedyDump)
		return
	} else if c.at("inherits") {
		refuse("foreign table option", remedyInherit)
		return
	}
	d.foreign = append(d.foreign, ddlForeign{name, line})
}

// postgresView keeps the name of a view and its security_invoker option. It does
// not read the query, so it does not know which tables the view selects from.
func (d *ddl) postgresView(c *cursor) {
	var view View
	if c.take("create materialized view") {
		view.Materialized = true
		c.take("if not exists")
	} else if !c.take("create or replace view") {
		c.take("create view")
	}
	var ok bool
	if view.Name, ok = d.relation(c); !ok {
		d.refuse(ddlProblem{line: c.line(), class: "view name", keywords: keywords(c.rest()), remedy: remedyDump})
		return
	}
	c.group() // the column names, if any
	if c.take("with") {
		options, _ := c.group()
		for _, tokens := range commas(options) {
			option := &cursor{tokens: tokens}
			if !option.take("security_invoker") {
				continue
			}
			value := lowerASCII(option.peek(1).text)
			view.Invoker = option.done() || option.takeSymbol("=") && (value == "true" || value == "on" || value == "1" || value == "yes")
		}
	}
	d.views[view.Name] = view
}

// postgresPolicy keeps which policies a table has, and nothing else of them.
func (d *ddl) postgresPolicy(c *cursor) {
	drop := c.take("drop policy")
	if drop {
		c.take("if exists")
	} else {
		c.take("create policy")
	}
	name, ok := c.takeName()
	table := ""
	if ok = ok && c.take("on"); ok {
		table, ok = d.relation(c)
	}
	switch {
	case !ok:
		d.refuse(ddlProblem{line: c.line(), class: "policy name", keywords: keywords(c.rest()), remedy: remedyDump})
	case drop:
		delete(d.policies[table], name)
	case d.policies[table] == nil:
		d.policies[table] = map[string]bool{name: true}
	default:
		d.policies[table][name] = true
	}
}

// postgresElement reads one column or constraint. It reports false when the
// table cannot be read at all.
func (d *ddl) postgresElement(t *ddlTable, c *cursor) bool {
	line := c.line()
	switch {
	case c.done(), c.at("like"):
		d.refuse(ddlProblem{line: line, class: "table element", keywords: keywords(c.rest()), remedy: remedyDump})
		return false
	case c.at("constraint"), c.at("primary"), c.at("foreign"), c.at("unique"), c.at("check"),
		c.at("exclude") && (c.peek(1).is("using") || c.peek(1).symbol("(")): // a column can be called exclude
		if c.take("constraint") && !c.skipName() || !d.postgresConstraint(t.full(), c) {
			d.refuse(ddlProblem{line: line, class: "table constraint", keywords: keywords(c.rest()), remedy: remedyDump})
			return false
		}
		return true
	}
	return d.postgresColumn(t, c)
}

// postgresConstraint reads a constraint after its name. Only keys are kept.
func (d *ddl) postgresConstraint(table string, c *cursor) bool {
	switch {
	case c.take("primary key"):
		cols, ok := c.columns(nil)
		if ok {
			d.keys = append(d.keys, ddlKey{table: table, AkumaForeignKey: kaizen.AkumaForeignKey{Columns: cols}})
		}
		return ok
	case c.take("foreign key"):
		cols, ok := c.columns(nil)
		return ok && d.references(c, table, cols)
	}
	return c.at("unique") || c.at("check") || c.at("exclude")
}

func postgresAttribute(c *cursor) bool {
	for _, words := range []string{"not null", "null", "default", "collate", "generated", "constraint", "check", "primary", "references", "unique"} {
		if c.at(words) {
			return true
		}
	}
	return false
}

func (d *ddl) postgresColumn(t *ddlTable, c *cursor) bool {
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
	alias := ""
	if first := c.peek(0); d.scan != nil && first.kind == wordToken && !c.peek(1).symbol(".") {
		alias = postgresAliases[first.text]
	}
	if col.Type, ok = postgresType(c); !ok {
		return refuse("column type")
	}
	if col.Type == "USER-DEFINED" && alias != "" {
		col.Type = alias
	}
	for !c.done() {
		before := *c
		switch {
		case c.take("not null"):
			col.Nullable = false
			continue
		case c.take("null"):
			continue
		case c.take("collate"):
			var collation Collation
			if collation.Name, ok = c.takeName(); ok && c.takeSymbol(".") {
				collation.Schema = collation.Name
				collation.Name, ok = c.takeName()
			}
			if ok && col.collation == nil {
				col.collation = &collation
				continue
			}
		case c.take("default"):
			if c.skipExpression(postgresAttribute) {
				continue
			}
		case c.take("generated always as identity"), c.take("generated by default as identity"):
			c.group() // the sequence options, if any
			continue
		case c.take("generated always as"):
			if _, ok := c.group(); ok && (c.take("stored") || c.take("virtual")) {
				continue
			}
		case c.take("constraint"):
			if c.skipName() && (c.at("check") || c.at("primary key") || c.at("references")) {
				continue
			}
		case c.take("check"):
			if _, ok := c.group(); ok {
				c.take("no inherit")
				continue
			}
		case c.take("primary key"):
			col.Nullable = false
			d.keys = append(d.keys, ddlKey{table: t.full(), AkumaForeignKey: kaizen.AkumaForeignKey{Columns: []string{name}}})
			continue
		case c.at("references"):
			if d.references(c, t.full(), []string{name}) && postgresReferenceOptions(c) {
				continue
			}
		}
		*c = before
		return refuse("column attribute")
	}
	t.columns = append(t.columns, col)
	return true
}

func postgresReferenceOptions(c *cursor) bool {
	for {
		switch {
		case c.take("match full"), c.take("match simple"), c.take("not deferrable"), c.take("deferrable"),
			c.take("initially deferred"), c.take("initially immediate"):
		case c.take("on delete"), c.take("on update"):
			if !c.take("no action") && !c.take("restrict") && !c.take("cascade") && !c.take("set null") && !c.take("set default") {
				return false
			}
		default:
			return true
		}
	}
}

// postgresType returns what information_schema shows for a declared type. For
// a domain the catalog shows the base type instead, which a dump does not name.
func postgresType(c *cursor) (string, bool) {
	first := c.next()
	if !first.name() {
		return "", false
	}
	words, builtin := []string{first.text}, first.kind == wordToken
	if first.kind == nameToken {
		words[0], builtin = `"`+first.text+`"`, first.text == "char"
	}
	if c.takeSymbol(".") {
		if _, ok := c.takeName(); !ok {
			return "", false
		}
		builtin = false
	}
	for modified := false; ; {
		if next := c.peek(0); builtin && next.kind == wordToken && postgresTypeWord[next.text] {
			words = append(words, c.next().text)
		} else if next.symbol("(") && !modified {
			c.group()
			modified = true
		} else {
			break
		}
	}
	for c.peek(0).symbol("[") {
		size, _ := c.group()
		if len(size) > 1 || len(size) == 1 && size[0].kind != numToken {
			return "", false
		}
		if !c.peek(0).symbol("[") {
			return "ARRAY", true
		}
	}
	name := strings.Join(words, " ")
	switch {
	case !builtin:
		return "USER-DEFINED", true
	case words[0] == "interval":
		return "interval", true
	case postgresTypes[name] || name == `"char"`:
		return name, true
	}
	return "USER-DEFINED", len(words) == 1
}

var postgresTypeWord = map[string]bool{
	"precision": true, "varying": true, "with": true, "without": true, "time": true, "zone": true, "to": true,
	"year": true, "month": true, "day": true, "hour": true, "minute": true, "second": true,
}

// postgresAlter reads every action before it decides, because one statement
// can hide a changed column behind an action without effect.
func (d *ddl) postgresAlter(c *cursor) {
	c.take("alter table")
	c.take("only")
	table, ok := d.relation(c)
	if !ok || c.done() {
		d.refuse(ddlProblem{line: c.line(), class: "table name", keywords: keywords(c.rest()), remedy: remedyDump})
		return
	}
	for _, action := range commas(c.rest()) {
		a := &cursor{tokens: action}
		if a.done() || !d.postgresAction(table, a) {
			line := c.tokens[0].line
			if len(action) > 0 {
				line = action[0].line
			}
			d.refuse(ddlProblem{line: line, class: "ALTER TABLE action", keywords: keywords(action), remedy: remedyDump})
			return
		}
	}
}

func (d *ddl) postgresAction(table string, c *cursor) bool {
	switch {
	case c.take("add constraint"):
		return c.skipName() && d.postgresConstraint(table, c)
	case c.take("attach partition"):
		child, ok := d.relation(c)
		if ok {
			d.partitions[child] = table
		}
		return ok
	case c.take("owner to"), c.take("cluster on"):
		return c.next().name() && c.done()
	case c.take("enable row level security"):
		d.rlsEnabled[table] = true
		return c.done()
	case c.take("disable row level security"):
		delete(d.rlsEnabled, table)
		return c.done()
	case c.take("force row level security"):
		d.rlsForced[table] = true
		return c.done()
	case c.take("no force row level security"):
		delete(d.rlsForced, table)
		return c.done()
	case c.take("replica identity"):
		return !c.done()
	case c.at("set"):
		c.next()
		_, ok := c.group()
		return ok && c.done()
	case c.take("alter"):
		c.take("column")
		if _, ok := c.takeName(); !ok {
			return false
		}
		switch {
		case c.take("set default"), c.take("add generated"):
			return !c.done()
		case c.take("drop default"):
			return c.done()
		case c.take("set statistics"):
			c.takeSymbol("-")
			return c.next().kind == numToken && c.done()
		case c.take("set storage"), c.take("set compression"):
			return c.next().name() && c.done()
		case c.take("set"):
			_, ok := c.group()
			return ok && c.done()
		}
	}
	return false
}
