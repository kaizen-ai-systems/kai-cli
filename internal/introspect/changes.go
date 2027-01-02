package introspect

import (
	"cmp"
	"slices"
	"strings"
)

// The reader of kai check follows what SQL files do to tables. It uses the lexer
// and the rules for names of the dump reader, and it reads migrations, which a
// dump reader refuses.
//
// Invariants:
//  1. Every statement is read, or is on a list of statements that change no table
//     and no column, or is counted as unread. The same holds for every action of
//     an ALTER TABLE. Nothing is guessed from a part of a statement.
//  2. The files are one history, in the order of the arguments. What counts of a
//     table is the state that they leave.
//  3. No diagnostic repeats a byte of a file, except a table name that the caller
//     has judged.

// ColumnState says whether a table has the tenant column after the files.
type ColumnState int8

const (
	ColumnUnknown ColumnState = iota
	ColumnPresent
	ColumnAbsent
)

// TableChange is a table that the files create or change.
type TableChange struct {
	Schema, Table string
	Created       bool // by the files
	Gone          bool // dropped or renamed
	Lost          bool // a table from before the files lost the tenant column, or the type of the column was changed
	Column        ColumnState
	File, Line    int // of the last statement that changed one of these

	definition mysqlDefinition   // of the tenant column, as far as the files show it
	older      bool              // CREATE TABLE IF NOT EXISTS named it, so it can be from before the files
	retyped    []UnreadStatement // gave the tenant column a new type while the files do not show the column
}

// UnreadStatement is a statement that the reader does not follow.
type UnreadStatement struct {
	File, Line int
	Keywords   string // from a closed list, or ""
	Rest       bool   // the reader stopped there, so the rest of the file is unread too

	number int // of the statement in all files
}

// ErrNoDatabase is a MySQL table name without a database.
type ErrNoDatabase struct{ File, Line int }

func (ErrNoDatabase) Error() string { return "a table name without a database" }

// Changes reads files. Column is the tenant column, ValueType is the tenantValueType of
// the policy, and Database qualifies the plain names of a MySQL file.
type Changes struct {
	MySQL                       bool
	Column, ValueType, Database string

	Tables []*TableChange // in the order in which the files name them
	Unread []UnreadStatement

	*ddl
	file      int
	now       UnreadStatement // the statement that is read now, in case it is not followed
	recharset bool            // it gives its table another default character set or collation
	elsewhere bool            // PostgreSQL: a plain name is not one of public
	temporary map[string]bool // PostgreSQL and MySQL look there first
	missing   *ErrNoDatabase
}

// Read reads the next file.
func (r *Changes) Read(src []byte) error {
	d, err := newDDL(src, nil, r.MySQL)
	if err != nil {
		return err
	}
	d.changes, d.database = true, r.Database
	r.ddl, r.elsewhere, r.temporary = d, false, make(map[string]bool)
	defer func() { r.file++ }()
	for {
		tokens, problem := d.statement()
		switch {
		case problem != nil:
			r.now = UnreadStatement{r.file, problem.line, problem.keywords, true, r.now.number + 1}
			r.Unread = append(r.Unread, r.now)
			return nil
		case tokens == nil:
			return nil
		}
		r.now = UnreadStatement{r.file, tokens[0].line, keywords(tokens), false, r.now.number + 1}
		read := r.statement(&cursor{tokens: tokens})
		if r.missing != nil {
			return *r.missing
		}
		if !read || d.stopped {
			r.now.Rest = d.stopped
			r.Unread = append(r.Unread, r.now)
		}
		if d.stopped {
			return nil
		}
	}
}

// NotRead returns the statements that were not read, in the order of the files. shared
// are the tables that every tenant reads. Such a table must not have the tenant column,
// so a new type for that column is one of these statements, unless the files show the
// column itself, which the caller judges.
func (r *Changes) NotRead(shared []string) []UnreadStatement {
	list := slices.Clone(r.Unread)
	for _, t := range r.Tables {
		if slices.Contains(shared, t.Schema+"."+t.Table) {
			list = append(list, t.retyped...)
		}
	}
	slices.SortStableFunc(list, func(a, b UnreadStatement) int { return cmp.Compare(a.number, b.number) })
	return slices.CompactFunc(list, func(a, b UnreadStatement) bool { return a.number == b.number })
}

// at is the state of a table. Without a name it is that of a temporary table,
// which nobody keeps.
func (r *Changes) at(schema, table string) *TableChange {
	if table == "" {
		return &TableChange{}
	}
	for _, t := range r.Tables {
		if t.Schema == schema && t.Table == table {
			return t
		}
	}
	t := &TableChange{Schema: schema, Table: table}
	r.Tables = append(r.Tables, t)
	return t
}

func (r *Changes) mark(t *TableChange, line int) { t.File, t.Line = r.file, line }

// table reads the name of a table. The name is empty for a temporary one.
func (r *Changes) table(c *cursor) (schema, table string, ok bool) {
	line, plain := c.line(), !c.peek(1).symbol(".")
	schema, table, ok = r.qualified(c)
	switch {
	case !ok:
		return "", "", false
	case schema == "pg_temp" && !r.MySQL, plain && r.temporary[r.fold(table)]:
		return "", "", true
	case schema == "" && r.missing == nil:
		r.missing = &ErrNoDatabase{r.file, line}
	}
	return schema, table, !(plain && r.elsewhere)
}

func (r *Changes) fold(name string) string {
	if r.MySQL {
		return strings.ToLower(name)
	}
	return name
}

func (r *Changes) tenant(column string) bool {
	return column == r.Column || r.MySQL && lowerASCII(column) == lowerASCII(r.Column)
}

// unchanging are the first words of statements that change no table and no column,
// besides those of noEffect.
var unchanging = strings.Split(`insert,update,delete,replace,merge,truncate,load data,load xml,begin,commit,start transaction,savepoint,release,
lock,analyze,vacuum,reindex,optimize,flush,show,refresh materialized view,cluster,checkpoint,notify,comment,security label,
create or replace aggregate,create or replace rule,create role,create user,create group,create rule,create aggregate,create operator,create cast,
create publication,create subscription,create server,create foreign data wrapper,create language,create statistics,create text search,
create fulltext index,create spatial index,create temp view,create temporary view,create or replace temp view,create or replace temporary view,
create recursive view,create or replace recursive view,
alter function,alter procedure,alter routine,alter trigger,alter policy,alter index,alter type,alter domain,alter view,alter materialized view,
alter role,alter user,alter group,alter publication,alter subscription,alter collation,alter operator,alter aggregate,alter event,alter statistics,
alter server,alter database,
drop index,drop function,drop procedure,drop routine,drop trigger,drop policy,drop view,drop materialized view,drop sequence,drop role,drop user,
drop group,drop rule,drop aggregate,drop operator,drop cast,drop publication,drop subscription,drop server,drop event,drop statistics,
drop collation,drop type,drop domain,drop extension,drop language`, ",")

func init() {
	for i, words := range unchanging {
		unchanging[i] = strings.TrimSpace(words)
	}
}

func hasWord(tokens []token, words ...string) bool {
	return slices.ContainsFunc(tokens, func(t token) bool {
		return slices.ContainsFunc(words, t.is)
	})
}

// outside drops what stands in brackets.
func outside(tokens []token) []token {
	var out []token
	for c := (&cursor{tokens: tokens}); !c.done(); {
		if _, ok := c.group(); !ok {
			out = append(out, c.next())
		}
	}
	return out
}

// statement reports whether the statement was read.
func (r *Changes) statement(c *cursor) bool {
	tokens := c.rest()
	table := *c
	temporary, creates := createsTable(&table)
	switch {
	case creates:
		return r.create(&table, temporary)
	case c.at("alter table"):
		return r.alter(c)
	case c.take("drop table"), c.take("drop tables"):
		return r.drop(c)
	case c.take("drop temporary table"):
		c.take("if exists")
		for _, item := range commas(c.rest()) {
			if name, ok := (&cursor{tokens: item}).takeName(); ok {
				delete(r.temporary, r.fold(name))
			}
		}
		return true
	case r.MySQL && (c.take("rename table") || c.take("rename tables")):
		return r.renameAll(c)
	case r.MySQL && c.take("use"):
		name, ok := c.takeName()
		r.database = name
		return ok && c.done()
	case r.MySQL && c.at("set statement"):
		return false
	case r.MySQL && c.take("set"):
		for _, assignment := range commas(c.rest()) {
			r.mysqlAssignment(c.line(), assignment)
		}
		return true
	case c.take("set"):
		return r.setting(c)
	case c.take("reset"):
		if c.take("search_path") || c.take("all") {
			r.elsewhere = false
		}
		return true
	case c.at("select"):
		// A MySQL function cannot change a table. A PostgreSQL one can.
		return r.MySQL || r.selects(c)
	case c.at("copy"):
		// Rows follow the statement. They are no SQL.
		r.stopped = hasWord(tokens, "stdin")
		return true
	case c.at("with"):
		return hasWord(tokens, "insert", "update", "delete", "merge")
	case !r.MySQL && c.at("end"):
		return true
	case createsRoutine(*c):
		// A body outside a string has statements of its own.
		r.stopped = hasWord(tokens, "begin", "then", "loop", "repeat", "while")
		return true
	case c.at("drop") && hasWord(tokens, "cascade") &&
		!slices.ContainsFunc([]string{"view", "materialized", "sequence", "trigger", "policy", "index"}, c.peek(1).is):
		return false // it drops the columns of the type too
	case r.MySQL && mysqlView(c):
		return true
	}
	return slices.ContainsFunc(unchanging, c.at) || r.skippable(c)
}

// createsTable consumes CREATE ... TABLE [IF NOT EXISTS] up to the last two parts.
func createsTable(c *cursor) (temporary, ok bool) {
	if !c.take("create") {
		return false, false
	}
	c.take("or replace") // MariaDB
	if !c.take("global") {
		c.take("local")
	}
	temporary = c.take("temporary") || c.take("temp")
	c.take("unlogged")
	return temporary, c.take("table")
}

func createsRoutine(c cursor) bool {
	if !c.take("create") {
		return false
	}
	c.take("or replace")
	if !mysqlDefiner(&c) {
		return false
	}
	c.take("aggregate")
	c.take("constraint")
	return c.at("function") || c.at("procedure") || c.at("trigger") || c.at("event")
}

// setting reads a SET of PostgreSQL. Two settings change how a file is read.
func (r *Changes) setting(c *cursor) bool {
	line := c.line()
	if !c.take("session") {
		c.take("local")
	}
	name := c.next()
	switch {
	case name.is("schema"):
		r.elsewhere = c.peek(0).text != "public"
	case !c.takeSymbol("=") && !c.take("to"):
	case name.is("search_path"):
		r.path(c.rest())
	default:
		r.postgresSetting(line, name.text, c.rest())
	}
	return true
}

// path judges the value of search_path. A table without a schema is created in the
// first schema of it, and the one of the user's own name rarely exists.
func (r *Changes) path(value []token) {
	for _, item := range commas(value) {
		if len(item) == 1 && item[0].text == "$user" {
			continue
		}
		r.elsewhere = len(item) != 1 || item[0].text != "public" && !item[0].is("default")
		return
	}
	r.elsewhere = true
}

// selects reads the two calls that a dump makes. Any other function can change a
// table.
func (r *Changes) selects(c *cursor) bool {
	c.take("select")
	if c.take("pg_catalog") && !c.takeSymbol(".") {
		return false
	}
	switch {
	case c.take("setval"):
		_, ok := c.group()
		return ok && c.done()
	case c.take("set_config"):
		inside, ok := c.group()
		args := commas(inside)
		if !ok || !c.done() || len(args) != 3 || len(args[0]) != 1 || args[0][0].kind != textToken {
			return false
		}
		if lowerASCII(args[0][0].text) == "search_path" {
			r.path(args[1])
		} else {
			r.postgresSetting(c.line(), lowerASCII(args[0][0].text), args[1])
		}
		return true
	}
	return false
}

func (r *Changes) create(c *cursor, temporary bool) bool {
	line := c.tokens[0].line
	keep := c.take("if not exists")
	if temporary {
		c2 := *c
		if c2.skipName() {
			r.temporary[r.fold(c2.tokens[c2.i-1].text)] = true
		}
		return true
	}
	schema, table, ok := r.table(c)
	if !ok {
		return false
	}
	if !r.MySQL && c.at("partition of") {
		return true // its columns are those of the parent
	}
	t := r.at(schema, table)
	if keep && !t.Gone && t.Line > 0 {
		return true // the files have shown that it exists
	}
	*t = TableChange{Schema: schema, Table: table, Created: true, older: keep && !t.Gone}
	r.mark(t, line)
	elements, complete := c.group()
	for _, element := range commas(elements) {
		e := &cursor{tokens: element}
		name, column, ok := r.element(e)
		complete = complete && ok
		if column && r.tenant(name) {
			t.Column = ColumnPresent
			if !t.older { // an older table keeps its own definition
				t.definition = defined(e)
			}
		}
	}
	// These add columns that the file does not name.
	if tail := outside(c.rest()); r.MySQL {
		complete = complete && !hasWord(tail, "select", "as", "table", "values", "like")
	} else {
		complete = complete && !hasWord(tail, "inherits", "as")
	}
	if complete && t.Column == ColumnUnknown {
		t.Column = ColumnAbsent
	}
	return t.Column != ColumnUnknown
}

// element reads the name of a column. ok is false for an element that can stand for
// columns or that has no name.
func (r *Changes) element(c *cursor) (name string, column, ok bool) {
	switch {
	case c.at("like"):
		return "", false, false
	case r.constraint(c):
		return "", false, true
	}
	name, ok = c.takeName()
	return name, ok, ok
}

// constraint reports whether a key or another constraint follows, and no column.
func (r *Changes) constraint(c *cursor) bool {
	for _, word := range []string{"constraint", "primary", "foreign", "unique", "check"} {
		if c.at(word) {
			return true
		}
	}
	if r.MySQL {
		for _, words := range []string{"key", "index", "fulltext", "spatial", "partition", "period for", "system versioning"} {
			if c.at(words) {
				return true
			}
		}
		return false
	}
	return c.at("exclude") && (c.peek(1).is("using") || c.peek(1).symbol("("))
}

func (r *Changes) drop(c *cursor) bool {
	c.take("if exists")
	read := !c.done()
	for _, item := range commas(c.rest()) {
		p := &cursor{tokens: item}
		plain := p.peek(0).text
		schema, table, ok := r.table(p)
		if !p.take("cascade") {
			p.take("restrict")
		}
		if !ok || !p.done() {
			read = false
			continue
		}
		if table == "" {
			delete(r.temporary, r.fold(plain))
			continue
		}
		t := r.at(schema, table)
		*t = TableChange{Schema: schema, Table: table, Gone: true}
		r.mark(t, p.line())
	}
	return read
}

// move renames a table. Its history goes with it.
func (r *Changes) move(schema, table, toSchema, toTable string, line int) {
	if table == "" || toTable == "" {
		return
	}
	from := r.at(schema, table)
	moved := *from
	*from = TableChange{Schema: schema, Table: table, Gone: true}
	r.mark(from, line)
	moved.Schema, moved.Table, moved.Gone = toSchema, toTable, false
	to := r.at(toSchema, toTable)
	*to = moved
	r.mark(to, line)
}

func (r *Changes) renameAll(c *cursor) bool {
	read := !c.done()
	for _, item := range commas(c.rest()) {
		p := &cursor{tokens: item}
		schema, table, ok := r.table(p)
		toSchema, toTable := "", ""
		if ok = ok && p.take("to"); ok {
			toSchema, toTable, ok = r.table(p)
		}
		if !ok || !p.done() {
			read = false
			continue
		}
		r.move(schema, table, toSchema, toTable, p.line())
	}
	return read
}

func (r *Changes) alter(c *cursor) bool {
	c.take("alter table")
	c.take("if exists")
	if !r.MySQL {
		c.take("only")
	}
	schema, table, ok := r.table(c)
	if !ok {
		return false
	}
	c.takeSymbol("*")
	read := !c.done()
	actions := commas(c.rest())
	// The option of a table counts for the whole statement, wherever it stands in it. So it
	// comes first: a column that one of the actions defines is under the new default already.
	if r.recharset = r.MySQL && slices.ContainsFunc(actions, characterOption); r.recharset {
		r.newDefault(schema, table)
	}
	for _, action := range actions {
		a := &cursor{tokens: action, within: c.line()}
		if r.MySQL {
			ok = r.mysqlAction(&schema, &table, a)
		} else {
			ok = r.action(&schema, &table, a)
		}
		read = read && ok
	}
	if r.recharset && slices.ContainsFunc(actions, converts) {
		r.newDefault(schema, table)
	}
	return read
}

// newDefault is for a statement that gives a table another default character set or
// collation.
func (r *Changes) newDefault(schema, table string) {
	t := r.at(schema, table)
	t.definition = t.definition.underNewDefault()
}

func (r *Changes) gains(schema, table string, d mysqlDefinition, line int) {
	t := r.at(schema, table)
	t.Column, t.definition, t.retyped = ColumnPresent, d, nil
	r.mark(t, line)
}

func (r *Changes) loses(schema, table string, line int) {
	t := r.at(schema, table)
	t.Column, t.Lost, t.definition, t.older, t.retyped = ColumnAbsent, !t.Created, mysqlDefinition{}, false, nil
	r.mark(t, line)
}

func (r *Changes) retypes(schema, table string, line int) {
	t := r.at(schema, table)
	t.Lost = true // also in a table that the files created: its new type is not read
	if t.Column != ColumnPresent {
		t.retyped = append(t.retyped, r.now)
	}
	r.mark(t, line)
}

// redefines reads what MODIFY or CHANGE gives the tenant column. Both repeat the type
// when they change something else, such as NOT NULL. So the type is a new one when the
// files have shown another, or when it cannot hold the values that the policy names.
// Otherwise the files do not show whether it is new, and the statement stays unread.
func (r *Changes) redefines(schema, table string, c *cursor, line int) bool {
	if table == "" {
		return true
	}
	t, d := r.at(schema, table), defined(c)
	was := t.definition
	if r.recharset {
		was = was.underNewDefault()
	}
	t.definition = d
	switch {
	case d.columnType == "":
		return false
	case d == was:
		return true
	case was.columnType != "" && was.columnType != d.columnType, !slices.Contains(TenantTypes("mysql", d.columnType), r.ValueType):
		r.retypes(schema, table, line)
		return true
	}
	return false
}

// renames is for a column. d is the new definition of it, if the statement has one.
func (r *Changes) renames(schema, table, from, to string, d mysqlDefinition, line int) {
	switch {
	case r.tenant(from) && !r.tenant(to):
		r.loses(schema, table, line)
	case r.tenant(to) && !r.tenant(from):
		r.gains(schema, table, d, line)
	}
}

// action reads one action of PostgreSQL.
func (r *Changes) action(schema, table *string, a *cursor) bool {
	line := a.line()
	switch {
	case a.take("add"):
		return r.adds(*schema, *table, a)
	case a.take("drop"):
		return r.drops(*schema, *table, a)
	case a.take("alter"):
		if a.at("constraint") {
			return true
		}
		a.take("column")
		name, ok := a.takeName()
		if ok && r.tenant(name) && (a.at("type") || a.at("set data type")) {
			r.retypes(*schema, *table, line)
		}
		return ok
	case a.take("rename to"):
		name, ok := a.takeName()
		if !ok || !a.done() {
			return false
		}
		r.move(*schema, *table, *schema, name, line)
		if *table != "" {
			*table = name
		}
		return true
	case a.take("rename"):
		if a.at("constraint") {
			return true
		}
		return r.renamesColumn(*schema, *table, a)
	case a.take("set schema"):
		name, ok := a.takeName()
		if !ok || !a.done() {
			return false
		}
		r.move(*schema, *table, name, *table, line)
		*schema = name
		return true
	}
	return slices.ContainsFunc([]string{"set", "reset", "enable", "disable", "force", "no", "inherit", "owner to", "cluster on",
		"validate constraint", "replica identity", "attach partition", "detach partition"}, a.at)
}

func (r *Changes) adds(schema, table string, a *cursor) bool {
	line := a.line()
	if !a.take("column") && r.constraint(a) {
		return true
	}
	keep := a.take("if not exists")
	elements := [][]token{a.rest()}
	if inside, ok := a.group(); ok && r.MySQL {
		elements = commas(inside)
	}
	read := true
	for _, element := range elements {
		e := &cursor{tokens: element}
		name, column, ok := r.element(e)
		read = read && ok
		if column && r.tenant(name) {
			d := defined(e)
			if t := r.at(schema, table); keep && (t.Column != ColumnAbsent || t.older) {
				d = t.definition // the column can be an older one
			}
			r.gains(schema, table, d, line)
		}
	}
	return read
}

func (r *Changes) drops(schema, table string, a *cursor) bool {
	line := a.line()
	if !a.take("column") && r.constraint(a) {
		return true
	}
	a.take("if exists")
	name, ok := a.takeName()
	if ok && r.tenant(name) {
		r.loses(schema, table, line)
	}
	return ok
}

func (r *Changes) renamesColumn(schema, table string, a *cursor) bool {
	line := a.line()
	a.take("column")
	from, ok := a.takeName()
	if !ok || !a.take("to") {
		return false
	}
	to, ok := a.takeName()
	if !ok || !a.done() {
		return false
	}
	r.renames(schema, table, from, to, mysqlDefinition{}, line)
	return true
}

// mysqlUnchanging are actions without effect on a column, besides the options of a
// table.
var mysqlUnchanging = []string{"default", "character set", "charset", "collate", "algorithm", "lock", "force", "disable keys", "enable keys",
	"order by", "partition by", "remove partitioning", "coalesce partition", "reorganize partition", "truncate partition",
	"analyze partition", "check partition", "optimize partition", "rebuild partition", "repair partition"}

// characterOption reports whether an action is an option of the table that names a
// character set or a collation. A MODIFY or CHANGE without one of its own takes that of
// the table, and the option counts for it wherever it stands in the statement.
func characterOption(action []token) bool {
	c := &cursor{tokens: action}
	return !slices.ContainsFunc([]string{"add", "drop", "alter", "rename", "modify", "change"}, c.at) && hasWord(action, "character", "charset", "collate")
}

// converts reports whether an action is CONVERT TO CHARACTER SET. It changes every column,
// also one that names a character set of its own in the same statement.
func converts(action []token) bool { return (&cursor{tokens: action}).at("convert") }

func (r *Changes) mysqlAction(schema, table *string, a *cursor) bool {
	line := a.line()
	switch {
	case a.take("add"):
		return r.adds(*schema, *table, a)
	case a.take("drop"):
		return r.drops(*schema, *table, a)
	case a.at("alter"):
		return true // the default of a column, or an index
	case a.at("rename column"):
		a.take("rename")
		return r.renamesColumn(*schema, *table, a)
	case a.at("rename index"), a.at("rename key"):
		return true
	case a.take("rename"):
		if !a.take("to") && !a.take("as") {
			a.takeSymbol("=")
		}
		toSchema, toTable, ok := r.table(a)
		if !ok || !a.done() {
			return false
		}
		r.move(*schema, *table, toSchema, toTable, line)
		if *table != "" {
			*schema, *table = toSchema, toTable
		}
		return true
	case a.take("modify"):
		a.take("column")
		a.take("if exists")
		name, ok := a.takeName()
		if ok && r.tenant(name) {
			return r.redefines(*schema, *table, a, line)
		}
		return ok
	case a.take("change"):
		a.take("column")
		a.take("if exists")
		from, ok := a.takeName()
		to, also := a.takeName()
		switch {
		case !ok || !also:
			return false
		case r.tenant(from) && r.tenant(to):
			return r.redefines(*schema, *table, a, line)
		}
		r.renames(*schema, *table, from, to, defined(a), line)
		return true
	}
	return slices.ContainsFunc(mysqlUnchanging, a.at) || a.peek(0).kind == wordToken && mysqlTableOptions[lowerASCII(a.peek(0).text)]
}
