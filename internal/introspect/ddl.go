package introspect

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// The DDL reader turns a schema-only dump into the tables of an upload. It
// reads declarations and evaluates no expression.
//
// Invariants:
//  1. Every statement is read, or is on the list of statements that change
//     nothing in an upload, or refuses the file. The same holds for every
//     action of an ALTER TABLE and every attribute of a column.
//  2. No diagnostic repeats a byte of the file. Class, keywords and remedy are
//     constants of this package, because a refused statement can be a row.
//  3. A name, a type or a collation comes only from a token of its own kind,
//     never from the inside of a string, a comment or an expression.
//  4. A partition is never a table of the result.
//  5. A file that shows a foreign table as a partition or as an inherited child
//     of a table of the result is refused. The receipt of kai ticket assumes
//     that there is none, so it must not contradict the file.

const maxDDLBytes = 8 << 20

// Collation is an explicit COLLATE clause as the file writes it.
type Collation struct{ Schema, Name string }

// DDLNotes is what the preflight needs from a file and an upload does not carry.
type DDLNotes struct {
	Collations  map[string]map[string]Collation // by table and column
	Partitioned map[string]bool                 // tables that the file shows as partitioned
	RLSEnabled  map[string]bool                 `json:",omitempty"` // tables with row-level security
	RLSForced   map[string]bool                 `json:",omitempty"` // tables whose owner is subject to it too
	Policies    map[string]map[string]bool      `json:",omitempty"` // for a scan: names of the policies by table
	Views       map[string]View                 `json:",omitempty"` // for a scan: views by name
}

type ddlProblem struct {
	line                    int
	class, keywords, remedy string
}

const maxDDLProblems = 10

// DDLError lists what the reader refused.
type DDLError struct {
	problems []ddlProblem
	more     int
}

func (e *DDLError) Error() string { return e.Describe("schema") }

// Describe names the file in each line. It is the caller's own argument.
func (e *DDLError) Describe(file string) string {
	var b strings.Builder
	for i, p := range e.problems {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%s:%d: unsupported %s", file, p.line, p.class)
		if p.keywords != "" {
			fmt.Fprintf(&b, ": %s", p.keywords)
		}
		fmt.Fprintf(&b, " (%s)", p.remedy)
	}
	if e.more > 0 {
		fmt.Fprintf(&b, "\nand %d more", e.more)
	}
	return b.String()
}

const (
	remedyDump    = "dump the tables you need again with the command in kai ticket --help, or pass the JSON of kai schema export --dry-run"
	remedyExclude = "leave the table out with --tables, or pass the JSON of kai schema export --dry-run"
	remedyData    = "this file has table data, pass a schema-only dump"
	remedyStats   = "this file has column statistics that can hold column values. Dump again with --skip-column-statistics"
	remedyMode    = "this dump was made in a SQL mode that changes quoting. Dump again without --compatible"
	remedyConnect = "this file switches databases. Dump one database, without --create and without pg_dumpall"
	remedyForeign = "Mode 1 refuses a table that has a foreign table as a partition, as Mode 2 does. Leave the partitioned table out with --tables"
	remedyInherit = "Mode 1 refuses a table that has a foreign table as an inherited child, as Mode 2 does. Dump again without the two tables"
	remedyRoutine = "this dump has routines or triggers, dump again with --skip-triggers and without --routines"
)

// scanRemedies puts a remedy in the words of kai scan, which takes no export and has
// no modes.
var scanRemedies = strings.NewReplacer(
	"pass the JSON of kai schema export --dry-run", "read the database with --db-env",
	"Mode 1 refuses a table that has a foreign table as a partition, as Mode 2 does", "a partition of the table is a foreign table",
	"Mode 1 refuses a table that has a foreign table as an inherited child, as Mode 2 does", "a child of the table is a foreign table",
)

// printable are the keywords a diagnostic can show.
var printable = func() map[string]bool {
	set := make(map[string]bool)
	for _, w := range strings.Fields(`add aggregate alter analyze as attach begin by call cast change character check
		cluster collate column comment commit compression constraint copy create data database default delete
		detach disable do drop enable end event exclude execute foreign fulltext generated global import index inherit inherits
		insert into key language like load local materialized merge modify no not null of on operator or owner
		partition period primary publication references refresh rename replace reset revoke rollback rule schema
		select server set statistics storage subscription system table tablespace temp temporary text transform trigger
		truncate type unique unlogged update user using vacuum validate view virtual with`) {
		set[w] = true
	}
	return set
}()

type tokenKind byte

const (
	endToken    tokenKind = iota
	wordToken             // unquoted. PostgreSQL folds it to lower case
	nameToken             // a quoted identifier, decoded
	textToken             // a string literal, decoded
	numToken              // a number
	symbolToken           // one other character
)

type token struct {
	kind tokenKind
	text string
	raw  string // the source of a string literal
	line int
}

// is compares a keyword in lower case. A quoted name is never a keyword.
func (t token) is(word string) bool { return t.kind == wordToken && lowerASCII(t.text) == word }

func (t token) symbol(s string) bool { return t.kind == symbolToken && t.text == s }

func (t token) name() bool { return t.kind == wordToken || t.kind == nameToken }

// Servers fold ASCII letters only, and strings.EqualFold also folds others.
func lowerASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

type lexer struct {
	src       string
	pos, line int
	mysql     bool
	versioned bool // inside /*! or /*M!, whose content is SQL
	between   bool // no statement has started, so psql reads a line with a backslash
}

var (
	numberPattern  = regexp.MustCompile(`^(?:0[xX][0-9a-fA-F]+|(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)`)
	dollarQuote    = regexp.MustCompile(`^\$(?:[A-Za-z_\x{80}-\x{10ffff}][A-Za-z0-9_\x{80}-\x{10ffff}]*)?\$`)
	versionComment = regexp.MustCompile(`^/\*(?:![0-9]{5}|M![0-9]{5,6})(?:[^0-9]|$)`)
	restrictLine   = regexp.MustCompile(`^\\(?:un)?restrict[ \t]+[A-Za-z0-9]+[ \t\r]*(?:\n|$)`)
	connectLine    = regexp.MustCompile(`^\\c(?:onnect)?(?:[ \t\r\n]|$)`)
	// The older opener is what mariadb-dump 10.6.18 and 11.4.2 print.
	sandboxComment = regexp.MustCompile(`^[ \t\r\n]*/\*M?!999999\\-[^*]*\*/`)
)

func (l *lexer) advance(n int) string {
	s := l.src[l.pos : l.pos+n]
	l.line += strings.Count(s, "\n")
	l.pos += n
	return s
}

func (l *lexer) problem(class string) *ddlProblem {
	return &ddlProblem{line: l.line, class: class, remedy: remedyDump}
}

func identByte(c byte, first bool) bool {
	return c == '_' || c >= 0x80 || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || !first && (c == '$' || '0' <= c && c <= '9')
}

// next returns the next token, or endToken at the end of the file.
func (l *lexer) next() (token, *ddlProblem) {
	for l.pos < len(l.src) {
		rest := l.src[l.pos:]
		switch c := rest[0]; {
		case strings.IndexByte(" \t\r\n\f\v", c) >= 0:
			l.advance(1)
		case l.mysql && c == '#', strings.HasPrefix(rest, "--") && (!l.mysql || len(rest) == 2 || rest[2] <= ' ' || rest[2] == 0x7f):
			n := strings.IndexByte(rest, '\n')
			if n < 0 {
				n = len(rest)
			}
			l.advance(n)
		case l.mysql && versionComment.MatchString(rest):
			if l.versioned {
				return token{}, l.problem("nested version comment")
			}
			l.versioned = true
			l.advance(strings.IndexByte(rest, '!') + 1)
			for l.pos < len(l.src) && '0' <= l.src[l.pos] && l.src[l.pos] <= '9' {
				l.pos++
			}
		case l.mysql && (strings.HasPrefix(rest, "/*!") || strings.HasPrefix(rest, "/*M!")):
			return token{}, l.problem("version comment")
		case strings.HasPrefix(rest, "/*"):
			if problem := l.comment(); problem != nil {
				return token{}, problem
			}
		case l.mysql && strings.HasPrefix(rest, "*/"):
			if !l.versioned {
				return token{}, l.problem("end of a comment")
			}
			l.versioned = false
			l.advance(2)
		case !l.mysql && c == '\\' && l.between && (l.pos == 0 || l.src[l.pos-1] == '\n'):
			problem := l.problem("psql command")
			if connectLine.MatchString(rest) {
				problem.remedy = remedyConnect
			}
			skip := restrictLine.FindString(rest)
			if skip == "" {
				return token{}, problem
			}
			l.advance(len(skip))
		default:
			return l.token()
		}
	}
	if l.versioned {
		return token{}, l.problem("comment without an end")
	}
	return token{line: l.line}, nil
}

func (l *lexer) comment() *ddlProblem {
	start := *l
	depth := 0
	for l.pos < len(l.src) {
		switch rest := l.src[l.pos:]; {
		case strings.HasPrefix(rest, "/*") && (depth == 0 || !l.mysql):
			depth++
			l.advance(2)
		case strings.HasPrefix(rest, "*/"):
			l.advance(2)
			if depth--; depth == 0 {
				return nil
			}
		default:
			l.advance(1)
		}
	}
	return start.problem("comment without an end")
}

func (l *lexer) token() (token, *ddlProblem) {
	rest, line := l.src[l.pos:], l.line
	c := rest[0]
	switch {
	case identByte(c, true) || l.mysql && c == '$':
		n := 1
		for n < len(rest) && identByte(rest[n], false) {
			n++
		}
		if !l.mysql && n == 1 && (c == 'e' || c == 'E') && len(rest) > 1 && rest[1] == '\'' {
			l.advance(1)
			return l.quoted(textToken, '\'', true)
		}
		text := l.advance(n)
		if !l.mysql {
			text = lowerASCII(text)
		}
		return token{kind: wordToken, text: text, line: line}, nil
	case c == '\'' || l.mysql && c == '"':
		return l.quoted(textToken, c, l.mysql)
	case c == '"' || l.mysql && c == '`':
		t, problem := l.quoted(nameToken, c, false)
		if problem == nil && t.text == "" {
			return t, &ddlProblem{line: line, class: "name", remedy: remedyDump}
		}
		return t, problem
	case !l.mysql && c == '$' && dollarQuote.MatchString(rest):
		tag := dollarQuote.FindString(rest)
		end := strings.Index(rest[len(tag):], tag)
		if end < 0 {
			return token{}, l.problem("string without an end")
		}
		l.advance(len(tag) + end + len(tag))
		return token{kind: textToken, text: rest[len(tag) : len(tag)+end], line: line}, nil
	case numberPattern.MatchString(rest):
		text := l.advance(len(numberPattern.FindString(rest)))
		if l.pos < len(l.src) && identByte(l.src[l.pos], true) {
			return token{}, l.problem("number")
		}
		return token{kind: numToken, text: text, line: line}, nil
	case c == '\\':
		return token{}, l.problem("backslash outside a string")
	case c < ' ' || c == 0x7f:
		return token{}, l.problem("control character")
	}
	return token{kind: symbolToken, text: l.advance(1), line: line}, nil
}

// quoted reads a literal or a quoted name, whose own quote is doubled inside.
func (l *lexer) quoted(kind tokenKind, quote byte, escapes bool) (token, *ddlProblem) {
	start := *l
	var b strings.Builder
	i := l.pos + 1
	for ; i < len(l.src); i++ {
		c := l.src[i]
		switch {
		case escapes && c == '\\' && i+1 < len(l.src):
			i++
			switch e := l.src[i]; {
			case l.mysql && strings.IndexByte("0bnrtZ", e) >= 0:
				b.WriteByte("\x00\b\n\r\t\x1a"[strings.IndexByte("0bnrtZ", e)])
			case l.mysql && (e == '%' || e == '_'):
				b.WriteString(l.src[i-1 : i+1])
			default:
				b.WriteByte(e)
			}
		case c == quote && i+1 < len(l.src) && l.src[i+1] == quote:
			i++
			b.WriteByte(c)
		case c == quote:
			raw := l.advance(i + 1 - l.pos)
			return token{kind: kind, text: b.String(), raw: raw, line: start.line}, nil
		default:
			b.WriteByte(c)
		}
	}
	if kind == nameToken {
		return token{}, start.problem("quoted name without an end")
	}
	return token{}, start.problem("string without an end")
}

// ddl collects a file in one pass. finish then resolves what refers to
// statements further down.
type ddl struct {
	lexer
	wanted     map[string]bool
	database   string // MySQL: the database of unqualified names
	tables     []*ddlTable
	byName     map[string]*ddlTable
	partitions map[string]string // child to parent
	split      map[string]bool   // tables declared PARTITION BY
	foreign    []ddlForeign
	keys       []ddlKey

	rlsEnabled map[string]bool
	rlsForced  map[string]bool
	policies   map[string]map[string]bool // by table, in file order of CREATE and DROP
	views      map[string]View
	scan       *Limits  // nil for an upload, which has no policies and no views
	schemas    []string // of a scan: keep only their tables, when nonempty

	searchPath  bool // PostgreSQL: the file sets a search_path
	unqualified int  // PostgreSQL: line of the first name without a schema

	err     DDLError
	stopped bool
	changes bool // for Changes, which reads migrations and not a dump
}

type ddlTable struct {
	schema, name string
	columns      []ddlColumn
}

func (t *ddlTable) full() string { return t.schema + "." + t.name }

type ddlColumn struct {
	kaizen.AkumaColumn
	collation *Collation
	charset   string // MySQL: of the column itself
	line      int
}

// ddlForeign is a foreign table. No upload has one, but it can be a partition
// of a table that an upload has.
type ddlForeign struct {
	name string
	line int
}

// ddlKey is a primary key, or a foreign key when it names another table.
type ddlKey struct {
	table string
	kaizen.AkumaForeignKey
}

func (d *ddl) refuse(p ddlProblem) {
	if len(d.err.problems) >= maxDDLProblems {
		d.err.more++
		return
	}
	if d.scan != nil {
		p.remedy = scanRemedies.Replace(p.remedy)
	}
	d.err.problems = append(d.err.problems, p)
}

// stop refuses a statement after which the rest of the file cannot be read.
func (d *ddl) stop(p ddlProblem) {
	d.refuse(p)
	d.stopped = true
}

// refuseTable refuses something inside one table. It does not matter when
// --tables leaves that table out.
func (d *ddl) refuseTable(table string, p ddlProblem) {
	if (len(d.wanted) == 0 || d.wanted[table]) && d.selects(table) {
		d.refuse(p)
	}
}

// selects reports whether the schemas of a scan leave the table in.
func (d *ddl) selects(table string) bool {
	schema, _, _ := strings.Cut(table, ".")
	return len(d.schemas) == 0 || slices.Contains(d.schemas, schema)
}

func newDDL(src []byte, wanted map[string]bool, mysql bool) (*ddl, error) {
	switch {
	case len(src) > maxDDLBytes:
		return nil, errors.New("the schema file is larger than 8 MiB. Dump only the tables you need")
	case bytes.HasPrefix(src, []byte("\xEF\xBB\xBF")):
		return nil, errors.New("the schema file is not plain UTF-8 text: it starts with a byte order mark. Save it as UTF-8 without BOM")
	case bytes.IndexByte(src, 0) >= 0 || !utf8.Valid(src):
		return nil, errors.New("the schema file is not UTF-8 text")
	}
	d := &ddl{
		lexer: lexer{src: string(src), line: 1, mysql: mysql}, wanted: wanted,
		byName: make(map[string]*ddlTable), partitions: make(map[string]string), split: make(map[string]bool),
	}
	if mysql {
		// It is a client command, so it is no part of the first statement.
		d.advance(len(sandboxComment.FindString(d.src)))
	} else {
		d.rlsEnabled, d.rlsForced = make(map[string]bool), make(map[string]bool)
	}
	return d, nil
}

// read hands each statement to one of the two dialects.
func (d *ddl) read(statement func(*cursor)) {
	for !d.stopped {
		tokens, problem := d.statement()
		if problem != nil {
			d.stop(*problem)
			return
		}
		if tokens == nil {
			return
		}
		statement(&cursor{tokens: tokens})
	}
}

// statement returns the tokens up to a semicolon that is outside every quote,
// comment and bracket, or nil at the end of the file.
func (d *ddl) statement() ([]token, *ddlProblem) {
	var tokens []token
	var open []token
	for {
		d.between = len(tokens) == 0
		t, problem := d.next()
		if problem != nil {
			// An unterminated literal or comment is where the data can start.
			return nil, problem
		}
		switch {
		case t.kind == endToken && len(open) > 0:
			return nil, &ddlProblem{line: open[len(open)-1].line, class: "bracket without an end", remedy: remedyDump}
		case t.kind == endToken && len(tokens) > 0 && d.changes:
			return tokens, nil // the last statement of a migration often has no semicolon
		case t.kind == endToken && len(tokens) > 0:
			return nil, &ddlProblem{line: tokens[0].line, class: "statement without an end", remedy: remedyDump}
		case t.kind == endToken:
			return nil, nil
		case t.symbol(";") && len(open) == 0:
			if len(tokens) > 0 {
				return tokens, nil
			}
			continue
		case t.symbol("("), t.symbol("["):
			open = append(open, t)
		case t.symbol(")"), t.symbol("]"):
			if len(open) == 0 || (open[len(open)-1].text == "(") != (t.text == ")") {
				return nil, &ddlProblem{line: t.line, class: "bracket", remedy: remedyDump}
			}
			open = open[:len(open)-1]
		}
		tokens = append(tokens, t)
		if len(tokens) == 1 {
			// Stop before the first value of a row, and before a client
			// command that changes where statements end.
			for _, word := range []string{"insert", "replace", "copy", "load"} {
				if t.is(word) && !d.changes {
					return nil, &ddlProblem{line: t.line, class: "statement", keywords: strings.ToUpper(word), remedy: remedyData}
				}
			}
			if d.mysql && t.is("delimiter") {
				return nil, &ddlProblem{line: t.line, class: "client command", keywords: "DELIMITER", remedy: remedyRoutine}
			}
		}
	}
}

// cursor walks the tokens of one statement or a part of it.
type cursor struct {
	tokens []token
	i      int
	within int // line of the statement, for a part without tokens
}

func (c *cursor) peek(n int) token {
	if c.i+n < len(c.tokens) {
		return c.tokens[c.i+n]
	}
	return token{}
}

func (c *cursor) done() bool { return c.i >= len(c.tokens) }

func (c *cursor) rest() []token { return c.tokens[c.i:] }

// line is that of the next token, or of the last one.
func (c *cursor) line() int {
	if len(c.tokens) == 0 {
		return c.within
	}
	return c.tokens[min(c.i, len(c.tokens)-1)].line
}

func (c *cursor) next() token {
	t := c.peek(0)
	c.i = min(c.i+1, len(c.tokens))
	return t
}

// at reports whether the keywords follow.
func (c *cursor) at(words string) bool {
	for i, word := range strings.Fields(words) {
		if !c.peek(i).is(word) {
			return false
		}
	}
	return true
}

// take consumes the keywords when all of them follow.
func (c *cursor) take(words string) bool {
	if !c.at(words) {
		return false
	}
	c.i += len(strings.Fields(words))
	return true
}

func (c *cursor) takeSymbol(s string) bool {
	if !c.peek(0).symbol(s) {
		return false
	}
	c.i++
	return true
}

// takeName consumes one identifier.
func (c *cursor) takeName() (string, bool) {
	if !c.peek(0).name() {
		return "", false
	}
	return c.next().text, true
}

// skipName consumes a name that no upload uses, such as that of an index.
func (c *cursor) skipName() bool {
	_, ok := c.takeName()
	for ok && c.takeSymbol(".") {
		_, ok = c.takeName()
	}
	return ok
}

// group consumes a bracketed run and returns its inside. The lexer has checked
// that brackets match.
func (c *cursor) group() ([]token, bool) {
	if !c.peek(0).symbol("(") && !c.peek(0).symbol("[") {
		return nil, false
	}
	start, depth := c.i+1, 0
	for {
		t := c.next()
		if t.symbol("(") || t.symbol("[") {
			depth++
		} else if t.symbol(")") || t.symbol("]") {
			if depth--; depth == 0 {
				return c.tokens[start : c.i-1], true
			}
		}
	}
}

// columns consumes (a, b). part accepts what one dialect allows after a name.
func (c *cursor) columns(part func(*cursor)) ([]string, bool) {
	inside, ok := c.group()
	if !ok {
		return nil, false
	}
	var names []string
	for _, item := range commas(inside) {
		p := &cursor{tokens: item}
		name, ok := p.takeName()
		if part != nil {
			part(p)
		}
		if !ok || !p.done() {
			return nil, false
		}
		names = append(names, name)
	}
	return names, len(names) > 0
}

// skipExpression consumes at least one token and stops where stop says so,
// outside every bracket.
func (c *cursor) skipExpression(stop func(*cursor) bool) bool {
	if c.done() {
		return false
	}
	for first := true; !c.done() && (first || !stop(c)); first = false {
		if _, ok := c.group(); !ok {
			c.next()
		}
	}
	return true
}

// commas splits tokens at the commas outside every bracket.
func commas(tokens []token) [][]token {
	if len(tokens) == 0 {
		return nil
	}
	var out [][]token
	start, depth := 0, 0
	for i, t := range tokens {
		switch {
		case t.symbol("("), t.symbol("["):
			depth++
		case t.symbol(")"), t.symbol("]"):
			depth--
		case t.symbol(",") && depth == 0:
			out = append(out, tokens[start:i])
			start = i + 1
		}
	}
	return append(out, tokens[start:])
}

// keywords shows the next one or two words when both the class of the
// diagnostic and the closed list allow it.
func keywords(tokens []token) string {
	var words []string
	for _, t := range tokens[:min(2, len(tokens))] {
		if t.kind != wordToken || !printable[lowerASCII(t.text)] {
			break
		}
		words = append(words, strings.ToUpper(t.text))
	}
	return strings.Join(words, " ")
}

// noEffect are the statements of both dialects that change nothing in an
// upload, by their first words.
var noEffect = []string{
	"comment on", "create sequence", "alter sequence", "create index", "create unique index", "create extension",
	"create type", "create domain", "create collation", "create function", "create procedure", "create trigger",
	"create view", "create materialized view", "create or replace view", "create policy",
	"grant", "revoke", "alter default privileges", "drop table if exists", "drop view if exists",
	"lock tables", "unlock tables", "create database",
}

func (d *ddl) skippable(c *cursor) bool {
	if slices.ContainsFunc(noEffect, c.at) {
		return true
	}
	tokens := c.rest()
	switch n := len(tokens); {
	case c.at("create schema"):
		// CREATE SCHEMA s CREATE TABLE t (...) declares a table.
		return !slices.ContainsFunc(tokens[1:], func(t token) bool { return t.is("create") })
	case c.at("alter index"):
		return c.take("alter index") && c.skipName() && c.take("attach partition") && c.skipName() && c.done()
	case c.at("alter") && !c.peek(1).is("table") && n > 4:
		return tokens[n-3].is("owner") && tokens[n-2].is("to") && tokens[n-1].name()
	}
	return false
}

// relation reads a table name in the namespace of the file.
func (d *ddl) relation(c *cursor) (string, bool) {
	schema, name, ok := d.qualified(c)
	return schema + "." + name, ok
}

func (d *ddl) qualified(c *cursor) (schema, name string, ok bool) {
	line := c.line()
	if name, ok = c.takeName(); !ok {
		return "", "", false
	}
	if c.takeSymbol(".") {
		schema = name
		name, ok = c.takeName()
		return schema, name, ok && !c.peek(0).symbol(".")
	}
	if d.mysql {
		return d.database, name, true
	}
	if d.unqualified == 0 {
		d.unqualified = line
	}
	return "public", name, true
}

// declare admits a table once. Two spellings of one name are one MySQL table
// on some servers.
func (d *ddl) declare(schema, name string, line int) *ddlTable {
	t := &ddlTable{schema: schema, name: name}
	id := t.full()
	if d.mysql {
		id = strings.ToLower(id)
	}
	if d.byName[id] != nil {
		d.refuse(ddlProblem{line: line, class: "second definition of a table", remedy: remedyDump})
		return nil
	}
	d.byName[id] = t
	d.tables = append(d.tables, t)
	return t
}

// references reads REFERENCES table (columns). Both ends must be written out.
func (d *ddl) references(c *cursor, table string, cols []string) bool {
	if !c.take("references") {
		return false
	}
	ref, ok := d.relation(c)
	if !ok {
		return false
	}
	refCols, ok := c.columns(nil)
	if !ok || len(refCols) != len(cols) {
		return false
	}
	d.keys = append(d.keys, ddlKey{table: table, AkumaForeignKey: kaizen.AkumaForeignKey{Columns: cols, RefTable: ref, RefColumns: refCols}})
	return true
}

// root is the table at the top of a chain of partitions. The count ends a chain
// that a damaged file closes to a ring.
func (d *ddl) root(name string) string {
	for range d.partitions {
		parent := d.partitions[name]
		if parent == "" {
			break
		}
		name = parent
	}
	return name
}

// finish hands the tables to the same gate as the catalog readers.
func (d *ddl) finish() ([]kaizen.AkumaTable, DDLNotes, error) {
	notes := DDLNotes{
		Collations: make(map[string]map[string]Collation), Partitioned: d.split,
		RLSEnabled: d.rlsEnabled, RLSForced: d.rlsForced, Policies: d.policies, Views: d.views,
	}
	// An ATTACH PARTITION can stand before or after the table that it names.
	for _, table := range d.foreign {
		if d.partitions[table.name] != "" {
			d.refuseTable(d.root(table.name), ddlProblem{line: table.line, class: "foreign table as a partition", remedy: remedyForeign})
		}
	}
	if d.searchPath && d.unqualified > 0 {
		d.refuse(ddlProblem{line: d.unqualified, class: "table name without a schema in a file that sets search_path", remedy: remedyDump})
	}
	if len(d.err.problems) > 0 {
		return nil, DDLNotes{}, &d.err
	}
	for _, parent := range d.partitions {
		notes.Partitioned[parent] = true
	}
	for name := range d.wanted {
		if parent := d.partitions[name]; parent != "" {
			return nil, DDLNotes{}, fmt.Errorf("%s is a partition of %s. Name %s in --tables instead", name, parent, parent)
		}
	}
	out := newExport(d.wanted, d.scan)
	for _, t := range d.tables {
		if d.partitions[t.full()] != "" || !d.selects(t.full()) {
			continue
		}
		if err := out.addTable(t.schema, t.name); err != nil {
			return nil, DDLNotes{}, err
		}
	}
	if err := out.missing(); err != nil {
		return nil, DDLNotes{}, err
	}
	if len(out.tables) == 0 && len(d.schemas) > 0 {
		return nil, DDLNotes{}, errors.New("the schema file declares no base table in the selected schemas")
	}
	if len(out.tables) == 0 {
		return nil, DDLNotes{}, errors.New("the schema file declares no base table")
	}
	if d.scan != nil {
		selected := schemasOf(out.tables)
		maps.DeleteFunc(d.views, func(_ string, view View) bool {
			schema, _, _ := strings.Cut(view.Name, ".")
			return !slices.Contains(selected, schema)
		})
		if len(d.views) > d.scan.Views {
			return nil, DDLNotes{}, scanLimit(d.scan.Views, "views")
		}
	}
	primary := make(map[string]map[string]bool) // by table and column
	for _, key := range d.keys {
		if key.RefTable != "" {
			continue
		}
		if primary[key.table] == nil {
			primary[key.table] = make(map[string]bool)
		}
		for _, name := range key.Columns {
			primary[key.table][name] = true
		}
	}
	for _, t := range d.tables {
		if _, ok := out.index[t.full()]; !ok {
			continue
		}
		for _, col := range t.columns {
			if primary[t.full()][col.Name] {
				col.Nullable = false
			}
			if err := out.addColumn(t.schema, t.name, col.AkumaColumn); err != nil {
				return nil, DDLNotes{}, err
			}
			if col.collation != nil {
				if notes.Collations[t.full()] == nil {
					notes.Collations[t.full()] = make(map[string]Collation)
				}
				notes.Collations[t.full()][col.Name] = *col.collation
			}
		}
	}
	for _, key := range d.keys {
		if key.RefTable == "" {
			out.setPrimaryKey(key.table, key.Columns)
		} else if err := out.addForeignKey(key.table, key.AkumaForeignKey); err != nil {
			return nil, DDLNotes{}, err
		}
	}
	return out.tables, notes, nil
}
